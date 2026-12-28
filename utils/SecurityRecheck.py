"""Re-evaluate the Security worksheet's findings against the selected AWS account.

A finding is only reported as resolved when there is evidence for it: the check
passed explicitly, or it ran to completion on the same resource without any AWS
error and did not report the finding again. Anything else is left open for a
person to verify.
"""
import ast
import csv
import inspect
import json
import os
import re
import tempfile
import threading
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import constants as _C
from frameworks.WAFS.guidance import finding_guidance
from Screener import Screener
from utils.ArguParser import ArguParser
from utils.Config import Config
from utils.ScanRunner import reset_task_state, run_tasks

NO_FINDING = 'The check ran to completion without reporting this finding'
STATUSES = ('resolved', 'still_open', 'not_found', 'unverified')

# Error responses that are an API's normal way of saying "this is not set up".
# The checks treat them as an answer, so they do not make a recheck inconclusive.
NOT_CONFIGURED = {
    ('DescribeFileSystemPolicy', 'PolicyNotFound'),
    ('DescribeHub', 'InvalidAccessException'),
    ('DescribeHub', 'ResourceNotFoundException'),
    ('DescribeOrganization', 'AWSOrganizationsNotInUseException'),
    ('GetAccountPasswordPolicy', 'NoSuchEntity'),
    ('GetAlternateContact', 'ResourceNotFoundException'),
    ('GetBucketEncryption', 'ServerSideEncryptionConfigurationNotFoundError'),
    ('GetBucketLifecycleConfiguration', 'NoSuchLifecycleConfiguration'),
    ('GetBucketOwnershipControls', 'OwnershipControlsNotFoundError'),
    ('GetBucketPolicy', 'NoSuchBucketPolicy'),
    ('GetBucketPolicyStatus', 'NoSuchBucketPolicy'),
    ('GetBucketReplication', 'ReplicationConfigurationNotFoundError'),
    ('GetBucketTagging', 'NoSuchTagSet'),
    ('GetCredentialReport', 'ReportExpired'),
    ('GetCredentialReport', 'ReportInProgress'),
    ('GetCredentialReport', 'ReportNotPresent'),
    ('GetFunctionUrlConfig', 'ResourceNotFoundException'),
    ('GetLifecyclePolicy', 'LifecyclePolicyNotFoundException'),
    ('GetLoginProfile', 'NoSuchEntity'),
    ('GetObjectLockConfiguration', 'ObjectLockConfigurationNotFoundError'),
    ('GetPolicy', 'ResourceNotFoundException'),
    ('GetPublicAccessBlock', 'NoSuchPublicAccessBlockConfiguration'),
    ('GetRepositoryPolicy', 'RepositoryPolicyNotFoundException'),
}
# Cost data is read outside the checks and never decides a Security finding.
COST_SERVICES = ('ce', 'compute-optimizer', 'cost-optimization-hub')


def _strings(value):
    """Every string held in a class-level table of rule names."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.items():
            yield from _strings(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _strings(item)


@lru_cache(maxsize=None)
def rules_by_check(cls):
    """Map each _check method of an evaluator to the rule names it can report.

    Names that are assembled at run time are absent; a rule missing from this
    map is only resolved when every check on the resource completed.
    """
    functions = {}
    for klass in reversed(cls.__mro__[:-1]):
        for node in ast.parse(inspect.getsource(inspect.getmodule(klass))).body:
            if isinstance(node, ast.ClassDef) and node.name == klass.__name__:
                functions.update({item.name: item for item in node.body
                                  if isinstance(item, ast.FunctionDef)})

    folder = cls.__module__.split('.')[1]
    reporter = Path(_C.SERVICE_DIR) / folder / f"{folder.rstrip('_')}.reporter.json"
    known = set(json.loads(reporter.read_text(encoding='utf-8')))

    def mentions(name, seen):
        found = set()
        for node in ast.walk(functions[name]):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                found.add(node.value)
            elif isinstance(node, ast.Attribute) and getattr(node.value, 'id', None) == 'self':
                if node.attr not in functions:
                    found.update(_strings(getattr(cls, node.attr, None)))
                elif node.attr not in seen:
                    seen.add(node.attr)
                    found.update(mentions(node.attr, seen))
        return found

    return {name: frozenset(mentions(name, {name}) & known)
            for name in functions if name.startswith('_check')}


class ReadEvidence:
    """Capture failed SDK reads even when a driver catches the exception itself."""

    def __init__(self):
        self.local = threading.local()
        self.scope_error = None
        # Result dictionaries of resources on which every check completed.
        self.complete = {}

    def record(self, message):
        if getattr(self.local, 'in_check', False):
            self.local.error = message
        else:
            self.scope_error = message

    def after_call(self, http_response, parsed, model, **kwargs):
        if http_response.status_code < 300:
            return
        code = parsed.get('Error', {}).get('Code', http_response.status_code)
        if (model.name, code) in NOT_CONFIGURED:
            return
        if (not getattr(self.local, 'in_check', False)
                and model.service_model.service_name in COST_SERVICES):
            return
        self.record(f'{model.name}: {code}')

    def connection_error(self, exception, event_name='', **kwargs):
        self.record(f"{event_name.rsplit('.', 1)[-1]}: {type(exception).__name__}")

    @contextmanager
    def check(self, results):
        # Each evaluator executes its own methods serially during a recheck.
        # Service discovery may still use threads for independent resources.
        previous = results.copy()
        self.local.in_check = True
        self.local.error = None
        try:
            yield
        finally:
            if self.local.error:
                for rule, value in results.items():
                    if rule not in previous or previous[rule] != value:
                        results[rule] = [0, self.local.error]
            self.local.in_check = False

    def run_checks(self, evaluator, methods, run_one):
        """Run an evaluator's checks and record what each one proved."""
        rules = rules_by_check(type(evaluator))
        completed, failed, tracebacks = set(), set(), []
        all_completed = True
        for method in methods:
            with self.check(evaluator.results):
                outcome = run_one(evaluator, method)
                if outcome != 'OK':
                    self.record('Check raised an exception')
                    tracebacks.append(outcome)
                succeeded = not self.local.error
            (completed if succeeded else failed).update(rules.get(method, ()))
            all_completed = all_completed and succeeded
        for rule in completed - failed:
            evaluator.results.setdefault(rule, [1, NO_FINDING])
        if all_completed:
            self.complete[id(evaluator.results)] = evaluator.results
        return tracebacks


def baseline_findings(report):
    if not isinstance(report, dict):
        raise ValueError('Expected an account api-full.json')
    metadata = report.get('__metadata')
    if not isinstance(metadata, dict) or not re.fullmatch('[0-9]{12}', str(metadata.get('accountId', ''))):
        raise ValueError('Expected an api-full.json with __metadata.accountId')
    groups = defaultdict(set)
    for service, data in report.items():
        if service.startswith(('framework_', 'customPage_', '__')):
            continue
        if not isinstance(data, dict) or 'summary' not in data:
            continue
        if not isinstance(data['summary'], dict):
            raise ValueError(f'Invalid service summary for {service}')
        for check, rule in data['summary'].items():
            if not isinstance(rule, dict):
                raise ValueError(f'Invalid rule in {service} summary')
            if rule.get('__categoryMain') != 'S':
                continue
            resources = rule.get('__affectedResources')
            if not isinstance(resources, dict):
                raise ValueError(f'Missing affected resources for {service}.{check}')
            for region, identifiers in resources.items():
                if region != 'GLOBAL' and not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+', region):
                    raise ValueError(f'Invalid Region in {service}.{check}')
                if not isinstance(identifiers, list) or not all(isinstance(i, str) and i for i in identifiers):
                    raise ValueError(f'Invalid resource list for {service}.{check} in {region}')
                groups[service, region].update((resource, check) for resource in identifiers)
    return str(metadata['accountId']), groups


# Configuration shared by every scope. It holds the boto3 session, so forked
# workers inherit it instead of receiving it as an argument.
_base_config = {}


def scan_scope(service, region):
    """Scan one service in one Region and describe what could be established."""
    # Inventory caches belong to one scope. A failed or cached read in a
    # different Region must never be reused as evidence for this one.
    reset_task_state(base=_base_config)
    Config.set('REGIONS_SELECTED', ['us-east-1' if region == 'GLOBAL' else region])
    Config.set('scanned_' + service, {'resources': 0, 'rules': 0, 'exceptions': 0})
    evidence = ReadEvidence()
    Config.set('recheck_evidence', evidence)
    session = Config.get('ssBoto')
    session.events.register('after-call.*.*', evidence.after_call)
    session.events.register('after-call-error.*.*', evidence.connection_error)
    try:
        observations, _ = Screener.scanRegion(service, region)
        return ({resource: (results, evidence.complete.get(id(results)) is results)
                 for resource, results in observations.items()}, evidence.scope_error)
    except Exception as exc:
        return {}, f'{type(exc).__name__}: {exc}'
    finally:
        session.events.unregister('after-call.*.*', evidence.after_call)
        session.events.unregister('after-call-error.*.*', evidence.connection_error)


@lru_cache(maxsize=None)
def _known_rules(service):
    folder = service + '_' if service in Config.KEYWORD_SERVICES else service
    reporter = Path(_C.SERVICE_DIR) / folder / f'{service}.reporter.json'
    return frozenset(json.loads(reporter.read_text(encoding='utf-8')))


def classify(service, check, observed, reason):
    """Turn one fresh observation into a status and the evidence for it."""
    results, complete = observed or ({}, False)
    value = results.get(check)
    observed_value = isinstance(value, (tuple, list)) and len(value) >= 2
    # A failure that was just observed stands even if another read failed.
    # Passing and disappearing are only trusted when the whole scope was read.
    if observed_value and value[0] == -1:
        return 'still_open', value[1]
    if reason:
        return 'unverified', reason
    if observed is None:
        return 'not_found', ('The service was read without errors and no longer returned this '
                             'resource; confirm it was deleted')
    if observed_value:
        return ('resolved' if value[0] == 1 else 'unverified'), value[1]
    if value is None and check not in _known_rules(service):
        return 'unverified', 'This version of the screener no longer has this check'
    if value is None and complete:
        return 'resolved', NO_FINDING
    return 'unverified', 'The check did not complete for this resource'


def _write_atomically(destination, write):
    with tempfile.NamedTemporaryFile(dir=destination.parent, mode='w', encoding='utf-8',
                                     newline='', delete=False) as output:
        try:
            write(output)
            output.close()
            os.replace(output.name, destination)
        finally:
            Path(output.name).unlink(missing_ok=True)


def run_recheck(baseline, session, options):
    global _base_config
    source = Path(baseline).resolve()
    account, groups = baseline_findings(json.loads(source.read_text(encoding='utf-8')))
    destination = source.with_name('security-recheck.json')
    if source == destination:
        raise ValueError('The baseline and the comparison output must have different names')
    sts_info = session.client('sts').get_caller_identity()
    if account != sts_info['Account']:
        raise ValueError(f"Baseline account {account} differs from active account {sts_info['Account']}")

    supported = set(ArguParser.CLI_ARGUMENT_RULES['services']['default'].split(','))
    selected = {item.strip().lower() for item in options['services'].split(',')}
    regions = set((options['regions'] or 'ALL').split(','))
    scopes, skipped = [], {}
    for service, region in sorted(groups):
        if service not in supported:
            skipped[service, region] = 'Service is unavailable in this screener'
        elif service not in selected and 'all' not in selected:
            skipped[service, region] = 'Service outside selected scope'
        elif region != 'GLOBAL' and 'ALL' not in regions and region not in regions:
            skipped[service, region] = 'Region outside selected scope'
        else:
            scopes.append((service, region))

    Config.init()
    Config.set('_SS_PARAMS', options)
    Config.set('ssBoto', session)
    Config.set('stsInfo', sts_info)
    Config.set('disable_custom_pages', True)
    Config.set('sequential', True)
    _base_config = dict(Config.retrieveAllCache())

    scanned = {}

    def on_done(scope, output):
        scanned[scope] = output

    original_fork = _C.FORK_DIR
    with tempfile.TemporaryDirectory(prefix='screener-recheck-') as scratch:
        _C.FORK_DIR = scratch
        try:
            run_tasks(scan_scope, scopes, options['workerCounts'], on_done)
        finally:
            _C.FORK_DIR = original_fork

    rows = []
    counts = dict.fromkeys(STATUSES, 0)
    for (service, region), findings in sorted(groups.items()):
        observations, reason = scanned.get((service, region), ({}, skipped.get((service, region))))
        for resource, check in sorted(findings):
            status, detail = classify(service, check, observations.get(resource), reason)
            rows.append({'service': service, 'region': region, 'resource': resource,
                         'check': check, 'status': status, 'evidence': detail,
                         'guidance': finding_guidance(service, check)})
            counts[status] += 1

    report = {'accountId': account, 'checkedAt': datetime.now(timezone.utc).isoformat(),
              'summary': counts, 'findings': rows}
    _write_atomically(destination, lambda stream: stream.write(json.dumps(report, indent=2) + '\n'))

    def write_csv(stream):
        writer = csv.writer(stream)
        writer.writerow(['status', 'service', 'region', 'resource', 'check', 'evidence'])
        for row in sorted(rows, key=lambda item: STATUSES.index(item['status'])):
            # Resource names and messages come from the account; keep a
            # spreadsheet from reading any of them as a formula.
            cells = [str(row[key]) for key in
                     ('status', 'service', 'region', 'resource', 'check', 'evidence')]
            writer.writerow(["'" + cell if cell.startswith(('=', '+', '-', '@')) else cell
                             for cell in cells])

    _write_atomically(destination.with_suffix('.csv'), write_csv)
    print(f"Security recheck: {counts['resolved']} resolved, {counts['still_open']} still open, "
          f"{counts['not_found']} resource not found, {counts['unverified']} unverified. "
          f"Report: {destination} (and .csv)")
