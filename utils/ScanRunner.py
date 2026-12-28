"""Run one scan task per (service, Region) across worker processes.

Scanning is almost entirely waiting on AWS APIs, so the unit of parallel work
is a single Region of a single service rather than a whole service. Every task
starts from the same configuration snapshot, which keeps Region-specific caches
and clients from leaking between tasks that happen to share a worker process.
"""
import json
import os
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from multiprocessing import get_all_start_methods, get_context

import botocore

import constants as _C
from Screener import Screener
from services.cloudwatch.drivers.CloudwatchTrails import CloudwatchTrails
from services.Service import Service
from utils.Config import Config
from utils.CustomPage.CustomPage import CustomPage
from utils.Tools import _warn

# Services that mark account-wide work as done so later Regions do not repeat it.
# Their first Region has to finish before the remaining Regions can start.
FIRST_REGION_FIRST = ('cloudtrail', 'ec2', 'lambda', 'route53', 's3')
CARRIED_KEYS = (
    'CloudTrail_ranList', 'EC2_HasRunComputeOpt', 'EC2_HasRunRISP',
    'GuardDutyLambdaProtectionChecked', 'LambdaQuotasChecked', 'S3_HasAccountScanned',
    'SQLEolVersion', 'WindowsEolVersion', 'route53::globalScanRegion',
)
CARRIED_PREFIXES = ('s3::',)
# Start the long-running services first so they do not finish last on their own.
SLOW_SERVICES = ('ec2', 'iam', 'rds', 's3', 'lambda', 'cloudwatch')

# Holds the boto3 session, which cannot be pickled. Forked workers inherit it.
_base_config = {}


def default_workers():
    """Between 4 and 8, allowing about 300 MB of free memory for each worker."""
    try:
        with open('/proc/meminfo') as stream:
            available_kb = next(int(line.split()[1]) for line in stream
                                if line.startswith('MemAvailable:'))
    except (OSError, StopIteration):
        return 4
    return max(4, min(8, available_kb // (300 * 1024)))


def run_tasks(function, tasks, workers, on_done):
    """Run function(*task) for every task, at most `workers` at a time.

    on_done(task, output) returns any follow-up tasks, which jump the queue.
    Falls back to running in this process when fork is unavailable.
    """
    queue = deque(tasks)
    workers = max(1, int(workers))
    if workers == 1 or 'fork' not in get_all_start_methods():
        while queue:
            task = queue.popleft()
            queue.extendleft(reversed(on_done(task, function(*task)) or []))
        return

    # Unlike multiprocessing.Pool, this raises instead of waiting forever if a
    # worker is killed, for example when the machine runs out of memory.
    running = {}
    with ProcessPoolExecutor(max_workers=workers, mp_context=get_context('fork')) as pool:
        while queue or running:
            while queue and len(running) < workers:
                task = queue.popleft()
                running[pool.submit(function, *task)] = task
            finished, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                task = running.pop(future)
                queue.extendleft(reversed(on_done(task, future.result()) or []))


def reset_task_state(carried=None, base=None):
    """Give the next task a clean configuration and empty accumulators."""
    base = _base_config if base is None else base
    Config.init()
    cache = Config.retrieveAllCache()
    cache.update(base)
    cache.update(carried or {})
    Service.chartsConfig.clear()
    CloudwatchTrails.logMetricsFilterPattern.clear()


def _custom_pages():
    """Pages that collect per-resource records while services are scanned."""
    if Config.get('disable_custom_pages'):
        return {}
    CustomPage()
    return {name: page for name, (page, _) in CustomPage.Pages.items() if page.ResourcesToTrack}


def _scan_task(service, region, filters, rules, carried):
    reset_task_state(carried)
    stats_key = 'scanned_' + service
    Config.set(stats_key, {'resources': 0, 'rules': 0, 'exceptions': 0})
    pages = _custom_pages()
    for page in pages.values():
        page.resetRecords()

    started = time.monotonic()
    results, chart = {}, None
    try:
        results, chart = Screener.scanRegion(service, region, filters, rules)
        chart = json.loads(json.dumps(chart))
    except (botocore.exceptions.ClientError, botocore.exceptions.EndpointConnectionError) as exc:
        _warn(f"Unable to scan {service} in {region}: {exc}")

    stats = dict(Config.get(stats_key))
    stats['timespent'] = time.monotonic() - started
    records = {name: json.loads(json.dumps(page.ResourcesStat[service]))
               for name, page in pages.items() if service in page.ResourcesToTrack}
    carried_out = {key: value for key, value in Config.retrieveAllCache().items()
                   if key in CARRIED_KEYS or key.startswith(CARRIED_PREFIXES)}
    return results, chart, stats, records, carried_out


def _merge_records(total, extra):
    for resource, data in extra.items():
        if resource not in total:
            total[resource] = data
            continue
        total[resource]['total'] += data['total']
        total[resource]['items'] += data['items']
        for rule, names in data['rules'].items():
            total[resource]['rules'].setdefault(rule, []).extend(names)


def _write_service(service, regions, outputs):
    """Write the per-service files that main.py and the custom pages read."""
    results, charts, records = {}, {}, {}
    stats = {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0}
    for region in regions:
        results[region], chart, region_stats, region_records = outputs[region]
        if chart is not None:
            charts[region] = chart
        for key in stats:
            stats[key] += region_stats[key]
        for page, data in region_records.items():
            _merge_records(records.setdefault(page, {}), data)

    files = {f'{service}.json': results, f'{service}.stat.json': stats,
             f'{service}.charts.json': charts}
    files.update({f'CustomPage.{page}.{service}.json': data for page, data in records.items()})
    for name, data in files.items():
        with open(os.path.join(_C.FORK_DIR, name), 'w') as stream:
            json.dump(data, stream)


def scan_services(specs, regions, filters, workers):
    """Scan each 'service' or 'service::rule^rule' spec and write its result files."""
    global _base_config
    parent_config = dict(Config.retrieveAllCache())
    _base_config = parent_config

    plans = {}
    for spec in specs:
        service, _, rules = spec.partition('::')
        plans[service] = (['GLOBAL'] if service in Config.GLOBAL_SERVICES else list(regions), rules)

    order = sorted(plans, key=lambda name: (name not in FIRST_REGION_FIRST,
                                            name not in SLOW_SERVICES))
    tasks = []
    for service in order:
        service_regions, rules = plans[service]
        first_only = service in FIRST_REGION_FIRST
        for region in (service_regions[:1] if first_only else service_regions):
            tasks.append((service, region, filters, rules, {}))

    outputs = {service: {} for service in plans}

    def on_done(task, output):
        service, region = task[:2]
        *kept, carried = output
        outputs[service][region] = tuple(kept)
        service_regions, rules = plans[service]
        followers = []
        if service in FIRST_REGION_FIRST and region == service_regions[0]:
            followers = [(service, other, filters, rules, carried) for other in service_regions[1:]]
        if len(outputs[service]) == len(service_regions):
            _write_service(service, service_regions, outputs[service])
        return followers

    try:
        run_tasks(_scan_task, tasks, workers, on_done)
    finally:
        # Tasks that ran in this process replaced the configuration.
        Config.init()
        Config.retrieveAllCache().update(parent_config)
