import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError

import constants
from services.eks.drivers.EksCommon import EksCommon
from services.lambda_.drivers.LambdaCommon import LambdaCommon
from services.opensearch.drivers.OpensearchCommon import OpensearchCommon
from services.s3.S3 import S3
from services.s3.drivers.S3Bucket import S3Bucket
from utils.Config import Config
from utils.ScanRunner import scan_services
from utils.SecurityRecheck import ReadEvidence, baseline_findings, classify, rules_by_check
from frameworks.WAFS.guidance import finding_guidance

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = '123456789012'
REGION = 'us-east-1'
ARN = f'arn:aws:acm:{REGION}:{ACCOUNT}:certificate/example'


def finding(*resources, pillar='S', region=REGION):
    return {'__categoryMain': pillar, '__affectedResources': {region: list(resources)}}


class RecheckTests(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.directory = Path(self.workspace.name)
        self.baseline = self.directory / 'api-full.json'
        self.resource = 'ACM::' + ARN
        self.report = {
            '__metadata': {'accountId': ACCOUNT},
            'acm': {'summary': {
                'acmCertExpired': finding(self.resource, 'ACM::missing'),
                'acmCertExpiry30Days': finding(self.resource),
                'acmCertNotInUse': finding(self.resource, pillar='C'),
            }},
        }
        self.operations = []
        self.errors = set()
        self.session = boto3.Session(aws_access_key_id='test', aws_secret_access_key='test',
                                     region_name=REGION)
        self.session.events.register('before-call.*.*', self.aws)

    def aws(self, model, **kwargs):
        op = model.name
        self.operations.append(op)
        responses = {
            'GetCallerIdentity': {'Account': ACCOUNT},
            'ListCertificates': {'CertificateSummaryList': [{'CertificateArn': ARN}]},
            'DescribeCertificate': {'Certificate': {'CertificateArn': ARN, 'Status': 'ISSUED',
                                      'NotAfter': datetime.now(timezone.utc) + timedelta(days=10)}},
            'ListTagsForCertificate': {'Tags': []},
        }
        if op in self.errors:
            return AWSResponse('', 403, {}, None), {'Error': {'Code': 'AccessDenied'}}
        return AWSResponse('', 200, {}, None), responses[op]

    def run_cli(self, *options):
        self.baseline.write_text(json.dumps(self.report))
        # One worker keeps the fake session's recorded calls in this process.
        argv = ['main.py', '--recheck-security', str(self.baseline), '--workerCounts', '1', *options]
        with patch.object(sys, 'argv', argv), patch('boto3.Session', return_value=self.session), \
                redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as result:
            runpy.run_path(str(ROOT / 'main.py'), run_name='__main__')
        return result.exception.code

    def test_cli_checks_same_account_and_only_prior_security_findings(self):
        self.assertEqual(self.run_cli(), 0)
        comparison = json.loads((self.directory / 'security-recheck.json').read_text())
        self.assertEqual(comparison['summary'],
                         {'resolved': 1, 'still_open': 1, 'not_found': 1, 'unverified': 0})
        csv_rows = (self.directory / 'security-recheck.csv').read_text().splitlines()
        self.assertEqual([line.split(',')[0] for line in csv_rows],
                         ['status', 'resolved', 'still_open', 'not_found'])
        self.assertEqual(comparison['accountId'], ACCOUNT)
        self.assertEqual(json.loads(self.baseline.read_text()), self.report)
        self.assertEqual(self.operations, ['GetCallerIdentity', 'ListCertificates',
                                          'DescribeCertificate', 'ListTagsForCertificate'])
        for row in comparison['findings']:
            self.assertEqual(row['guidance']['practices'][0]['id'], 'SEC09-BP01')

    def test_scope_error_is_unverified_even_if_driver_continues(self):
        self.errors.add('ListTagsForCertificate')
        self.assertEqual(self.run_cli(), 0)
        comparison = json.loads((self.directory / 'security-recheck.json').read_text())
        # The expiry failure was observed directly; nothing else can be trusted.
        self.assertEqual(comparison['summary'],
                         {'resolved': 0, 'still_open': 1, 'not_found': 0, 'unverified': 2})
        for row in comparison['findings']:
            if row['status'] == 'unverified':
                self.assertIn('AccessDenied', row['evidence'])

    def test_mismatch_stops_before_service_calls(self):
        self.report['__metadata']['accountId'] = '000000000000'
        self.assertIn('differs', self.run_cli())
        self.assertEqual(self.operations, ['GetCallerIdentity'])
        self.assertFalse((self.directory / 'security-recheck.json').exists())

    def test_omitted_region_retains_prior_findings(self):
        self.assertEqual(self.run_cli('--regions', 'eu-west-1'), 0)
        comparison = json.loads((self.directory / 'security-recheck.json').read_text())
        self.assertEqual(comparison['summary']['unverified'], 3)
        self.assertEqual(self.operations, ['GetCallerIdentity'])

    def test_caught_read_error_invalidates_only_affected_check(self):
        results = {'independent': [1, 'confirmed']}
        evidence = ReadEvidence()
        with evidence.check(results):
            results['tentative'] = [1, 'on']
            evidence.record('AccessDenied')
        self.assertEqual(results['tentative'], [0, 'AccessDenied'])
        self.assertEqual(results['independent'][0], 1)
        self.assertIsNone(evidence.scope_error)

    def test_malformed_baseline_and_unknown_guidance(self):
        with self.assertRaises(ValueError):
            baseline_findings({})
        self.report['acm']['summary']['acmCertExpired']['__affectedResources'] = {REGION: 'broken'}
        with self.assertRaises(ValueError):
            baseline_findings(self.report)
        self.assertEqual(finding_guidance('acm', 'retiredRule')['status'], 'manual_review')


class ClassifyTests(unittest.TestCase):
    def status(self, results, complete, reason=None, check='acmCertExpired'):
        observed = None if results is None else (results, complete)
        return classify('acm', check, observed, reason)[0]

    def test_resolution_needs_evidence(self):
        self.assertEqual(self.status({'acmCertExpired': [1, 'ok']}, False), 'resolved')
        self.assertEqual(self.status({}, True), 'resolved')
        self.assertEqual(self.status({}, False), 'unverified')
        self.assertEqual(self.status({'acmCertExpired': [0, 'denied']}, True), 'unverified')
        self.assertEqual(self.status({}, True, check='retiredRule'), 'unverified')
        self.assertEqual(self.status(None, False), 'not_found')
        self.assertEqual(self.status(None, False, reason='denied'), 'unverified')
        self.assertEqual(self.status({'acmCertExpired': [-1, 'bad']}, False, reason='denied'), 'still_open')

    def test_rule_names_are_attributed_through_helpers(self):
        self.assertEqual(rules_by_check(OpensearchCommon)['_checkEncryptionAtRest'], {'EncyptionAtRest'})
        self.assertEqual(rules_by_check(EksCommon)['_checkClusterVersion'],
                         {'eksClusterVersionEol', 'eksClusterVersionUpdate'})


class BestPracticeTests(unittest.TestCase):
    def setUp(self):
        Config.init()

    def driver(self, cls, **attributes):
        # Skips __init__, which would read the resource from AWS.
        driver = object.__new__(cls)
        driver.results = {}
        driver.InventoryInfo = {}
        driver._resourceName = 'test'
        driver.__dict__.update(attributes)
        return driver

    def test_lambda_runtime_support(self):
        def check(runtime, package='Zip'):
            driver = self.driver(LambdaCommon, lambda_={'PackageType': package, 'Runtime': runtime})
            driver._check_runtime()
            return driver.results.get('lambdaRuntimeUpdate', [None])[0]

        for runtime in ('python3.9', 'nodejs18.x', 'java8', 'go1.x', 'provided.al2'):
            self.assertEqual(check(runtime), -1, runtime)
        for runtime in ('python3.13', 'nodejs24.x', 'java25', 'provided.al2023'):
            self.assertEqual(check(runtime), 1, runtime)
        self.assertIsNone(check('python9.0'))
        self.assertIsNone(check(None, package='Image'))

    def eks(self, version, client):
        Config.init()
        driver = self.driver(EksCommon, clusterInfo={'version': version}, eksClient=client)
        driver._checkClusterVersion()
        return {rule: value[0] for rule, value in driver.results.items()}

    def test_eks_version_support_status(self):
        client = Mock()
        client.describe_cluster_versions.side_effect = lambda **params: (
            {'clusterVersions': [{'clusterVersion': '1.33', 'versionStatus': 'EXTENDED_SUPPORT'}]}
            if params.get('nextToken') else
            {'clusterVersions': [{'clusterVersion': '1.36', 'versionStatus': 'STANDARD_SUPPORT'},
                                 {'clusterVersion': '1.35', 'versionStatus': 'STANDARD_SUPPORT'}],
             'nextToken': 'next'})
        self.assertEqual(self.eks('1.36', client),
                         {'eksClusterVersionEol': 1, 'eksClusterVersionUpdate': 1})
        self.assertEqual(self.eks('1.35', client),
                         {'eksClusterVersionEol': 1, 'eksClusterVersionUpdate': -1})
        self.assertEqual(self.eks('1.33', client),
                         {'eksClusterVersionEol': -1, 'eksClusterVersionUpdate': 0})
        self.assertEqual(self.eks('9.99', client), {})

    def test_eks_falls_back_when_support_status_is_unavailable(self):
        client = Mock()
        client.describe_cluster_versions.side_effect = ClientError(
            {'Error': {'Code': 'AccessDenied'}}, 'DescribeClusterVersions')
        client.describe_addon_versions.return_value = {'addons': [{'addonVersions': [{'compatibilities': [
            {'clusterVersion': version} for version in ('1.36', '1.35', '1.34', '1.33')]}]}]}
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.eks('1.33', client), {'eksClusterVersionEol': -1})

    def opensearch(self, status):
        driver = self.driver(OpensearchCommon, attribute={'DomainStatus': status})
        for name in ('FineGrainedAccessControl', 'DomainWithinVpc', 'EncryptionAtRest',
                     'NodeToNodeEncryption', 'TLSEnforced', 'SearchSlowLogs', 'ApplicationLogs',
                     'AuditLogs', 'ServiceSoftwareVersion'):
            getattr(driver, '_check' + name)()
        return {rule: value[0] for rule, value in driver.results.items()}

    def test_opensearch_reads_values_not_just_keys(self):
        def status(on, policy):
            option = {'Enabled': on}
            return {'AdvancedSecurityOptions': option, 'EncryptionAtRestOptions': option,
                    'NodeToNodeEncryptionOptions': option,
                    'VPCOptions': {'VPCId': 'vpc-1'} if on else {},
                    'DomainEndpointOptions': {'EnforceHTTPS': on, 'TLSSecurityPolicy': policy},
                    'LogPublishingOptions': {key: option for key in
                                             ('SEARCH_SLOW_LOGS', 'ES_APPLICATION_LOGS', 'AUDIT_LOGS')},
                    'ServiceSoftwareOptions': {'UpdateAvailable': not on}}

        latest = 'Policy-Min-TLS-1-2-PFS-2023-10'
        self.assertEqual(set(self.opensearch(status(False, latest)).values()), {-1})
        self.assertEqual(set(self.opensearch(status(True, latest)).values()), {1})
        self.assertEqual(self.opensearch(status(True, 'Policy-Min-TLS-1-0-2019-07'))['TLSEnforced'], -1)


class ScanRunnerTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        Config.init()
        Config.set('disable_custom_pages', True)

    @staticmethod
    def fake_scan(service, region, filters=None, rules=''):
        seen = Config.get('s3::seen', [])
        Config.set('s3::seen', seen + [region])
        leaked = Config.get('regionCache', None)
        Config.set('regionCache', region)
        stats = Config.get('scanned_' + service)
        stats['resources'] += 1
        return {'item-' + region: {'seen': seen, 'leaked': leaked}}, None

    def test_regions_are_merged_and_only_marked_state_is_carried(self):
        regions = ['us-east-1', 'eu-west-1', 'ap-southeast-1']
        for workers in (1, 3):
            with self.subTest(workers=workers), patch.object(constants, 'FORK_DIR', str(self.directory)), \
                    patch('utils.ScanRunner.Screener.scanRegion', self.fake_scan):
                scan_services(['s3', 'sqs'], regions, [], workers)
                for service in ('s3', 'sqs'):
                    results = json.loads((self.directory / f'{service}.json').read_text())
                    self.assertEqual(list(results), regions)
                    stats = json.loads((self.directory / f'{service}.stat.json').read_text())
                    self.assertEqual(stats['resources'], 3)
                    for region in regions:
                        self.assertIsNone(results[region]['item-' + region]['leaked'])
                s3 = json.loads((self.directory / 's3.json').read_text())
                self.assertEqual(s3['eu-west-1']['item-eu-west-1']['seen'], ['us-east-1'])
                sqs = json.loads((self.directory / 'sqs.json').read_text())
                self.assertEqual(sqs['eu-west-1']['item-eu-west-1']['seen'], [])
                self.assertIsNone(Config.get('s3::seen', None))


class S3Tests(unittest.TestCase):
    def setUp(self):
        Config.init()
        Config.set('disable_custom_pages', True)
        Config.set('stsInfo', {'Account': ACCOUNT})
        self.client = Mock()
        self.bucket = S3Bucket('example', self.client)

    def test_encryption_and_native_ssec_block_share_one_read(self):
        for algorithm, kms in [('AES256', -1), ('aws:kms', 1), ('aws:kms:dsse', 1)]:
            with self.subTest(algorithm=algorithm):
                bucket = S3Bucket('example', self.client)
                self.client.reset_mock()
                self.client.get_bucket_encryption.return_value = {'ServerSideEncryptionConfiguration': {
                    'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': algorithm},
                               'BlockedEncryptionTypes': {'EncryptionType': ['SSE-C']}}]}}
                bucket._checkEncrypted()
                bucket._checkSSECBlocking()
                self.assertEqual(bucket.results['SSEWithKMS'][0], kms)
                self.assertEqual(bucket.results['SSECBlocking'][0], 1)
                self.client.get_bucket_encryption.assert_called_once()

    def test_denied_encryption_read_does_not_pass(self):
        self.client.get_bucket_encryption.side_effect = ClientError({'Error': {'Code': 'AccessDenied'}}, 'GetBucketEncryption')
        with self.assertRaises(ClientError):
            self.bucket._checkEncrypted()
        self.assertEqual(self.bucket.results, {})

    def test_mfa_delete_is_independent_of_versioning(self):
        self.client.get_bucket_versioning.return_value = {'Status': 'Enabled', 'MFADelete': 'Enabled'}
        self.bucket._checkMfaDeleteAndVersioning()
        self.assertEqual(self.bucket.results['MFADelete'], [1, 'Enabled'])
        self.client.get_bucket_versioning.return_value = {'Status': 'Enabled'}
        self.bucket._checkMfaDeleteAndVersioning()
        self.assertEqual(self.bucket.results['MFADelete'][0], -1)

    def test_paginated_inventory_reused_across_regions(self):
        scanner = Mock(s3Client=self.client, tags=[], region=REGION)
        self.client.get_paginator.return_value.paginate.return_value = [
            {'Buckets': [{'Name': 'one', 'BucketRegion': REGION}]},
            {'Buckets': [{'Name': 'two', 'BucketRegion': 'eu-west-1'}, {'Name': 'three'}]},
        ]
        self.client.get_bucket_location.return_value = {'LocationConstraint': 'EU'}
        self.assertEqual([b['Name'] for b in S3.getResources(scanner)], ['one'])
        scanner.region = 'eu-west-1'
        self.assertEqual([b['Name'] for b in S3.getResources(scanner)], ['two', 'three'])
        self.client.get_paginator.assert_called_once_with('list_buckets')
        self.client.get_bucket_location.assert_called_once_with(Bucket='three')


if __name__ == '__main__':
    unittest.main()
