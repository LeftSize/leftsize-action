"""
Runs the AWS cost-optimization policies through Cloud Custodian's real filter
chain, with only the AWS API calls (CloudWatch, related-resource lookups) stubbed.
Non-production rules then go through the runner's environment post-filter.
"""
import base64
import sys

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest
import yaml
from botocore.exceptions import ClientError

from c7n.config import Config
from c7n.manager import resources as registry
from c7n.policy import Policy
from c7n.resources import load_resources

load_resources(('aws.*',))
import c7n.filters.metrics as metrics  # noqa: E402
import c7n.resources.ebs as ebs  # noqa: E402
import c7n.resources.rds as rds  # noqa: E402
import c7n.resources.vpc as vpc  # noqa: E402

import leftsize_aws  # noqa: E402  registers nat-gateway-no-traffic

sys.path.insert(0, str(Path(__file__).parent.parent))
import run as runner  # noqa: E402

POLICY_FILE = Path(__file__).parent.parent / 'policies' / 'aws-cost-optimization.yml'
DOCS = {p['name']: p for p in yaml.safe_load(POLICY_FILE.read_text())['policies']}
NOW = datetime.now(timezone.utc)


def ago(days: int) -> datetime:
    return NOW - timedelta(days=days)


ENVIRONMENT_RULES = {'leftsize-ec2-scheduled-shutdown-missing', 'leftsize-rds-multiaz-nonprod'}


def run(policy: str, resource: Dict[str, Any]) -> bool:
    manager = Policy(DOCS[policy], Config.empty(region='eu-west-1', account_id='123456789012')).resource_manager
    matched = manager.filter_resources([resource])
    if policy in ENVIRONMENT_RULES:
        matched = runner.POLICY_POST_FILTERS[policy](matched, {'cloud_provider': 'aws'})
    return bool(matched)


class FakeCloudWatch:
    """Records GetMetricStatistics calls and answers from a {metric name: value} map."""

    def __init__(self, values: Dict[str, Optional[float]]) -> None:
        self.values = values
        self.calls: List[Dict[str, Any]] = []

    def get_metric_statistics(self, **params: Any) -> Dict[str, Any]:
        self.calls.append(params)
        value = self.values.get(params['MetricName'])
        if value is None:
            return {'Datapoints': []}
        return {'Datapoints': [{params['Statistics'][0]: value, 'Timestamp': NOW}]}


class FakeSession:
    def __init__(self, cw: FakeCloudWatch) -> None:
        self.cw = cw

    def client(self, name: str) -> FakeCloudWatch:
        assert name == 'cloudwatch'
        return self.cw


@pytest.fixture
def cloudwatch(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeCloudWatch]:
    cw = FakeCloudWatch({})
    monkeypatch.setattr(metrics, 'local_session', lambda factory: FakeSession(cw))
    yield cw


def iter_filters(filters: List[Any]) -> Iterator[Dict[str, Any]]:
    for f in filters:
        if not isinstance(f, dict):
            continue
        for key in ('and', 'or', 'not'):
            if key in f:
                yield from iter_filters(f[key])
        yield f


METRIC_POLICIES = [name for name, doc in DOCS.items()
                   if any(f.get('type') == 'metrics' for f in iter_filters(doc.get('filters', [])))]


@pytest.mark.parametrize('policy', METRIC_POLICIES)
def test_metric_dimensions_are_not_duplicated(policy: str) -> None:
    """c7n adds the resource's own dimension and sends `dimensions:` values literally,
    so repeating the default dimension sends a bogus second value."""
    doc = DOCS[policy]
    model = registry.get(doc['resource'].split('.', 1)[1]).resource_type
    for f in iter_filters(doc['filters']):
        if f.get('type') == 'metrics':
            assert getattr(model, 'dimension', None) not in f.get('dimensions', {}), policy


EC2_BASE = {
    'InstanceId': 'i-0abc', 'InstanceType': 'm5.large', 'State': {'Name': 'running'},
    'LaunchTime': ago(60), 'BlockDeviceMappings': [], 'Tags': [],
}


def test_inactive_ec2_queries_the_real_instance(cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values.update({'CPUUtilization': 1.0, 'NetworkOut': 1000.0})
    assert run('leftsize-inactive-ec2-instance', dict(EC2_BASE))
    for call in cloudwatch.calls:
        assert call['Dimensions'] == [{'Name': 'InstanceId', 'Value': 'i-0abc'}]


@pytest.mark.parametrize('cpu, expected', [(5.0, False), (20.0, True), (50.0, False)])
def test_underutilized_ec2(cpu: float, expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['CPUUtilization'] = cpu
    assert run('leftsize-underutilized-ec2-instance', dict(EC2_BASE)) is expected


@pytest.mark.parametrize('invocations, expected', [(None, True), (0.0, True), (3.0, False)])
def test_unused_lambda(invocations: Optional[float], expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['Invocations'] = invocations
    fn = {'FunctionName': 'fn', 'LastModified': (NOW - timedelta(days=90)).strftime('%Y-%m-%dT%H:%M:%S.000+0000')}
    assert run('leftsize-unused-lambda-function', fn) is expected
    assert cloudwatch.calls[0]['Dimensions'] == [{'Name': 'FunctionName', 'Value': 'fn'}]


@pytest.mark.parametrize('arch, runtime, expected', [
    (['x86_64'], 'python3.12', True),
    (None, 'python3.12', True),
    (['arm64'], 'python3.12', False),
    (['x86_64'], 'provided.al2023', False),
])
def test_lambda_x86(arch: Optional[List[str]], runtime: str, expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['Invocations'] = 50.0
    fn: Dict[str, Any] = {'FunctionName': 'fn', 'Runtime': runtime}
    if arch:
        fn['Architectures'] = arch
    assert run('leftsize-lambda-x86-architecture', fn) is expected


@pytest.mark.parametrize('connections, expected', [(None, True), (5.0, True), (6.0, True), (12.0, False)])
def test_idle_elasticache(connections: Optional[float], expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['CurrConnections'] = connections
    cluster = {'CacheClusterId': 'redis-001', 'CacheClusterCreateTime': ago(60), 'CacheClusterStatus': 'available'}
    assert run('leftsize-idle-elasticache-cluster', cluster) is expected
    assert cloudwatch.calls[0]['Dimensions'] == [
        {'Name': 'CacheClusterId', 'Value': 'redis-001'}, {'Name': 'CacheNodeId', 'Value': '0001'}]


@pytest.mark.parametrize('lb_type, requests, expected', [
    ('application', None, True),
    ('application', 3.0, True),
    ('application', 500.0, False),
    ('network', None, False),
])
def test_unused_alb(lb_type: str, requests: Optional[float], expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['RequestCount'] = requests
    lb = {'Type': lb_type, 'CreatedTime': ago(30), 'LoadBalancerName': 'web',
          'LoadBalancerArn': 'arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188'}
    assert run('leftsize-unused-alb', lb) is expected


@pytest.mark.parametrize('mode', [None, 'zonal'])
@pytest.mark.parametrize('bytes_out, expected', [(None, True), (0.0, True), (1.0, False), (1024.0, False)])
def test_inactive_nat_gateway(mode: Optional[str], bytes_out: Optional[float], expected: bool,
                              cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['BytesOutToDestination'] = bytes_out
    nat: Dict[str, Any] = {'NatGatewayId': 'nat-0abc', 'State': 'available', 'CreateTime': ago(30)}
    if mode:
        nat['AvailabilityMode'] = mode
    assert run('leftsize-inactive-nat-gateway', nat) is expected
    assert cloudwatch.calls[0]['Dimensions'] == [{'Name': 'NatGatewayId', 'Value': 'nat-0abc'}]


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=7, hours=-1), False),
    (timedelta(days=7, hours=1), True),
])
def test_inactive_nat_gateway_age_boundary(age: timedelta, expected: bool, cloudwatch: FakeCloudWatch) -> None:
    nat = {'NatGatewayId': 'nat-0abc', 'State': 'available', 'CreateTime': NOW - age}
    assert run('leftsize-inactive-nat-gateway', nat) is expected


class FakeRegionalCloudWatch:
    """CloudWatch for a regional NAT gateway: one series per Availability Zone, and none
    with NatGatewayId alone (GetMetricStatistics on that returns no datapoints)."""

    def __init__(self, sums: Dict[str, float]) -> None:
        self.sums = sums  # AZ -> Sum of BytesOutToDestination; absent AZ: no series
        self.listed: List[Dict[str, Any]] = []
        self.calls: List[Dict[str, Any]] = []

    def get_paginator(self, name: str) -> 'FakeRegionalCloudWatch':
        assert name == 'list_metrics'
        return self

    def paginate(self, **params: Any) -> Iterator[Dict[str, Any]]:
        self.listed.append(params)
        nat_id = params['Dimensions'][0]['Value']
        yield {'Metrics': [{'Namespace': params['Namespace'], 'MetricName': params['MetricName'],
                            'Dimensions': [{'Name': 'NatGatewayId', 'Value': nat_id},
                                           {'Name': 'AvailabilityZone', 'Value': az}]}
                           for az in self.sums]}

    def get_metric_statistics(self, **params: Any) -> Dict[str, Any]:
        self.calls.append(params)
        names = {d['Name']: d['Value'] for d in params['Dimensions']}
        if 'AvailabilityZone' not in names:
            return {'Datapoints': []}
        return {'Datapoints': [{'Sum': self.sums[names['AvailabilityZone']], 'Timestamp': NOW}]}


@pytest.fixture
def regional_cloudwatch(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeRegionalCloudWatch]:
    cw = FakeRegionalCloudWatch({})
    monkeypatch.setattr(metrics, 'local_session', lambda factory: FakeSession(cw))  # type: ignore[arg-type]
    monkeypatch.setattr(leftsize_aws, 'local_session', lambda factory: FakeSession(cw))  # type: ignore[arg-type]
    yield cw


@pytest.mark.parametrize('sums, expected', [
    ({}, True),                                          # no series in the last two weeks
    ({'eu-west-1a': 0.0, 'eu-west-1b': 0.0}, True),
    ({'eu-west-1a': 0.0, 'eu-west-1b': 1.0}, False),     # one byte in one AZ
    ({'eu-west-1a': 5000.0, 'eu-west-1b': 0.0}, False),
])
def test_inactive_regional_nat_gateway(sums: Dict[str, float], expected: bool,
                                       regional_cloudwatch: FakeRegionalCloudWatch) -> None:
    regional_cloudwatch.sums.update(sums)
    nat = {'NatGatewayId': 'nat-0reg', 'State': 'available', 'CreateTime': ago(30), 'AvailabilityMode': 'regional'}
    assert run('leftsize-inactive-nat-gateway', nat) is expected
    assert regional_cloudwatch.listed == [{'Namespace': 'AWS/NATGateway', 'MetricName': 'BytesOutToDestination',
                                           'Dimensions': [{'Name': 'NatGatewayId', 'Value': 'nat-0reg'}]}]
    # Every AZ series is read, never the NatGatewayId-only series a regional gateway lacks
    assert sorted(c['Dimensions'][1]['Value'] for c in regional_cloudwatch.calls) == sorted(sums)
    for call in regional_cloudwatch.calls:
        assert call['Statistics'] == ['Sum'] and call['Period'] == 7 * 86400
        assert call['EndTime'] - call['StartTime'] == timedelta(days=7)


def test_regional_nat_gateway_with_traffic_was_a_false_positive(regional_cloudwatch: FakeRegionalCloudWatch) -> None:
    """The stock metrics filter alone reads [NatGatewayId], which has no data for a regional
    gateway, and missing-value 0 then flags a busy gateway."""
    regional_cloudwatch.sums.update({'eu-west-1a': 10_000_000.0})
    busy = {'NatGatewayId': 'nat-0reg', 'State': 'available', 'CreateTime': ago(30), 'AvailabilityMode': 'regional'}
    assert run('leftsize-inactive-nat-gateway', busy) is False


def test_regional_nat_gateway_annotation(regional_cloudwatch: FakeRegionalCloudWatch) -> None:
    regional_cloudwatch.sums.update({'eu-west-1a': 0.0})
    nat = {'NatGatewayId': 'nat-0reg', 'State': 'available', 'CreateTime': ago(30), 'AvailabilityMode': 'regional'}
    manager = Policy(DOCS['leftsize-inactive-nat-gateway'], Config.empty(region='eu-west-1')).resource_manager
    [matched] = manager.filter_resources([nat])
    assert matched['c7n:nat-traffic'] == {'metric': 'BytesOutToDestination', 'days': 7, 'sum': 0.0}


def test_regional_nat_gateway_failed_read_is_not_idle(monkeypatch: pytest.MonkeyPatch) -> None:
    class Denied(FakeRegionalCloudWatch):
        def get_metric_statistics(self, **params: Any) -> Dict[str, Any]:
            raise RuntimeError('AccessDenied')

    cw = Denied({'eu-west-1a': 0.0})
    monkeypatch.setattr(leftsize_aws, 'local_session', lambda factory: FakeSession(cw))  # type: ignore[arg-type]
    nat = {'NatGatewayId': 'nat-0reg', 'State': 'available', 'CreateTime': ago(30), 'AvailabilityMode': 'regional'}
    with pytest.raises(RuntimeError):
        run('leftsize-inactive-nat-gateway', nat)


def test_nat_gateway_total_growing_and_shrinking() -> None:
    """The window's Sum is what counts, not the latest datapoint: a gateway whose traffic
    stopped (shrinking) or only started (growing) inside the window is not idle."""
    class TwoPoints(FakeRegionalCloudWatch):
        def get_metric_statistics(self, **params: Any) -> Dict[str, Any]:
            return {'Datapoints': [{'Sum': self.sums['a'], 'Timestamp': ago(6)},
                                   {'Sum': self.sums['b'], 'Timestamp': ago(1)}]}

    shrinking = TwoPoints({'a': 500.0, 'b': 0.0})
    growing = TwoPoints({'a': 0.0, 'b': 500.0})
    # list_metrics returns one series per key in sums; the total adds every datapoint of each
    assert leftsize_aws.nat_gateway_total(shrinking, 'nat-1', 'BytesOutToDestination', 7, NOW) == 1000.0
    assert leftsize_aws.nat_gateway_total(growing, 'nat-1', 'BytesOutToDestination', 7, NOW) == 1000.0


SERVICE_BASE = {'serviceArn': 'arn:aws:ecs:eu-west-1:123456789012:service/c1/api', 'serviceName': 'api', 'desiredCount': 2, 'createdAt': ago(30), 'Tags': []}


@pytest.mark.parametrize('extra, expected', [
    ({'launchType': 'FARGATE'}, True),
    ({'launchType': 'EC2'}, False),
    ({'capacityProviderStrategy': [{'capacityProvider': 'FARGATE', 'weight': 1}]}, True),
    ({'capacityProviderStrategy': [{'capacityProvider': 'FARGATE', 'weight': 1},
                                   {'capacityProvider': 'FARGATE_SPOT', 'weight': 3}]}, False),
    ({'launchType': 'FARGATE', 'Tags': [{'Key': 'Environment', 'Value': 'Production'}]}, False),
    ({'launchType': 'FARGATE', 'Tags': [{'Key': 'Environment', 'Value': 'dev'}]}, True),
    ({'launchType': 'FARGATE', 'desiredCount': 1}, False),
    # describe_services never returns a PascalCase LaunchType
    ({'LaunchType': 'FARGATE'}, False),
])
def test_fargate_spot_eligible(extra: Dict[str, Any], expected: bool) -> None:
    assert run('leftsize-fargate-spot-eligible', dict(SERVICE_BASE, **extra)) is expected


def bucket(lifecycle: Optional[List[Dict[str, Any]]], versioning: Optional[str] = None) -> Dict[str, Any]:
    b: Dict[str, Any] = {'Name': 'b1', 'CreationDate': ago(100), 'Tags': [],
                         'Lifecycle': {'Rules': lifecycle} if lifecycle is not None else None,
                         'Versioning': {'Status': versioning} if versioning else {}}
    return b


ABORT = {'ID': 'abort', 'Status': 'Enabled', 'Filter': {}, 'AbortIncompleteMultipartUpload': {'DaysAfterInitiation': 7}}
EXPIRE = {'ID': 'exp', 'Status': 'Enabled', 'Filter': {}, 'Expiration': {'Days': 365}}
NONCURRENT = {'ID': 'nc', 'Status': 'Enabled', 'Filter': {}, 'NoncurrentVersionExpiration': {'NoncurrentDays': 30}}


@pytest.mark.parametrize('rules, expected', [
    (None, True),
    ([EXPIRE], True),
    ([EXPIRE, ABORT], False),
    ([dict(ABORT, Status='Disabled')], True),
])
def test_s3_incomplete_multipart_uploads(rules: Optional[List[Dict[str, Any]]], expected: bool) -> None:
    assert run('leftsize-s3-incomplete-multipart-uploads', bucket(rules)) is expected


@pytest.mark.parametrize('rules, versioning, expected', [
    (None, 'Enabled', True),
    ([EXPIRE], 'Enabled', True),
    ([EXPIRE, NONCURRENT], 'Enabled', False),
    (None, 'Suspended', False),
    (None, None, False),
])
def test_s3_non_current_versions(rules: Optional[List[Dict[str, Any]]], versioning: Optional[str],
                                 expected: bool) -> None:
    assert run('leftsize-s3-non-current-versions', bucket(rules, versioning)) is expected


@pytest.mark.parametrize('rules, expected', [
    (None, True),
    ([dict(EXPIRE, Status='Disabled')], True),
    ([EXPIRE], False),
])
def test_s3_missing_lifecycle_policy(rules: Optional[List[Dict[str, Any]]], expected: bool) -> None:
    assert run('leftsize-s3-missing-lifecycle-policy', bucket(rules)) is expected


RDS_BASE = {'DBInstanceIdentifier': 'db1', 'Engine': 'postgres', 'DBInstanceStatus': 'available',
            'MultiAZ': True, 'BackupRetentionPeriod': 30, 'Tags': []}


@pytest.mark.parametrize('extra, expected', [
    ({'DBInstanceIdentifier': 'orders-dev-db'}, True),
    ({'DBInstanceIdentifier': 'dev-orders'}, True),
    ({'DBInstanceIdentifier': 'orders-prod'}, False),
    # Whole words only: "latest" and "devices" are not test/dev
    ({'DBInstanceIdentifier': 'latest-orders'}, False),
    ({'DBInstanceIdentifier': 'devices-db'}, False),
    ({'DBInstanceIdentifier': 'orders-uat'}, True),
    ({'DBInstanceIdentifier': 'orders-preprod'}, True),
    # A production tag beats a non-production name
    ({'DBInstanceIdentifier': 'orders-dev-db', 'Tags': [{'Key': 'Environment', 'Value': 'Production'}]}, False),
    ({'Tags': [{'Key': 'Environment', 'Value': 'Staging'}]}, True),
    ({'Engine': 'docdb', 'DBInstanceIdentifier': 'orders-dev-db'}, False),
    ({'MultiAZ': False, 'DBInstanceIdentifier': 'orders-dev-db'}, False),
])
def test_rds_multiaz_nonprod(extra: Dict[str, Any], expected: bool) -> None:
    assert run('leftsize-rds-multiaz-nonprod', dict(RDS_BASE, **extra)) is expected


@pytest.mark.parametrize('extra, expected', [
    ({'DBInstanceIdentifier': 'orders-qa'}, True),
    ({'DBInstanceIdentifier': 'orders-qa', 'BackupRetentionPeriod': 7}, False),
])
def test_rds_excessive_backup_retention(extra: Dict[str, Any], expected: bool) -> None:
    assert run('leftsize-rds-excessive-backup-retention', dict(RDS_BASE, **extra)) is expected


@pytest.mark.parametrize('tag_value, expected', [('Dev', True), ('staging', True), ('prod', False), ('acc', True), ('shared', False)])
def test_scheduled_shutdown_env_tag_case(tag_value: str, expected: bool) -> None:
    instance = dict(EC2_BASE, Tags=[{'Key': 'Environment', 'Value': tag_value}])
    assert run('leftsize-ec2-scheduled-shutdown-missing', instance) is expected


@pytest.mark.parametrize('schedule_tag, expected', [
    (None, True),
    ('Schedule', False),
    ('AutoStop', False),
    ('AutoStopStart', False),
    ('StopSchedule', False),
])
def test_scheduled_shutdown_schedule_tags(schedule_tag: Optional[str], expected: bool) -> None:
    # A schedule tag means a scheduler already stops the instance, whatever its value
    tags = [{'Key': 'Environment', 'Value': 'acc'}]
    if schedule_tag:
        tags.append({'Key': schedule_tag, 'Value': 'true'})
    assert run('leftsize-ec2-scheduled-shutdown-missing', dict(EC2_BASE, Tags=tags)) is expected


@pytest.mark.parametrize('instance_exists, expected', [(False, True), (True, False)])
def test_orphaned_rds_snapshots(instance_exists: bool, expected: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    live = [dict(RDS_BASE, DBInstanceIdentifier='db1')] if instance_exists else []
    monkeypatch.setattr(rds.RDS, 'get_resources', lambda self, ids, *a, **k: [r for r in live if r['DBInstanceIdentifier'] in ids])
    monkeypatch.setattr(rds.RDS, 'resources', lambda self, *a, **k: live)
    snap = {'DBSnapshotIdentifier': 'snap1', 'DBInstanceIdentifier': 'db1', 'SnapshotType': 'manual',
            'Status': 'available', 'SnapshotCreateTime': ago(60), 'TagList': []}
    assert run('leftsize-orphaned-rds-snapshots', snap) is expected


@pytest.mark.parametrize('nat_state, endpoint_service, expected', [
    ('available', None, True),
    ('available', 'com.amazonaws.eu-west-1.s3', False),
    ('available', 'com.amazonaws.eu-west-1.dynamodb', True),
    (None, None, False),
    ('deleted', None, False),
])
def test_missing_vpc_endpoint_s3(nat_state: Optional[str], endpoint_service: Optional[str], expected: bool,
                                 monkeypatch: pytest.MonkeyPatch) -> None:
    nats = [{'NatGatewayId': 'nat-1', 'VpcId': 'vpc-1', 'State': nat_state}] if nat_state else []
    endpoints = [{'VpcEndpointId': 'vpce-1', 'VpcId': 'vpc-1', 'ServiceName': endpoint_service,
                  'VpcEndpointType': 'Gateway'}] if endpoint_service else []
    monkeypatch.setattr(vpc.NATGateway, 'resources', lambda self, *a, **k: nats)
    monkeypatch.setattr(vpc.NATGateway, 'get_resources', lambda self, ids, *a, **k: [n for n in nats if n['NatGatewayId'] in ids])
    monkeypatch.setattr(vpc.VpcEndpoint, 'resources', lambda self, *a, **k: endpoints)
    v = {'VpcId': 'vpc-1', 'State': 'available', 'IsDefault': False, 'Tags': []}
    assert run('leftsize-missing-vpc-endpoint-s3', v) is expected


@pytest.mark.parametrize('extra, expected', [
    ({'LastAccessedDate': ago(120)}, True),
    ({'LastAccessedDate': ago(10)}, False),
    ({}, True),
    ({'CreatedDate': ago(30)}, False),
])
def test_secrets_manager_unused(extra: Dict[str, Any], expected: bool) -> None:
    secret = dict({'Name': 's1', 'ARN': 'arn:aws:secretsmanager:eu-west-1:123456789012:secret:s1', 'CreatedDate': ago(400)}, **extra)
    assert run('leftsize-secrets-manager-unused', secret) is expected


@pytest.mark.parametrize('flags, expected', [([True, True], False), ([True, False], True)])
def test_ebs_delete_on_termination_disabled(flags: List[bool], expected: bool) -> None:
    instance = dict(EC2_BASE, BlockDeviceMappings=[
        {'DeviceName': f'/dev/sd{c}', 'Ebs': {'VolumeId': f'vol-{c}', 'DeleteOnTermination': f, 'AttachTime': ago(60)}}
        for c, f in zip('ab', flags)])
    assert run('leftsize-ebs-delete-on-termination-disabled', instance) is expected


# --- Unused and idle capacity (PointFive batch 3, #37) ---------------------------------

ACCOUNT = '123456789012'


def run_owned(policy: str, resource: Dict[str, Any]) -> bool:
    """Like run(), with the policy's {account_id} expanded the way `custodian run` does."""
    p = Policy(DOCS[policy], Config.empty(region='eu-west-1', account_id=ACCOUNT))
    p.expand_variables(p.get_variables())
    return bool(p.resource_manager.filter_resources([resource]))


class SeriesCloudWatch(FakeCloudWatch):
    """Answers with several datapoints per metric ({metric name: [values]})."""

    def __init__(self, series: Dict[str, List[float]]) -> None:
        super().__init__({})
        self.series = series

    def get_metric_statistics(self, **params: Any) -> Dict[str, Any]:
        self.calls.append(params)
        stat = params['Statistics'][0]
        return {'Datapoints': [{stat: v, 'Timestamp': ago(len(self.series[params['MetricName']]) - i)}
                               for i, v in enumerate(self.series.get(params['MetricName'], []))]}


@pytest.fixture
def series_cloudwatch(monkeypatch: pytest.MonkeyPatch) -> Iterator[SeriesCloudWatch]:
    cw = SeriesCloudWatch({})
    monkeypatch.setattr(metrics, 'local_session', lambda factory: FakeSession(cw))  # type: ignore[arg-type]
    yield cw


def capacity_reservation(**extra: Any) -> Dict[str, Any]:
    return dict({'CapacityReservationId': 'cr-0abc', 'OwnerId': ACCOUNT, 'State': 'active',
                 'InstanceType': 'm5.large', 'InstancePlatform': 'Linux/UNIX', 'AvailabilityZone': 'eu-west-1a',
                 'TotalInstanceCount': 2, 'AvailableInstanceCount': 2, 'StartDate': ago(30), 'CreateDate': ago(30),
                 'ReservationType': 'default', 'Tags': [],
                 'CapacityReservationArn': f'arn:aws:ec2:eu-west-1:{ACCOUNT}:capacity-reservation/cr-0abc'}, **extra)


@pytest.mark.parametrize('label, extra, used, expected', [
    ('all slots free, unused for 7 days', {}, 0.0, True),
    ('no ReservationType field (older API answers)', {'ReservationType': None}, 0.0, True),
    ('one slot in use now', {'AvailableInstanceCount': 1}, 0.0, False),
    ('all slots in use', {'AvailableInstanceCount': 0}, 0.0, False),
    ('free now but used in the window', {}, 1.0, False),
    ('no CloudWatch data', {}, None, False),
    ('shared with this account, owned by another', {'OwnerId': '999999999999'}, 0.0, False),
    ('Capacity Block for ML', {'ReservationType': 'capacity-block'}, 0.0, False),
    ('interruptible', {'Interruptible': True}, 0.0, False),
    ('not interruptible', {'Interruptible': False}, 0.0, True),
    ('on an Outpost', {'OutpostArn': 'arn:aws:outposts:eu-west-1:123456789012:outpost/op-1'}, 0.0, False),
    ('expired', {'State': 'expired'}, 0.0, False),
    ('cancelled', {'State': 'cancelled'}, 0.0, False),
    ('scheduled (future-dated)', {'State': 'scheduled'}, 0.0, False),
    ('zero-size reservation', {'TotalInstanceCount': 0, 'AvailableInstanceCount': 0}, 0.0, False),
])
def test_unused_capacity_reservation(label: str, extra: Dict[str, Any], used: Optional[float], expected: bool,
                                     cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['UsedInstanceCount'] = used
    cr = {k: v for k, v in capacity_reservation(**extra).items() if v is not None}
    assert run_owned('leftsize-unused-ec2-capacity-reservation', cr) is expected, label


def test_unused_capacity_reservation_queries_its_own_series(cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['UsedInstanceCount'] = 0.0
    assert run_owned('leftsize-unused-ec2-capacity-reservation', capacity_reservation())
    [call] = cloudwatch.calls
    assert call['Namespace'] == 'AWS/EC2CapacityReservations'
    assert call['Dimensions'] == [{'Name': 'CapacityReservationId', 'Value': 'cr-0abc'}]
    assert call['Statistics'] == ['Maximum']
    assert call['EndTime'] - call['StartTime'] == timedelta(days=7)


# --- Configuration that keeps capacity running (PointFive batch 4, #38) -------------------

B4_ACCOUNT = '123456789012'


def run_b4(policy: str, resource: Dict[str, Any]) -> bool:
    """Custodian's filter chain with {account_id} expanded (as `custodian run` does), then the
    runner's post-filter when the rule has one (non-production rules)."""
    p = Policy(DOCS[policy], Config.empty(region='eu-west-1', account_id=B4_ACCOUNT))
    p.expand_variables(p.get_variables())
    matched = p.resource_manager.filter_resources([resource])
    post = runner.POLICY_POST_FILTERS.get(policy)
    if post:
        matched = post(matched, {'cloud_provider': 'aws'})
    return bool(matched)


class FakeAws:
    """The RDS, SageMaker and EC2 calls of the batch 4 filters (one object plays every client)."""

    def __init__(self) -> None:
        self.db_instances: List[Dict[str, Any]] = []
        self.lifecycle_configs: Dict[str, Dict[str, Any]] = {}
        self.snapshots: List[Dict[str, Any]] = []
        self.grants: Dict[str, List[Dict[str, str]]] = {}
        self.volumes: List[Dict[str, Any]] = []
        self.launch_template_versions: List[Dict[str, Any]] = []
        self.calls: List[Any] = []
        self.fail: Optional[str] = None

    def client(self, name: str) -> 'FakeAws':
        assert name in ('rds', 'sagemaker', 'ec2')
        return self

    def get_paginator(self, name: str) -> 'FakeAws':
        self.paginator = name
        return self

    def paginate(self, **params: Any) -> Iterator[Dict[str, Any]]:
        self.calls.append((self.paginator, params))
        if self.fail == self.paginator:
            raise RuntimeError('AccessDenied')
        if self.paginator == 'describe_launch_template_versions':
            assert params == {'Versions': ['$Latest', '$Default']}
            yield {'LaunchTemplateVersions': self.launch_template_versions}
            return
        values = params['Filters'][0]['Values']
        if self.paginator == 'describe_volumes':
            assert params['Filters'][0]['Name'] == 'snapshot-id'
            yield {'Volumes': [v for v in self.volumes if v.get('SnapshotId') in values]}
            return
        if self.paginator == 'describe_db_instances':
            assert params['Filters'][0]['Name'] == 'db-cluster-id'
            yield {'DBInstances': [i for i in self.db_instances if i['DBClusterIdentifier'] in values]}
        else:
            assert self.paginator == 'describe_snapshots' and params['OwnerIds'] == ['self']
            assert params['Filters'][0]['Name'] == 'volume-id'
            yield {'Snapshots': [s for s in self.snapshots if s['VolumeId'] in values]}

    def describe_notebook_instance_lifecycle_config(self, **params: Any) -> Dict[str, Any]:
        self.calls.append(('describe_notebook_instance_lifecycle_config', params))
        if self.fail == 'lifecycle':
            raise RuntimeError('AccessDenied')
        name = params['NotebookInstanceLifecycleConfigName']
        if name not in self.lifecycle_configs:
            raise ClientError({'Error': {'Code': 'ValidationException',
                                         'Message': f'Unable to describe Notebook Instance Lifecycle Config {name}'}},
                              'DescribeNotebookInstanceLifecycleConfig')
        return self.lifecycle_configs[name]

    def describe_snapshot_attribute(self, **params: Any) -> Dict[str, Any]:
        self.calls.append(('describe_snapshot_attribute', params))
        assert params['Attribute'] == 'createVolumePermission'
        if self.fail == 'attribute':
            raise RuntimeError('AccessDenied')
        return {'SnapshotId': params['SnapshotId'], 'CreateVolumePermissions': self.grants.get(params['SnapshotId'], [])}


@pytest.fixture
def fake_aws(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeAws]:
    aws = FakeAws()
    monkeypatch.setattr(leftsize_aws, 'local_session', lambda factory: aws)  # type: ignore[arg-type]
    yield aws


# Aurora Serverless v2 without auto-pause

def aurora_cluster(**extra: Any) -> Dict[str, Any]:
    return dict({'DBClusterIdentifier': 'orders-dev', 'Engine': 'aurora-postgresql', 'EngineVersion': '16.6',
                 'EngineMode': 'provisioned', 'Status': 'available',
                 'ServerlessV2ScalingConfiguration': {'MinCapacity': 0.5, 'MaxCapacity': 8.0},
                 'DBClusterArn': f'arn:aws:rds:eu-west-1:{B4_ACCOUNT}:cluster:orders-dev', 'TagList': []}, **extra)


def serverless_members(aws: FakeAws, cluster: str = 'orders-dev', classes: Optional[List[str]] = None) -> None:
    for i, c in enumerate(classes if classes is not None else ['db.serverless']):
        aws.db_instances.append({'DBInstanceIdentifier': f'{cluster}-{i}', 'DBClusterIdentifier': cluster,
                                 'DBInstanceClass': c})


@pytest.mark.parametrize('engine, version, expected', [
    ('aurora-mysql', '8.0.mysql_aurora.3.08.0', True),
    ('aurora-mysql', '8.0.mysql_aurora.3.07.1', False),
    ('aurora-mysql', '8.0.mysql_aurora.3.10.2', True),
    ('aurora-mysql', '8.0.mysql_aurora.3.8.0', True),
    ('aurora-mysql', '5.7.mysql_aurora.2.12.3', False),
    ('aurora-mysql', '8.4.10', True),
    ('aurora-mysql', '8.4.9', False),
    ('aurora-mysql', '8.4.7', False),
    ('aurora-mysql', '8.4.12', True),
    # The form the RDS API returns for 8.4: not to be compared as 3.x (8.4.7 > 3.08.0)
    ('aurora-mysql', '8.4.mysql_aurora.8.4.7', False),
    ('aurora-mysql', '8.4.mysql_aurora.8.4.9', False),
    ('aurora-mysql', '8.4.mysql_aurora.8.4.10', True),
    ('aurora-mysql', '8.4.mysql_aurora.8.4.11', True),
    ('aurora-mysql', '8.0.mysql_aurora.3.07.9', False),
    ('aurora-mysql', '5.7.mysql_aurora.3.08.0', False),
    ('aurora-postgresql', '13.15', True),
    ('aurora-postgresql', '13.14', False),
    ('aurora-postgresql', '14.12', True),
    ('aurora-postgresql', '14.11', False),
    ('aurora-postgresql', '15.7', True),
    ('aurora-postgresql', '15.6', False),
    ('aurora-postgresql', '16.3', True),
    ('aurora-postgresql', '16.2', False),
    ('aurora-postgresql', '17.4', True),
    ('aurora-postgresql', '18.3', True),
    ('aurora-postgresql', '18.2', False),
    ('aurora-postgresql', '12.22', False),
    ('aurora-postgresql', '19.1', False),  # not in the reviewed table yet
    ('aurora-postgresql', 'garbage', False),
    ('aurora-postgresql', None, False),
    ('postgres', '16.6', False),
])
def test_aurora_auto_pause_versions(engine: str, version: Optional[str], expected: bool) -> None:
    assert leftsize_aws.supports_auto_pause(engine, version) is expected


@pytest.mark.parametrize('label, extra, classes, expected', [
    ('dev cluster, min 0.5 ACU, supported version', {}, None, True),
    ('min already 0', {'ServerlessV2ScalingConfiguration': {'MinCapacity': 0.0, 'MaxCapacity': 8.0,
                                                           'SecondsUntilAutoPause': 300}}, None, False),
    ('unsupported version', {'EngineVersion': '16.2'}, None, False),
    ('aurora-mysql 3.08', {'Engine': 'aurora-mysql', 'EngineVersion': '8.0.mysql_aurora.3.08.0'}, None, True),
    ('no Serverless v2 scaling (provisioned only)', {'ServerlessV2ScalingConfiguration': None}, None, False),
    ('mixed: provisioned writer', {}, ['db.r6g.large', 'db.serverless'], False),
    ('two serverless instances', {}, ['db.serverless', 'db.serverless'], True),
    ('no instances', {}, [], False),
    ('stopped', {'Status': 'stopped'}, None, False),
    ('Serverless v1', {'EngineMode': 'serverless'}, None, False),
    ('RDS for PostgreSQL Multi-AZ cluster', {'Engine': 'postgres'}, None, False),
    ('production name', {'DBClusterIdentifier': 'orders-prod',
                         'DBClusterArn': f'arn:aws:rds:eu-west-1:{B4_ACCOUNT}:cluster:orders-prod'}, None, False),
    ('no environment signal', {'DBClusterIdentifier': 'orders',
                               'DBClusterArn': f'arn:aws:rds:eu-west-1:{B4_ACCOUNT}:cluster:orders'}, None, False),
    ('production tag beats dev name', {'TagList': [{'Key': 'Environment', 'Value': 'prod'}]}, None, False),
])
def test_aurora_serverless_v2_no_auto_pause(label: str, extra: Dict[str, Any], classes: Optional[List[str]],
                                            expected: bool, fake_aws: FakeAws) -> None:
    cluster = {k: v for k, v in aurora_cluster(**extra).items() if v is not None}
    serverless_members(fake_aws, cluster['DBClusterIdentifier'], classes)
    assert run_b4('leftsize-aurora-serverless-v2-no-auto-pause', cluster) is expected, label


def test_aurora_min_capacity_boundary(fake_aws: FakeAws) -> None:
    # 0 is auto-pause already; the smallest non-zero minimum is 0.5
    serverless_members(fake_aws)
    zero = aurora_cluster(ServerlessV2ScalingConfiguration={'MinCapacity': 0, 'MaxCapacity': 4})
    half = aurora_cluster(ServerlessV2ScalingConfiguration={'MinCapacity': 0.5, 'MaxCapacity': 4})
    assert run_b4('leftsize-aurora-serverless-v2-no-auto-pause', zero) is False
    assert run_b4('leftsize-aurora-serverless-v2-no-auto-pause', half) is True


def test_aurora_lists_instances_of_supported_clusters_only(fake_aws: FakeAws) -> None:
    serverless_members(fake_aws)
    assert not run_b4('leftsize-aurora-serverless-v2-no-auto-pause', aurora_cluster(EngineVersion='15.4'))
    assert fake_aws.calls == []  # unsupported version: no DescribeDBInstances
    assert run_b4('leftsize-aurora-serverless-v2-no-auto-pause', aurora_cluster())
    [(name, params)] = fake_aws.calls
    assert name == 'describe_db_instances'
    assert params['Filters'] == [{'Name': 'db-cluster-id', 'Values': ['orders-dev']}]


def test_aurora_annotates_instance_count(fake_aws: FakeAws) -> None:
    serverless_members(fake_aws, classes=['db.serverless', 'db.serverless'])
    p = Policy(DOCS['leftsize-aurora-serverless-v2-no-auto-pause'], Config.empty(region='eu-west-1'))
    [matched] = p.resource_manager.filter_resources([aurora_cluster()])
    assert matched['c7n:serverless-instances'] == 2


def test_aurora_failed_instance_listing_raises(fake_aws: FakeAws) -> None:
    fake_aws.fail = 'describe_db_instances'
    with pytest.raises(RuntimeError):
        run_b4('leftsize-aurora-serverless-v2-no-auto-pause', aurora_cluster())


def test_aurora_many_clusters_are_listed_in_chunks() -> None:
    aws = FakeAws()
    ids = [f'c{i}' for i in range(120)]
    leftsize_aws.cluster_instance_classes(aws, ids)
    assert [len(p['Filters'][0]['Values']) for _, p in aws.calls] == [50, 50, 20]


# SageMaker notebooks without idle auto-stop

def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


AWS_SAMPLE_ON_START = ('#!/bin/bash\nIDLE_TIME=3600\nwget https://example.com/autostop.py\n'
                       '(crontab -l; echo "*/5 * * * * python autostop.py --time $IDLE_TIME") | crontab -\n')


def notebook(**extra: Any) -> Dict[str, Any]:
    return dict({'NotebookInstanceName': 'DataScience-1', 'NotebookInstanceStatus': 'InService',
                 'InstanceType': 'ml.m5.xlarge', 'CreationTime': ago(30),
                 'NotebookInstanceArn': f'arn:aws:sagemaker:eu-west-1:{B4_ACCOUNT}:notebook-instance/datascience-1',
                 'Tags': []}, **extra)


@pytest.mark.parametrize('label, extra, config, expected', [
    ('no lifecycle configuration', {}, None, True),
    ('lifecycle config without auto-stop', {'NotebookInstanceLifecycleConfigName': 'conda'},
     {'OnStart': [{'Content': b64('#!/bin/bash\nconda env update -f env.yml\n')}]}, True),
    ('AWS auto-stop-idle sample', {'NotebookInstanceLifecycleConfigName': 'autostop'},
     {'OnStart': [{'Content': b64(AWS_SAMPLE_ON_START)}]}, False),
    ('hand-written stop call', {'NotebookInstanceLifecycleConfigName': 'stopper'},
     {'OnStart': [{'Content': b64('aws sagemaker stop-notebook-instance --notebook-instance-name x\n')}]}, False),
    ('boto3 StopNotebookInstance', {'NotebookInstanceLifecycleConfigName': 'boto'},
     {'OnStart': [{'Content': b64('client.stop_notebook_instance(NotebookInstanceName=n)\n')}]}, False),
    ('auto-stop only in OnCreate (gone after a restart)', {'NotebookInstanceLifecycleConfigName': 'once'},
     {'OnCreate': [{'Content': b64(AWS_SAMPLE_ON_START)}], 'OnStart': [{'Content': b64('echo hi')}]}, True),
    ('config with no scripts', {'NotebookInstanceLifecycleConfigName': 'empty'}, {}, True),
    ('undecodable OnStart', {'NotebookInstanceLifecycleConfigName': 'binary'},
     {'OnStart': [{'Content': '***not base64***'}]}, False),
    ('stopped', {'NotebookInstanceStatus': 'Stopped'}, None, False),
    ('pending', {'NotebookInstanceStatus': 'Pending'}, None, False),
])
def test_sagemaker_notebook_no_auto_stop(label: str, extra: Dict[str, Any], config: Optional[Dict[str, Any]],
                                         expected: bool, fake_aws: FakeAws) -> None:
    if config is not None:
        fake_aws.lifecycle_configs[extra['NotebookInstanceLifecycleConfigName']] = config
    assert run_b4('leftsize-sagemaker-notebook-no-auto-stop', notebook(**extra)) is expected, label


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=7, hours=-1), False),
    (timedelta(days=7, hours=1), True),
])
def test_unused_capacity_reservation_start_boundary(age: timedelta, expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['UsedInstanceCount'] = 0.0
    assert run_owned('leftsize-unused-ec2-capacity-reservation', capacity_reservation(StartDate=NOW - age)) is expected


@pytest.mark.parametrize('points, expected', [
    ([0.0, 0.0], True),
    ([2.0, 0.0], False),  # shrinking: used early in the window, empty now
    ([0.0, 1.0], False),  # growing: an instance started late in the window
])
def test_unused_capacity_reservation_every_datapoint_counts(points: List[float], expected: bool,
                                                           series_cloudwatch: SeriesCloudWatch) -> None:
    series_cloudwatch.series['UsedInstanceCount'] = points
    assert run_owned('leftsize-unused-ec2-capacity-reservation', capacity_reservation()) is expected


def dedicated_host(**extra: Any) -> Dict[str, Any]:
    return dict({'HostId': 'h-0abc', 'OwnerId': ACCOUNT, 'State': 'available', 'AvailabilityZone': 'eu-west-1a',
                 'HostProperties': {'InstanceType': 'm5.large', 'InstanceFamily': 'm5', 'Cores': 48, 'Sockets': 2},
                 'Instances': [], 'AllocationTime': ago(30), 'AutoPlacement': 'off', 'Tags': []}, **extra)


@pytest.mark.parametrize('label, extra, expected', [
    ('empty host', {}, True),
    ('no Instances key', {'Instances': None}, True),
    ('empty Mac host', {'HostProperties': {'InstanceType': 'mac2.metal', 'InstanceFamily': 'mac2'}}, True),
    ('empty host with a host reservation', {'HostReservationId': 'hr-1'}, True),
    ('one instance', {'Instances': [{'InstanceId': 'i-1', 'InstanceType': 'm5.large', 'OwnerId': ACCOUNT}]}, False),
    ('shared, owned by another account', {'OwnerId': '999999999999'}, False),
    ('Mac host scrubbing (pending, not billed)', {'State': 'pending'}, False),
    ('released', {'State': 'released'}, False),
    ('under assessment', {'State': 'under-assessment'}, False),
    ('on an Outpost', {'OutpostArn': 'arn:aws:outposts:eu-west-1:123456789012:outpost/op-1'}, False),
])
def test_unused_dedicated_host(label: str, extra: Dict[str, Any], expected: bool) -> None:
    host = {k: v for k, v in dedicated_host(**extra).items() if v is not None}
    assert run_owned('leftsize-unused-ec2-dedicated-host', host) is expected, label


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=7, hours=-1), False),
    (timedelta(days=7, hours=1), True),
    (timedelta(hours=23), False),  # inside the Mac 24-hour minimum allocation
])
def test_unused_dedicated_host_age_boundary(age: timedelta, expected: bool) -> None:
    assert run_owned('leftsize-unused-ec2-dedicated-host', dedicated_host(AllocationTime=NOW - age)) is expected


def redshift_cluster(**extra: Any) -> Dict[str, Any]:
    return dict({'ClusterIdentifier': 'analytics', 'NodeType': 'ra3.xlplus', 'NumberOfNodes': 2,
                 'ClusterStatus': 'available', 'ClusterCreateTime': ago(60), 'Tags': []}, **extra)


@pytest.mark.parametrize('connections, extra, expected', [
    (0.0, {}, True),
    (1.0, {}, False),
    (None, {}, False),  # no data: not reported
    (0.0, {'ClusterStatus': 'paused'}, False),
    (0.0, {'ClusterStatus': 'resizing'}, False),
])
def test_inactive_redshift(connections: Optional[float], extra: Dict[str, Any], expected: bool,
                           cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['DatabaseConnections'] = connections
    assert run('leftsize-inactive-redshift-cluster', redshift_cluster(**extra)) is expected


def test_inactive_redshift_queries_the_cluster(cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['DatabaseConnections'] = 0.0
    assert run('leftsize-inactive-redshift-cluster', redshift_cluster())
    [call] = cloudwatch.calls
    assert call['Namespace'] == 'AWS/Redshift' and call['Statistics'] == ['Maximum']
    assert call['Dimensions'] == [{'Name': 'ClusterIdentifier', 'Value': 'analytics'}]
    assert call['EndTime'] - call['StartTime'] == timedelta(days=14)


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=14, hours=-1), False),
    (timedelta(days=14, hours=1), True),
])
def test_inactive_redshift_age_boundary(age: timedelta, expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['DatabaseConnections'] = 0.0
    assert run('leftsize-inactive-redshift-cluster', redshift_cluster(ClusterCreateTime=NOW - age)) is expected


@pytest.mark.parametrize('points, expected', [
    ([0.0, 0.0], True),
    ([3.0, 0.0], False),  # shrinking: connections stopped inside the window
    ([0.0, 2.0], False),  # growing: someone connected recently
])
def test_inactive_redshift_every_datapoint_counts(points: List[float], expected: bool,
                                                  series_cloudwatch: SeriesCloudWatch) -> None:
    series_cloudwatch.series['DatabaseConnections'] = points
    assert run('leftsize-inactive-redshift-cluster', redshift_cluster()) is expected


def emr_cluster(created: timedelta = timedelta(days=30), state: str = 'WAITING', apps: Optional[List[str]] = None,
                **extra: Any) -> Dict[str, Any]:
    return dict({'Id': 'j-ABC123', 'Name': 'nightly-etl',
                 'Status': {'State': state, 'Timeline': {'CreationDateTime': NOW - created}},
                 'Applications': [{'Name': a} for a in (apps if apps is not None else ['Hadoop', 'Spark'])],
                 'ClusterArn': f'arn:aws:elasticmapreduce:eu-west-1:{ACCOUNT}:cluster/j-ABC123', 'Tags': []}, **extra)


@pytest.mark.parametrize('label, cluster, is_idle, expected', [
    ('waiting, idle all week', emr_cluster(), 1.0, True),
    ('running, idle all week', emr_cluster(state='RUNNING'), 1.0, True),
    ('busy at least once', emr_cluster(), 0.0, False),
    ('no data', emr_cluster(), None, False),
    ('starting', emr_cluster(state='STARTING'), 1.0, False),
    ('bootstrapping', emr_cluster(state='BOOTSTRAPPING'), 1.0, False),
    ('HBase (serves without YARN jobs)', emr_cluster(apps=['Hadoop', 'HBase']), 1.0, False),
    ('Trino', emr_cluster(apps=['Trino']), 1.0, False),
    ('Presto', emr_cluster(apps=['Presto', 'Hive']), 1.0, False),
    ('PrestoSQL', emr_cluster(apps=['PrestoSQL']), 1.0, False),
    ('no applications listed', emr_cluster(apps=[]), 1.0, True),
])
def test_idle_emr(label: str, cluster: Dict[str, Any], is_idle: Optional[float], expected: bool,
                  cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['IsIdle'] = is_idle
    assert run('leftsize-idle-emr-cluster', cluster) is expected, label


def test_idle_emr_queries_the_job_flow(cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['IsIdle'] = 1.0
    assert run('leftsize-idle-emr-cluster', emr_cluster())
    [call] = cloudwatch.calls
    assert call['Namespace'] == 'AWS/ElasticMapReduce' and call['Statistics'] == ['Minimum']
    assert call['Dimensions'] == [{'Name': 'JobFlowId', 'Value': 'j-ABC123'}]
    assert call['EndTime'] - call['StartTime'] == timedelta(days=7)


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=7, hours=-1), False),
    (timedelta(days=7, hours=1), True),
])
def test_idle_emr_age_boundary(age: timedelta, expected: bool, cloudwatch: FakeCloudWatch) -> None:
    cloudwatch.values['IsIdle'] = 1.0
    assert run('leftsize-idle-emr-cluster', emr_cluster(created=age)) is expected


@pytest.mark.parametrize('points, expected', [
    ([1.0, 1.0], True),
    ([0.0, 1.0], False),  # went idle inside the window
    ([1.0, 0.0], False),  # started working again
])
def test_idle_emr_every_datapoint_counts(points: List[float], expected: bool,
                                         series_cloudwatch: SeriesCloudWatch) -> None:
    series_cloudwatch.series['IsIdle'] = points
    assert run('leftsize-idle-emr-cluster', emr_cluster()) is expected


def workspace(last: Optional[timedelta], state: str = 'AVAILABLE', mode: str = 'ALWAYS_ON',
              connection: str = 'DISCONNECTED') -> Dict[str, Any]:
    status: Dict[str, Any] = {'WorkspaceId': 'ws-abc123', 'ConnectionState': connection}
    if last is not None:
        status['LastKnownUserConnectionTimestamp'] = NOW - last
    return {'WorkspaceId': 'ws-abc123', 'UserName': 'jdoe', 'State': state, 'DirectoryId': 'd-1', 'BundleId': 'wsb-1',
            'WorkspaceProperties': {'RunningMode': mode, 'ComputeTypeName': 'STANDARD'},
            'c7n:ConnectionStatus': status}


@pytest.mark.parametrize('label, ws, expected', [
    ('AlwaysOn, last login 45 days ago', workspace(timedelta(days=45)), True),
    ('AutoStop, stopped, last login 90 days ago', workspace(timedelta(days=90), 'STOPPED', 'AUTO_STOP'), True),
    ('last login 3 days ago', workspace(timedelta(days=3)), False),
    ('never connected (no creation date to age it)', workspace(None), False),
    ('suspended', workspace(timedelta(days=90), 'SUSPENDED'), False),
    ('terminating', workspace(timedelta(days=90), 'TERMINATING'), False),
    ('error', workspace(timedelta(days=90), 'ERROR'), False),
    ('connected now, last connection 45 days ago (session never closed)',
     workspace(timedelta(days=45), connection='CONNECTED'), False),
    ('stopped, connection state unknown', workspace(timedelta(days=45), 'STOPPED', 'AUTO_STOP', 'UNKNOWN'), True),
])
def test_inactive_workspace(label: str, ws: Dict[str, Any], expected: bool) -> None:
    assert run('leftsize-inactive-workspace', ws) is expected, label


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=30, hours=-1), False),
    (timedelta(days=30, hours=1), True),
])
def test_inactive_workspace_boundary(age: timedelta, expected: bool) -> None:
    assert run('leftsize-inactive-workspace', workspace(age)) is expected


def test_inactive_workspace_reads_connection_status(monkeypatch: pytest.MonkeyPatch) -> None:
    import c7n.resources.workspaces as workspaces_module

    class FakeWorkSpaces:
        def __init__(self) -> None:
            self.calls: List[List[str]] = []

        def describe_workspaces_connection_status(self, WorkspaceIds: List[str]) -> Dict[str, Any]:
            self.calls.append(list(WorkspaceIds))
            return {'WorkspacesConnectionStatus': [
                {'WorkspaceId': 'ws-old', 'LastKnownUserConnectionTimestamp': ago(60)},
                {'WorkspaceId': 'ws-new', 'LastKnownUserConnectionTimestamp': ago(1)},
                {'WorkspaceId': 'ws-never'}]}

    client = FakeWorkSpaces()

    class Session:
        def client(self, name: str) -> FakeWorkSpaces:
            assert name == 'workspaces'
            return client

    monkeypatch.setattr(workspaces_module, 'local_session', lambda factory: Session())
    manager = Policy(DOCS['leftsize-inactive-workspace'], Config.empty(region='eu-west-1')).resource_manager
    found = manager.filter_resources([{'WorkspaceId': w, 'State': 'AVAILABLE'}
                                      for w in ('ws-old', 'ws-new', 'ws-never', 'ws-missing')])
    assert [w['WorkspaceId'] for w in found] == ['ws-old']
    assert sorted(client.calls[0]) == ['ws-missing', 'ws-never', 'ws-new', 'ws-old']


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=7, hours=-1), False),
    (timedelta(days=7, hours=1), True),
])
def test_sagemaker_notebook_age_boundary(age: timedelta, expected: bool, fake_aws: FakeAws) -> None:
    assert run_b4('leftsize-sagemaker-notebook-no-auto-stop', notebook(CreationTime=NOW - age)) is expected


def test_sagemaker_reads_each_lifecycle_config_once(fake_aws: FakeAws) -> None:
    fake_aws.lifecycle_configs['conda'] = {'OnStart': [{'Content': b64('echo conda')}]}
    p = Policy(DOCS['leftsize-sagemaker-notebook-no-auto-stop'], Config.empty(region='eu-west-1'))
    nbs = [notebook(NotebookInstanceName=f'nb{i}', NotebookInstanceLifecycleConfigName='conda') for i in range(3)]
    matched = p.resource_manager.filter_resources(nbs + [notebook()])
    assert len(matched) == 4
    assert [c for c in fake_aws.calls if c[0] == 'describe_notebook_instance_lifecycle_config'] == [
        ('describe_notebook_instance_lifecycle_config', {'NotebookInstanceLifecycleConfigName': 'conda'})]
    assert matched[-1]['c7n:lifecycle-config'] is None and matched[0]['c7n:lifecycle-config'] == 'conda'


def test_sagemaker_deleted_lifecycle_config_counts_as_none(fake_aws: FakeAws) -> None:
    assert run_b4('leftsize-sagemaker-notebook-no-auto-stop', notebook(NotebookInstanceLifecycleConfigName='gone')) is True


def test_sagemaker_other_client_error_raises(fake_aws: FakeAws, monkeypatch: pytest.MonkeyPatch) -> None:
    def denied(**params: Any) -> Dict[str, Any]:
        raise ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': 'no'}}, 'DescribeNotebookInstanceLifecycleConfig')
    monkeypatch.setattr(fake_aws, 'describe_notebook_instance_lifecycle_config', denied)
    with pytest.raises(ClientError):
        run_b4('leftsize-sagemaker-notebook-no-auto-stop', notebook(NotebookInstanceLifecycleConfigName='conda'))


def test_sagemaker_failed_config_read_raises(fake_aws: FakeAws) -> None:
    fake_aws.fail = 'lifecycle'
    with pytest.raises(RuntimeError):
        run_b4('leftsize-sagemaker-notebook-no-auto-stop', notebook(NotebookInstanceLifecycleConfigName='conda'))


# EBS snapshots to archive

def ebs_snapshot(**extra: Any) -> Dict[str, Any]:
    return dict({'SnapshotId': 'snap-0abc', 'VolumeId': 'vol-0abc', 'VolumeSize': 200, 'State': 'completed',
                 'StorageTier': 'standard', 'StartTime': ago(120), 'OwnerId': B4_ACCOUNT, 'Progress': '100%',
                 'Description': 'before the upgrade', 'Encrypted': True, 'Tags': []}, **extra)


@pytest.fixture
def snapshot_world(monkeypatch: pytest.MonkeyPatch, fake_aws: FakeAws) -> Iterator[Dict[str, Any]]:
    """AMI/launch template snapshots, live volumes and the snapshot listing, all stubbed."""
    world: Dict[str, Any] = {'used': set(), 'volumes': [{'VolumeId': 'vol-0abc', 'SnapshotId': ''}], 'aws': fake_aws}
    monkeypatch.setattr(ebs.SnapshotUnusedFilter, '_pull_asg_snapshots', lambda self: set())
    monkeypatch.setattr(ebs.SnapshotUnusedFilter, '_pull_ami_snapshots', lambda self: world['used'])
    monkeypatch.setattr(ebs.EBS, 'resources', lambda self, *a, **k: world['volumes'])
    monkeypatch.setattr(ebs.EBS, 'get_resources',
                        lambda self, ids, *a, **k: [v for v in world['volumes'] if v['VolumeId'] in ids])
    yield world


def archive(world: Dict[str, Any], snap: Dict[str, Any], others: Optional[List[Dict[str, Any]]] = None) -> bool:
    world['aws'].snapshots = [snap] + (others or [])
    world['aws'].volumes = [v for v in world['volumes'] if v.get('SnapshotId')]
    return run_b4('leftsize-ebs-snapshot-archive-candidate', snap)


@pytest.mark.parametrize('label, extra, expected', [
    ('only snapshot of a live volume, 120 days', {}, True),
    ('no StorageTier field', {'StorageTier': None}, True),
    ('already archived', {'StorageTier': 'archive'}, False),
    ('pending', {'State': 'pending'}, False),
    ('error', {'State': 'error'}, False),
    ('no OwnerId (c7n lists only own snapshots)', {'OwnerId': None}, False),
    ('temporarily restored archive', {'RestoreExpiryTime': '2027-01-03T00:00:00+00:00'}, False),
    ('copy (placeholder volume)', {'VolumeId': 'vol-ffffffff'}, False),
    ('AWS Backup (description)', {'Description': 'This snapshot is created by the AWS Backup service for vol-0abc'}, False),
    ('AWS Backup (tag)', {'Tags': [{'Key': 'aws:backup:source-resource', 'Value': 'arn:aws:ec2:...'}]}, False),
    ('Data Lifecycle Manager', {'Tags': [{'Key': 'aws:dlm:lifecycle-policy-id', 'Value': 'policy-1'}]}, False),
    ('no description', {'Description': None}, True),
])
def test_ebs_snapshot_archive_candidate(label: str, extra: Dict[str, Any], expected: bool,
                                        snapshot_world: Dict[str, Any]) -> None:
    snap = {k: v for k, v in ebs_snapshot(**extra).items() if v is not None}
    assert archive(snapshot_world, snap) is expected, label


@pytest.mark.parametrize('age, expected', [
    (timedelta(days=90, hours=-1), False),
    (timedelta(days=90, hours=1), True),
])
def test_ebs_snapshot_archive_age_boundary(age: timedelta, expected: bool, snapshot_world: Dict[str, Any]) -> None:
    assert archive(snapshot_world, ebs_snapshot(StartTime=NOW - age)) is expected


@pytest.mark.parametrize('size, expected', [(49, False), (50, True)])
def test_ebs_snapshot_archive_size_floor_falls_back_to_volume_size(size: int, expected: bool,
                                                                  snapshot_world: Dict[str, Any]) -> None:
    assert archive(snapshot_world, ebs_snapshot(VolumeSize=size)) is expected


@pytest.mark.parametrize('full_bytes, expected', [
    (49_999_999_999, False),
    (50_000_000_000, True),  # 50 GB, decimal as EBS bills snapshot storage
    (3_000_000_000, False),  # a big volume holding little data
])
def test_ebs_snapshot_archive_size_floor_uses_the_data_size(full_bytes: int, expected: bool,
                                                            snapshot_world: Dict[str, Any]) -> None:
    assert archive(snapshot_world, ebs_snapshot(VolumeSize=500, FullSnapshotSizeInBytes=full_bytes)) is expected


def test_ebs_snapshot_in_a_launch_template_is_skipped(snapshot_world: Dict[str, Any]) -> None:
    snapshot_world['aws'].launch_template_versions = [
        {'LaunchTemplateId': 'lt-1', 'LaunchTemplateData': {}},
        {'LaunchTemplateId': 'lt-2', 'LaunchTemplateData': {'BlockDeviceMappings': [
            {'DeviceName': '/dev/sdf', 'Ebs': {'SnapshotId': 'snap-other'}},
            {'DeviceName': '/dev/sdb', 'VirtualName': 'ephemeral0'}]}},
    ]
    assert archive(snapshot_world, ebs_snapshot()) is True
    snapshot_world['aws'].launch_template_versions[1]['LaunchTemplateData']['BlockDeviceMappings'].append(
        {'DeviceName': '/dev/sdg', 'Ebs': {'SnapshotId': 'snap-0abc'}})
    assert archive(snapshot_world, ebs_snapshot()) is False


def test_ebs_snapshot_archived_with_a_standard_sibling_is_not_reported(snapshot_world: Dict[str, Any]) -> None:
    # sole-volume-snapshot counts one standard snapshot for the volume; the tier filter must drop the archived one
    sibling = ebs_snapshot(SnapshotId='snap-std')
    assert archive(snapshot_world, ebs_snapshot(StorageTier='archive'), [sibling]) is False


def test_sole_volume_snapshot_never_matches_a_copy(fake_aws: FakeAws) -> None:
    copy = ebs_snapshot(VolumeId='vol-ffffffff')
    fake_aws.snapshots = [copy]
    p = Policy(DOCS['leftsize-ebs-snapshot-archive-candidate'], Config.empty(region='eu-west-1'))
    f = leftsize_aws.SoleVolumeSnapshotFilter({'type': 'sole-volume-snapshot'}, p.resource_manager)
    assert f.process([copy]) == []
    assert fake_aws.calls == []


def test_ebs_snapshot_used_by_an_ami_is_skipped(snapshot_world: Dict[str, Any]) -> None:
    snapshot_world['used'] = {'snap-0abc'}
    assert archive(snapshot_world, ebs_snapshot()) is False


def test_ebs_snapshot_of_a_deleted_volume_is_the_orphaned_rule(snapshot_world: Dict[str, Any]) -> None:
    snapshot_world['volumes'] = []
    assert archive(snapshot_world, ebs_snapshot()) is False


@pytest.mark.parametrize('label, other, expected', [
    ('a later incremental snapshot', {'SnapshotId': 'snap-later', 'StorageTier': 'standard', 'State': 'completed'}, False),
    ('a snapshot being created now', {'SnapshotId': 'snap-new', 'StorageTier': 'standard', 'State': 'pending'}, False),
    ('an older snapshot without tier field', {'SnapshotId': 'snap-old', 'State': 'completed'}, False),
    ('an archived snapshot (full, shares no blocks)', {'SnapshotId': 'snap-arch', 'StorageTier': 'archive',
                                                      'State': 'completed'}, True),
])
def test_ebs_snapshot_must_be_the_only_standard_snapshot(label: str, other: Dict[str, Any], expected: bool,
                                                         snapshot_world: Dict[str, Any]) -> None:
    assert archive(snapshot_world, ebs_snapshot(), [dict(other, VolumeId='vol-0abc')]) is expected, label


@pytest.mark.parametrize('grants, expected', [
    ([], True),
    ([{'UserId': '210987654321'}], False),
    ([{'Group': 'all'}], False),
])
def test_ebs_snapshot_shared_is_skipped(grants: List[Dict[str, str]], expected: bool,
                                        snapshot_world: Dict[str, Any]) -> None:
    snapshot_world['aws'].grants['snap-0abc'] = grants
    assert archive(snapshot_world, ebs_snapshot()) is expected


def test_ebs_snapshot_of_a_volume_restored_from_a_snapshot_is_skipped(snapshot_world: Dict[str, Any]) -> None:
    # The volume was created from snap-golden, so its first snapshot is incremental on it: archiving
    # would bill the full size while the shared blocks stay standard (LeftSize/leftsize-action#55)
    snapshot_world['volumes'] = [{'VolumeId': 'vol-0abc', 'SnapshotId': 'snap-golden'}]
    assert archive(snapshot_world, ebs_snapshot()) is False
    snapshot_world['volumes'] = [{'VolumeId': 'vol-0abc', 'SnapshotId': ''}]
    assert archive(snapshot_world, ebs_snapshot()) is True


def test_ebs_snapshot_a_volume_was_created_from_is_skipped(snapshot_world: Dict[str, Any]) -> None:
    other = {'VolumeId': 'vol-other', 'SnapshotId': 'snap-0abc'}
    snapshot_world['volumes'] = [{'VolumeId': 'vol-0abc', 'SnapshotId': ''}, other]
    assert archive(snapshot_world, ebs_snapshot()) is False
    # a volume made from another snapshot says nothing about this one
    other['SnapshotId'] = 'snap-else'
    assert archive(snapshot_world, ebs_snapshot()) is True


def test_no_volumes_from_snapshot_reads_in_chunks_and_fails_loudly(fake_aws: FakeAws) -> None:
    p = Policy(DOCS['leftsize-ebs-snapshot-archive-candidate'], Config.empty(region='eu-west-1'))
    f = leftsize_aws.NoVolumesFromSnapshotFilter({'type': 'no-volumes-from-snapshot'}, p.resource_manager)
    snaps = [{'SnapshotId': f'snap-{i}'} for i in range(450)]
    fake_aws.volumes = [{'VolumeId': 'vol-x', 'SnapshotId': 'snap-449'}]
    assert [r['SnapshotId'] for r in f.process(snaps)] == [f'snap-{i}' for i in range(449)]
    assert [len(c[1]['Filters'][0]['Values']) for c in fake_aws.calls] == [200, 200, 50]
    fake_aws.fail = 'describe_volumes'
    with pytest.raises(RuntimeError):
        f.process(snaps)


@pytest.mark.parametrize('failing', ['describe_snapshots', 'attribute', 'describe_launch_template_versions', 'describe_volumes'])
def test_ebs_snapshot_failed_reads_raise(failing: str, snapshot_world: Dict[str, Any]) -> None:
    snapshot_world['aws'].fail = failing
    with pytest.raises(RuntimeError):
        archive(snapshot_world, ebs_snapshot())


def test_snapshot_volume_listing_in_chunks() -> None:
    aws = FakeAws()
    leftsize_aws.standard_snapshot_counts(aws, [f'vol-{i}' for i in range(450)])
    assert [len(p['Filters'][0]['Values']) for _, p in aws.calls] == [200, 200, 50]


# Batch compute environments with minvCpus > 0

def batch_ce(**resources: Any) -> Dict[str, Any]:
    compute = dict({'type': 'EC2', 'minvCpus': 4, 'maxvCpus': 256, 'desiredvCpus': 4,
                    'instanceTypes': ['optimal']}, **resources)
    return {'computeEnvironmentName': 'nightly', 'type': 'MANAGED', 'state': 'ENABLED', 'status': 'VALID',
            'computeEnvironmentArn': f'arn:aws:batch:eu-west-1:{B4_ACCOUNT}:compute-environment/nightly',
            'computeResources': compute, 'tags': {}}


@pytest.mark.parametrize('label, ce, expected', [
    ('EC2, minvCpus 4', batch_ce(), True),
    ('Spot, minvCpus 2', batch_ce(type='SPOT', minvCpus=2), True),
    ('minvCpus 1 (boundary)', batch_ce(minvCpus=1), True),
    ('minvCpus 0', batch_ce(minvCpus=0), False),
    ('Fargate', batch_ce(type='FARGATE', minvCpus=None), False),
    ('Fargate Spot', batch_ce(type='FARGATE_SPOT'), False),
    ('disabled but keeping instances', dict(batch_ce(), state='DISABLED'), True),
    ('unmanaged', dict(batch_ce(), type='UNMANAGED'), False),
    ('invalid', dict(batch_ce(), status='INVALID'), False),
    ('updating', dict(batch_ce(), status='UPDATING'), False),
])
def test_batch_compute_min_vcpus(label: str, ce: Dict[str, Any], expected: bool) -> None:
    ce['computeResources'] = {k: v for k, v in ce['computeResources'].items() if v is not None}
    assert run_b4('leftsize-batch-compute-min-vcpus', ce) is expected, label
