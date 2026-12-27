"""
PointFive batch 5 (LeftSize/leftsize-action#39): the four AWS rules whose filters live in
leftsize_aws.py, run through Cloud Custodian's real filter chain with only the AWS API
calls replaced by fakes.
"""
import sys

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest
import yaml

from botocore.exceptions import ClientError
from c7n.config import Config
from c7n.policy import Policy
from c7n.resources import load_resources

load_resources(('aws.*',))
import leftsize_aws  # noqa: E402

sys.path.insert(0, str(Path(__file__).parent.parent))
import run as runner  # noqa: E402

POLICY_FILE = Path(__file__).parent.parent / 'policies' / 'aws-cost-optimization.yml'
DOCS = {p['name']: p for p in yaml.safe_load(POLICY_FILE.read_text())['policies']}
NOW = datetime.now(timezone.utc)
GIB = 2 ** 30


def ago(days: float) -> datetime:
    return NOW - timedelta(days=days)


def client_error(code: str, operation: str = 'Call') -> ClientError:
    return ClientError({'Error': {'Code': code, 'Message': code}}, operation)


class Pages:
    def __init__(self, pages: List[Dict[str, Any]], error: Optional[ClientError] = None) -> None:
        self.pages, self.error = pages, error
        self.calls: List[Dict[str, Any]] = []

    def paginate(self, **params: Any) -> Iterator[Dict[str, Any]]:
        self.calls.append(params)
        if self.error:
            raise self.error
        yield from self.pages


class FakeCloudWatch:
    """ListMetrics returns one series per entry of `series` (extra dimensions -> datapoint
    sums); GetMetricStatistics answers that series' sum (None: no datapoints)."""

    def __init__(self, series: Optional[List[Dict[str, Any]]] = None, fail: bool = False) -> None:
        self.series = series or []
        self.fail = fail
        self.listed: List[Dict[str, Any]] = []
        self.calls: List[Dict[str, Any]] = []

    def get_paginator(self, name: str) -> Any:
        assert name == 'list_metrics'
        outer = self

        class _P:
            def paginate(self, **params: Any) -> Iterator[Dict[str, Any]]:
                outer.listed.append(params)
                dims = params['Dimensions']
                yield {'Metrics': [{'Dimensions': dims + s['dims']} for s in outer.series]}
        return _P()

    def get_metric_statistics(self, **params: Any) -> Dict[str, Any]:
        if self.fail:
            raise client_error('AccessDenied', 'GetMetricStatistics')
        self.calls.append(params)
        for s in self.series:
            if params['Dimensions'][1:] == s['dims']:
                points = s['sums'] if isinstance(s['sums'], list) else [s['sums']]
                return {'Datapoints': [{'Sum': v, 'Timestamp': NOW} for v in points if v is not None]}
        return {'Datapoints': []}


class FakeSession:
    def __init__(self, **clients: Any) -> None:
        self.clients = clients

    def client(self, name: str, **_: Any) -> Any:
        return self.clients[name]


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch) -> FakeSession:
    s = FakeSession()
    monkeypatch.setattr(leftsize_aws, 'local_session', lambda factory: s)
    # The filters' clock is the tests' NOW, so the window edges below are exact
    monkeypatch.setattr(leftsize_aws, 'utcnow', lambda: NOW)
    return s


def run(policy: str, resource: Dict[str, Any]) -> List[Dict[str, Any]]:
    manager = Policy(DOCS[policy], Config.empty(region='eu-west-1', account_id='123456789012')).resource_manager
    return manager.filter_resources([resource])


# --- SageMaker endpoints -------------------------------------------------------------

class FakeSageMaker:
    def __init__(self, components: int = 0, config: Optional[Dict[str, Any]] = None,
                 config_error: Optional[ClientError] = None) -> None:
        self.components = components
        self.config = config if config is not None else {
            'ProductionVariants': [{'VariantName': 'AllTraffic', 'InstanceType': 'ml.m5.large'}]}
        self.config_error = config_error
        self.listed: List[Dict[str, Any]] = []

    def list_inference_components(self, **params: Any) -> Dict[str, Any]:
        self.listed.append(params)
        return {'InferenceComponents': [{'InferenceComponentName': f'ic{i}'} for i in range(self.components)]}

    def describe_endpoint_config(self, **params: Any) -> Dict[str, Any]:
        if self.config_error:
            raise self.config_error
        return self.config


def endpoint(**extra: Any) -> Dict[str, Any]:
    e = {'EndpointName': 'Churn-Model', 'EndpointArn': 'arn:aws:sagemaker:eu-west-1:123456789012:endpoint/churn-model',
         'EndpointConfigName': 'churn-config', 'EndpointStatus': 'InService', 'CreationTime': ago(30),
         'ProductionVariants': [{'VariantName': 'AllTraffic', 'CurrentInstanceCount': 2}], 'Tags': []}
    e.update(extra)
    return e


def sm(session: FakeSession, series: Optional[List[Dict[str, Any]]] = None, **kw: Any) -> FakeCloudWatch:
    cw = FakeCloudWatch(series)
    session.clients.update(cloudwatch=cw, sagemaker=FakeSageMaker(**kw))
    return cw


def test_idle_endpoint_is_reported_with_instance_types(session: FakeSession) -> None:
    cw = sm(session)
    [matched] = run('leftsize-idle-sagemaker-endpoint', endpoint())
    assert matched['c7n:sagemaker-idle'] == {'days': 14, 'invocations': 0.0, 'instanceCount': 2,
                                             'instanceTypes': ['2 x ml.m5.large']}
    assert cw.listed == [{'Namespace': 'AWS/SageMaker', 'MetricName': 'Invocations',
                          'Dimensions': [{'Name': 'EndpointName', 'Value': 'Churn-Model'}]}]


@pytest.mark.parametrize('series', [
    [{'dims': [{'Name': 'VariantName', 'Value': 'AllTraffic'}], 'sums': 1.0}],
    # Traffic on a shadow variant or a second variant only
    [{'dims': [{'Name': 'VariantName', 'Value': 'AllTraffic'}], 'sums': 0.0},
     {'dims': [{'Name': 'VariantName', 'Value': 'Shadow'}], 'sums': 3.0}],
    # Instance pools publish per instance type as well
    [{'dims': [{'Name': 'VariantName', 'Value': 'AllTraffic'}, {'Name': 'InstanceType', 'Value': 'ml.g5.xlarge'}], 'sums': 5.0}],
])
def test_endpoint_with_invocations_in_any_series_is_kept(session: FakeSession, series: List[Dict[str, Any]]) -> None:
    cw = sm(session, series)
    assert run('leftsize-idle-sagemaker-endpoint', endpoint()) == []
    for call in cw.calls:
        assert call['Statistics'] == ['Sum'] and call['Period'] == 14 * 86400
        assert call['EndTime'] - call['StartTime'] == timedelta(days=14)


@pytest.mark.parametrize('sums', [None, 0.0, [0.0, 0.0]])
def test_endpoint_listed_series_without_requests_is_idle(session: FakeSession, sums: Any) -> None:
    """Only an old datapoint (listed series, nothing inside the window) or zero-valued
    datapoints: the endpoint is idle. A listed series alone is not traffic."""
    sm(session, [{'dims': [{'Name': 'VariantName', 'Value': 'AllTraffic'}], 'sums': sums}])
    assert len(run('leftsize-idle-sagemaker-endpoint', endpoint())) == 1


def test_endpoint_series_total_growing_and_shrinking(session: FakeSession) -> None:
    """The window's Sum counts, not the latest datapoint: traffic that stopped (shrinking)
    or only started (growing) inside the window keeps the endpoint."""
    dims = [{'Name': 'VariantName', 'Value': 'AllTraffic'}]
    for sums in ([40.0, 0.0], [0.0, 40.0]):
        cw = FakeCloudWatch([{'dims': dims, 'sums': sums}])
        assert leftsize_aws.series_total(cw, 'AWS/SageMaker', 'Invocations', 'EndpointName', 'e', 14, NOW) == 40.0
        sm(session, [{'dims': dims, 'sums': sums}])
        assert run('leftsize-idle-sagemaker-endpoint', endpoint()) == []


@pytest.mark.parametrize('created, expected', [
    (ago(14), True),                                 # exactly the window: fully covered
    (ago(14) + timedelta(minutes=1), False),          # a minute short of the window
    (ago(2), False),
    (None, False),
])
def test_endpoint_age_boundary(session: FakeSession, created: Optional[datetime], expected: bool) -> None:
    sm(session)
    assert bool(run('leftsize-idle-sagemaker-endpoint', endpoint(CreationTime=created))) is expected


@pytest.mark.parametrize('extra', [
    {'EndpointStatus': 'Updating'},
    {'EndpointStatus': 'OutOfService'},
    {'AsyncInferenceConfig': {'OutputConfig': {'S3OutputPath': 's3://b/o'}}},
    {'ProductionVariants': [{'VariantName': 'AllTraffic', 'CurrentServerlessConfig': {'MemorySizeInMB': 2048, 'MaxConcurrency': 5}}]},
    # Defensive: a serverless variant never counts as instances, even with a count set
    {'ProductionVariants': [{'VariantName': 'AllTraffic', 'CurrentInstanceCount': 1,
                             'CurrentServerlessConfig': {'MemorySizeInMB': 2048, 'MaxConcurrency': 5}}]},
    {'ProductionVariants': [{'VariantName': 'AllTraffic', 'CurrentInstanceCount': 0}]},
    {'ProductionVariants': []},
])
def test_endpoints_not_billed_per_instance_hour_or_unreadable_are_skipped(session: FakeSession, extra: Dict[str, Any]) -> None:
    sm(session)
    assert run('leftsize-idle-sagemaker-endpoint', endpoint(**extra)) == []


def test_endpoint_with_inference_components_is_skipped(session: FakeSession) -> None:
    sm(session, components=1)
    assert run('leftsize-idle-sagemaker-endpoint', endpoint()) == []
    assert session.clients['sagemaker'].listed == [{'EndpointNameEquals': 'Churn-Model', 'MaxResults': 1}]


def test_shadow_variant_counts_towards_instances(session: FakeSession) -> None:
    sm(session, config={'ProductionVariants': [{'VariantName': 'AllTraffic', 'InstanceType': 'ml.m5.large'}],
                        'ShadowProductionVariants': [{'VariantName': 'Shadow', 'InstanceType': 'ml.c5.large'}]})
    [matched] = run('leftsize-idle-sagemaker-endpoint', endpoint(
        ShadowProductionVariants=[{'VariantName': 'Shadow', 'CurrentInstanceCount': 1}]))
    assert matched['c7n:sagemaker-idle']['instanceCount'] == 3
    assert matched['c7n:sagemaker-idle']['instanceTypes'] == ['2 x ml.m5.large', '1 x ml.c5.large']


def test_deleted_endpoint_config_still_reports_without_types(session: FakeSession) -> None:
    sm(session, config_error=client_error('ValidationException', 'DescribeEndpointConfig'))
    [matched] = run('leftsize-idle-sagemaker-endpoint', endpoint())
    assert matched['c7n:sagemaker-idle']['instanceTypes'] == []


def test_endpoint_config_read_failure_raises(session: FakeSession) -> None:
    sm(session, config_error=client_error('AccessDeniedException', 'DescribeEndpointConfig'))
    with pytest.raises(ClientError):
        run('leftsize-idle-sagemaker-endpoint', endpoint())


def test_endpoint_failed_metric_read_is_not_idle(session: FakeSession) -> None:
    sm(session, [{'dims': [{'Name': 'VariantName', 'Value': 'AllTraffic'}], 'sums': 0.0}])
    session.clients['cloudwatch'].fail = True
    with pytest.raises(ClientError):
        run('leftsize-idle-sagemaker-endpoint', endpoint())


# --- Network Firewall ------------------------------------------------------------------

class FakeEc2:
    def __init__(self, created: Dict[str, Optional[datetime]], error: Optional[ClientError] = None) -> None:
        self.created, self.error = created, error
        self.asked: List[List[str]] = []

    def describe_vpc_endpoints(self, VpcEndpointIds: List[str]) -> Dict[str, Any]:
        self.asked.append(VpcEndpointIds)
        if self.error:
            raise self.error
        return {'VpcEndpoints': [{'VpcEndpointId': i, 'CreationTimestamp': self.created[i]}
                                 for i in VpcEndpointIds if i in self.created]}


def firewall(**extra: Any) -> Dict[str, Any]:
    f = {'FirewallName': 'egress-fw', 'FirewallArn': 'arn:aws:network-firewall:eu-west-1:123456789012:firewall/egress-fw',
         'FirewallPolicyArn': 'arn:aws:network-firewall:eu-west-1:123456789012:firewall-policy/p', 'VpcId': 'vpc-1',
         'SubnetMappings': [{'SubnetId': 'subnet-a'}, {'SubnetId': 'subnet-b'}], 'DeleteProtection': False,
         'NumberOfAssociations': 0,
         'FirewallStatus': {'Status': 'READY', 'SyncStates': {
             'eu-west-1a': {'Attachment': {'SubnetId': 'subnet-a', 'EndpointId': 'vpce-a', 'Status': 'READY'}},
             'eu-west-1b': {'Attachment': {'SubnetId': 'subnet-b', 'EndpointId': 'vpce-b', 'Status': 'READY'}}}},
         'Tags': []}
    f.update(extra)
    return f


def nf(session: FakeSession, series: Optional[List[Dict[str, Any]]] = None,
       created: Optional[Dict[str, Optional[datetime]]] = None, error: Optional[ClientError] = None) -> FakeCloudWatch:
    cw = FakeCloudWatch(series)
    session.clients.update(cloudwatch=cw, ec2=FakeEc2(created if created is not None else {'vpce-a': ago(60), 'vpce-b': ago(60)}, error))
    return cw


def az(zone: str, engine: str = 'Stateful') -> List[Dict[str, str]]:
    return [{'Name': 'AvailabilityZone', 'Value': zone}, {'Name': 'Engine', 'Value': engine}]


def test_idle_firewall_is_reported(session: FakeSession) -> None:
    cw = nf(session)
    [matched] = run('leftsize-idle-network-firewall', firewall())
    assert matched['c7n:firewall-traffic'] == {'metric': 'ReceivedPackets', 'days': 14, 'sum': 0.0, 'endpointCount': 2}
    assert cw.listed == [{'Namespace': 'AWS/NetworkFirewall', 'MetricName': 'ReceivedPackets',
                          'Dimensions': [{'Name': 'FirewallName', 'Value': 'egress-fw'}]}]
    assert session.clients['ec2'].asked == [['vpce-a', 'vpce-b']]


@pytest.mark.parametrize('series', [
    [{'dims': az('eu-west-1a'), 'sums': 0.0}, {'dims': az('eu-west-1b'), 'sums': 1.0}],
    [{'dims': az('eu-west-1a', 'System'), 'sums': 12.0}],     # Next Generation policy engines
    [{'dims': az('eu-west-1a'), 'sums': [900.0, 0.0]}],         # shrinking: stopped inside the window
    [{'dims': az('eu-west-1a'), 'sums': [0.0, 900.0]}],         # growing: started inside the window
])
def test_firewall_with_packets_in_any_series_is_kept(session: FakeSession, series: List[Dict[str, Any]]) -> None:
    cw = nf(session, series)
    assert run('leftsize-idle-network-firewall', firewall()) == []
    assert all(c['Period'] == 14 * 86400 and c['Statistics'] == ['Sum'] for c in cw.calls)


@pytest.mark.parametrize('sums', [None, 0.0, [0.0, 0.0]])
def test_firewall_listed_series_without_packets_is_idle(session: FakeSession, sums: Any) -> None:
    nf(session, [{'dims': az('eu-west-1a'), 'sums': sums}, {'dims': az('eu-west-1b', 'Stateless'), 'sums': None}])
    [matched] = run('leftsize-idle-network-firewall', firewall())
    assert matched['c7n:firewall-traffic']['sum'] == 0.0


@pytest.mark.parametrize('created, expected', [
    ({'vpce-a': ago(60), 'vpce-b': ago(14)}, True),                          # newest exactly 14 days
    ({'vpce-a': ago(60), 'vpce-b': ago(14) + timedelta(minutes=1)}, False),   # newest a minute younger
    ({'vpce-a': ago(60)}, False),                                             # vpce-b not returned
    ({'vpce-a': ago(60), 'vpce-b': None}, False),
])
def test_firewall_endpoint_age_boundary(session: FakeSession, created: Dict[str, Optional[datetime]], expected: bool) -> None:
    nf(session, created=created)
    assert bool(run('leftsize-idle-network-firewall', firewall())) is expected


def test_firewall_endpoint_not_found_is_skipped(session: FakeSession) -> None:
    nf(session, error=client_error('InvalidVpcEndpointId.NotFound', 'DescribeVpcEndpoints'))
    assert run('leftsize-idle-network-firewall', firewall()) == []


def test_firewall_endpoint_read_failure_raises(session: FakeSession) -> None:
    nf(session, error=client_error('UnauthorizedOperation', 'DescribeVpcEndpoints'))
    with pytest.raises(ClientError):
        run('leftsize-idle-network-firewall', firewall())


def test_firewall_failed_metric_read_is_not_idle(session: FakeSession) -> None:
    nf(session, [{'dims': az('eu-west-1a'), 'sums': 0.0}])
    session.clients['cloudwatch'].fail = True
    with pytest.raises(ClientError):
        run('leftsize-idle-network-firewall', firewall())


@pytest.mark.parametrize('extra, expected', [
    ({}, True),
    ({'NumberOfAssociations': None}, True),
    ({'NatGatewayMappings': []}, True),
    ({'FirewallStatus': {'Status': 'PROVISIONING', 'SyncStates': firewall()['FirewallStatus']['SyncStates']}}, False),
    ({'TransitGatewayId': 'tgw-1'}, False),
    ({'NatGatewayMappings': [{'NatGatewayId': 'nat-1'}]}, False),
    ({'NumberOfAssociations': 1}, False),
    ({'FirewallStatus': {'Status': 'READY', 'SyncStates': {}}}, False),       # no endpoints
])
def test_firewall_structural_filters(session: FakeSession, extra: Dict[str, Any], expected: bool) -> None:
    nf(session)
    resource = firewall(**extra)
    if extra.get('NumberOfAssociations', 0) is None:
        del resource['NumberOfAssociations']
    assert bool(run('leftsize-idle-network-firewall', resource)) is expected


# --- DMS replication instances ---------------------------------------------------------

INSTANCE_ARN = 'arn:aws:dms:eu-west-1:123456789012:rep:ABCDEF'


class FakeDms:
    def __init__(self, tasks: List[Dict[str, Any]], error: Optional[ClientError] = None) -> None:
        self.pages = Pages([{'ReplicationTasks': tasks}], error)

    def get_paginator(self, name: str) -> Pages:
        assert name == 'describe_replication_tasks'
        return self.pages


def dms_instance(**extra: Any) -> Dict[str, Any]:
    i = {'ReplicationInstanceIdentifier': 'legacy-migration', 'ReplicationInstanceArn': INSTANCE_ARN,
         'ReplicationInstanceClass': 'dms.c5.large', 'ReplicationInstanceStatus': 'available',
         'InstanceCreateTime': ago(90), 'MultiAZ': False, 'AllocatedStorage': 50, 'Tags': []}
    i.update(extra)
    return i


def task(status: str, arn: str = INSTANCE_ARN, **extra: Any) -> Dict[str, Any]:
    t = {'ReplicationTaskIdentifier': 't1', 'ReplicationInstanceArn': arn, 'Status': status,
         'ReplicationTaskCreationDate': ago(80)}
    t.update(extra)
    return t


def dms(session: FakeSession, tasks: List[Dict[str, Any]], error: Optional[ClientError] = None) -> FakeDms:
    client = FakeDms(tasks, error)
    session.clients['dms'] = client
    return client


def test_instance_without_tasks_is_reported(session: FakeSession) -> None:
    client = dms(session, [], client_error('ResourceNotFoundFault', 'DescribeReplicationTasks'))
    [matched] = run('leftsize-inactive-dms-replication-instance', dms_instance())
    assert matched['c7n:dms-tasks'] == {'days': 14, 'taskCount': 0, 'lastActivity': None}
    assert client.pages.calls == [{'WithoutSettings': True}]


def test_task_read_failure_raises(session: FakeSession) -> None:
    dms(session, [], client_error('AccessDeniedFault', 'DescribeReplicationTasks'))
    with pytest.raises(ClientError):
        run('leftsize-inactive-dms-replication-instance', dms_instance())


@pytest.mark.parametrize('status', ['running', 'starting', 'stopping', 'creating', 'modifying', 'moving',
                                    'testing', 'deleting', 'failed-move'])
def test_any_task_in_use_keeps_the_instance(session: FakeSession, status: str) -> None:
    dms(session, [task('stopped', ReplicationTaskStats={'StopDate': ago(60)}), task(status)])
    assert run('leftsize-inactive-dms-replication-instance', dms_instance()) == []


def test_task_moving_to_the_instance_keeps_it(session: FakeSession) -> None:
    other = 'arn:aws:dms:eu-west-1:123456789012:rep:OTHER'
    dms(session, [task('moving', arn=other, TargetReplicationInstanceArn=INSTANCE_ARN)])
    assert run('leftsize-inactive-dms-replication-instance', dms_instance()) == []


def test_tasks_of_other_instances_are_ignored(session: FakeSession) -> None:
    dms(session, [task('running', arn='arn:aws:dms:eu-west-1:123456789012:rep:OTHER')])
    [matched] = run('leftsize-inactive-dms-replication-instance', dms_instance())
    assert matched['c7n:dms-tasks']['taskCount'] == 0


@pytest.mark.parametrize('stats, expected', [
    ({'StopDate': ago(14) - timedelta(microseconds=1)}, True),  # just outside the window
    ({'StopDate': ago(14)}, False),                              # exactly at the edge: inside
    ({'StopDate': ago(30), 'FullLoadFinishDate': ago(3)}, False),
    ({'StartDate': ago(40), 'StopDate': ago(20)}, True),
    ({}, True),                                                  # only the creation date (80 days)
])
def test_idle_task_dates_window(session: FakeSession, stats: Dict[str, Any], expected: bool) -> None:
    dms(session, [task('stopped', ReplicationTaskStats=stats)])
    assert bool(run('leftsize-inactive-dms-replication-instance', dms_instance())) is expected


def test_last_activity_exactly_at_the_cutoff_counts_as_inside(monkeypatch: pytest.MonkeyPatch, session: FakeSession) -> None:
    fixed = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(leftsize_aws, 'utcnow', lambda: fixed)
    dms(session, [task('stopped', ReplicationTaskCreationDate=fixed - timedelta(days=80),
                       ReplicationTaskStats={'StopDate': fixed - timedelta(days=14)})])
    manager = Policy(DOCS['leftsize-inactive-dms-replication-instance'],
                     Config.empty(region='eu-west-1', account_id='123456789012')).resource_manager
    f = [x for x in manager.filters if x.type == 'dms-instance-no-task-activity'][0]
    assert f.process([dms_instance()]) == []
    dms(session, [task('stopped', ReplicationTaskCreationDate=fixed - timedelta(days=80),
                       ReplicationTaskStats={'StopDate': fixed - timedelta(days=14, microseconds=1)})])
    assert len(f.process([dms_instance()])) == 1


def test_failed_and_ready_tasks_count_as_idle(session: FakeSession) -> None:
    dms(session, [task('failed', ReplicationTaskStats={'StopDate': ago(30)}), task('ready', ReplicationTaskCreationDate=ago(20))])
    [matched] = run('leftsize-inactive-dms-replication-instance', dms_instance())
    assert matched['c7n:dms-tasks']['taskCount'] == 2
    assert matched['c7n:dms-tasks']['lastActivity'] == ago(20).isoformat()


@pytest.mark.parametrize('extra, expected', [
    ({'FreeUntil': NOW + timedelta(days=10)}, False),
    ({'FreeUntil': ago(1)}, True),
    ({'ReplicationInstanceStatus': 'modifying'}, False),
    ({'InstanceCreateTime': ago(13)}, False),
    ({'InstanceCreateTime': ago(15)}, True),
])
def test_instance_state_age_and_free_tier(session: FakeSession, extra: Dict[str, Any], expected: bool) -> None:
    dms(session, [], client_error('ResourceNotFoundFault', 'DescribeReplicationTasks'))
    assert bool(run('leftsize-inactive-dms-replication-instance', dms_instance(**extra))) is expected


# --- EFS lifecycle ---------------------------------------------------------------------

class FakeEfs:
    def __init__(self, policies: List[Dict[str, str]], error: Optional[ClientError] = None) -> None:
        self.policies, self.error = policies, error

    def describe_lifecycle_configuration(self, FileSystemId: str) -> Dict[str, Any]:
        if self.error:
            raise self.error
        return {'LifecyclePolicies': self.policies}


def file_system(**extra: Any) -> Dict[str, Any]:
    f = {'FileSystemId': 'fs-0123', 'FileSystemArn': 'arn:aws:elasticfilesystem:eu-west-1:123456789012:file-system/fs-0123',
         'OwnerId': '123456789012', 'Name': 'shared-data', 'LifeCycleState': 'available', 'CreationTime': ago(120),
         'ThroughputMode': 'elastic', 'PerformanceMode': 'generalPurpose',
         'SizeInBytes': {'Value': 600 * GIB, 'ValueInStandard': 500 * GIB, 'ValueInIA': 0, 'ValueInArchive': 0},
         'Tags': []}
    f.update(extra)
    return f


@pytest.mark.parametrize('policies, expected', [
    ([], True),
    ([{'TransitionToPrimaryStorageClass': 'AFTER_1_ACCESS'}], True),
    ([{'TransitionToIA': 'AFTER_30_DAYS'}], False),
    ([{'TransitionToArchive': 'AFTER_90_DAYS'}], False),
    ([{'TransitionToIA': 'AFTER_365_DAYS'}, {'TransitionToPrimaryStorageClass': 'AFTER_1_ACCESS'}], False),
])
def test_efs_lifecycle_policies(session: FakeSession, policies: List[Dict[str, str]], expected: bool) -> None:
    session.clients['efs'] = FakeEfs(policies)
    matched = run('leftsize-efs-no-cold-storage-lifecycle', file_system())
    assert bool(matched) is expected
    if matched:
        assert matched[0]['c7n:LifecyclePolicies'] == policies


@pytest.mark.parametrize('standard, expected', [
    (100 * GIB, True),          # exactly 100 GiB
    (100 * GIB - 1, False),
    (100 * 10 ** 9, False),     # 100 decimal GB is less than 100 GiB
])
def test_efs_standard_size_threshold(session: FakeSession, standard: int, expected: bool) -> None:
    session.clients['efs'] = FakeEfs([])
    fs = file_system(SizeInBytes={'Value': standard, 'ValueInStandard': standard})
    assert bool(run('leftsize-efs-no-cold-storage-lifecycle', fs)) is expected


@pytest.mark.parametrize('extra, expected', [
    ({'CreationTime': ago(31)}, True),
    ({'CreationTime': ago(29)}, False),
    ({'LifeCycleState': 'updating'}, False),
])
def test_efs_state_and_age(session: FakeSession, extra: Dict[str, Any], expected: bool) -> None:
    session.clients['efs'] = FakeEfs([])
    assert bool(run('leftsize-efs-no-cold-storage-lifecycle', file_system(**extra))) is expected


def test_efs_deleted_during_scan_is_skipped(session: FakeSession) -> None:
    session.clients['efs'] = FakeEfs([], client_error('FileSystemNotFound', 'DescribeLifecycleConfiguration'))
    assert run('leftsize-efs-no-cold-storage-lifecycle', file_system()) == []


def test_efs_read_failure_raises(session: FakeSession) -> None:
    session.clients['efs'] = FakeEfs([], client_error('AccessDeniedException', 'DescribeLifecycleConfiguration'))
    with pytest.raises(ClientError):
        run('leftsize-efs-no-cold-storage-lifecycle', file_system())


# --- Resource IDs, names and template fields -------------------------------------------

AWS = {'cloud_provider': 'aws', 'targets': {'aws': {'regions': ['eu-west-1']}}}


def test_resource_ids_and_names() -> None:
    e = dict(endpoint(), Region='eu-west-1')
    assert runner.extract_resource_id(e, AWS) == 'arn:aws:sagemaker:eu-west-1:123456789012:endpoint/Churn-Model'
    assert runner.resource_display_name(e) == 'Churn-Model'
    f = firewall()
    assert runner.extract_resource_id(f, AWS) == f['FirewallArn']      # not the VPC
    assert runner.resource_display_name(f) == 'egress-fw'              # not vpc-1
    d = dms_instance()
    assert runner.extract_resource_id(d, AWS) == INSTANCE_ARN
    assert runner.resource_display_name(d) == 'legacy-migration'
    fs = dict(file_system(), Region='eu-west-1')
    # Unchanged EFS ID (existing findings keep it); the account comes from OwnerId
    assert runner.extract_resource_id(fs, AWS) == 'arn:aws:elasticfilesystem:eu-west-1::file-system/fs-0123'


def test_template_fields() -> None:
    e = endpoint()
    e['c7n:sagemaker-idle'] = {'days': 14, 'invocations': 0.0, 'instanceCount': 2, 'instanceTypes': ['2 x ml.m5.large']}
    assert runner.extract_resource_fields(e, 'aws.sagemaker-endpoint') == {
        'endpointConfigName': 'churn-config', 'variantNames': 'AllTraffic',
        'instanceTypes': '2 x ml.m5.large', 'instanceCount': 2}
    f = firewall()
    f['c7n:firewall-traffic'] = {'metric': 'ReceivedPackets', 'days': 14, 'sum': 0.0, 'endpointCount': 2}
    assert runner.extract_resource_fields(f, 'aws.firewall') == {
        'firewallPolicyArn': f['FirewallPolicyArn'], 'vpcId': 'vpc-1', 'subnetIds': 'subnet-a, subnet-b',
        'endpointCount': 2, 'deleteProtection': False}
    d = dms_instance(EngineVersion='3.5.4')
    d['c7n:dms-tasks'] = {'days': 14, 'taskCount': 0, 'lastActivity': None}
    assert runner.extract_resource_fields(d, 'aws.dms-instance') == {
        'engineVersion': '3.5.4', 'instanceClass': 'dms.c5.large', 'replicationInstanceIdentifier': 'legacy-migration',
        'multiAZ': False, 'allocatedStorage': 50, 'taskCount': 0}
    fs = file_system()
    fs['c7n:LifecyclePolicies'] = [{'TransitionToPrimaryStorageClass': 'AFTER_1_ACCESS'}]
    assert runner.extract_resource_fields(fs, 'aws.efs') == {
        'ownerId': '123456789012', 'throughputMode': 'elastic', 'performanceMode': 'generalPurpose',
        'standardBytes': 500 * GIB, 'sizeBytes': 600 * GIB, 'primaryStorageTransition': 'AFTER_1_ACCESS',
        'standardGiB': 500.0}


def test_aws_filter_warning_is_a_scan_problem(tmp_path: Path) -> None:
    """A firewall skipped because its endpoint wasn't found (leftsize_aws.py) is shown and
    recorded as a scan problem, and marks the run degraded, like the Azure filter warnings."""
    import subprocess
    from unittest import mock

    policy_file = tmp_path / 'p.yml'
    policy_file.write_text('policies: []\n')
    config: Dict[str, Any] = {'cloud_provider': 'aws'}
    stderr = ('2026-12-27 05:00:00,1: custodian.leftsize.aws:WARNING firewall egress-fw: endpoint not found '
              '(InvalidVpcEndpointId.NotFound), skipped\n')
    completed = subprocess.CompletedProcess([], 0, stdout='', stderr=stderr)
    with mock.patch.object(runner.subprocess, 'run', return_value=completed), \
         mock.patch.object(runner, 'parse_custodian_output', return_value=[{'ruleId': 'leftsize-ok'}]):
        findings = runner.execute_single_policy_file(str(policy_file), config)
    assert findings == [{'ruleId': 'leftsize-ok'}]
    assert config['scan_problems'] == [
        'AWS: firewall egress-fw: endpoint not found (InvalidVpcEndpointId.NotFound), skipped']
    assert runner.degraded_warning(stderr) is True
