"""LeftSize's own Cloud Custodian resources and filters for AWS.

Registered on import; `leftsize_custodian.py` imports this module (AWS scans run through
that wrapper, see `custodian_command` in run.py).

- `aws.bedrock-model-usage`: the Bedrock models a Region served in the last N days, from
  CloudWatch (namespace AWS/Bedrock, metric Invocations, dimension ModelId). One resource
  per base model; calls through cross-Region inference profiles (us., eu., global., ...)
  count towards the model they route to.
- `bedrock-end-of-life` filter: the models in use that AWS lists with an end-of-life date
  for the scanned Region (the table is the policy's, so it can be reviewed with it).
- `nat-gateway-no-traffic` filter (`aws.nat-gateway`): gateways whose metric sums to zero
  over the last N days across all of their CloudWatch series. Regional NAT gateways
  publish per Availability Zone ([NatGatewayId, AvailabilityZone]), so the stock
  `metrics` filter (dimension [NatGatewayId] only) finds no data for them.
- `metrics` filter on `aws.ec2-capacity-reservation`: c7n has none. Capacity Reservations
  publish to AWS/EC2CapacityReservations every 5 minutes with dimension
  CapacityReservationId (UsedInstanceCount, AvailableInstanceCount, TotalInstanceCount,
  InstanceUtilization); the policy names the namespace.
- `serverless-v2-auto-pause` filter (`aws.rds-cluster`): Aurora clusters on an engine
  version that accepts a minimum capacity of 0 ACUs, whose DB instances are all
  db.serverless (one DescribeDBInstances listing per batch of clusters).
- `idle-auto-stop-missing` filter (`aws.sagemaker-notebook`): notebook instances without a
  lifecycle configuration, with one that no longer exists, or whose OnStart script has no
  idle auto-stop.
- `sole-volume-snapshot` filter (`aws.ebs-snapshot`): snapshots that are the only
  standard-tier snapshot of their volume. Archiving frees all their blocks only together
  with the stock `volume` filter (SnapshotId empty: volume not created from a snapshot) and
  `no-volumes-from-snapshot`.
- `no-volumes-from-snapshot` filter (`aws.ebs-snapshot`): snapshots no existing volume was
  created from (ec2:DescribeVolumes; a deleted volume is not visible).
- `snapshot-not-shared` filter (`aws.ebs-snapshot`): snapshots without createVolumePermission
  grants (shared accounts lose access when a snapshot is archived).
- `not-in-launch-template` filter (`aws.ebs-snapshot`): snapshots no launch template refers
  to (default and latest version of every template; ec2:DescribeLaunchTemplateVersions).
- Batch 5 (LeftSize/leftsize-action#39), in their own section at the end:
  `sagemaker-endpoint-idle` (`aws.sagemaker-endpoint`, Invocations over every series of the
  endpoint), `firewall-no-traffic` (`aws.firewall`, ReceivedPackets over every series, age
  from the firewall endpoints), `dms-instance-no-task-activity` (`aws.dms-instance`, task
  status and dates) and `efs-cold-tier-missing` (`aws.efs`, no IA or Archive lifecycle policy).
  Skips are logged as warnings on `custodian.leftsize.aws`, which run.py records as scan
  problems.

A failed API call in these filters raises (except a deleted lifecycle configuration, which
counts as none): the rule fails for that Region (a scan problem)
instead of reporting resources whose details couldn't be read.
"""

import base64
import binascii
import datetime
import logging
import re
from typing import Any, Dict, Iterable, List, Optional

from botocore.exceptions import ClientError
from c7n.filters import Filter
from c7n.filters.metrics import MetricsFilter
from c7n.manager import resources
from c7n.query import DescribeSource, QueryResourceManager, TypeInfo
from c7n.resources.dms import ReplicationInstance
from c7n.resources.ebs import Snapshot
from c7n.resources.ec2 import CapacityReservation
from c7n.resources.efs import ElasticFileSystem
from c7n.resources.firewall import NetworkFirewall
from c7n.resources.rdscluster import RDSCluster
from c7n.resources.resource_map import ResourceMap
from c7n.resources.sagemaker import NotebookInstance, SagemakerEndpoint
from c7n.resources.vpc import NATGateway
from c7n.utils import local_session, type_schema

log = logging.getLogger('custodian.leftsize.aws')

USAGE_DAYS = 14
END_OF_LIFE = 'c7n:end-of-life'
# Cross-Region inference profile prefixes: "us.anthropic.claude-..." routes to the model
# "anthropic.claude-..."
PROFILE_PREFIX = re.compile(r'^(?:us|eu|apac|jp|au|ca|us-gov|global)\.(?=[a-z0-9-]+\.)')
# An ARN as ModelId (provisioned throughput, imported or custom models) isn't a foundation
# model this rule can date
ARN = re.compile(r'^arn:')


def base_model_id(model_id: str) -> Optional[str]:
    """The foundation model a CloudWatch ModelId stands for; None for ARNs."""
    if not model_id or ARN.match(model_id):
        return None
    return PROFILE_PREFIX.sub('', model_id)


def partition(region: str) -> str:
    """The ARN partition of a Region (GovCloud and China have their own)."""
    if region.startswith('us-gov-'):
        return 'aws-us-gov'
    if region.startswith('cn-'):
        return 'aws-cn'
    return 'aws'


def model_usage(client: Any, region: str, days: int = USAGE_DAYS,
                now: Optional[datetime.datetime] = None) -> List[Dict[str, Any]]:
    """Invocations per foundation model in this Region over the last `days` days."""
    metrics = []
    for page in client.get_paginator('list_metrics').paginate(Namespace='AWS/Bedrock', MetricName='Invocations'):
        for metric in page.get('Metrics', []):
            dims = metric.get('Dimensions') or []
            # Only the per-model series ([ModelId]); other dimension sets repeat the counts
            if len(dims) == 1 and dims[0].get('Name') == 'ModelId':
                metrics.append(dims[0]['Value'])
    end = now or datetime.datetime.now(datetime.timezone.utc)
    start = end - datetime.timedelta(days=days)
    totals: Dict[str, Dict[str, Any]] = {}
    for i in range(0, len(metrics), 500):
        chunk = metrics[i:i + 500]
        queries = [{
            'Id': f'm{n}',
            'MetricStat': {
                'Metric': {'Namespace': 'AWS/Bedrock', 'MetricName': 'Invocations',
                           'Dimensions': [{'Name': 'ModelId', 'Value': model_id}]},
                'Period': days * 86400,
                'Stat': 'Sum',
            },
        } for n, model_id in enumerate(chunk)]
        token = None
        while True:
            kwargs = {'MetricDataQueries': queries, 'StartTime': start, 'EndTime': end}
            if token:
                kwargs['NextToken'] = token
            response = client.get_metric_data(**kwargs)
            for result in response.get('MetricDataResults', []):
                # A query that failed would read as "not used": fail the policy instead, so
                # its coverage isn't reported either
                if result.get('StatusCode') in ('InternalError', 'Forbidden'):
                    raise RuntimeError(f"CloudWatch GetMetricData {result.get('StatusCode')} for "
                                       f"{chunk[int(result['Id'][1:])]}: {result.get('Messages')}")
                model_id = chunk[int(result['Id'][1:])]
                count = sum(result.get('Values') or [])
                base = base_model_id(model_id)
                if not base or count <= 0:
                    continue
                entry = totals.setdefault(base, {'modelId': base, 'invocations': 0, 'invokedAs': []})
                entry['invocations'] += int(count)
                if model_id not in entry['invokedAs']:
                    entry['invokedAs'].append(model_id)
            token = response.get('NextToken')
            if not token:
                break
    for entry in totals.values():
        entry['Region'] = region
        entry['Name'] = entry['modelId']
        entry['days'] = days
        # The foundation model's ARN (no account): one finding per model and Region
        entry['Arn'] = f"arn:{partition(region)}:bedrock:{region}::foundation-model/{entry['modelId']}"
    return sorted(totals.values(), key=lambda e: e['modelId'])


class DescribeBedrockModelUsage(DescribeSource):

    def resources(self, query: Any = None) -> List[Dict[str, Any]]:
        client = local_session(self.manager.session_factory).client('cloudwatch', region_name=self.manager.config.region)
        return model_usage(client, self.manager.config.region)

    def get_resources(self, ids: Iterable[str], cache: bool = True) -> List[Dict[str, Any]]:
        wanted = set(ids)
        return [r for r in self.resources() if r['modelId'] in wanted]

    def augment(self, resources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return resources


@resources.register('bedrock-model-usage')
class BedrockModelUsage(QueryResourceManager):
    """Bedrock foundation models invoked in a Region in the last 14 days (CloudWatch)."""

    class resource_type(TypeInfo):
        # Regions where Bedrock exists; the calls themselves go to CloudWatch
        service = 'bedrock'
        id = 'modelId'
        name = 'modelId'
        arn = 'Arn'
        arn_type = 'foundation-model'
        global_resource = False
        cfn_type = None
        permissions_augment = ()

    source_mapping = {'describe': DescribeBedrockModelUsage}

    @classmethod
    def get_permissions(cls):
        return ('cloudwatch:ListMetrics', 'cloudwatch:GetMetricData')


def _date(value: str) -> datetime.date:
    return datetime.date.fromisoformat(str(value))


@BedrockModelUsage.filter_registry.register('bedrock-end-of-life')
class BedrockEndOfLifeFilter(Filter):
    """Models in use that reach end of life in the scanned Region.

    Each entry names a model id, the Regions its end-of-life date covers and the date.
    The earliest matching date is stored as `c7n:end-of-life` ({date, legacyDate,
    extendedAccess}) for the issue.

    :example:

    .. code-block:: yaml

        filters:
          - type: bedrock-end-of-life
            models:
              - {id: anthropic.claude-opus-4-1-20250805-v1:0, regions: [us-east-1], eol: '2027-01-08'}
    """

    schema = type_schema(
        'bedrock-end-of-life',
        required=['models'],
        models={'type': 'array', 'items': {
            'type': 'object',
            'required': ['id', 'regions', 'eol'],
            'additionalProperties': False,
            'properties': {
                'id': {'type': 'string'},
                'regions': {'type': 'array', 'items': {'type': 'string'}},
                'eol': {'type': 'string'},
                'legacy': {'type': 'string'},
                'extended_access': {'type': 'string'},
            },
        }},
    )

    def validate(self):
        for entry in self.data.get('models', []):
            _date(entry['eol'])
        return self

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        matched = []
        for resource in resources:
            region = resource.get('Region') or self.manager.config.region
            entries = [e for e in self.data['models'] if e['id'] == resource.get('modelId') and region in e['regions']]
            if not entries:
                continue
            entry = min(entries, key=lambda e: e['eol'])
            resource[END_OF_LIFE] = {
                'date': entry['eol'],
                'legacyDate': entry.get('legacy'),
                'extendedAccess': entry.get('extended_access'),
            }
            matched.append(resource)
        return matched


# Custodian checks this static map before its registry (get_resource_class), so policies
# with `resource: aws.bedrock-model-usage` validate
ResourceMap.setdefault('aws.bedrock-model-usage', 'leftsize_aws.BedrockModelUsage')


NAT_NAMESPACE = 'AWS/NATGateway'


def nat_gateway_total(client: Any, nat_gateway_id: str, metric: str, days: int,
                      now: Optional[datetime.datetime] = None) -> float:
    """The Sum of `metric` over the last `days` days, added up over every CloudWatch series
    of the gateway (a regional gateway has one per Availability Zone it serves).

    ListMetrics with only the NatGatewayId dimension returns every series that has it,
    whatever the other dimensions. It only lists series with data in the last two weeks,
    so a gateway without any series counts as 0 (like `missing-value: 0`); hence the
    filter's `days` is at most 14. The total is a Sum over the whole window (every
    datapoint of every series), not the latest value: traffic anywhere in the window
    keeps the gateway. A failed call raises: an unread metric must not read as
    "no traffic".
    https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_ListMetrics.html
    """
    series = []
    for page in client.get_paginator('list_metrics').paginate(
            Namespace=NAT_NAMESPACE, MetricName=metric,
            Dimensions=[{'Name': 'NatGatewayId', 'Value': nat_gateway_id}]):
        for m in page.get('Metrics', []):
            series.append(m.get('Dimensions') or [])
    end = now or datetime.datetime.now(datetime.timezone.utc)
    start = end - datetime.timedelta(days=days)
    total = 0.0
    for dimensions in series:
        response = client.get_metric_statistics(
            Namespace=NAT_NAMESPACE, MetricName=metric, Dimensions=dimensions,
            StartTime=start, EndTime=end, Period=days * 86400, Statistics=['Sum'])
        total += sum(point.get('Sum', 0) for point in response.get('Datapoints', []))
    return total


@NATGateway.filter_registry.register('nat-gateway-no-traffic')
class NatGatewayNoTrafficFilter(Filter):
    """NAT gateways whose `metric` sums to 0 over the last `days` days, over all their
    CloudWatch series (zonal: [NatGatewayId]; regional: [NatGatewayId, AvailabilityZone]).

    The total is stored as `c7n:nat-traffic` ({metric, days, sum}).

    :example:

    .. code-block:: yaml

        filters:
          - type: nat-gateway-no-traffic
            metric: BytesOutToDestination
            days: 7
    """

    schema = type_schema('nat-gateway-no-traffic',
                         metric={'type': 'string'},
                         days={'type': 'integer', 'minimum': 1, 'maximum': 14})
    permissions = ('cloudwatch:ListMetrics', 'cloudwatch:GetMetricStatistics')
    annotation_key = 'c7n:nat-traffic'

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        client = local_session(self.manager.session_factory).client('cloudwatch')
        metric = self.data.get('metric', 'BytesOutToDestination')
        days = self.data.get('days', 7)
        matched = []
        for resource in resources:
            total = nat_gateway_total(client, resource['NatGatewayId'], metric, days)
            resource[self.annotation_key] = {'metric': metric, 'days': days, 'sum': total}
            if total == 0:
                matched.append(resource)
        return matched


@CapacityReservation.filter_registry.register('metrics')
class CapacityReservationMetrics(MetricsFilter):
    """The stock `metrics` filter for Capacity Reservations (dimension CapacityReservationId).

    Set `namespace: AWS/EC2CapacityReservations` in the policy: without it c7n would query AWS/EC2.
    """

    def get_dimensions(self, resource: Dict[str, Any]) -> List[Dict[str, str]]:
        return [{'Name': 'CapacityReservationId', 'Value': resource['CapacityReservationId']}]


# --- Aurora Serverless v2 auto-pause (PointFive batch 4) ---

# Lowest minor version per major that accepts a minimum capacity of 0 ACUs, from the
# capacity table in the Aurora User Guide (checked 2026-12-27):
# https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-serverless-v2.how-it-works.html#aurora-serverless-v2.how-it-works.capacity
# A major version missing here (e.g. a future PostgreSQL 19) is treated as unsupported until
# the table is reviewed: no finding rather than advice the API may refuse.
AURORA_POSTGRESQL_AUTO_PAUSE = {13: 15, 14: 12, 15: 7, 16: 3, 17: 4, 18: 3}
# Aurora MySQL engine version strings (Aurora User Guide, "Checking Aurora MySQL version numbers"):
# version 3 is "8.0.mysql_aurora.3.08.0" (3.08.0 and higher support 0 ACUs); version 8.4 is
# "8.4.mysql_aurora.8.4.7" (the capacity table lists 8.4.10 and higher). Version 2 ("5.7...")
# never does. Each family has its own pattern: comparing 8.4.7 as a tuple against 3.08.0 would
# wrongly pass. A bare "8.4.10" is accepted too (the simplified number in the docs/console).
# https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Updates.Versions.html
AURORA_MYSQL_3_AUTO_PAUSE = 8  # minor version of Aurora MySQL 3.x
AURORA_MYSQL_84_AUTO_PAUSE = 10
_MYSQL_3 = re.compile(r'^8\.0\.mysql_aurora\.3\.(\d+)\.\d+$')
_MYSQL_84 = re.compile(r'^8\.4\.(?:mysql_aurora\.8\.4\.)?(\d+)$')
_POSTGRESQL = re.compile(r'^(\d+)\.(\d+)(?:\.\d+)?$')


def supports_auto_pause(engine: Optional[str], version: Optional[str]) -> bool:
    """Whether an Aurora engine version accepts MinCapacity 0 (auto-pause)."""
    version = (version or '').strip()
    if engine == 'aurora-mysql':
        m = _MYSQL_3.match(version)
        if m:
            return int(m.group(1)) >= AURORA_MYSQL_3_AUTO_PAUSE
        m = _MYSQL_84.match(version)
        return bool(m) and int(m.group(1)) >= AURORA_MYSQL_84_AUTO_PAUSE
    if engine == 'aurora-postgresql':
        m = _POSTGRESQL.match(version)
        if not m:
            return False
        major, minor = int(m.group(1)), int(m.group(2))
        return major in AURORA_POSTGRESQL_AUTO_PAUSE and minor >= AURORA_POSTGRESQL_AUTO_PAUSE[major]
    return False


def cluster_instance_classes(client: Any, cluster_ids: List[str]) -> Dict[str, List[str]]:
    """{cluster identifier: [instance class of each DB instance]} for these clusters."""
    classes: Dict[str, List[str]] = {}
    for i in range(0, len(cluster_ids), 50):
        chunk = cluster_ids[i:i + 50]
        for page in client.get_paginator('describe_db_instances').paginate(
                Filters=[{'Name': 'db-cluster-id', 'Values': chunk}]):
            for instance in page.get('DBInstances', []):
                cluster = instance.get('DBClusterIdentifier')
                if cluster:
                    classes.setdefault(cluster, []).append(instance.get('DBInstanceClass') or '')
    return classes


@RDSCluster.filter_registry.register('serverless-v2-auto-pause')
class ServerlessV2AutoPauseFilter(Filter):
    """Aurora clusters that could auto-pause with a minimum capacity of 0 ACUs: the engine
    version supports it and every DB instance is db.serverless (in a cluster with a
    provisioned instance the writer never pauses). Clusters without instances cost no
    compute and are not matched. Sets `c7n:serverless-instances` (the instance count).

    :example:

    .. code-block:: yaml

        filters:
          - type: serverless-v2-auto-pause
    """

    schema = type_schema('serverless-v2-auto-pause')
    permissions = ('rds:DescribeDBInstances',)
    annotation_key = 'c7n:serverless-instances'

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        candidates = [r for r in resources if supports_auto_pause(r.get('Engine'), r.get('EngineVersion'))]
        if not candidates:
            return []
        client = local_session(self.manager.session_factory).client('rds')
        classes = cluster_instance_classes(client, [r['DBClusterIdentifier'] for r in candidates])
        matched = []
        for resource in candidates:
            found = classes.get(resource['DBClusterIdentifier'], [])
            if found and all(c == 'db.serverless' for c in found):
                resource[self.annotation_key] = len(found)
                matched.append(resource)
        return matched


# --- SageMaker notebook idle auto-stop (PointFive batch 4) ---

# Words an idle auto-stop OnStart script contains: AWS's auto-stop-idle sample (autostop.py,
# --time IDLE_TIME) and hand-written variants calling StopNotebookInstance
AUTO_STOP_MARKERS = ('autostop', 'auto-stop', 'auto_stop', 'idle', 'stopnotebookinstance',
                     'stop-notebook-instance', 'stop_notebook_instance')


def has_idle_auto_stop(lifecycle_config: Dict[str, Any]) -> bool:
    """Whether a lifecycle configuration's OnStart script sets up an idle auto-stop.

    OnCreate is ignored: it runs once, and a cron entry it adds is gone after a restart.
    A script that can't be decoded counts as having one (not reported).
    """
    for script in lifecycle_config.get('OnStart') or []:
        try:
            text = base64.b64decode(script.get('Content') or '', validate=True).decode('utf-8')
        except (binascii.Error, ValueError):
            return True
        lowered = text.lower()
        if any(marker in lowered for marker in AUTO_STOP_MARKERS):
            return True
    return False


@NotebookInstance.filter_registry.register('idle-auto-stop-missing')
class IdleAutoStopMissingFilter(Filter):
    """Notebook instances without an idle auto-stop: no lifecycle configuration, one that no
    longer exists, or one whose OnStart script has none (see has_idle_auto_stop). Each
    configuration is read once.
    Sets `c7n:lifecycle-config` to the configuration name, or None.

    :example:

    .. code-block:: yaml

        filters:
          - type: idle-auto-stop-missing
    """

    schema = type_schema('idle-auto-stop-missing')
    permissions = ('sagemaker:DescribeNotebookInstanceLifecycleConfig',)
    annotation_key = 'c7n:lifecycle-config'

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        client = None
        auto_stop: Dict[str, bool] = {}
        matched = []
        for resource in resources:
            name = resource.get('NotebookInstanceLifecycleConfigName')
            resource[self.annotation_key] = name or None
            if not name:
                matched.append(resource)
                continue
            if name not in auto_stop:
                client = client or local_session(self.manager.session_factory).client('sagemaker')
                try:
                    config = client.describe_notebook_instance_lifecycle_config(
                        NotebookInstanceLifecycleConfigName=name)
                except ClientError as e:
                    # A configuration deleted after it was attached: SageMaker answers a
                    # ValidationException ("Unable to describe ..."). Such a notebook has no
                    # idle auto-stop; any other error raises (the rule fails for the Region).
                    if e.response.get('Error', {}).get('Code') != 'ValidationException':
                        raise
                    config = {}
                auto_stop[name] = has_idle_auto_stop(config)
            if not auto_stop[name]:
                matched.append(resource)
        return matched


# --- EBS snapshot archive candidates (PointFive batch 4) ---

PLACEHOLDER_VOLUME = 'vol-ffffffff'


def standard_snapshot_counts(client: Any, volume_ids: List[str]) -> Dict[str, int]:
    """{volume id: number of this account's snapshots of it that are not archived}, any state."""
    counts: Dict[str, int] = {}
    for i in range(0, len(volume_ids), 200):
        chunk = volume_ids[i:i + 200]
        for page in client.get_paginator('describe_snapshots').paginate(
                OwnerIds=['self'], Filters=[{'Name': 'volume-id', 'Values': chunk}]):
            for snapshot in page.get('Snapshots', []):
                if snapshot.get('StorageTier') == 'archive':
                    continue
                volume = snapshot.get('VolumeId')
                counts[volume] = counts.get(volume, 0) + 1
    return counts


@Snapshot.filter_registry.register('sole-volume-snapshot')
class SoleVolumeSnapshotFilter(Filter):
    """Snapshots that are the only standard-tier snapshot of their source volume.

    Archiving converts a snapshot to a full snapshot; blocks a later or earlier snapshot of
    the same volume still references stay billed in the standard tier, so archiving one of
    several incremental snapshots can raise the bill. For the only snapshot of a volume the
    full size equals its standard-tier size and archiving frees all of it, unless the volume
    was created from a snapshot (see the `volume` and `no-volumes-from-snapshot` filters in
    the archive rule). Archived
    snapshots of the volume don't count (they are full and share no blocks). Copies
    (placeholder volume vol-ffffffff) are never matched.
    https://docs.aws.amazon.com/ebs/latest/userguide/archiving-guidelines.html

    :example:

    .. code-block:: yaml

        filters:
          - type: sole-volume-snapshot
    """

    schema = type_schema('sole-volume-snapshot')
    permissions = ('ec2:DescribeSnapshots',)

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        candidates = [r for r in resources if r.get('VolumeId') and r['VolumeId'] != PLACEHOLDER_VOLUME]
        if not candidates:
            return []
        client = local_session(self.manager.session_factory).client('ec2')
        counts = standard_snapshot_counts(client, sorted({r['VolumeId'] for r in candidates}))
        return [r for r in candidates if counts.get(r['VolumeId'], 0) == 1]


@Snapshot.filter_registry.register('no-volumes-from-snapshot')
class NoVolumesFromSnapshotFilter(Filter):
    """Snapshots no EBS volume in the Region was created from.

    A snapshot of a volume created from this snapshot is incremental on it, and the
    other way round: archiving it bills its full size in the archive tier while the
    blocks the later snapshots share stay in the standard tier, so the bill can go up.
    https://docs.aws.amazon.com/ebs/latest/userguide/archiving-guidelines.html
    A failed call raises.

    :example:

    .. code-block:: yaml

        filters:
          - type: no-volumes-from-snapshot
    """

    schema = type_schema('no-volumes-from-snapshot')
    permissions = ('ec2:DescribeVolumes',)

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        if not resources:
            return []
        client = local_session(self.manager.session_factory).client('ec2')
        ids = sorted({r['SnapshotId'] for r in resources})
        sources = set()
        for i in range(0, len(ids), 200):
            for page in client.get_paginator('describe_volumes').paginate(
                    Filters=[{'Name': 'snapshot-id', 'Values': ids[i:i + 200]}]):
                sources.update(v.get('SnapshotId') for v in page.get('Volumes', []))
        return [r for r in resources if r['SnapshotId'] not in sources]


@Snapshot.filter_registry.register('snapshot-not-shared')
class SnapshotNotSharedFilter(Filter):
    """Snapshots not shared with any account or made public (no createVolumePermission).

    Unlike `not: [cross-account]`, a failed DescribeSnapshotAttribute raises instead of
    counting the snapshot as unshared.

    :example:

    .. code-block:: yaml

        filters:
          - type: snapshot-not-shared
    """

    schema = type_schema('snapshot-not-shared')
    permissions = ('ec2:DescribeSnapshotAttribute',)

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        if not resources:
            return []
        client = local_session(self.manager.session_factory).client('ec2')
        matched = []
        for resource in resources:
            grants = client.describe_snapshot_attribute(
                SnapshotId=resource['SnapshotId'], Attribute='createVolumePermission',
            ).get('CreateVolumePermissions') or []
            if not grants:
                matched.append(resource)
        return matched


def launch_template_snapshot_ids(client: Any) -> set:
    """Snapshot IDs in the block device mappings of the default and latest version of every
    launch template in the Region (one paginated DescribeLaunchTemplateVersions call: without
    a template ID, Versions $Latest/$Default cover all templates)."""
    ids = set()
    for page in client.get_paginator('describe_launch_template_versions').paginate(
            Versions=['$Latest', '$Default']):
        for version in page.get('LaunchTemplateVersions', []):
            for mapping in (version.get('LaunchTemplateData') or {}).get('BlockDeviceMappings') or []:
                snapshot = (mapping.get('Ebs') or {}).get('SnapshotId')
                if snapshot:
                    ids.add(snapshot)
    return ids


@Snapshot.filter_registry.register('not-in-launch-template')
class NotInLaunchTemplateFilter(Filter):
    """Snapshots no launch template refers to (default and latest version of every template).

    c7n's `unused` filter only reads launch templates an Auto Scaling group uses; templates
    used by EC2 Fleet, Spot Fleet, Batch or run-instances are missed. An archived snapshot
    can't be used in a block device mapping, so launches from such a template would fail.
    Older pinned versions are not read. A failed call raises.

    :example:

    .. code-block:: yaml

        filters:
          - type: not-in-launch-template
    """

    schema = type_schema('not-in-launch-template')
    permissions = ('ec2:DescribeLaunchTemplateVersions',)

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        if not resources:
            return []
        used = launch_template_snapshot_ids(local_session(self.manager.session_factory).client('ec2'))
        return [r for r in resources if r['SnapshotId'] not in used]


# --- PointFive batch 5 (LeftSize/leftsize-action#39): filters that read CloudWatch series
# or related APIs the stock c7n resources have no filter for.

SAGEMAKER_NAMESPACE = 'AWS/SageMaker'
NETWORK_FIREWALL_NAMESPACE = 'AWS/NetworkFirewall'


def utcnow() -> datetime.datetime:
    """The current time (a function, so tests can fix it)."""
    return datetime.datetime.now(datetime.timezone.utc)


def _error_code(error: ClientError) -> str:
    return (error.response.get('Error') or {}).get('Code', '')


def series_total(client: Any, namespace: str, metric: str, dimension: str, value: str, days: int,
                 now: Optional[datetime.datetime] = None) -> float:
    """The Sum of `metric` over the last `days` days, added up over every CloudWatch series
    that has the dimension `dimension`=`value`, whatever its other dimensions (variants,
    Availability Zones, engines).

    Used for metrics that are only published when nonzero (SageMaker Invocations, Network
    Firewall ReceivedPackets): ListMetrics only lists series with data in the last two weeks,
    so a resource without any series had no traffic in that time (hence `days` <= 14). The
    total is a Sum of every datapoint of the window, not the latest sample: traffic at any
    moment of the window keeps the resource. Callers make sure the resource is older than
    the window, so "no series" can't mean "too new to have data". A failed call raises: an
    unread metric must not read as "no traffic".
    https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_ListMetrics.html
    """
    series = []
    for page in client.get_paginator('list_metrics').paginate(
            Namespace=namespace, MetricName=metric, Dimensions=[{'Name': dimension, 'Value': value}]):
        for m in page.get('Metrics', []):
            series.append(m.get('Dimensions') or [])
    end = now or datetime.datetime.now(datetime.timezone.utc)
    start = end - datetime.timedelta(days=days)
    total = 0.0
    for dimensions in series:
        response = client.get_metric_statistics(
            Namespace=namespace, MetricName=metric, Dimensions=dimensions,
            StartTime=start, EndTime=end, Period=days * 86400, Statistics=['Sum'])
        total += sum(point.get('Sum', 0) for point in response.get('Datapoints', []))
    return total


def _age_days(value: Any, now: datetime.datetime) -> Optional[float]:
    if not isinstance(value, datetime.datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    return (now - value).total_seconds() / 86400


@SagemakerEndpoint.filter_registry.register('sagemaker-endpoint-idle')
class SageMakerEndpointIdleFilter(Filter):
    """Real-time endpoints on instances with no `Invocations` in the last `days` days, summed
    over every series of the endpoint (one per production or shadow variant, and per
    instance type for instance pools).

    Not matched: endpoints younger than `days` (CreationTime; no data then means nothing),
    asynchronous endpoints (they don't publish Invocations), endpoints without a variant on
    instances (serverless variants bill per request), and endpoints that host inference
    components (their invocations are published per InferenceComponentName). The
    annotation `c7n:sagemaker-idle` holds {days, invocations, instanceCount, instanceTypes}.

    :example:

    .. code-block:: yaml

        filters:
          - type: sagemaker-endpoint-idle
            days: 14
    """

    schema = type_schema('sagemaker-endpoint-idle', days={'type': 'integer', 'minimum': 1, 'maximum': 14})
    permissions = ('cloudwatch:ListMetrics', 'cloudwatch:GetMetricStatistics',
                   'sagemaker:ListInferenceComponents', 'sagemaker:DescribeEndpointConfig')
    annotation_key = 'c7n:sagemaker-idle'

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        session = local_session(self.manager.session_factory)
        cloudwatch = session.client('cloudwatch')
        sagemaker = session.client('sagemaker')
        days = self.data.get('days', 14)
        now = utcnow()
        matched = []
        for resource in resources:
            age = _age_days(resource.get('CreationTime'), now)
            if age is None or age < days:
                continue
            if resource.get('AsyncInferenceConfig'):
                continue
            variants = (resource.get('ProductionVariants') or []) + (resource.get('ShadowProductionVariants') or [])
            on_instances = [v for v in variants if not v.get('CurrentServerlessConfig') and (v.get('CurrentInstanceCount') or 0) > 0]
            if not on_instances:
                continue
            name = resource['EndpointName']
            components = sagemaker.list_inference_components(EndpointNameEquals=name, MaxResults=1)
            if components.get('InferenceComponents'):
                continue
            total = series_total(cloudwatch, SAGEMAKER_NAMESPACE, 'Invocations', 'EndpointName', name, days, now)
            if total != 0:
                continue
            resource[self.annotation_key] = {
                'days': days,
                'invocations': total,
                'instanceCount': sum(v['CurrentInstanceCount'] for v in on_instances),
                'instanceTypes': self._instance_types(sagemaker, resource, on_instances),
            }
            matched.append(resource)
        return matched

    @staticmethod
    def _instance_types(sagemaker: Any, resource: Dict[str, Any], variants: List[Dict[str, Any]]) -> List[str]:
        """'<count> x <type>' per variant on instances, from the endpoint configuration
        (DescribeEndpoint has no instance type). A deleted configuration gives []."""
        try:
            config = sagemaker.describe_endpoint_config(EndpointConfigName=resource['EndpointConfigName'])
        except ClientError as error:
            # SageMaker answers ValidationException for a configuration that doesn't exist
            if _error_code(error) == 'ValidationException':
                return []
            raise
        types = {v.get('VariantName'): v.get('InstanceType')
                 for v in (config.get('ProductionVariants') or []) + (config.get('ShadowProductionVariants') or [])}
        return [f"{v['CurrentInstanceCount']} x {types[v.get('VariantName')]}"
                for v in variants if types.get(v.get('VariantName'))]


@NetworkFirewall.filter_registry.register('firewall-no-traffic')
class NetworkFirewallNoTrafficFilter(Filter):
    """Firewalls whose `metric` sums to 0 over the last `days` days over all their CloudWatch
    series (per Availability Zone and engine), with every firewall endpoint older than `days`.

    Network Firewall has no creation time, so the age comes from the firewall endpoints
    (FirewallStatus.SyncStates[].Attachment.EndpointId, VPC endpoints with a
    CreationTimestamp): the newest endpoint must be older than the window. A firewall without
    endpoints, or whose endpoints can't be found, is not matched. The annotation
    `c7n:firewall-traffic` holds {metric, days, sum, endpointCount}.

    :example:

    .. code-block:: yaml

        filters:
          - type: firewall-no-traffic
            metric: ReceivedPackets
            days: 14
    """

    schema = type_schema('firewall-no-traffic',
                         metric={'type': 'string'},
                         days={'type': 'integer', 'minimum': 1, 'maximum': 14})
    permissions = ('cloudwatch:ListMetrics', 'cloudwatch:GetMetricStatistics', 'ec2:DescribeVpcEndpoints')
    annotation_key = 'c7n:firewall-traffic'

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        session = local_session(self.manager.session_factory)
        cloudwatch = session.client('cloudwatch')
        ec2 = session.client('ec2')
        metric = self.data.get('metric', 'ReceivedPackets')
        days = self.data.get('days', 14)
        now = utcnow()
        matched = []
        for resource in resources:
            sync_states = (resource.get('FirewallStatus') or {}).get('SyncStates') or {}
            endpoints = sorted({s['Attachment']['EndpointId'] for s in sync_states.values()
                                if (s.get('Attachment') or {}).get('EndpointId')})
            if not endpoints:
                continue
            try:
                found = ec2.describe_vpc_endpoints(VpcEndpointIds=endpoints).get('VpcEndpoints', [])
            except ClientError as error:
                if _error_code(error) == 'InvalidVpcEndpointId.NotFound':
                    log.warning('firewall %s: endpoint not found (%s), skipped', resource.get('FirewallName'), error)
                    continue
                raise
            ages = [_age_days(e.get('CreationTimestamp'), now) for e in found]
            if len(found) != len(endpoints) or any(a is None or a < days for a in ages):
                continue
            total = series_total(cloudwatch, NETWORK_FIREWALL_NAMESPACE, metric, 'FirewallName',
                                 resource['FirewallName'], days, now)
            resource[self.annotation_key] = {'metric': metric, 'days': days, 'sum': total,
                                             'endpointCount': len(endpoints)}
            if total == 0:
                matched.append(resource)
        return matched


# Task statuses in which a task doesn't use its replication instance; every other status
# (running, starting, stopping, creating, modifying, moving, testing, deleting, failed-move)
# counts as in use. https://docs.aws.amazon.com/dms/latest/APIReference/API_ReplicationTask.html
DMS_IDLE_TASK_STATUSES = ('stopped', 'failed', 'ready')


def dms_tasks(client: Any) -> List[Dict[str, Any]]:
    """Every replication task in the Region. DMS answers ResourceNotFoundFault when there
    are none."""
    tasks: List[Dict[str, Any]] = []
    try:
        for page in client.get_paginator('describe_replication_tasks').paginate(WithoutSettings=True):
            tasks.extend(page.get('ReplicationTasks', []))
    except ClientError as error:
        if _error_code(error) != 'ResourceNotFoundFault':
            raise
    return tasks


def dms_last_activity(task: Dict[str, Any]) -> Optional[datetime.datetime]:
    """The latest start, stop, load or creation time a task reports."""
    stats = task.get('ReplicationTaskStats') or {}
    dates = [stats.get(k) for k in ('StopDate', 'StartDate', 'FreshStartDate', 'FullLoadStartDate', 'FullLoadFinishDate')]
    dates += [task.get('ReplicationTaskStartDate'), task.get('ReplicationTaskCreationDate')]
    dates = [d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)
             for d in dates if isinstance(d, datetime.datetime)]
    return max(dates) if dates else None


@ReplicationInstance.filter_registry.register('dms-instance-no-task-activity')
class DmsInstanceNoTaskActivityFilter(Filter):
    """Replication instances that no task used in the last `days` days.

    Matched when every task on the instance (ReplicationInstanceArn) or being moved to it
    (TargetReplicationInstanceArn) is stopped, failed or ready, and its latest start, stop,
    load or creation time is more than `days` days ago; an instance without tasks matches.
    DMS instance metrics (CPU, memory) say nothing about migrations, so tasks are the signal.
    An instance in the free tier (FreeUntil in the future) is not matched. The annotation
    `c7n:dms-tasks` holds {days, taskCount, lastActivity}.

    :example:

    .. code-block:: yaml

        filters:
          - type: dms-instance-no-task-activity
            days: 14
    """

    schema = type_schema('dms-instance-no-task-activity', days={'type': 'integer', 'minimum': 1})
    permissions = ('dms:DescribeReplicationTasks',)
    annotation_key = 'c7n:dms-tasks'

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        client = local_session(self.manager.session_factory).client('dms')
        days = self.data.get('days', 14)
        now = utcnow()
        cutoff = now - datetime.timedelta(days=days)
        tasks = dms_tasks(client)
        matched = []
        for resource in resources:
            free_until = resource.get('FreeUntil')
            if isinstance(free_until, datetime.datetime):
                if free_until.tzinfo is None:
                    free_until = free_until.replace(tzinfo=datetime.timezone.utc)
                if free_until > now:
                    continue
            arn = resource['ReplicationInstanceArn']
            own = [t for t in tasks if arn in (t.get('ReplicationInstanceArn'), t.get('TargetReplicationInstanceArn'))]
            if any(t.get('Status') not in DMS_IDLE_TASK_STATUSES for t in own):
                continue
            activity = [a for a in (dms_last_activity(t) for t in own) if a]
            last = max(activity) if activity else None
            # Activity exactly `days` ago still counts as inside the window
            if last is not None and last >= cutoff:
                continue
            resource[self.annotation_key] = {'days': days, 'taskCount': len(own),
                                             'lastActivity': last.isoformat() if last else None}
            matched.append(resource)
        return matched


@ElasticFileSystem.filter_registry.register('efs-cold-tier-missing')
class EfsColdTierMissingFilter(Filter):
    """File systems whose lifecycle configuration moves nothing out of Standard: no
    TransitionToIA and no TransitionToArchive policy (a configuration with only
    TransitionToPrimaryStorageClass counts as none).

    The stock `lifecycle-policy` filter with `state: absent` only matches an empty
    configuration, so it misses that case. The policies are stored as
    `c7n:LifecyclePolicies` (the key the stock filter uses). A file system deleted during
    the scan is skipped; any other failed call raises.

    :example:

    .. code-block:: yaml

        filters:
          - type: efs-cold-tier-missing
    """

    schema = type_schema('efs-cold-tier-missing')
    permissions = ('elasticfilesystem:DescribeLifecycleConfiguration',)
    annotation_key = 'c7n:LifecyclePolicies'

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        client = local_session(self.manager.session_factory).client('efs')
        matched = []
        for resource in resources:
            try:
                policies = client.describe_lifecycle_configuration(
                    FileSystemId=resource['FileSystemId']).get('LifecyclePolicies') or []
            except ClientError as error:
                if _error_code(error) == 'FileSystemNotFound':
                    continue
                raise
            resource[self.annotation_key] = policies
            if not any(p.get('TransitionToIA') or p.get('TransitionToArchive') for p in policies):
                matched.append(resource)
        return matched
