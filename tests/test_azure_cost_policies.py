"""
Runs the Azure cost and AKS policies through Cloud Custodian's real filter chain.
Only the Azure API calls are stubbed: metric values come from the test
resource's `_metrics` (the real `no_data_action` handling is kept), and the VM
instance view is pre-filled as `instanceView`, which the instance-view filter
then uses instead of calling the API.
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest
import yaml

from c7n.config import Config
from c7n.policy import Policy
from c7n.resources import load_resources

load_resources(('azure.*',))
from c7n_azure.filters import MetricFilter  # noqa: E402

sys.path.insert(0, str(Path(__file__).parent.parent))
import run as runner  # noqa: E402

POLICIES_DIR = Path(__file__).parent.parent / 'policies'
DOCS: Dict[str, Dict[str, Any]] = {}
for _file in ('azure-cost-optimization.yml', 'azure-aks-optimization.yml'):
    DOCS.update({p['name']: p for p in yaml.safe_load((POLICIES_DIR / _file).read_text())['policies']})


@pytest.fixture(autouse=True)
def fake_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    def get_metric_data(self: MetricFilter, resource: Dict[str, Any]) -> Optional[List[Optional[float]]]:
        # Mirrors MetricFilter.get_metric_data after the API call
        m = resource.get('_metrics', {}).get(self.metric)
        if self.no_data_action == 'to_zero':
            m = [0] if m is None else [0 if v is None else v for v in m]
        # Like _write_metric_to_resource: run.py post-filters read the c7n:metrics annotation
        resource.setdefault('c7n:metrics', {})[self._get_metrics_cache_key()] = {'measurement': m}
        return m

    def process(self: MetricFilter, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        return [r for r in resources if self.passes_op_filter(r)]

    monkeypatch.setattr(MetricFilter, 'get_metric_data', get_metric_data)
    monkeypatch.setattr(MetricFilter, 'process', process)


ENVIRONMENT_RULES = {'leftsize-vm-scheduled-shutdown-missing', 'leftsize-sql-business-critical-nonprod',
                     'leftsize-aks-dev-clusters-always-running', 'leftsize-apim-premium-tier-nonprod',
                     'leftsize-servicebus-premium-nonprod', 'leftsize-postgresql-flexible-ha-nonprod',
                     'leftsize-cosmos-multi-region-nonprod', 'leftsize-search-replicas-partitions-nonprod'}
# Other rules whose matches run.py filters further (POLICY_POST_FILTERS)
POST_FILTERED_RULES = {'leftsize-storage-geo-redundant-nonprod', 'leftsize-sql-backup-geo-redundant-nonprod',
                       'leftsize-snapshot-full-not-incremental', 'leftsize-app-gateway-min-capacity-high'}


@pytest.fixture(autouse=True)
def no_shutdown_schedules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, '_azure_shutdown_schedule_targets', lambda subscription_id, client=None: set())


def matched_resources(name: str, resources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    manager = Policy(DOCS[name], Config.empty(region='westeurope')).resource_manager
    manager.get_client = lambda *a, **k: None
    base = {'id': '/subscriptions/s/resourceGroups/rg/providers/X/y/r1', 'name': 'r1',
            'resourceGroup': 'rg', 'location': 'westeurope'}
    matched = manager.filter_resources([dict(base, **resource) for resource in resources])
    if name in ENVIRONMENT_RULES | POST_FILTERED_RULES:
        # Environment and other cross-resource checks are decided by the runner after Custodian
        matched = runner.POLICY_POST_FILTERS[name](matched, {'cloud_provider': 'azure'})
    return matched


def matches(name: str, resource: Dict[str, Any]) -> bool:
    return bool(matched_resources(name, [resource]))


def ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def view(power: str, provisioned_days_ago: int = 60) -> Dict[str, Any]:
    return {'statuses': [{'code': 'ProvisioningState/succeeded', 'time': ago(provisioned_days_ago)},
                         {'code': f'PowerState/{power}'}]}


def vm(size: str = 'Standard_D4s_v5', os: str = 'Linux', power: str = 'running', **extra: Any) -> Dict[str, Any]:
    props = {'hardwareProfile': {'vmSize': size}, 'storageProfile': {'osDisk': {'osType': os}}}
    props.update(extra.pop('props', {}))
    return dict({'properties': props, 'instanceView': view(power)}, **extra)


def asp(tier: str, sites: int, name: str = 'P1v3', **extra: Any) -> Dict[str, Any]:
    return dict({'sku': {'tier': tier, 'name': name}, 'properties': {'numberOfSites': sites}}, **extra)


def pip(**props: Any) -> Dict[str, Any]:
    return {'properties': dict({'publicIPAllocationMethod': 'Static'}, **props)}


def lb(*pools: Dict[str, Any], **tags: str) -> Dict[str, Any]:
    return {'properties': {'backendAddressPools': [{'properties': p} for p in pools]}, 'tags': tags}


def appgw(*pools: Dict[str, Any], state: str = 'Running') -> Dict[str, Any]:
    return {'properties': {'provisioningState': 'Succeeded', 'operationalState': state,
                           'backendAddressPools': [{'properties': p} for p in pools]}}


def disk(state: str, created_days: int = 60, size: int = 256, **props: Any) -> Dict[str, Any]:
    return {'sku': {'name': 'Premium_LRS'},
            'properties': dict({'diskState': state, 'timeCreated': ago(created_days), 'diskSizeGB': size}, **props)}


def sqldb(tier: str, sku: str, **props: Any) -> Dict[str, Any]:
    return {'sku': {'tier': tier, 'name': sku},
            'properties': dict({'status': 'Online', 'creationDate': ago(60)}, **props)}


def aks(*pools: Dict[str, Any], power: str = 'Running', **tags: str) -> Dict[str, Any]:
    return {'properties': {'powerState': {'code': power}, 'agentPoolProfiles': list(pools)}, 'tags': tags}


def apim(sku: str, capacity: int = 1, **extra: Any) -> Dict[str, Any]:
    return dict({'sku': {'name': sku, 'capacity': capacity}, 'properties': {'provisioningState': 'Succeeded'}}, **extra)


def servicebus(sku: str, capacity: Optional[int] = None, **extra: Any) -> Dict[str, Any]:
    return dict({'sku': {'name': sku, 'tier': sku, **({'capacity': capacity} if capacity else {})},
                 'properties': {'status': 'Active'}}, **extra)


def pgflex(mode: Optional[str], state: str = 'Ready', **extra: Any) -> Dict[str, Any]:
    props: Dict[str, Any] = {'state': state}
    if mode is not None:
        props['highAvailability'] = {'mode': mode, 'state': 'Healthy' if mode != 'Disabled' else 'NotEnabled'}
    return dict({'sku': {'name': 'Standard_D2ds_v5', 'tier': 'GeneralPurpose'}, 'properties': props}, **extra)


def cosmos(*regions: str, **extra: Any) -> Dict[str, Any]:
    locations = [{'locationName': r, 'failoverPriority': i} for i, r in enumerate(regions)]
    return dict({'kind': 'GlobalDocumentDB', 'properties': {'locations': locations}}, **extra)


def search(sku: str, replicas: int = 1, partitions: int = 1, **extra: Any) -> Dict[str, Any]:
    return dict({'sku': {'name': sku}, 'properties': {'replicaCount': replicas, 'partitionCount': partitions}}, **extra)


DEV = {'tags': {'Environment': 'Dev'}}
PROD = {'tags': {'Environment': 'Production'}}


def snapshot(sku: str = 'Standard_LRS', incremental: Optional[bool] = False, days: int = 30,
             source: Optional[str] = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/d1',
             unique: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
    props: Dict[str, Any] = {'timeCreated': ago(days), 'diskSizeGB': 128,
                             'creationData': {'createOption': 'Copy', **({'sourceResourceId': source} if source else {}),
                                              **({'sourceUniqueId': unique} if unique else {})}}
    if incremental is not None:
        props['incremental'] = incremental
    return dict({'sku': {'name': sku}, 'properties': props}, **extra)


def storage(sku: str, **extra: Any) -> Dict[str, Any]:
    return dict({'kind': 'StorageV2', 'sku': {'name': sku}, 'properties': {'accessTier': 'Hot'}}, **extra)


HOURS_30D = 720


def appgw_v2(tier: str = 'WAF_v2', minimum: Optional[int] = 3, cu: Optional[List[Optional[float]]] = None,
             state: str = 'Running') -> Dict[str, Any]:
    props: Dict[str, Any] = {'provisioningState': 'Succeeded', 'operationalState': state,
                             'sku': {'name': tier, 'tier': tier}}
    if minimum is not None:
        props['autoscaleConfiguration'] = {'minCapacity': minimum, 'maxCapacity': 10}
    resource: Dict[str, Any] = {'properties': props}
    if cu is not None:
        resource['_metrics'] = {'CapacityUnits': cu}
    return resource


def flat(peak: float, hours: int = HOURS_30D) -> List[Optional[float]]:
    """Hourly CapacityUnits averages: low traffic with one hour at `peak`."""
    return [min(1.0, peak)] * (hours - 1) + [peak]


def ultra_vm(enabled: Optional[bool] = True, *disk_skus: str, power: str = 'running') -> Dict[str, Any]:
    props: Dict[str, Any] = {'hardwareProfile': {'vmSize': 'Standard_E8s_v5'},
                             'storageProfile': {'osDisk': {'osType': 'Linux'},
                                                'dataDisks': [{'lun': i, 'managedDisk': {'storageAccountType': s}}
                                                              for i, s in enumerate(disk_skus)]}}
    if enabled is not None:
        props['additionalCapabilities'] = {'ultraSSDEnabled': enabled}
    return {'properties': props, 'instanceView': view(power)}


def sqlbackup(tier: str = 'GeneralPurpose', requested: Optional[str] = 'Geo', **extra: Any) -> Dict[str, Any]:
    props: Dict[str, Any] = {'status': 'Online', 'currentBackupStorageRedundancy': requested or 'Geo'}
    if requested is not None:
        props['requestedBackupStorageRedundancy'] = requested
    props.update(extra.pop('props', {}))
    return dict({'name': 'shopdb', 'sku': {'tier': tier, 'name': 'GP_Gen5_2'}, 'properties': props}, **extra)


DEV_TAG = {'tags': {'Environment': 'Dev'}}
PROD_TAG = {'tags': {'Environment': 'Production'}}
IDLE_CPU = {'Percentage CPU': [1.0, 2.0, 1.5]}
NAT = {'id': '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/natGateways/n'}

CASES: Dict[str, List[Tuple[str, Dict[str, Any], bool]]] = {
 'leftsize-idle-vm': [
   ('running, CPU 1-2%', vm(_metrics=IDLE_CPU), True),
   ('running, CPU 40%', vm(_metrics={'Percentage CPU': [40.0]}), False),
   ('deallocated, CPU 0%', vm(power='deallocated', _metrics=IDLE_CPU), False),
   ('no metric data', vm(), False),
 ],
 'leftsize-idle-app-service-plan-no-apps': [
   ('empty Premium v3 plan', asp('PremiumV3', 0), True),
   ('plan with apps', asp('PremiumV3', 2), False),
   ('empty Free plan', asp('Free', 0, 'F1'), False),
   ('empty Consumption plan', asp('Dynamic', 0, 'Y1'), False),
   ('empty Flex Consumption plan', asp('FlexConsumption', 0, 'FC1'), False),
 ],
 'leftsize-idle-app-service-plan': [
   ('low CPU and memory', asp('Standard', 1, 'S1', _metrics={'CpuPercentage': [3.0], 'MemoryPercentage': [20.0]}), True),
   ('busy CPU', asp('Standard', 1, 'S1', _metrics={'CpuPercentage': [60.0], 'MemoryPercentage': [20.0]}), False),
   ('empty plan (other rule)', asp('Standard', 0, 'S1', _metrics={'CpuPercentage': [0.0], 'MemoryPercentage': [0.0]}), False),
 ],
 'leftsize-outdated-app-service-plan': [
   ('S1 with apps', asp('Standard', 2, 'S1'), True),
   ('B2 with apps', asp('Basic', 1, 'B2'), True),
   ('F1 with apps', asp('Free', 1, 'F1'), False),
   ('P1v3 with apps', asp('PremiumV3', 1, 'P1v3'), False),
   ('S1 without apps', asp('Standard', 0, 'S1'), False),
 ],
 'leftsize-unattached-disk': [
   ('data disk unattached 30 days', disk('Unattached', 30), True),
   ('created 2 days ago', disk('Unattached', 2), False),
   ('OS disk', disk('Unattached', 30, osType='Linux'), False),
   ('attached', disk('Attached', 30), False),
 ],
 'leftsize-unused-public-ip': [
   ('static, no association', pip(), True),
   ('attached to a NIC', pip(ipConfiguration={'id': 'x'}), False),
   ('used by a NAT gateway', pip(natGateway=NAT), False),
   ('linked to a cross-region LB IP', pip(linkedPublicIPAddress={'id': 'x'}), False),
   ('dynamic, no association', pip(publicIPAllocationMethod='Dynamic'), False),
   ('static IPv4, no association', pip(publicIPAddressVersion='IPv4'), True),
   ('static IPv6, no association (free)', pip(publicIPAddressVersion='IPv6'), False),
   ('static IPv6, other casing', pip(publicIPAddressVersion='ipv6'), False),
 ],
 'leftsize-inactive-azure-load-balancer': [
   ('no pools', lb(), True),
   ('one empty pool', lb({}), True),
   ('NIC-based member', lb({'backendIPConfigurations': [{'id': 'x'}]}), False),
   ('IP-based member', lb({'loadBalancerBackendAddresses': [{'name': 'a'}]}), False),
   ('empty but tagged Production', lb({}, Environment='Production'), False),
 ],
 'leftsize-hybrid-benefit-missing': [
   ('Windows, no license type', vm(os='Windows'), True),
   ('Windows, licenseType None', vm(os='Windows', props={'licenseType': 'None'}), True),
   ('Windows_Server', vm(os='Windows', props={'licenseType': 'Windows_Server'}), False),
   ('Linux', vm(os='Linux'), False),
   ('Windows, deallocated', vm(os='Windows', power='deallocated'), False),
 ],
 'leftsize-vm-scheduled-shutdown-missing': [
   ('running, Environment=Dev', vm(tags={'Environment': 'Dev'}), True),
   ('running, Env=staging', vm(tags={'Env': 'staging'}), True),
   ('running, environment=production', vm(tags={'environment': 'production'}), False),
   ('deallocated dev VM', vm(power='deallocated', tags={'env': 'dev'}), False),
   ('no tags', vm(), False),
   ('no tags, acceptance resource group', dict(vm(), id='/subscriptions/s/resourceGroups/Shop-NG-A/providers/Microsoft.Compute/virtualMachines/r1'), True),
   ('no tags, production resource group', dict(vm(), id='/subscriptions/s/resourceGroups/Shop-NG-P/providers/Microsoft.Compute/virtualMachines/r1'), False),
   ('acc in the name', dict(vm(), name='shop-acc-vm'), True),
 ],
 'leftsize-orphaned-snapshots': [
   ('45 days old', {'properties': {'timeCreated': ago(45)}}, True),
   ('10 days old', {'properties': {'timeCreated': ago(10)}}, False),
   # Tags seen on AKS CSI driver snapshots in a real subscription
   ('45 days old, made by the AKS CSI driver', {'properties': {'timeCreated': ago(45)},
                                                 'tags': {'k8s-azure-created-by': 'kubernetes-azure-dd',
                                                          'source_volume_id': '/subscriptions/s/x/disks/pvc-1'}}, False),
   ('45 days old, other tags', {'properties': {'timeCreated': ago(45)}, 'tags': {'owner': 'team-a'}}, True),
 ],
 'leftsize-storage-suboptimal-tier': [
   ('Hot GPv2, 5 transactions', {'kind': 'StorageV2', 'properties': {'accessTier': 'Hot', 'creationTime': ago(200)},
                                 '_metrics': {'Transactions': [1.0, 4.0]}}, True),
   ('Hot GPv2, busy', {'kind': 'StorageV2', 'properties': {'accessTier': 'Hot', 'creationTime': ago(200)},
                       '_metrics': {'Transactions': [5000.0]}}, False),
   ('Cool GPv2, idle', {'kind': 'StorageV2', 'properties': {'accessTier': 'Cool', 'creationTime': ago(200)},
                        '_metrics': {'Transactions': [0.0]}}, False),
   ('Hot GPv2, 30 days old', {'kind': 'StorageV2', 'properties': {'accessTier': 'Hot', 'creationTime': ago(30)},
                              '_metrics': {'Transactions': [0.0]}}, False),
 ],
 'leftsize-vm-arm-architecture': [
   ('Linux D4s_v5', vm('Standard_D4s_v5'), True),
   ('Linux E8as_v4', vm('Standard_E8as_v4'), True),
   ('Linux D2_v3', vm('Standard_D2_v3'), True),
   ('Arm D4ps_v5', vm('Standard_D4ps_v5'), False),
   ('Arm E8pds_v5', vm('Standard_E8pds_v5'), False),
   ('Windows D4s_v5', vm('Standard_D4s_v5', os='Windows'), False),
   ('B2s', vm('Standard_B2s'), False),
   ('deallocated D4s_v5', vm('Standard_D4s_v5', power='deallocated'), False),
 ],
 'leftsize-sql-business-critical-nonprod': [
   ('BC tagged Environment=Test', dict(sqldb('BusinessCritical', 'BC_Gen5_4'), tags={'Environment': 'Test'}), True),
   ('BC tagged env=prod', dict(sqldb('BusinessCritical', 'BC_Gen5_4'), tags={'env': 'prod'}), False),
   ('GP tagged dev', dict(sqldb('GeneralPurpose', 'GP_Gen5_4'), tags={'env': 'dev'}), False),
 ],
 'leftsize-stopped-vm-storage-costs': [
   ('deallocated 60 days', vm(power='deallocated'), True),
   ('deallocated 3 days', dict(vm(), instanceView=view('deallocated', 3)), False),
   ('running', vm(), False),
 ],
 # ARM sku for DTU databases: tier + capacity (DTUs); name is 'S3' or 'Standard' (Databases - Get docs)
 'leftsize-sql-database-dtu-model': [
   ('Standard S3 (100 DTU)', {'sku': {'name': 'S3', 'tier': 'Standard', 'capacity': 100}, 'properties': {}}, True),
   ('Standard S6, name "Standard"', {'sku': {'name': 'Standard', 'tier': 'Standard', 'capacity': 400}, 'properties': {}}, True),
   ('Premium P1', {'sku': {'name': 'P1', 'tier': 'Premium', 'capacity': 125}, 'properties': {}}, True),
   ('Standard S2 (50 DTU)', {'sku': {'name': 'S2', 'tier': 'Standard', 'capacity': 50}, 'properties': {}}, False),
   ('Standard S0', {'sku': {'name': 'S0', 'tier': 'Standard', 'capacity': 10}, 'properties': {}}, False),
   ('Basic', {'sku': {'name': 'Basic', 'tier': 'Basic', 'capacity': 5}, 'properties': {}}, False),
   ('vCore General Purpose', {'sku': {'name': 'GP_Gen5', 'tier': 'GeneralPurpose', 'capacity': 2}, 'properties': {}}, False),
   ('Premium in an elastic pool', {'sku': {'name': 'ElasticPool', 'tier': 'Premium', 'capacity': 0},
                                   'properties': {'elasticPoolId': '/x/elasticPools/p'}}, False),
   ('master', {'name': 'master', 'sku': {'name': 'System', 'tier': 'Standard', 'capacity': 200}, 'properties': {}}, False),
 ],
 'leftsize-overprovisioned-aks-nodes': [
   ('CPU 8%, memory 25%', dict(aks({'name': 'np1'}), _metrics={'node_cpu_usage_percentage': [8.0, 9.0],
                                                             'node_memory_working_set_percentage': [25.0, 30.0]}), True),
   ('CPU 8%, memory 70%', dict(aks({'name': 'np1'}), _metrics={'node_cpu_usage_percentage': [8.0],
                                                             'node_memory_working_set_percentage': [70.0]}), False),
   ('CPU 45%, memory 25%', dict(aks({'name': 'np1'}), _metrics={'node_cpu_usage_percentage': [45.0],
                                                              'node_memory_working_set_percentage': [25.0]}), False),
   ('no metric data', aks({'name': 'np1'}), False),
   ('stopped cluster', dict(aks({'name': 'np1'}, power='Stopped'), _metrics={'node_cpu_usage_percentage': [1.0],
                                                                           'node_memory_working_set_percentage': [5.0]}), False),
 ],
 'leftsize-sql-elastic-pool-empty': [
   ('pool, no data points', {'type': 'Microsoft.Sql/servers/elasticPools'}, True),
   ('pool, 0 bytes allocated', {'type': 'Microsoft.Sql/servers/elasticPools', '_metrics': {'allocated_data_storage': [0, None]}}, True),
   ('pool with databases', {'type': 'Microsoft.Sql/servers/elasticPools', '_metrics': {'allocated_data_storage': [0, 5.0e9]}}, False),
   ('not a pool', {'type': 'Microsoft.Sql/servers/databases'}, False),
 ],
 'leftsize-sql-hybrid-benefit-missing': [
   ('GP provisioned, LicenseIncluded', sqldb('GeneralPurpose', 'GP_Gen5_4', licenseType='LicenseIncluded'), True),
   ('BC provisioned, no licenseType', sqldb('BusinessCritical', 'BC_Gen5_4'), True),
   ('GP with BasePrice', sqldb('GeneralPurpose', 'GP_Gen5_4', licenseType='BasePrice'), False),
   ('GP serverless', sqldb('GeneralPurpose', 'GP_S_Gen5_2', licenseType='LicenseIncluded'), False),
   ('Hyperscale', sqldb('Hyperscale', 'HS_Gen5_4', licenseType='LicenseIncluded'), False),
   ('GP in an elastic pool', sqldb('GeneralPurpose', 'ElasticPool', elasticPoolId='/x/elasticPools/p'), False),
   ('DTU Standard', sqldb('Standard', 'S2'), False),
 ],
 'leftsize-acr-no-lifecycle-policy': [
   ('Premium, retention disabled', {'sku': {'tier': 'Premium'}, 'properties': {'policies': {'retentionPolicy': {'status': 'disabled', 'days': 7}}}}, True),
   ('Premium, no policies returned', {'sku': {'tier': 'Premium'}, 'properties': {}}, True),
   ('Premium, retention enabled', {'sku': {'tier': 'Premium'}, 'properties': {'policies': {'retentionPolicy': {'status': 'enabled', 'days': 7}}}}, False),
   ('Standard (retention not available)', {'sku': {'tier': 'Standard'}, 'properties': {'policies': {'retentionPolicy': {'status': 'disabled'}}}}, False),
 ],
 'leftsize-app-gateway-idle': [
   ('one empty pool', appgw({'backendAddresses': []}), True),
   ('two empty pools', appgw({'backendAddresses': []}, {}), True),
   ('pool with an FQDN target', appgw({'backendAddresses': [{'fqdn': 'app.example.com'}]}), False),
   ('pool with a NIC target', appgw({'backendIPConfigurations': [{'id': 'x'}]}), False),
   ('empty pool but gateway stopped', appgw({'backendAddresses': []}, state='Stopped'), False),
 ],
 'leftsize-redis-cache-underutilized': [
   ('memory 5%', {'properties': {'provisioningState': 'Succeeded'}, '_metrics': {'usedmemorypercentage': [5.0]}}, True),
   ('memory 70%', {'properties': {'provisioningState': 'Succeeded'}, '_metrics': {'usedmemorypercentage': [70.0]}}, False),
 ],
 'leftsize-disk-attached-to-deallocated-vm': [
   ('Reserved, deallocated 30 days ago', disk('Reserved', LastOwnershipUpdateTime=ago(30)), True),
   ('Reserved, no ownership time, old disk', disk('Reserved', 90), True),
   ('Reserved, deallocated last night', disk('Reserved', LastOwnershipUpdateTime=ago(0)), False),
   ('Attached to a running VM', disk('Attached', LastOwnershipUpdateTime=ago(30)), False),
   ('Unattached', disk('Unattached', LastOwnershipUpdateTime=ago(30)), False),
 ],
 'leftsize-azure-sql-overprovisioned': [
   ('DTU S3 at 5%', dict(sqldb('Standard', 'S3'), _metrics={'dtu_consumption_percent': [5.0]}), True),
   ('DTU S3 at 70%', dict(sqldb('Standard', 'S3'), _metrics={'dtu_consumption_percent': [70.0]}), False),
   ('vCore DB (no DTU metric)', sqldb('GeneralPurpose', 'GP_Gen5_4'), False),
   ('pooled DB', dict(sqldb('Standard', 'ElasticPool', elasticPoolId='/x/p'), _metrics={'dtu_consumption_percent': [1.0]}), False),
   ('master', dict(sqldb('Standard', 'S0'), name='master', _metrics={'dtu_consumption_percent': [1.0]}), False),
 ],
 'leftsize-cosmos-overprovisioned-throughput': [
   ('provisioned, 10%', {'properties': {'provisioningState': 'Succeeded', 'capabilities': []}, '_metrics': {'NormalizedRUConsumption': [10.0]}}, True),
   ('provisioned, 80%', {'properties': {'provisioningState': 'Succeeded'}, '_metrics': {'NormalizedRUConsumption': [80.0]}}, False),
   ('serverless', {'properties': {'provisioningState': 'Succeeded', 'capabilities': [{'name': 'EnableServerless'}]},
                   '_metrics': {'NormalizedRUConsumption': [1.0]}}, False),
 ],
 'leftsize-vm-regional-price-increase-2027': [
   ('D4s_v5 in westeurope', vm('Standard_D4s_v5'), True),
   ('D4as_v7 (AMD v7) in northeurope', dict(vm('Standard_D4as_v7'), location='northeurope'), True),
   ('D4s_v7 (Intel v7, excluded)', vm('Standard_D4s_v7'), False),
   ('DS2_v2 (excluded)', vm('Standard_DS2_v2'), False),
   ('D4s_v5 in eastus', dict(vm('Standard_D4s_v5'), location='eastus'), False),
   ('D4s_v5 deallocated', vm('Standard_D4s_v5', power='deallocated'), False),
 ],
 'leftsize-storage-regional-price-increase-2027': [
   ('StorageV2 in francecentral', {'kind': 'StorageV2', 'location': 'francecentral'}, True),
   ('GPv1 in westeurope', {'kind': 'Storage'}, False),
   ('StorageV2 in eastus', {'kind': 'StorageV2', 'location': 'eastus'}, False),
 ],
 'leftsize-bastion-idle': [
   ('Standard, no sessions (no data)', {'sku': {'name': 'Standard'}, 'properties': {'provisioningState': 'Succeeded'}}, True),
   ('Basic, sessions', {'sku': {'name': 'Basic'}, 'properties': {'provisioningState': 'Succeeded'}, '_metrics': {'sessions': [0, 3.0]}}, False),
   ('Developer (free)', {'sku': {'name': 'Developer'}, 'properties': {'provisioningState': 'Succeeded'}}, False),
 ],
 'leftsize-storage-sftp-enabled': [
   ('SFTP on', {'properties': {'isSftpEnabled': True}}, True),
   ('SFTP off', {'properties': {'isSftpEnabled': False}}, False),
   ('not returned', {'properties': {}}, False),
 ],
 'leftsize-aks-cluster-autoscaler-disabled': [
   ('one pool, 3 nodes, no autoscaler', aks({'count': 3, 'enableAutoScaling': False}), True),
   ('two pools 2+2 nodes, flag unset', aks({'count': 2}, {'count': 2}), True),
   ('autoscaler on every pool', aks({'count': 3, 'enableAutoScaling': True}), False),
   ('autoscaler on one of two pools', aks({'count': 3, 'enableAutoScaling': True}, {'count': 3}), False),
   ('2 nodes total', aks({'count': 2, 'enableAutoScaling': False}), False),
   ('stopped cluster', aks({'count': 5}, power='Stopped'), False),
 ],
 'leftsize-aks-using-expensive-vm-sizes': [
   ('D8s_v3 pool', aks({'vmSize': 'Standard_D8s_v3'}), True),
   ('second pool on E16s_v3', aks({'vmSize': 'Standard_D4s_v5'}, {'vmSize': 'Standard_E16s_v3'}), True),
   ('D4s_v5 only', aks({'vmSize': 'Standard_D4s_v5'}), False),
 ],
 'leftsize-aks-dev-clusters-always-running': [
   ('running, Environment=Dev', aks({'count': 1}, Environment='Dev'), True),
   ('running, prod', aks({'count': 1}, env='prod'), False),
   ('stopped dev', aks({'count': 1}, power='Stopped', env='dev'), False),
 ],
 'leftsize-apim-premium-tier-nonprod': [
   ('Premium, dev', apim('Premium', **DEV), True),
   ('Standard, dev', apim('Standard', **DEV), True),
   ('Standard v2, dev', apim('StandardV2', **DEV), True),
   ('Premium v2, dev', apim('PremiumV2', **DEV), True),
   ('Premium, 2 units, test resource group', dict(apim('Premium', 2), id='/subscriptions/s/resourceGroups/shop-test/providers/Microsoft.ApiManagement/service/r1'), True),
   ('Premium, production', apim('Premium', **PROD), False),
   ('Premium, no environment evidence', apim('Premium'), False),
   ('Developer, dev', apim('Developer', **DEV), False),
   ('Basic, dev', apim('Basic', **DEV), False),
   ('Basic v2, dev', apim('BasicV2', **DEV), False),
   ('Consumption, dev', apim('Consumption', 0, **DEV), False),
 ],
 'leftsize-servicebus-premium-nonprod': [
   ('Premium 1 MU, dev', servicebus('Premium', 1, **DEV), True),
   ('Premium 4 MU, staging name', dict(servicebus('Premium', 4), name='orders-staging-sb'), True),
   ('Premium, production', servicebus('Premium', 1, **PROD), False),
   ('Premium, prod name wins over dev tag', dict(servicebus('Premium', 1, **DEV), name='orders-prod-sb'), False),
   ('Standard, dev', servicebus('Standard', **DEV), False),
   ('Basic, dev', servicebus('Basic', **DEV), False),
 ],
 'leftsize-postgresql-flexible-ha-nonprod': [
   ('zone-redundant HA, dev', pgflex('ZoneRedundant', **DEV), True),
   ('same-zone HA, dev', pgflex('SameZone', **DEV), True),
   ('zone-redundant HA, starting, dev', pgflex('ZoneRedundant', state='Starting', **DEV), True),
   ('zone-redundant HA, production', pgflex('ZoneRedundant', **PROD), False),
   ('HA disabled, dev', pgflex('Disabled', **DEV), False),
   ('no highAvailability block, dev', pgflex(None, **DEV), False),
   ('zone-redundant HA, stopped, dev', pgflex('ZoneRedundant', state='Stopped', **DEV), False),
 ],
 'leftsize-cosmos-multi-region-nonprod': [
   # Threshold: more than 1 region (op gt 1): 1 is the boundary, 2 the first match
   ('2 regions, dev', cosmos('West Europe', 'North Europe', **DEV), True),
   ('3 regions, dev', cosmos('West Europe', 'North Europe', 'East US', **DEV), True),
   ('1 region (boundary), dev', cosmos('West Europe', **DEV), False),
   ('no locations returned, dev', dict(cosmos(**DEV), properties={}), False),
   ('2 regions, production', cosmos('West Europe', 'North Europe', **PROD), False),
 ],
 'leftsize-search-replicas-partitions-nonprod': [
   # Thresholds: replicas > 1 or partitions > 1; 1 x 1 is the boundary
   ('S1 2 replicas x 1 partition, dev', search('standard', 2, 1, **DEV), True),
   ('S1 1 replica x 2 partitions, dev', search('standard', 1, 2, **DEV), True),
   ('Basic 3 replicas, dev', search('basic', 3, 1, **DEV), True),
   ('L1 2 x 2, dev', search('storage_optimized_l1', 2, 2, **DEV), True),
   ('S2 2 replicas, dev', search('standard2', 2, 1, **DEV), True),
   ('S3 1 x 2, dev', search('standard3', 1, 2, **DEV), True),
   ('L2 2 replicas, dev', search('storage_optimized_l2', 2, 1, **DEV), True),
   ('S1 1 x 1 (boundary), dev', search('standard', 1, 1, **DEV), False),
   ('S2 2 replicas, production', search('standard2', 2, 1, **PROD), False),
   ('free, dev', search('free', 1, 1, **DEV), False),
   ('serverless, dev', search('serverless', 2, 1, **DEV), False),
 ],
 'leftsize-snapshot-full-not-incremental': [
   ('full, Premium_LRS, 30 days', snapshot('Premium_LRS'), True),
   ('full, Premium_ZRS, 30 days', snapshot('Premium_ZRS'), True),
   # Threshold: 7+ days old (op ge 7)
   ('full, Premium_LRS, 7 days (boundary)', snapshot('Premium_LRS', days=7), True),
   ('full, Premium_LRS, 6 days', snapshot('Premium_LRS', days=6), False),
   ('full, Premium_LRS, imported (no source disk)', snapshot('Premium_LRS', source=None), True),
   ('lone full, Standard_LRS', snapshot('Standard_LRS'), False),
   ('lone full, Standard_ZRS', snapshot('Standard_ZRS'), False),
   ('incremental', snapshot('Standard_ZRS', incremental=True), False),
   ('incremental flag missing', snapshot('Premium_LRS', incremental=None), False),
 ],
 'leftsize-storage-geo-redundant-nonprod': [
   ('GRS, dev', storage('Standard_GRS', **DEV_TAG), True),
   ('RA-GRS, dev', storage('Standard_RAGRS', **DEV_TAG), True),
   ('GZRS, dev', storage('Standard_GZRS', **DEV_TAG), True),
   ('RA-GZRS, dev', storage('Standard_RAGZRS', **DEV_TAG), True),
   ('GRS, test resource group', dict(storage('Standard_GRS'), id='/subscriptions/s/resourceGroups/rg-shop-test/providers/Microsoft.Storage/storageAccounts/stshop'), True),
   ('GRS, production', storage('Standard_GRS', **PROD_TAG), False),
   ('GRS, no environment evidence', storage('Standard_GRS'), False),
   ('GRS, prod resource group wins over dev tag', dict(storage('Standard_GRS', **DEV_TAG), id='/subscriptions/s/resourceGroups/rg-shop-prod/providers/Microsoft.Storage/storageAccounts/stshop'), False),
   ('LRS, dev', storage('Standard_LRS', **DEV_TAG), False),
   ('ZRS, dev', storage('Standard_ZRS', **DEV_TAG), False),
   ('Premium_LRS, dev', storage('Premium_LRS', **DEV_TAG), False),
 ],
 'leftsize-app-gateway-min-capacity-high': [
   ('WAF_v2 min 3, peak 1 CU', appgw_v2('WAF_v2', 3, flat(1.0)), True),
   ('Standard_v2 min 4, no traffic', appgw_v2('Standard_v2', 4, [0.0] * HOURS_30D), True),
   # Boundary: peak needs ceil(peak / 10) instances; min 3 is too high only while peak <= 20
   ('min 3, peak exactly 20 CU (boundary)', appgw_v2('WAF_v2', 3, flat(20.0)), True),
   ('min 3, peak 20.1 CU', appgw_v2('WAF_v2', 3, flat(20.1)), False),
   ('min 2, peak exactly 10 CU (boundary)', appgw_v2('Standard_v2', 2, flat(10.0)), True),
   ('min 2, peak 10.5 CU', appgw_v2('Standard_v2', 2, flat(10.5)), False),
   # Minimum threshold: op ge 2 (1 instance is the floor run.py suggests)
   ('min 1, no traffic', appgw_v2('WAF_v2', 1, [0.0] * HOURS_30D), False),
   ('min 0, no traffic', appgw_v2('WAF_v2', 0, [0.0] * HOURS_30D), False),
   ('manual scale (no autoscale config)', appgw_v2('WAF_v2', None, [0.0] * HOURS_30D), False),
   # Data threshold: 14 days of hourly values (336)
   ('336 hours of data (boundary)', appgw_v2('WAF_v2', 3, flat(1.0, 336)), True),
   ('335 hours of data', appgw_v2('WAF_v2', 3, flat(1.0, 335)), False),
   ('336 values among empty hours', appgw_v2('WAF_v2', 3, flat(1.0, 336) + [None] * 384), True),
   ('335 values among empty hours', appgw_v2('WAF_v2', 3, flat(1.0, 335) + [None] * 385), False),
   ('no metric data', appgw_v2('WAF_v2', 3, None), False),
   # Traffic that grew recently: the recent peak counts
   ('growing: last 5 days at 25 CU, min 3', appgw_v2('WAF_v2', 3, [2.0] * 600 + [25.0] * 120), False),
   # Traffic that shrank: judged on the older, higher peak (conservative)
   ('shrinking: first 5 days at 35 CU, min 3', appgw_v2('WAF_v2', 3, [35.0] * 120 + [2.0] * 600), False),
   ('shrinking: first 5 days at 15 CU, min 3', appgw_v2('WAF_v2', 3, [15.0] * 120 + [2.0] * 600), True),
   ('v1 tier', appgw_v2('Standard', 3, flat(1.0)), False),
   ('stopped', appgw_v2('WAF_v2', 3, flat(1.0), state='Stopped'), False),
 ],
 'leftsize-vm-ultra-ssd-enabled-unused': [
   ('enabled, no data disks', ultra_vm(True), True),
   ('enabled, Premium data disks', ultra_vm(True, 'Premium_LRS', 'PremiumV2_LRS'), True),
   ('enabled, dataDisks missing', dict(ultra_vm(True), properties={'additionalCapabilities': {'ultraSSDEnabled': True},
                                                                   'storageProfile': {'osDisk': {'osType': 'Linux'}}}), True),
   ('enabled, one Ultra disk among others', ultra_vm(True, 'Premium_LRS', 'UltraSSD_LRS'), False),
   ('disabled', ultra_vm(False), False),
   ('no additionalCapabilities', ultra_vm(None), False),
   ('enabled, deallocated', ultra_vm(True, power='deallocated'), False),
 ],
 'leftsize-sql-backup-geo-redundant-nonprod': [
   ('GeneralPurpose, Geo, dev', sqlbackup('GeneralPurpose', 'Geo', **DEV_TAG), True),
   ('GeneralPurpose, GeoZone, dev', sqlbackup('GeneralPurpose', 'GeoZone', **DEV_TAG), True),
   ('BusinessCritical, Geo, dev', sqlbackup('BusinessCritical', 'Geo', **DEV_TAG), True),
   # DTU: PITR backup storage is part of the price, only LTR is billed
   ('DTU Standard, Geo, dev', sqlbackup('Standard', 'Geo', **DEV_TAG), False),
   ('DTU Premium, Geo, dev', sqlbackup('Premium', 'Geo', **DEV_TAG), False),
   ('Geo, dev server name', dict(sqlbackup(), id='/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/sql-shop-dev/databases/shopdb'), True),
   ('Local, dev', sqlbackup('GeneralPurpose', 'Local', **DEV_TAG), False),
   ('Zone, dev', sqlbackup('GeneralPurpose', 'Zone', **DEV_TAG), False),
   ('requested missing (current Geo), dev', sqlbackup('GeneralPurpose', None, **DEV_TAG), False),
   ('Hyperscale, Geo, dev', sqlbackup('Hyperscale', 'Geo', **DEV_TAG), False),
   ('Basic, Geo, dev', sqlbackup('Basic', 'Geo', **DEV_TAG), False),
   ('master, Geo, dev', dict(sqlbackup('System', 'Geo', **DEV_TAG), name='master'), False),
   ('master on a GeneralPurpose tier, dev', dict(sqlbackup('GeneralPurpose', 'Geo', **DEV_TAG), name='master'), False),
   ('geo-secondary, dev', sqlbackup('GeneralPurpose', 'Geo', props={'secondaryType': 'Geo'}, **DEV_TAG), False),
   ('Geo, production', sqlbackup('GeneralPurpose', 'Geo', **PROD_TAG), False),
   ('Geo, no environment evidence', sqlbackup('GeneralPurpose', 'Geo'), False),
 ],
}


@pytest.mark.parametrize(
    'name,label,resource,expected',
    [(name, label, res, want) for name, cs in CASES.items() for label, res, want in cs],
    ids=[f'{name.replace("leftsize-", "")}: {label}' for name, cs in CASES.items() for label, _, _ in cs],
)
def test_azure_cost_policy(name: str, label: str, resource: Dict[str, Any], expected: bool) -> None:
    assert matches(name, resource) is expected


DISK_A = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/disk-a'
DISK_B = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/disk-b'


def snapshot_names(snapshots: List[Dict[str, Any]]) -> List[str]:
    return sorted(r['name'] for r in matched_resources('leftsize-snapshot-full-not-incremental', snapshots))


def test_two_full_standard_snapshots_of_one_disk_are_both_reported() -> None:
    # Source IDs compare case-insensitively (ARM IDs aren't case-sensitive)
    snaps = [snapshot('Standard_LRS', source=DISK_A, name='a1', id='/x/a1'),
             snapshot('Standard_ZRS', source=DISK_A.upper(), name='a2', id='/x/a2'),
             snapshot('Standard_LRS', source=DISK_B, name='b1', id='/x/b1')]
    assert snapshot_names(snaps) == ['a1', 'a2']
    kept = matched_resources('leftsize-snapshot-full-not-incremental', snaps)
    assert {r['c7n:leftsize-full-snapshots-of-source'] for r in kept} == {2}


def test_snapshots_of_recreated_disks_are_not_siblings() -> None:
    # Delete + recreate under the same name keeps sourceResourceId but changes sourceUniqueId
    snaps = [snapshot('Standard_LRS', source=DISK_A, unique='u1', name='old-life', id='/x/old-life'),
             snapshot('Standard_LRS', source=DISK_A, unique='u2', name='new-life', id='/x/new-life')]
    assert snapshot_names(snaps) == []


def test_snapshots_of_the_same_disk_incarnation_are_siblings() -> None:
    snaps = [snapshot('Standard_LRS', source=DISK_A, unique='u1', name='a1', id='/x/a1'),
             snapshot('Standard_LRS', source=DISK_A, unique='u1', name='a2', id='/x/a2'),
             snapshot('Standard_LRS', source=DISK_A, unique='u2', name='a3', id='/x/a3')]
    assert snapshot_names(snaps) == ['a1', 'a2']
    kept = matched_resources('leftsize-snapshot-full-not-incremental', snaps)
    assert {r['c7n:leftsize-full-snapshots-of-source'] for r in kept} == {2}


def test_source_unique_id_compares_case_insensitively() -> None:
    snaps = [snapshot('Standard_LRS', source=DISK_A, unique='ABC-1', name='a1', id='/x/a1'),
             snapshot('Standard_LRS', source=DISK_A, unique='abc-1', name='a2', id='/x/a2')]
    assert snapshot_names(snaps) == ['a1', 'a2']


def test_full_snapshots_younger_than_7_days_do_not_count_as_siblings() -> None:
    snaps = [snapshot('Standard_LRS', source=DISK_A, name='old', id='/x/old'),
             snapshot('Standard_LRS', source=DISK_A, days=3, name='new', id='/x/new')]
    assert snapshot_names(snaps) == []


def test_incremental_snapshots_do_not_count_as_siblings() -> None:
    snaps = [snapshot('Standard_LRS', source=DISK_A, name='full', id='/x/full'),
             snapshot('Standard_ZRS', incremental=True, source=DISK_A, name='inc', id='/x/inc')]
    assert snapshot_names(snaps) == []


def test_imported_snapshots_are_not_grouped() -> None:
    snaps = [snapshot('Standard_LRS', source=None, name='i1', id='/x/i1'),
             snapshot('Standard_LRS', source=None, name='i2', id='/x/i2')]
    assert snapshot_names(snaps) == []


def test_app_gateway_capacity_annotation() -> None:
    kept = matched_resources('leftsize-app-gateway-min-capacity-high', [appgw_v2('WAF_v2', 5, flat(14.96))])
    assert kept[0]['c7n:leftsize-capacity'] == {'peakCapacityUnits': 15.0, 'suggestedMinCapacity': 2,
                                                'hoursOfData': HOURS_30D}


def test_app_gateway_without_traffic_keeps_one_instance() -> None:
    kept = matched_resources('leftsize-app-gateway-min-capacity-high', [appgw_v2('Standard_v2', 4, [0.0] * HOURS_30D)])
    assert kept[0]['c7n:leftsize-capacity']['suggestedMinCapacity'] == 1
