"""LeftSize's own Cloud Custodian filters for Azure resource types.

Registered on import; `leftsize_custodian.py` imports this module, so Azure scans must
run through that wrapper (see `custodian_command` in run.py).
"""

import logging
import re
from typing import Any, Dict, List, Optional

from azure.core.exceptions import AzureError, DecodeError, HttpResponseError
from azure.core.rest import HttpRequest
from azure.mgmt.machinelearningservices.models import Workspace as WorkspaceModel
from c7n.filters import Filter
from c7n.utils import type_schema
from c7n_azure.provider import resources
from c7n_azure.resources.appinsights import AzureAppInsights
from c7n_azure.resources.arm import ChildArmResourceManager
from c7n_azure.resources.resource_map import ResourceMap
from c7n_azure.resources.cognitive_service import CognitiveService
from c7n_azure.resources.machine_learning_workspace import MachineLearningWorkspace  # noqa: F401  parent manager
from c7n_azure.utils import ResourceIdParser

QUERY_API_KEYS = 'c7n:query-api-keys'

# run.py forwards this logger's warnings to the job log and the scan problems
log = logging.getLogger('custodian.leftsize.azure')


def is_query_key(linked_read_properties: Optional[List[str]]) -> bool:
    """An API key that can query telemetry has `.../components/<name>/api` among its read
    properties. Keys that only authenticate the Live Metrics control channel
    (`.../agentconfig`) or only write annotations don't."""
    return any(p.lower().rstrip('/').endswith('/api') for p in (linked_read_properties or []))


@AzureAppInsights.filter_registry.register('query-api-keys')
class QueryApiKeysFilter(Filter):
    """Application Insights components with at least one API key that can query data.

    Lists the component's API keys (`Microsoft.Insights/components/ApiKeys/read`, part of
    Reader). The list holds key names, dates and permissions, never the key itself.
    Matching keys are stored as `c7n:query-api-keys` ({name, createdDate}) for the issue.

    A component whose keys can't be read (a custom role without ApiKeys/read, a component
    deleted since the listing) is skipped with a warning, so it doesn't cost the other
    components their findings. If no component's keys can be read, the error is raised,
    so a missing permission shows up as a failed rule instead of zero findings.

    :example:

    .. code-block:: yaml

        policies:
          - name: appinsights-query-api-keys
            resource: azure.app-insights
            filters:
              - type: query-api-keys
    """

    schema = type_schema('query-api-keys')

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        client = self.manager.get_client()
        matched = []
        errors: List[HttpResponseError] = []
        for resource in resources:
            # The raw listing has no resourceGroup field; take it from the id
            group = ResourceIdParser.get_resource_group(resource['id'])
            try:
                keys = [k for k in client.api_keys.list(group, resource['name'])
                        if is_query_key(k.linked_read_properties)]
            except HttpResponseError as error:
                log.warning('Could not list the API keys of %s (HTTP %s): %s',
                            resource['id'], error.status_code, error.reason)
                errors.append(error)
                continue
            if keys:
                resource[QUERY_API_KEYS] = [{'name': k.name, 'createdDate': k.created_date} for k in keys]
                matched.append(resource)
        if resources and len(errors) == len(resources):
            raise errors[0]
        return matched


# --- Azure OpenAI model retirements ---------------------------------------------------

RETIRING_DEPLOYMENTS = 'c7n:retiring-deployments'
# Deployment types Microsoft never upgrades to the replacement model at retirement:
# Provisioned (regional, Global, Data Zone) and Batch. Other types are upgraded unless the
# deployment's versionUpgradeOption is NoAutoUpgrade, so an unknown type isn't flagged.
NOT_UPGRADED_SKU = re.compile(r'provisioned|batch', re.I)
# Fine-tuned deployments name their base model and version: "gpt-4o-mini-2024-07-18.ft-<id>"
FINE_TUNED = re.compile(r'^(?P<model>.+)-(?P<version>\d{4}-\d{2}-\d{2})\.ft-', re.I)
DEPLOYMENTS_API_VERSION = '2024-10-01'


def retiring_deployment(deployment: Dict[str, Any], table: Dict[tuple, Dict[str, str]]) -> Optional[Dict[str, Any]]:
    """The deployment as an entry for the issue when it stops working at a listed
    retirement: a retiring base model on a deployment type Microsoft doesn't upgrade (or
    with auto-upgrade turned off), or a fine-tuned model of a retiring base."""
    props = deployment.get('properties') or {}
    model = props.get('model') or {}
    name, version = str(model.get('name') or ''), str(model.get('version') or '')
    sku = str((deployment.get('sku') or {}).get('name') or '')
    upgrade = props.get('versionUpgradeOption') or None
    entry = {'deployment': deployment.get('name'), 'model': name, 'version': version, 'sku': sku,
             'versionUpgradeOption': upgrade}
    fine_tuned = FINE_TUNED.match(name)
    if fine_tuned:
        retirement = table.get((fine_tuned.group('model').lower(), fine_tuned.group('version')))
        if retirement and retirement.get('fine_tuned_date'):
            return {**entry, 'baseModel': fine_tuned.group('model'), 'baseVersion': fine_tuned.group('version'),
                    'retires': retirement['fine_tuned_date'], 'fineTuned': True}
        return None
    retirement = table.get((name.lower(), version))
    if not retirement or not retirement.get('date'):
        return None
    if not NOT_UPGRADED_SKU.search(sku) and upgrade != 'NoAutoUpgrade':
        return None  # Microsoft upgrades it to the replacement model
    return {**entry, 'retires': retirement['date'], 'fineTuned': False}


@CognitiveService.filter_registry.register('retiring-model-deployments')
class RetiringModelDeploymentsFilter(Filter):
    """Azure OpenAI / Foundry accounts with deployments that stop working when their model
    version retires.

    Lists each account's deployments (`Microsoft.CognitiveServices/accounts/deployments/read`,
    part of Reader) and matches them against the policy's `retirements` table. Provisioned
    and Batch deployments always count; other types (Standard, Global and Data Zone Standard)
    are upgraded by Microsoft, so they only count with `versionUpgradeOption: NoAutoUpgrade`; and so do fine-tuned deployments of a listed base model (their own date).
    Matches are stored as `c7n:retiring-deployments`, earliest first.

    An account whose deployments can't be read is skipped with a warning; if none can be
    read, the error is raised so a missing permission shows up as a failed rule.

    :example:

    .. code-block:: yaml

        filters:
          - type: retiring-model-deployments
            retirements:
              - {model: gpt-4o, version: '2024-05-13', date: '2027-01-14'}
              - {model: gpt-4o-mini, version: '2024-07-18', date: '2027-04-14', fine_tuned_date: '2027-10-01'}
    """

    schema = type_schema(
        'retiring-model-deployments',
        required=['retirements'],
        retirements={'type': 'array', 'items': {
            'type': 'object',
            'required': ['model', 'version'],
            'additionalProperties': False,
            'properties': {
                'model': {'type': 'string'},
                'version': {'type': 'string'},
                'date': {'type': 'string'},
                'fine_tuned_date': {'type': 'string'},
            },
        }},
    )

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        table = {(r['model'].lower(), str(r['version'])): r for r in self.data['retirements']}
        client = self.manager.get_client()
        matched = []
        errors: List[AzureError] = []
        for resource in resources:
            try:
                deployments = list_deployments(client, resource['id'])
            except AzureError as error:
                log.warning('Could not list the deployments of %s (HTTP %s): %s',
                            resource['id'], getattr(error, 'status_code', None), getattr(error, 'reason', None) or error)
                errors.append(error)
                continue
            hits = [h for h in (retiring_deployment(d, table) for d in deployments) if h]
            if hits:
                resource[RETIRING_DEPLOYMENTS] = sorted(hits, key=lambda h: (h['retires'], h['deployment'] or ''))
                matched.append(resource)
        if resources and len(errors) == len(resources):
            raise errors[0]
        return matched


def list_deployments(client: Any, account_id: str) -> List[Dict[str, Any]]:
    """An account's deployments, through the management client's authenticated pipeline
    (the installed SDK predates the deployments operations)."""
    url: Optional[str] = (f"{client._client._base_url.rstrip('/')}{account_id}/deployments"
                          f"?api-version={DEPLOYMENTS_API_VERSION}")
    deployments: List[Dict[str, Any]] = []
    while url:
        response = client._client.send_request(HttpRequest('GET', url))
        response.raise_for_status()
        body = response.json()
        deployments.extend(body.get('value') or [])
        url = body.get('nextLink')
    return deployments


# --- Azure Machine Learning computes ---------------------------------------------------

# GA version that returns idleTimeBeforeShutdown on compute instances: the one azure-ai-ml
# (the `az ml` extension) reads it with. The installed SDK (API 2023-04-01) has no field
# for it, so the computes are listed through the client's pipeline, like the deployments.
COMPUTES_API_VERSION = '2025-12-01'
WORKSPACE_NAME = 'c7n:workspace-name'
# ISO 8601 duration as Azure ML writes idleTimeBeforeShutdown ("PT30M", "PT1H30M", "P1D")
ISO_DURATION = re.compile(r'^P(?:(?P<d>\d+)D)?(?:T(?:(?P<h>\d+)H)?(?:(?P<m>\d+)M)?(?:(?P<s>\d+(?:\.\d+)?)S)?)?$', re.I)


@resources.register('machine-learning-compute')
class MachineLearningCompute(ChildArmResourceManager):
    """Computes of Azure Machine Learning workspaces (and Foundry hubs and projects):
    compute instances, compute clusters (AmlCompute) and attached computes, one resource
    per compute with its ARM id (`.../workspaces/{workspace}/computes/{name}`).

    Lists each workspace's computes (`Microsoft.MachineLearningServices/workspaces/computes/read`,
    part of Reader). A workspace whose computes can't be listed is skipped with a warning;
    if none can be listed, the error is raised (in `augment`, before Custodian caches the
    result, so every rule on this resource fails instead of zero findings from the cache).

    Foundry project workspaces (kind `Project`) are skipped: their compute lives in and is
    reported on the hub, so listing projects too could report one compute several times.

    :example:

    .. code-block:: yaml

        policies:
          - name: ml-compute-clusters
            resource: azure.machine-learning-compute
            filters:
              - properties.computeType: AmlCompute
    """

    class resource_type(ChildArmResourceManager.resource_type):
        doc_groups = ['ML']
        service = 'azure.mgmt.machinelearningservices'
        client = 'MachineLearningServicesMgmtClient'
        enum_spec = ('compute', 'list', None)
        parent_manager_name = 'machine-learning-workspace'
        resource_type = 'Microsoft.MachineLearningServices/workspaces/computes'
        default_report_fields = ('name', 'location', 'resourceGroup', 'properties.computeType',
                                 '"c7n:parent-id"')

    def __init__(self, ctx: Any, data: Dict[str, Any]) -> None:
        super().__init__(ctx, data)
        self._list_attempts = 0
        self._list_errors: List[AzureError] = []

    def resources(self, query: Any = None, augment: bool = True) -> List[Dict[str, Any]]:
        self._list_attempts, self._list_errors = 0, []
        # Always augment: the all-failed check in augment() must run before the cache save
        # (the cache key ignores `augment`, so an unaugmented empty list would be reused)
        return super().resources(query, True)

    def augment(self, resources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        # Runs after listing and before the cache save: raising here keeps a failed
        # listing out of the scan-wide cache, which the second ML rule would read as "none"
        self._raise_if_all_failed()
        unique: Dict[str, Dict[str, Any]] = {}
        for compute in super().augment(resources):
            unique.setdefault(str(compute.get('id') or '').lower() or str(id(compute)), compute)
        return list(unique.values())

    def _raise_if_all_failed(self) -> None:
        if self._list_attempts and len(self._list_errors) == self._list_attempts:
            raise self._list_errors[0]

    def enumerate_resources(self, parent_resource: Dict[str, Any], type_info: Any,
                            vault_url: Optional[str] = None, **params: Any) -> List[Dict[str, Any]]:
        if str(parent_resource.get('kind') or '').lower() == 'project':
            log.info('Skipped Foundry project %s: its compute is listed on its hub', parent_resource.get('id'))
            return []
        self._list_attempts += 1
        try:
            computes = list_computes(self.get_client(), parent_resource['id'])
        except AzureError as error:
            log.warning('Could not list the computes of %s (HTTP %s): %s', parent_resource['id'],
                        getattr(error, 'status_code', None), getattr(error, 'reason', None) or error)
            self._list_errors.append(error)
            return []
        for compute in computes:
            compute[WORKSPACE_NAME] = parent_resource.get('name')
        return computes


# The installed SDK's Workspace model (API 2023-04-01) has no `kind`, so the parent
# workspaces would lose it when Custodian serializes them; keep unknown fields so
# enumerate_resources can tell Foundry projects (kind `Project`) from hubs
WorkspaceModel.enable_additional_properties_sending()

# Custodian checks this static map before its registry, so policies with
# `resource: azure.machine-learning-compute` validate (as in leftsize_aws)
ResourceMap.setdefault('azure.machine-learning-compute', 'leftsize_azure.MachineLearningCompute')


def list_computes(client: Any, workspace_id: str) -> List[Dict[str, Any]]:
    """A workspace's computes, through the management client's authenticated pipeline."""
    url: Optional[str] = (f"{client._client._base_url.rstrip('/')}{workspace_id}/computes"
                          f"?api-version={COMPUTES_API_VERSION}")
    computes: List[Dict[str, Any]] = []
    while url:
        response = client._client.send_request(HttpRequest('GET', url))
        response.raise_for_status()
        try:
            body = response.json()
        except ValueError as error:
            raise DecodeError(message=f'Unreadable compute list: {error}') from error
        # A page without a `value` list is an unreadable answer, not "no computes"
        if not isinstance(body, dict) or not isinstance(body.get('value'), list):
            raise DecodeError(message='Compute list without a value array')
        computes.extend(body['value'])
        url = body.get('nextLink')
    return computes


def idle_shutdown_minutes(value: Any) -> Optional[float]:
    """Minutes of an idleTimeBeforeShutdown duration; None when unset, 0 or unreadable."""
    match = ISO_DURATION.match(value.strip()) if isinstance(value, str) else None
    if not match or not any(match.groupdict().values()):
        return None
    d, h, m, s = (float(match.group(k) or 0) for k in ('d', 'h', 'm', 's'))
    minutes = d * 1440 + h * 60 + m + s / 60
    return minutes if minutes > 0 else None


def stops_itself(instance: Dict[str, Any]) -> Optional[bool]:
    """Whether a compute instance shuts itself down: idle shutdown, or an enabled stop
    schedule. None when the instance's properties are missing (can't tell)."""
    props = (instance.get('properties') or {}).get('properties')
    if not isinstance(props, dict):
        return None
    idle = props.get('idleTimeBeforeShutdown')
    if isinstance(idle, str) and idle.strip():
        # A value we can't parse counts as set: Azure validated it, we'd rather not flag it
        if not ISO_DURATION.match(idle.strip()) or idle_shutdown_minutes(idle) is not None:
            return True
    schedules = (props.get('schedules') or {}).get('computeStartStop') or []
    for schedule in schedules:
        if not isinstance(schedule, dict) or str(schedule.get('action') or '').lower() != 'stop':
            continue
        # A schedule without a status counts as enabled; one whose deployment failed doesn't run
        if str(schedule.get('status') or 'Enabled').lower() == 'disabled':
            continue
        if str(schedule.get('provisioningStatus') or '').lower() == 'failed':
            continue
        return True
    return False


@MachineLearningCompute.filter_registry.register('no-idle-shutdown')
class NoIdleShutdownFilter(Filter):
    """Compute instances that never stop on their own: no idle shutdown
    (`idleTimeBeforeShutdown`) and no enabled stop schedule.

    Only meaningful after `properties.computeType: ComputeInstance`. An instance whose
    properties are missing is skipped with a warning: unreadable is not "no shutdown".

    :example:

    .. code-block:: yaml

        filters:
          - properties.computeType: ComputeInstance
          - type: no-idle-shutdown
    """

    schema = type_schema('no-idle-shutdown')

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        matched = []
        for resource in resources:
            stops = stops_itself(resource)
            if stops is None:
                log.warning('Could not read the shutdown settings of %s', resource.get('id'))
            elif not stops:
                matched.append(resource)
        return matched
