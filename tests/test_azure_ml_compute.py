"""
Azure Machine Learning compute rules (leftsize_azure.MachineLearningCompute):

- `leftsize-ml-compute-cluster-min-nodes`: AmlCompute clusters with minNodeCount > 0.
- `leftsize-ml-compute-instance-no-idle-shutdown`: running compute instances without
  idle shutdown and without an enabled stop schedule.

Policies run through Cloud Custodian's real filter chain; only the computes listing
(REST GET .../workspaces/{name}/computes, api-version 2025-12-01) is faked. Compute
dicts have the REST shape (the SDK's API 2023-04-01 models lack idleTimeBeforeShutdown).
"""

import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest
import yaml

from c7n.config import Config
from c7n.policy import Policy
from c7n.resources import load_resources

load_resources(('azure.*',))
import leftsize_azure  # noqa: E402  registers azure.machine-learning-compute
import leftsize_custodian  # noqa: E402
import run  # noqa: E402

POLICY_FILE = Path(__file__).parent.parent / 'policies' / 'azure-cost-optimization.yml'
DOCS = {p['name']: p for p in yaml.safe_load(POLICY_FILE.read_text())['policies']}
CLUSTER_RULE = 'leftsize-ml-compute-cluster-min-nodes'
INSTANCE_RULE = 'leftsize-ml-compute-instance-no-idle-shutdown'
WS = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.MachineLearningServices/workspaces'


def manager(name: str) -> Any:
    return Policy(DOCS[name], Config.empty(region='westeurope')).resource_manager


def matches(name: str, compute: Dict[str, Any]) -> bool:
    return bool(manager(name).filter_resources([compute]))


# ---------- builders (REST shape) ----------

def cluster(min_nodes: Any = 1, state: str = 'Succeeded', priority: str = 'Dedicated',
            scale: Optional[Dict[str, Any]] = None, name: str = 'cpu-cluster') -> Dict[str, Any]:
    scale_settings = scale if scale is not None else {'minNodeCount': min_nodes, 'maxNodeCount': 4,
                                                     'nodeIdleTimeBeforeScaleDown': 'PT120S'}
    return {
        'id': f'{WS}/ws1/computes/{name}', 'name': name, 'location': 'westeurope',
        'type': 'Microsoft.MachineLearningServices/workspaces/computes',
        'properties': {'computeType': 'AmlCompute', 'provisioningState': state,
                       'properties': {'vmSize': 'STANDARD_DS3_V2', 'vmPriority': priority, 'osType': 'Linux',
                                      'scaleSettings': scale_settings, 'currentNodeCount': 1}},
    }


def instance(state: str = 'Running', idle: Any = None, schedules: Optional[List[Dict[str, Any]]] = None,
             name: str = 'alice-ci', props: Any = 'default') -> Dict[str, Any]:
    if props == 'default':
        props = {'vmSize': 'STANDARD_DS3_V2', 'state': state}
        if idle is not None:
            props['idleTimeBeforeShutdown'] = idle
        if schedules is not None:
            props['schedules'] = {'computeStartStop': schedules}
    return {
        'id': f'{WS}/ws1/computes/{name}', 'name': name, 'location': 'westeurope',
        'type': 'Microsoft.MachineLearningServices/workspaces/computes',
        'properties': {'computeType': 'ComputeInstance', 'provisioningState': 'Succeeded', 'properties': props},
    }


def stop(status: Optional[str] = 'Enabled', action: str = 'Stop', provisioning: Optional[str] = 'Completed') -> Dict[str, Any]:
    s: Dict[str, Any] = {'action': action, 'triggerType': 'Cron',
                         'cron': {'expression': '0 18 * * *', 'timeZone': 'UTC'}}
    if status is not None:
        s['status'] = status
    if provisioning is not None:
        s['provisioningStatus'] = provisioning
    return s


CLUSTER_CASES = [
    ('min 1 node', cluster(1), True),
    ('min 3 nodes, low priority', cluster(3, priority='LowPriority'), True),
    ('min 0 nodes (boundary)', cluster(0), False),
    ('min nodes as a string', cluster('2'), True),
    ('no minNodeCount (defaults to 0)', cluster(scale={'maxNodeCount': 4}), False),
    ('no scale settings', cluster(scale={}), False),
    ('provisioning failed', cluster(2, state='Failed'), False),
    ('still creating', cluster(2, state='Creating'), False),
    ('compute instance', instance(), False),
]

INSTANCE_CASES = [
    ('running, no idle shutdown, no schedules', instance(), True),
    ('idle shutdown 30 minutes', instance(idle='PT30M'), False),
    ('idle shutdown 15 minutes (minimum)', instance(idle='PT15M'), False),
    ('idle shutdown 1 minute (just above 0)', instance(idle='PT1M'), False),
    ('idle shutdown 0 minutes (boundary)', instance(idle='PT0M'), True),
    ('idle shutdown 3 days', instance(idle='P3D'), False),
    ('idle shutdown 1h30m', instance(idle='PT1H30M'), False),
    ('idle shutdown lower case', instance(idle='pt45m'), False),
    ('idle shutdown 0 minutes, lower case', instance(idle='pt0m'), True),
    ('idle shutdown empty string', instance(idle=''), True),
    ('idle shutdown null', instance(idle=None), True),
    ('idle shutdown we cannot parse', instance(idle='30 minutes'), False),
    ('enabled stop schedule', instance(schedules=[stop()]), False),
    ('stop schedule, lower-case values', instance(schedules=[stop('enabled', 'stop')]), False),
    ('stop schedule without status', instance(schedules=[stop(None)]), False),
    ('disabled stop schedule', instance(schedules=[stop('Disabled')]), True),
    ('only a start schedule', instance(schedules=[stop(action='Start')]), True),
    ('schedule without an action', instance(schedules=[{'status': 'Enabled', 'triggerType': 'Cron'}]), True),
    ('stop schedule that failed to deploy', instance(schedules=[stop(provisioning='Failed')]), True),
    ('disabled stop plus enabled stop', instance(schedules=[stop('Disabled'), stop()]), False),
    ('empty schedule list', instance(schedules=[]), True),
    ('stopped', instance(state='Stopped'), False),
    ('job running', instance(state='JobRunning'), False),
    ('properties missing', instance(props=None), False),
    ('cluster', cluster(2), False),
]


@pytest.mark.parametrize('label,compute,expected', CLUSTER_CASES, ids=[c[0] for c in CLUSTER_CASES])
def test_cluster_min_nodes(label: str, compute: Dict[str, Any], expected: bool) -> None:
    assert matches(CLUSTER_RULE, compute) is expected


@pytest.mark.parametrize('label,compute,expected', INSTANCE_CASES, ids=[c[0] for c in INSTANCE_CASES])
def test_instance_no_idle_shutdown(label: str, compute: Dict[str, Any], expected: bool) -> None:
    assert matches(INSTANCE_RULE, compute) is expected


def test_unreadable_instance_is_logged_not_flagged(caplog: Any) -> None:
    # In the policy the state filter already drops these; the filter itself must not
    # treat missing properties as "no shutdown" either
    no_idle = manager(INSTANCE_RULE).filters[-1]
    assert isinstance(no_idle, leftsize_azure.NoIdleShutdownFilter)
    with caplog.at_level(logging.WARNING, logger='custodian.leftsize.azure'):
        assert no_idle.process([instance(props=None), instance(props='not a dict'), {'id': 'x'}]) == []
    assert caplog.text.count('Could not read the shutdown settings') == 3
    assert no_idle.process([instance()]) == [instance()]


@pytest.mark.parametrize('value,minutes', [
    ('PT30M', 30), ('PT1H', 60), ('PT1H30M', 90), ('P1D', 1440), ('P3D', 4320), ('PT90S', 1.5),
    ('PT0M', None), ('PT0S', None), ('P', None), ('PT', None), ('', None), (None, None), (30, None),
    ('thirty', None),
])
def test_idle_shutdown_minutes(value: Any, minutes: Optional[float]) -> None:
    assert leftsize_azure.idle_shutdown_minutes(value) == minutes


# ---------- listing ----------

class Raw:
    """A page whose body isn't a normal compute list (json() returns `body` or raises it)."""

    def __init__(self, body: Any) -> None:
        self.body = body

    def json(self) -> Any:
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


class FakeMlClient:
    """Answers GET {workspace}/computes like the ARM pipeline: pages per workspace, or an error."""

    def __init__(self, workspaces: Dict[str, Any]) -> None:
        self.workspaces = workspaces
        self.urls: List[str] = []

        def send_request(request: Any) -> Any:
            self.urls.append(request.url)
            name = request.url.split('/workspaces/')[1].split('/')[0]
            pages = self.workspaces[name]
            if isinstance(pages, Exception):
                raise pages
            index = int(request.url.split('page=')[1]) if 'page=' in request.url else 0
            page = pages[index]
            if isinstance(page, Exception):
                raise page
            if isinstance(page, Raw):  # a malformed answer: returned (or raised by json()) as is
                return SimpleNamespace(raise_for_status=lambda: None, json=page.json)
            body: Dict[str, Any] = {'value': page}
            if index + 1 < len(pages):
                body['nextLink'] = f'https://management.azure.com{WS}/{name}/computes?page={index + 1}'
            return SimpleNamespace(raise_for_status=lambda: None, json=lambda: body)

        self._client = SimpleNamespace(_base_url='https://management.azure.com/', send_request=send_request)


def run_listing(name: str, workspaces: Dict[str, Any], kinds: Optional[Dict[str, str]] = None,
                config: Optional[Config] = None, augment: bool = True) -> List[Dict[str, Any]]:
    m = Policy(DOCS[name], config or Config.empty(region='westeurope')).resource_manager
    client = FakeMlClient(workspaces)
    # Parents as Custodian's workspace listing yields them: the SDK model, serialized
    from azure.mgmt.machinelearningservices.models import Workspace
    parents = [Workspace.deserialize({'id': f'{WS}/{ws}', 'name': ws, 'location': 'westeurope',
                                      'kind': (kinds or {}).get(ws, 'Default')}).serialize(True)
               for ws in workspaces]
    m.get_client = lambda *a, **k: client
    m.parent_manager = SimpleNamespace(resources=lambda: parents,
                                       resource_type=SimpleNamespace(id='id'))
    return m.resources(augment=augment)


def test_lists_every_workspace_with_the_ga_api_version_and_follows_next_links() -> None:
    client = FakeMlClient({'ws1': [[cluster(1, name='a')], [cluster(2, name='b')]]})
    found = leftsize_azure.list_computes(client, f'{WS}/ws1')
    assert [c['name'] for c in found] == ['a', 'b']
    assert client.urls[0] == f'https://management.azure.com{WS}/ws1/computes?api-version=2025-12-01'


def test_one_finding_per_compute_with_workspace_and_parent() -> None:
    found = run_listing(CLUSTER_RULE, {'ws1': [[cluster(1, name='a'), cluster(0, name='idle-ok')]],
                                       'ws2': [[cluster(2, name='b')]]})
    assert [(c['name'], c['c7n:workspace-name'], c['c7n:parent-id'].rsplit('/', 1)[1]) for c in found] == [
        ('a', 'ws1', 'ws1'), ('b', 'ws2', 'ws2')]
    assert found[0]['resourceGroup'] == 'rg'


def test_a_workspace_that_fails_is_skipped_with_a_warning(caplog: Any) -> None:
    from azure.core.exceptions import HttpResponseError
    with caplog.at_level(logging.WARNING, logger='custodian.leftsize.azure'):
        found = run_listing(INSTANCE_RULE, {'denied': HttpResponseError(message='Forbidden'),
                                            'ok': [[instance()]]})
    assert [c['name'] for c in found] == ['alice-ci']
    assert 'Could not list the computes' in caplog.text
    # The warning marks the run's coverage as degraded, so findings in the skipped
    # workspace aren't taken as resolved
    assert run.degraded_warning(f'2026-12-27 06:00:00,000: {caplog.records[0].name}:WARNING {caplog.records[0].getMessage()}')


def test_raises_when_no_workspace_can_be_listed() -> None:
    from azure.core.exceptions import HttpResponseError, ServiceRequestError
    with pytest.raises(HttpResponseError):
        run_listing(CLUSTER_RULE, {'a': HttpResponseError(message='Forbidden'),
                                   'b': ServiceRequestError('connection reset')})


def test_every_rule_fails_when_no_workspace_can_be_listed_even_with_a_shared_cache(tmp_path: Path) -> None:
    # Both ML rules run in one scan with one Custodian cache: the failed listing must not
    # be cached as "no computes" for the second rule
    from azure.core.exceptions import HttpResponseError
    config = Config.empty(region='westeurope', cache=str(tmp_path / 'cache.db'), cache_period=60)
    for rule in (CLUSTER_RULE, INSTANCE_RULE):
        with pytest.raises(HttpResponseError):
            run_listing(rule, {'a': HttpResponseError(message='Forbidden')}, config=config)


def test_raises_without_augment_too_and_caches_nothing(tmp_path: Path) -> None:
    from azure.core.exceptions import HttpResponseError
    config = Config.empty(region='westeurope', cache=str(tmp_path / 'cache.db'), cache_period=60)
    with pytest.raises(HttpResponseError):
        run_listing(CLUSTER_RULE, {'a': HttpResponseError(message='Forbidden')}, config=config, augment=False)
    with pytest.raises(HttpResponseError):
        run_listing(INSTANCE_RULE, {'a': HttpResponseError(message='Forbidden')}, config=config)


def test_a_partial_failure_is_cached_for_the_second_rule_with_the_readable_computes(tmp_path: Path) -> None:
    from azure.core.exceptions import HttpResponseError
    config = Config.empty(region='westeurope', cache=str(tmp_path / 'cache.db'), cache_period=60)
    workspaces = {'denied': HttpResponseError(message='Forbidden'), 'ok': [[cluster(1), instance()]]}
    assert [c['name'] for c in run_listing(CLUSTER_RULE, workspaces, config=config)] == ['cpu-cluster']
    assert [c['name'] for c in run_listing(INSTANCE_RULE, workspaces, config=config)] == ['alice-ci']


def test_a_failure_on_a_later_page_drops_the_whole_workspace(caplog: Any) -> None:
    from azure.core.exceptions import ServiceRequestError
    with caplog.at_level(logging.WARNING, logger='custodian.leftsize.azure'):
        found = run_listing(CLUSTER_RULE, {'paged': [[cluster(1, name='page1')], ServiceRequestError('reset')],
                                           'ok': [[cluster(2, name='b')]]})
    assert [c['name'] for c in found] == ['b']  # not page 1 alone, as if that were everything
    assert 'Could not list the computes' in caplog.text


@pytest.mark.parametrize('body', [{}, {'value': None}, {'value': 'x'}, [], 'text', ValueError('not json')])
def test_an_unreadable_compute_list_is_a_failed_workspace_not_an_empty_one(body: Any, caplog: Any) -> None:
    with caplog.at_level(logging.WARNING, logger='custodian.leftsize.azure'):
        found = run_listing(CLUSTER_RULE, {'odd': [Raw(body)], 'ok': [[cluster(2, name='b')]]})
    assert [c['name'] for c in found] == ['b']
    assert 'Could not list the computes of' in caplog.text and '/odd' in caplog.text
    from azure.core.exceptions import DecodeError
    with pytest.raises(DecodeError):
        run_listing(CLUSTER_RULE, {'odd': [Raw(body)]})


def test_foundry_projects_are_skipped_because_their_compute_is_reported_on_the_hub() -> None:
    hub_ci = instance()
    hub_ci['id'] = f'{WS}/hub/computes/alice-ci'
    project_ci = instance()
    project_ci['id'] = f'{WS}/project/computes/alice-ci'
    client_workspaces = {'hub': [[hub_ci]], 'project': [[project_ci]]}
    found = run_listing(INSTANCE_RULE, client_workspaces, kinds={'hub': 'Hub', 'project': 'project'})
    assert [c['id'].split('/workspaces/')[1] for c in found] == ['hub/computes/alice-ci']


def test_the_workspace_kind_survives_custodian_serializing_the_parent() -> None:
    from azure.mgmt.machinelearningservices.models import Workspace
    assert Workspace.deserialize({'id': '/w', 'name': 'p', 'kind': 'Project'}).serialize(True)['kind'] == 'Project'


def test_only_projects_is_not_an_error() -> None:
    assert run_listing(INSTANCE_RULE, {'p': [[instance()]]}, kinds={'p': 'Project'}) == []


def test_the_same_compute_listed_twice_is_one_finding() -> None:
    a = cluster(1, name='a')
    same = dict(a, id=a['id'].upper())
    found = run_listing(CLUSTER_RULE, {'ws1': [[a, same]]})
    assert len(found) == 1


def test_no_workspaces_is_not_an_error() -> None:
    assert run_listing(CLUSTER_RULE, {}) == []


def test_resource_type_validates_and_reports_its_subscription(monkeypatch: Any) -> None:
    import c7n.utils
    from c7n.resources.resource_map import ResourceMap  # noqa: F401
    from c7n_azure.resources.resource_map import ResourceMap as AzureMap
    assert AzureMap['azure.machine-learning-compute'] == 'leftsize_azure.MachineLearningCompute'
    m = manager(CLUSTER_RULE)
    m.session_factory = object()
    monkeypatch.setattr(c7n.utils, 'local_session', lambda factory: SimpleNamespace(get_subscription_id=lambda: 'sub-a'))
    assert leftsize_custodian._scanned_where(m) == {'subscription': 'sub-a'}


# ---------- finding metadata ----------

def test_cluster_metadata_for_templates_and_savings() -> None:
    c = cluster(0, name='a')
    c['c7n:workspace-name'] = 'ws1'
    meta = run.extract_resource_metadata(c, c['id'], 'azure.machine-learning-compute')
    assert meta['workspaceName'] == 'ws1'
    assert meta['resourceGroup'] == 'rg'
    assert meta['location'] == 'westeurope'
    assert meta['vmSize'] == 'STANDARD_DS3_V2'
    assert meta['vmPriority'] == 'Dedicated'
    assert meta['osType'] == 'Linux'
    assert meta['minNodeCount'] == 0  # 0 is kept, not dropped as empty
    assert meta['maxNodeCount'] == 4
    assert meta['idleTimeBeforeScaleDown'] == 'PT120S'
    assert meta['computeType'] == 'AmlCompute'


def test_instance_metadata_and_resource_id() -> None:
    i = instance(idle=None)
    i['c7n:workspace-name'] = 'ws1'
    config = {'cloud_provider': 'azure'}
    assert run.extract_resource_id(i, config) == f'{WS}/ws1/computes/alice-ci'
    finding = run.convert_resource_to_finding(INSTANCE_RULE, i, config, 'azure.machine-learning-compute')
    assert finding['resourceName'] == 'alice-ci'
    assert finding['scope'] == run.build_scope_from_resource_id(i['id'], config)
    assert finding['metadata']['state'] == 'Running'
    assert finding['metadata']['computeType'] == 'ComputeInstance'
    assert 'idleTimeBeforeShutdown' not in finding['metadata']
