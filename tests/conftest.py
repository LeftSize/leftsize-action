"""
Hermetic test environment: no test may reach Azure.

- run._resource_graph_client builds a c7n_azure Session, which needs the Azure CLI or
  Azure credentials (and calls sys.exit(1) without them). Tests that need a Resource Graph
  client pass a fake one or replace Session; any unmocked call fails loudly instead of
  depending on the machine (a developer with `az login` would not notice).
- execute_custodian_policies() switches run.LOOKUP_RESOURCE_GROUP_TAGS on for the rest of
  the process and fills the lookup caches. Every test starts with the flag off and empty
  caches, so test order cannot change results.
"""

import c7n_azure.session
import pytest

import run


class UnmockedAzureCall(BaseException):
    """BaseException on purpose: run.py's `except Exception` lookups must not swallow it."""


class _NoAzureSession:
    def __init__(self, *args, **kwargs) -> None:
        raise UnmockedAzureCall(
            'test reached for a real Azure session (Azure CLI / credentials); '
            'pass a fake client or monkeypatch the lookup or c7n_azure.session.Session')


@pytest.fixture(autouse=True)
def hermetic_azure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(c7n_azure.session, 'Session', _NoAzureSession)
    monkeypatch.setattr(run, 'LOOKUP_RESOURCE_GROUP_TAGS', False)
    monkeypatch.setattr(run, '_RESOURCE_GROUP_TAGS', {})
    monkeypatch.setattr(run, '_SUBSCRIPTIONS', {})
