"""The read-only guarantee: proxies allow reads and block everything else."""

from unittest.mock import MagicMock

import pytest

from scanner.clients.aws_client import (
    ReadOnlyAWSClient,
    ReadOnlyServiceProxy,
    ReadOnlyViolationError,
)
from scanner.clients.azure_client import ReadOnlyAzureServiceProxy
from scanner.clients.gcp_client import ReadOnlyGCPResourceProxy


@pytest.mark.parametrize(
    "method",
    ["list_buckets", "get_bucket_policy", "describe_instances", "head_bucket"],
)
def test_aws_proxy_allows_read_methods(method):
    raw = MagicMock()

    assert getattr(ReadOnlyServiceProxy(raw), method) is getattr(raw, method)


@pytest.mark.parametrize(
    "method",
    ["delete_bucket", "put_bucket_policy", "create_user", "update_user", "generate_presigned_url"],
)
def test_aws_proxy_blocks_other_methods(method):
    with pytest.raises(ReadOnlyViolationError):
        getattr(ReadOnlyServiceProxy(MagicMock()), method)


def test_aws_blocked_call_never_reaches_the_account(s3):
    s3.create_bucket(Bucket="keep-me")
    proxy = ReadOnlyAWSClient(region="us-east-1").service("s3")

    with pytest.raises(ReadOnlyViolationError):
        proxy.delete_bucket(Bucket="keep-me")

    assert [b["Name"] for b in proxy.list_buckets()["Buckets"]] == ["keep-me"]


@pytest.mark.parametrize("method", ["get", "list", "get_properties", "list_by_resource_group"])
def test_azure_proxy_allows_read_methods(method):
    raw = MagicMock()

    assert getattr(ReadOnlyAzureServiceProxy(raw), method) is getattr(raw, method)


@pytest.mark.parametrize(
    "method",
    [
        "create",
        "update",
        "delete",
        "begin_create_or_update",
        "begin_delete",
        "begin_update",
        "begin_failover",
        "regenerate_key",
        "purge_deleted",
    ],
)
def test_azure_proxy_blocks_other_methods(method):
    with pytest.raises(ReadOnlyViolationError):
        getattr(ReadOnlyAzureServiceProxy(MagicMock()), method)


# --- Read is not the same as harmless --------------------------------------


@pytest.mark.parametrize(
    "method",
    ["get_secret_value", "get_object", "get_parameters_by_path", "get_password_data",
     "get_session_token"],
)
def test_aws_proxy_blocks_reads_that_return_secrets_or_data(method):
    with pytest.raises(ReadOnlyViolationError, match="secrets or customer data"):
        getattr(ReadOnlyServiceProxy(MagicMock()), method)


def test_aws_paginator_cannot_bypass_the_allowlist():
    proxy = ReadOnlyServiceProxy(MagicMock())

    proxy.get_paginator("list_users")
    for operation in ("delete_user", "get_parameters_by_path"):
        with pytest.raises(ReadOnlyViolationError):
            proxy.get_paginator(operation)


@pytest.mark.parametrize(
    "method",
    ["list_keys", "list_account_sas", "list_service_sas", "get_secret", "list_credentials"],
)
def test_azure_proxy_blocks_reads_that_return_keys(method):
    with pytest.raises(ReadOnlyViolationError, match="keys or secrets"):
        getattr(ReadOnlyAzureServiceProxy(MagicMock()), method)


# --- GCP -------------------------------------------------------------------


@pytest.fixture
def compute():
    from googleapiclient.discovery import build
    from googleapiclient.http import HttpMockSequence

    raw = build("compute", "v1", http=HttpMockSequence([]), static_discovery=True)
    return ReadOnlyGCPResourceProxy(raw)


@pytest.mark.parametrize("method", ["list", "get", "list_next", "aggregatedList"])
def test_gcp_proxy_allows_read_methods(compute, method):
    assert callable(getattr(compute.instances(), method))


@pytest.mark.parametrize("method", ["delete", "insert", "patch", "setMetadata", "stop", "start"])
def test_gcp_proxy_blocks_other_methods(compute, method):
    with pytest.raises(ReadOnlyViolationError):
        getattr(compute.instances(), method)


def test_gcp_proxy_wraps_nested_collections():
    from googleapiclient.discovery import build
    from googleapiclient.http import HttpMockSequence

    iam = ReadOnlyGCPResourceProxy(build("iam", "v1", http=HttpMockSequence([]),
                                         static_discovery=True))
    keys = iam.projects().serviceAccounts().keys()

    assert isinstance(keys, ReadOnlyGCPResourceProxy)
    with pytest.raises(ReadOnlyViolationError):
        keys.create  # noqa: B018


def test_gcp_proxy_blocks_object_data_collection():
    from googleapiclient.discovery import build
    from googleapiclient.http import HttpMockSequence

    storage = ReadOnlyGCPResourceProxy(build("storage", "v1", http=HttpMockSequence([]),
                                             static_discovery=True))

    storage.buckets()
    with pytest.raises(ReadOnlyViolationError, match="customer data"):
        storage.objects()
