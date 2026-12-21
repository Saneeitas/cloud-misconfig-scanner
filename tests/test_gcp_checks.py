"""GCP checks, each tested against compliant and non-compliant resources.

Only the HTTP layer is mocked. Checks run against real googleapiclient
Resource objects (built from the discovery documents bundled with the
library) wrapped in the real read-only proxy, so these tests also prove the
proxy works with every API and collection the checks use.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from googleapiclient.discovery import build
from googleapiclient.http import HttpMockSequence

from scanner.checks.gcp.firewall_open_admin_ports import FirewallOpenAdminPortsCheck
from scanner.checks.gcp.gcs_bucket_config import GCSPublicBucketCheck, GCSUniformAccessCheck
from scanner.checks.gcp.iam_config import BasicRolesCheck, ServiceAccountKeysCheck
from scanner.clients.gcp_client import ReadOnlyGCPClient, ReadOnlyGCPResourceProxy
from scanner.context import ScanContext

PROJECT = "demo-project"


class MockedGCPClient(ReadOnlyGCPClient):
    """Real read-only client whose APIs answer from canned HTTP responses."""

    def __init__(self, responses):
        super().__init__(project_id=PROJECT)
        self._responses = responses

    def service(self, api, version):
        key = (api, version)
        if key not in self._services:
            http = HttpMockSequence([
                ({"status": str(status)}, json.dumps(body))
                for status, body in self._responses.get(api, [])
            ])
            raw = build(api, version, http=http, static_discovery=True)
            self._services[key] = ReadOnlyGCPResourceProxy(raw)
        return self._services[key]


def gcp_context(**responses):
    """responses: api name -> list of (status, body) in the order the check calls them."""
    return ScanContext(gcp_client=MockedGCPClient(responses), gcp_project_id=PROJECT)


def ok(body):
    return (200, body)


SERVICE_DISABLED = (403, {"error": {"code": 403, "status": "PERMISSION_DENIED", "details": [
    {"reason": "SERVICE_DISABLED"}]}})


# --- GCP-GCS-001 -----------------------------------------------------------


def bucket(name="data", ubla=True):
    return {"name": name, "location": "US-CENTRAL1",
            "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": ubla}}}


def policy(*bindings):
    return {"bindings": [{"role": role, "members": members} for role, members in bindings]}


@pytest.mark.parametrize("member", ["allUsers", "allAuthenticatedUsers"])
def test_public_bucket_is_flagged(member):
    context = gcp_context(storage=[
        ok({"items": [bucket()]}),
        ok(policy(("roles/storage.objectViewer", [member, "user:a@example.com"]))),
    ])

    findings = GCSPublicBucketCheck().run(context)

    assert len(findings) == 1
    assert findings[0].resource_id == "gs://data"
    assert findings[0].details == f"roles/storage.objectViewer to {member}"
    assert findings[0].region == "us-central1"


def test_private_bucket_passes():
    context = gcp_context(storage=[
        ok({"items": [bucket()]}),
        ok(policy(("roles/storage.admin", ["group:admins@example.com"]))),
    ])

    assert GCSPublicBucketCheck().run(context) == []


def test_unreadable_bucket_policy_is_an_error_not_a_pass():
    context = gcp_context(storage=[
        ok({"items": [bucket()]}),
        (403, {"error": {"code": 403, "message": "storage.buckets.getIamPolicy denied"}}),
    ])
    check = GCSPublicBucketCheck()

    assert check.run(context) == []
    assert len(check.errors) == 1
    assert "gs://data" in check.errors[0]


# --- GCP-GCS-002 -----------------------------------------------------------


def test_bucket_with_fine_grained_acls_is_flagged():
    context = gcp_context(storage=[ok({"items": [bucket(ubla=False), bucket("ok")]})])

    assert [f.resource_id for f in GCSUniformAccessCheck().run(context)] == ["gs://data"]


def test_bucket_with_uniform_access_passes():
    context = gcp_context(storage=[ok({"items": [bucket()]})])

    assert GCSUniformAccessCheck().run(context) == []


# --- GCP-FW-001 ------------------------------------------------------------


def firewall(name="fw", sources=("0.0.0.0/0",), allowed=None, **extra):
    return {"name": name, "direction": "INGRESS", "sourceRanges": list(sources),
            "network": f"projects/{PROJECT}/global/networks/default",
            "selfLink": f"https://compute.googleapis.com/compute/v1/projects/{PROJECT}"
                        f"/global/firewalls/{name}",
            "allowed": allowed or [{"IPProtocol": "tcp", "ports": ["22"]}], **extra}


def firewalls(*rules):
    return gcp_context(compute=[ok({"items": list(rules)})])


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        (firewall("default-allow-ssh"), "network default: SSH (22)"),
        (firewall(allowed=[{"IPProtocol": "tcp", "ports": ["3000-4000"]}]),
         "network default: RDP (3389)"),
        (firewall(allowed=[{"IPProtocol": "all"}]), "network default: SSH (22), RDP (3389)"),
        (firewall(sources=("::/0",)), "network default: SSH (22)"),
    ],
    ids=["default-allow-ssh", "port-range", "all-protocols", "ipv6"],
)
def test_firewall_open_admin_ports_are_flagged(rule, expected):
    findings = FirewallOpenAdminPortsCheck().run(firewalls(rule))

    assert len(findings) == 1
    assert findings[0].details == expected


@pytest.mark.parametrize(
    "rule",
    [
        firewall(sources=("35.235.240.0/20",)),
        firewall(disabled=True),
        firewall(allowed=[{"IPProtocol": "tcp", "ports": ["443"]}]),
        firewall(allowed=[{"IPProtocol": "udp"}]),
        firewall(direction="EGRESS"),
    ],
    ids=["iap-range-only", "disabled", "https", "udp", "egress"],
)
def test_firewall_safe_rules_pass(rule):
    assert FirewallOpenAdminPortsCheck().run(firewalls(rule)) == []


def test_firewall_check_passes_when_compute_api_is_disabled():
    assert FirewallOpenAdminPortsCheck().run(gcp_context(compute=[SERVICE_DISABLED])) == []


# --- GCP-IAM-001 -----------------------------------------------------------


def test_basic_roles_are_flagged_per_member():
    compute_sa = "serviceAccount:123-compute@developer.gserviceaccount.com"
    context = gcp_context(cloudresourcemanager=[ok(policy(
        ("roles/owner", ["user:admin@example.com"]),
        ("roles/editor", [compute_sa]),
        ("roles/viewer", ["user:reader@example.com"]),
    ))])

    findings = BasicRolesCheck().run(context)

    assert {f.resource_id: f.details for f in findings} == {
        "user:admin@example.com": f"Owner on projects/{PROJECT}",
        compute_sa: f"Editor on projects/{PROJECT} (Compute Engine default service account)",
    }


def test_predefined_roles_pass():
    context = gcp_context(cloudresourcemanager=[ok(policy(
        ("roles/compute.viewer", ["user:a@example.com"]),
    ))])

    assert BasicRolesCheck().run(context) == []


# --- GCP-IAM-002 -----------------------------------------------------------


SA = {"name": f"projects/{PROJECT}/serviceAccounts/ci@{PROJECT}.iam.gserviceaccount.com",
      "email": f"ci@{PROJECT}.iam.gserviceaccount.com"}


def key(key_id="abcdef1234567890", days_old=120, disabled=False):
    created = (datetime.now(UTC) - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"name": f"{SA['name']}/keys/{key_id}", "validAfterTime": created,
            "keyType": "USER_MANAGED", "disabled": disabled}


def test_user_managed_key_is_flagged_with_its_age():
    context = gcp_context(iam=[ok({"accounts": [SA]}), ok({"keys": [key()]})])

    findings = ServiceAccountKeysCheck().run(context)

    assert len(findings) == 1
    assert findings[0].resource_id == SA["email"]
    assert findings[0].details == "key abcdef123456, 120 days old"


def test_disabled_keys_and_accounts_without_keys_pass():
    context = gcp_context(iam=[ok({"accounts": [SA]}), ok({"keys": [key(disabled=True)]})])

    assert ServiceAccountKeysCheck().run(context) == []


# --- No client -------------------------------------------------------------


@pytest.mark.parametrize("check", [
    GCSPublicBucketCheck, GCSUniformAccessCheck, FirewallOpenAdminPortsCheck,
    BasicRolesCheck, ServiceAccountKeysCheck,
])
def test_gcp_checks_return_nothing_without_a_client(check):
    assert check().run(ScanContext()) == []


# --- Error messages --------------------------------------------------------


def test_disabled_api_error_is_one_actionable_line():
    from scanner.engine import ScannerEngine
    from scanner.registry import CheckRegistry

    disabled = (403, {"error": {
        "code": 403,
        "message": "Cloud Resource Manager API has not been used in project demo-project "
                   "before or it is disabled. Enable it by visiting https://example then retry.",
        "status": "PERMISSION_DENIED",
        "details": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "SERVICE_DISABLED",
            "metadata": {"consumer": f"projects/{PROJECT}",
                         "service": "cloudresourcemanager.googleapis.com",
                         "serviceTitle": "Cloud Resource Manager API"},
        }],
    }})
    context = gcp_context(cloudresourcemanager=[disabled])

    original = CheckRegistry.discover
    try:
        CheckRegistry.discover = classmethod(lambda cls: [BasicRolesCheck])
        result = ScannerEngine(context).run()
    finally:
        CheckRegistry.discover = original

    assert result.errors == [
        "Check GCP-IAM-001 failed: Cloud Resource Manager API is disabled in project "
        f"demo-project. Enable it with: gcloud services enable "
        f"cloudresourcemanager.googleapis.com --project={PROJECT}"
    ]
    assert result.incomplete


def test_other_http_errors_show_status_and_reason_only():
    context = gcp_context(storage=[
        ok({"items": [bucket()]}),
        (403, {"error": {"code": 403, "message": "caller lacks storage.buckets.getIamPolicy\n"
                                                 "more detail"}}),
    ])
    check = GCSPublicBucketCheck()

    check.run(context)

    assert check.errors == [
        "Check GCP-GCS-001 could not evaluate gs://data: "
        "HTTP 403: caller lacks storage.buckets.getIamPolicy"
    ]
