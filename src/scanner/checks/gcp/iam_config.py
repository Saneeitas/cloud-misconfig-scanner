"""GCP-IAM-001 / GCP-IAM-002: basic roles and user-managed service account keys.

GCP-IAM-001: The basic roles Owner and Editor predate fine-grained IAM and
grant thousands of permissions across every service in the project. Editor
on a service account is the classic GCP privilege-escalation path: the
Compute Engine default service account gets Editor automatically, so any
compromised VM effectively becomes a project editor (CIS GCP 1.5). The
details call out the default service account and any public member.

GCP-IAM-002: A user-managed service account key is a long-lived private key
file. It can't be bound to a device, is valid until deleted (by default for
up to 10,000 years), and is the GCP credential most often leaked in source
repos. Workload Identity Federation, attached service accounts, or
impersonation remove the need for key files (CIS GCP 1.4).
"""

from datetime import UTC, datetime

from googleapiclient.errors import HttpError

from scanner.base_check import BaseCheck
from scanner.clients.gcp_client import gcp_api_disabled, paginate
from scanner.context import ScanContext
from scanner.models import Finding, Severity

BASIC_ROLES = {"roles/owner": "Owner", "roles/editor": "Editor"}


class BasicRolesCheck(BaseCheck):
    """Detects project IAM bindings that use the Owner or Editor basic roles."""

    id = "GCP-IAM-001"
    title = "Project grants basic Owner/Editor role"
    severity = Severity.HIGH
    cloud_provider = "gcp"
    description = (
        "A principal holds the basic Owner or Editor role on the project, which grants "
        "broad read and write access to nearly every service. A compromise of that "
        "principal, or of any VM running as it, exposes the whole project."
    )
    remediation = (
        "Replace the basic role with predefined roles scoped to what the principal uses "
        "(IAM Recommender shows unused permissions). For the Compute Engine default "
        "service account, remove Editor and attach a dedicated least-privilege service "
        "account to VMs. Console: IAM & Admin > IAM. CLI: gcloud projects "
        "remove-iam-policy-binding <project> --member=<member> --role=roles/editor"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.gcp_client:
            return []

        crm = context.gcp_client.service("cloudresourcemanager", "v1")
        project = context.gcp_project_id
        policy = crm.projects().getIamPolicy(resource=project, body={}).execute()

        findings = []
        for binding in policy.get("bindings", []):
            role = BASIC_ROLES.get(binding.get("role", ""))
            if not role:
                continue
            for member in binding.get("members", []):
                details = f"{role} on projects/{project}"
                if member.endswith("-compute@developer.gserviceaccount.com"):
                    details += " (Compute Engine default service account)"
                if member in ("allUsers", "allAuthenticatedUsers"):
                    details += " (public member)"
                findings.append(self.finding(member, "global", details))

        return findings


class ServiceAccountKeysCheck(BaseCheck):
    """Detects user-managed keys on service accounts."""

    id = "GCP-IAM-002"
    title = "Service account has a user-managed key"
    severity = Severity.MEDIUM
    cloud_provider = "gcp"
    description = (
        "A service account has a user-managed (downloadable) private key. Key files are "
        "long-lived bearer credentials that are easy to leak and hard to track once "
        "copied."
    )
    remediation = (
        "Replace the key with Workload Identity Federation, an attached service account, "
        "or service account impersonation, then delete it. Enforce the "
        "iam.disableServiceAccountKeyCreation org policy. Console: IAM & Admin > Service "
        "accounts > <account> > Keys. CLI: gcloud iam service-accounts keys delete "
        "<key-id> --iam-account=<email>"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.gcp_client:
            return findings

        service_accounts = context.gcp_client.service("iam", "v1").projects().serviceAccounts()
        try:
            accounts = list(paginate(
                service_accounts, "accounts", name=f"projects/{context.gcp_project_id}"
            ))
        except HttpError as e:
            if gcp_api_disabled(e):
                return findings  # IAM API off: no service accounts can exist.
            raise

        now = datetime.now(UTC)
        for account in accounts:
            try:
                keys = service_accounts.keys().list(
                    name=account["name"], keyTypes="USER_MANAGED"
                ).execute().get("keys", [])
            except HttpError as e:
                self.record_error(account["email"], e)
                continue

            for key in keys:
                if key.get("disabled"):
                    continue
                key_id = key["name"].rsplit("/", 1)[-1]
                details = f"key {key_id[:12]}"
                created = key.get("validAfterTime")
                if created:
                    age = now - datetime.fromisoformat(created.replace("Z", "+00:00"))
                    details += f", {age.days} days old"
                findings.append(self.finding(account["email"], "global", details))

        return findings
