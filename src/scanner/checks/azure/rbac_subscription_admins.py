"""AZ-RBAC-001: Owner, Contributor or User Access Administrator at subscription scope.

A subscription-scope Owner or Contributor can read, change or delete every
resource in the subscription. User Access Administrator is included because it
can assign itself Owner, so it is privileged in practice too. Standing assignments like these
make every one of those principals a high-value target, and service principals
with them are a common way attackers move from a leaked CI secret to a full
tenant compromise.

Assignments inherited from a management group or the tenant root apply to the
subscription just the same, so they are reported too, with their source scope.
Least privilege means scoping roles to resource groups, and granting standing
admin rights through PIM (eligible, time-bound) instead.
"""

from scanner.base_check import BaseCheck
from scanner.checks.azure._helpers import (
    CONTRIBUTOR_ROLE_ID,
    OWNER_ROLE_ID,
    USER_ACCESS_ADMIN_ROLE_ID,
    enum_value,
    prop,
)
from scanner.context import ScanContext
from scanner.models import Finding, Severity

PRIVILEGED_ROLES = {
    OWNER_ROLE_ID: "Owner",
    CONTRIBUTOR_ROLE_ID: "Contributor",
    USER_ACCESS_ADMIN_ROLE_ID: "User Access Administrator",
}


class SubscriptionAdminRoleCheck(BaseCheck):
    """Detects privileged role assignments that apply to the whole subscription."""

    id = "AZ-RBAC-001"
    title = "Privileged role assigned at subscription scope"
    severity = Severity.HIGH
    cloud_provider = "azure"
    description = (
        "A principal holds Owner, Contributor or User Access Administrator over the "
        "entire subscription. Compromise of that principal gives an attacker control of "
        "every resource in it."
    )
    remediation = (
        "Scope the assignment to the resource groups the principal needs, or make it "
        "PIM-eligible instead of permanent. Keep at most two or three break-glass "
        "Owners. Azure Portal: Subscription > Access control (IAM) > Role assignments. "
        "CLI: az role assignment delete --assignee <principal-id> --role Owner --scope "
        "/subscriptions/<sub-id>"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.azure_client:
            return findings

        subscription_scope = f"/subscriptions/{context.azure_client.subscription_id}".lower()
        for assignment in context.azure_client.role_assignments().list_for_subscription():
            role_id = str(prop(assignment, "role_definition_id", "")).rsplit("/", 1)[-1]
            role = PRIVILEGED_ROLES.get(role_id.lower())
            if not role:
                continue

            scope = str(prop(assignment, "scope", "")).rstrip("/")
            inherited = scope == "" or "/managementgroups/" in scope.lower()
            if scope.lower() != subscription_scope and not inherited:
                continue  # Resource-group or resource scope: already narrower.

            principal_type = enum_value(prop(assignment, "principal_type")) or "principal"
            details = f"{role} to {principal_type} {prop(assignment, 'principal_id')}"
            if inherited:
                details += f" (inherited from {scope or '/'})"
            findings.append(self.finding(assignment.id, "global", details))

        return findings
