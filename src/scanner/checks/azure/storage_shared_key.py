"""AZ-ST-002: Storage account allows Shared Key authorization.

Account keys are the storage equivalent of a root password: they grant full
data access, never expire, can't be scoped, and every SAS token signed with them
inherits that power. Requests authorized with them show up in logs only as
"the key", not as an identity.

Disabling Shared Key forces every caller through Microsoft Entra ID, so access
is tied to a principal, governed by RBAC, and revocable. The property is unset
by default, which means allowed, so anything other than an explicit false is
flagged.
"""

from scanner.base_check import BaseCheck
from scanner.checks.azure._helpers import prop
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class StorageSharedKeyCheck(BaseCheck):
    """Detects storage accounts that still accept Shared Key (account key) auth."""

    id = "AZ-ST-002"
    title = "Storage account allows Shared Key authorization"
    severity = Severity.MEDIUM
    cloud_provider = "azure"
    description = (
        "The storage account accepts requests signed with its account access keys. "
        "Keys grant full data-plane access, can't be scoped or tied to an identity, "
        "and remain valid until rotated."
    )
    remediation = (
        "Move clients to Microsoft Entra ID auth, then disable Shared Key. Azure "
        "Portal: Storage account > Settings > Configuration > Allow storage account "
        "key access > Disabled. CLI: az storage account update -n <name> -g <rg> "
        "--allow-shared-key-access false"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.azure_client:
            return findings

        for account in context.azure_client.storage_accounts().list():
            value = prop(account, "allow_shared_key_access")
            if value is not False:
                details = "explicitly enabled" if value else "not set (defaults to allowed)"
                findings.append(self.finding(account.id, account.location, details))

        return findings
