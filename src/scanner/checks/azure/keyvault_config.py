"""AZ-KV-001 / AZ-KV-002: Key Vault permission model and purge protection.

AZ-KV-001: Legacy access policies are a per-vault ACL outside Azure RBAC. They
can't be granted by PIM, don't show up in role-assignment reviews, and anyone
with Contributor on the vault can edit them to grant themselves secret access.
The Azure RBAC permission model closes that escalation path and puts vault
access under the same governance as everything else.

AZ-KV-002: Without purge protection, a compromised admin (or ransomware
operator) can delete and then purge a vault, destroying its keys and every
piece of data encrypted with them. Purge protection keeps deleted vaults
recoverable for the whole retention period and can't be turned off once on.
"""

from scanner.base_check import BaseCheck
from scanner.checks.azure._helpers import prop
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class KeyVaultRBACCheck(BaseCheck):
    """Detects Key Vaults still on the legacy access-policy permission model."""

    id = "AZ-KV-001"
    title = "Key Vault uses legacy access policies instead of Azure RBAC"
    severity = Severity.MEDIUM
    cloud_provider = "azure"
    description = (
        "The Key Vault authorizes data-plane access with vault access policies rather "
        "than Azure RBAC. Access policies bypass PIM and role-assignment reviews, and a "
        "vault Contributor can grant themselves access to every secret."
    )
    remediation = (
        "Recreate the access policy grants as RBAC role assignments (for example Key "
        "Vault Secrets User), then switch the permission model. Azure Portal: Key Vault "
        "> Settings > Access configuration > Azure role-based access control. CLI: az "
        "keyvault update -n <name> -g <rg> --enable-rbac-authorization true"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.azure_client:
            return []
        return [
            self.finding(vault.id, vault.location, "access policy model")
            for vault in context.azure_client.vaults().list_by_subscription()
            if prop(vault, "enable_rbac_authorization") is not True
        ]


class KeyVaultPurgeProtectionCheck(BaseCheck):
    """Detects Key Vaults without purge protection."""

    id = "AZ-KV-002"
    title = "Key Vault purge protection is disabled"
    severity = Severity.MEDIUM
    cloud_provider = "azure"
    description = (
        "The Key Vault does not have purge protection. A deleted vault and its keys "
        "can be permanently purged during the soft-delete period, making any data "
        "encrypted with those keys unrecoverable."
    )
    remediation = (
        "Enable purge protection (it can't be disabled later). Azure Portal: Key Vault "
        "> Settings > Properties > Purge protection > Enable. CLI: az keyvault update "
        "-n <name> -g <rg> --enable-purge-protection true"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.azure_client:
            return []
        return [
            self.finding(vault.id, vault.location)
            for vault in context.azure_client.vaults().list_by_subscription()
            if prop(vault, "enable_purge_protection") is not True
        ]
