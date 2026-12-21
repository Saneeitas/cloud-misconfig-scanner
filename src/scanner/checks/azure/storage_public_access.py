"""AZ-ST-001: Storage account allows public blob access or doesn't enforce HTTPS/TLS 1.2.

allowBlobPublicAccess is the account-level switch that lets any container be
set to anonymous read. With it on, one container ACL change exposes data to
the internet, which is the Azure equivalent of a public S3 bucket. Accounts created
before late 2023 leave the property unset, which Azure treats as allowed, so
anything other than an explicit false is flagged.

Secure transfer (HTTPS only) and a minimum of TLS 1.2 stop credentials and SAS
tokens from crossing the network in cleartext or over broken protocols.
"""

from scanner.base_check import BaseCheck
from scanner.checks.azure._helpers import enum_value, prop
from scanner.context import ScanContext
from scanner.models import Finding, Severity

WEAK_TLS = {"tls1_0", "tls1_1"}


class StoragePublicAccessCheck(BaseCheck):
    """Detects storage accounts with public blob access, HTTP allowed, or TLS < 1.2."""

    id = "AZ-ST-001"
    title = "Storage account allows public blob access or insecure transport"
    severity = Severity.HIGH
    cloud_provider = "azure"
    description = (
        "The storage account permits anonymous public access to blobs, accepts "
        "unencrypted HTTP requests, or allows TLS versions older than 1.2. Data or "
        "credentials can be read by anyone on the internet or on the network path."
    )
    remediation = (
        "Disallow anonymous blob access, require secure transfer, and set the minimum "
        "TLS version to 1.2. Azure Portal: Storage account > Settings > Configuration. "
        "CLI: az storage account update -n <name> -g <rg> --allow-blob-public-access "
        "false --https-only true --min-tls-version TLS1_2"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.azure_client:
            return findings

        for account in context.azure_client.storage_accounts().list():
            issues = []
            if prop(account, "allow_blob_public_access") is not False:
                issues.append("anonymous blob access allowed")
            if prop(account, "enable_https_traffic_only") is False:
                issues.append("HTTP allowed")
            tls = enum_value(prop(account, "minimum_tls_version"))
            if tls in WEAK_TLS:
                issues.append(f"minimum TLS version {tls.upper().replace('_', '.')}")
            if issues:
                findings.append(self.finding(account.id, account.location, "; ".join(issues)))

        return findings
