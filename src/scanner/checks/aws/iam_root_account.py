"""AWS-IAM-003 / AWS-IAM-004: root user has access keys, or no MFA.

The root user can't be restricted by IAM policies or permission boundaries
(only by SCPs in an Organization), can close the account, and can change
billing and support settings. CIS AWS Foundations 1.4 and 1.5 require that it
has no access keys and that it has MFA.

Long-lived root access keys are the worst credential an account can have: one
leaked key in a git repo or CI log is a full account takeover.

Both checks read IAM's GetAccountSummary, one call for the whole account.
"""

from scanner.base_check import BaseCheck
from scanner.context import ScanContext
from scanner.models import Finding, Severity


def _account_summary(context: ScanContext) -> dict[str, int]:
    assert context.aws_client is not None
    summary: dict[str, int] = (
        context.aws_client.service("iam").get_account_summary().get("SummaryMap", {})
    )
    return summary


def _root_arn(context: ScanContext) -> str:
    return f"arn:aws:iam::{context.aws_account_id or ''}:root"


class RootAccessKeysCheck(BaseCheck):
    """Detects active access keys on the root user."""

    @property
    def id(self) -> str:
        return "AWS-IAM-003"

    @property
    def title(self) -> str:
        return "Root user has access keys"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "The root user has at least one access key. Root keys can't be limited by "
            "IAM policy, so a leaked key gives an attacker full, unrestricted control "
            "of the account."
        )

    @property
    def remediation(self) -> str:
        return (
            "Delete the root access keys and use an IAM role or IAM Identity Center user "
            "instead. Sign in as root, then: Account menu > Security credentials > "
            "Access keys > Delete. Rotate anything that used the key first."
        )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.aws_client:
            return []
        if _account_summary(context).get("AccountAccessKeysPresent", 0):
            return [self.finding(_root_arn(context), "global")]
        return []


class RootNoMFACheck(BaseCheck):
    """Detects a root user without MFA."""

    @property
    def id(self) -> str:
        return "AWS-IAM-004"

    @property
    def title(self) -> str:
        return "Root user does not have MFA enabled"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "The root user has no MFA device. Anyone who obtains the root password, by "
            "phishing or reuse from a breach, gets complete control of the account."
        )

    @property
    def remediation(self) -> str:
        return (
            "Enable MFA on the root user, ideally a hardware security key. Sign in as "
            "root, then: Account menu > Security credentials > Multi-factor "
            "authentication > Assign MFA device."
        )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.aws_client:
            return []
        if not _account_summary(context).get("AccountMFAEnabled", 0):
            return [self.finding(_root_arn(context), "global")]
        return []
