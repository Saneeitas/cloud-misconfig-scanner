"""AWS-IAM-002: IAM user has console access but no MFA device attached.

Console access without MFA means a compromised password gives direct
account access with no second factor. This is especially dangerous for
users with elevated privileges.

Derived from the IAM best practices enforced in the AWS lab where MFA
was required for all console-enabled users.
"""

from botocore.exceptions import ClientError

from scanner.base_check import BaseCheck
from scanner.checks.aws._helpers import paginate
from scanner.clients.aws_client import aws_error_code
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class IAMNoMFACheck(BaseCheck):
    """Detects IAM users with console access but no MFA."""

    @property
    def id(self) -> str:
        return "AWS-IAM-002"

    @property
    def title(self) -> str:
        return "IAM user has console access without MFA"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "The IAM user has an active console login profile but no MFA device "
            "attached. A compromised password would grant direct console access."
        )

    @property
    def remediation(self) -> str:
        return (
            "Enable MFA for the user. "
            "AWS Console: IAM > Users > Security credentials > Assign MFA device. "
            "CLI: aws iam enable-mfa-device --user-name <name> ..."
        )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.aws_client:
            return findings

        iam = context.aws_client.service("iam")
        for user in paginate(iam, "list_users", "Users"):
            username = user["UserName"]
            try:
                iam.get_login_profile(UserName=username)
            except ClientError as e:
                # NoSuchEntity = no console password, so MFA isn't required here.
                if aws_error_code(e) != "NoSuchEntity":
                    self.record_error(user["Arn"], e)
                continue

            try:
                mfa_devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
            except ClientError as e:
                self.record_error(user["Arn"], e)
                continue
            if not mfa_devices:
                last_used = user.get("PasswordLastUsed")
                details = f"Password last used {last_used:%Y-%m-%d}" if last_used else (
                    "Password never used"
                )
                findings.append(self.finding(user["Arn"], "global", details))

        return findings
