"""AWS-IAM-001: IAM policy contains Action: * and Resource: * (overly permissive).

A policy statement with both Action: "*" and Resource: "*" grants full
administrative access to the entire AWS account. This violates least-privilege
and creates a single point of compromise — if the principal is breached,
the attacker has unrestricted access.

Derived from the IAM review in the AWS lab where policies were scoped to
specific actions and resource ARNs.
"""

import json
from urllib.parse import unquote

from botocore.exceptions import ClientError

from scanner.base_check import BaseCheck
from scanner.checks.aws._helpers import paginate
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class IAMOverlyPermissiveCheck(BaseCheck):
    """Detects IAM policies with Action: * and Resource: * in the same statement."""

    @property
    def id(self) -> str:
        return "AWS-IAM-001"

    @property
    def title(self) -> str:
        return "IAM policy grants full administrative access (Action:* Resource:*)"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "An IAM policy contains a statement with both Action: '*' and Resource: '*', "
            "granting unrestricted access to all AWS services and resources. This is the "
            "most dangerous IAM misconfiguration possible."
        )

    @property
    def remediation(self) -> str:
        return (
            "Replace wildcard actions/resources with specific permissions. "
            "Use AWS Access Analyzer to identify unused permissions and scope down. "
            "AWS Console: IAM > Policies > Edit > Replace '*' with specific actions."
        )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.aws_client:
            return findings

        iam = context.aws_client.service("iam")

        # Customer-managed policies only: AWS-managed ones like AdministratorAccess
        # are expected to be broad, and attaching them is a separate decision.
        for policy in paginate(iam, "list_policies", "Policies", Scope="Local"):
            policy_arn = policy["Arn"]
            try:
                version = iam.get_policy_version(
                    PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"]
                )
            except ClientError as e:
                self.record_error(policy_arn, e)
                continue

            document = version["PolicyVersion"]["Document"]
            if isinstance(document, str):
                document = json.loads(unquote(document))

            if self._grants_full_admin(document):
                attached = policy.get("AttachmentCount", 0)
                findings.append(self.finding(
                    policy_arn, "global", f"Attached to {attached} principal(s)"
                ))

        return findings

    @staticmethod
    def _grants_full_admin(document: dict) -> bool:
        statements = document.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            resources = stmt.get("Resource", [])
            actions = [actions] if isinstance(actions, str) else actions
            resources = [resources] if isinstance(resources, str) else resources
            if ("*" in actions or "*:*" in actions) and "*" in resources:
                return True
        return False
