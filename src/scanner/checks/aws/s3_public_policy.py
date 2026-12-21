"""AWS-S3-001: S3 bucket policy allows public/wildcard principal access.

An Allow statement with Principal: "*" or Principal: {"AWS": "*"} can grant
access to any authenticated or anonymous caller on the internet, exposing the
bucket's data to anyone who finds it.

Deny statements are skipped because a Deny with a wildcard principal restricts
access (for example, the standard enforce-TLS policy). Allow statements with a
Condition are still flagged: only some conditions limit who can call, so they
need human review.

This check was derived from the S3 hardening phase of the AWS security lab,
where bucket policies were locked to specific IAM principal ARNs only.
"""

import json

from botocore.exceptions import ClientError

from scanner.base_check import BaseCheck
from scanner.checks.aws._helpers import iter_buckets
from scanner.clients.aws_client import aws_error_code
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class S3PublicPolicyCheck(BaseCheck):
    """Detects S3 buckets with bucket policies allowing public/wildcard access."""

    @property
    def id(self) -> str:
        return "AWS-S3-001"

    @property
    def title(self) -> str:
        return "S3 bucket policy allows public/wildcard principal access"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "The bucket policy contains a statement with Principal set to '*' or "
            "'{\"AWS\": \"*\"}', granting access to any entity. This can lead to "
            "unauthorized data access or exfiltration."
        )

    @property
    def remediation(self) -> str:
        return (
            "Replace wildcard principals with specific IAM ARNs in the bucket policy. "
            "AWS Console: S3 > Bucket > Permissions > Bucket Policy. "
            "CLI: aws s3api put-bucket-policy --bucket <name> --policy <file>"
        )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.aws_client:
            return findings

        for bucket_name, region, s3 in iter_buckets(context):
            arn = f"arn:aws:s3:::{bucket_name}"
            try:
                policy_response = s3.get_bucket_policy(Bucket=bucket_name)
            except ClientError as e:
                if aws_error_code(e) != "NoSuchBucketPolicy":
                    self.record_error(arn, e)
                continue

            policy = json.loads(policy_response["Policy"])
            statements = policy.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]

            for statement in statements:
                if statement.get("Effect") != "Allow":
                    continue
                if self._is_public_principal(statement.get("Principal", {})):
                    details = f"Sid {statement['Sid']}" if statement.get("Sid") else ""
                    if statement.get("Condition"):
                        details = (details + "; " if details else "") + (
                            "has a Condition, review whether it limits callers"
                        )
                    findings.append(self.finding(arn, region, details))
                    break  # One finding per bucket is enough

        return findings

    @staticmethod
    def _is_public_principal(principal) -> bool:
        """Check if the principal is a wildcard (public)."""
        if principal == "*":
            return True
        if isinstance(principal, dict):
            aws_value = principal.get("AWS", "")
            if aws_value == "*" or (isinstance(aws_value, list) and "*" in aws_value):
                return True
        return False
