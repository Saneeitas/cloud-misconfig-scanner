"""AWS-S3-003: S3 bucket has server access logging disabled.

Server access logging records all requests made to a bucket. Without it,
there's no visibility into who accessed what data and when — making incident
investigation and compliance auditing impossible.

Derived from the S3 phase where access logging to a dedicated log bucket
was configured as a core security control.
"""

from botocore.exceptions import ClientError

from scanner.base_check import BaseCheck
from scanner.checks.aws._helpers import iter_buckets
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class S3LoggingCheck(BaseCheck):
    """Detects S3 buckets without server access logging enabled."""

    @property
    def id(self) -> str:
        return "AWS-S3-003"

    @property
    def title(self) -> str:
        return "S3 bucket server access logging is disabled"

    @property
    def severity(self) -> Severity:
        return Severity.MEDIUM

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "The bucket does not have server access logging enabled. Without logging, "
            "there is no record of data access for security auditing or incident response."
        )

    @property
    def remediation(self) -> str:
        return (
            "Enable server access logging targeting a dedicated log bucket. "
            "AWS Console: S3 > Bucket > Properties > Server access logging > Enable. "
            "CLI: aws s3api put-bucket-logging --bucket <name> "
            "--bucket-logging-status '{\"LoggingEnabled\":{...}}'"
        )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.aws_client:
            return findings

        for bucket_name, region, s3 in iter_buckets(context):
            arn = f"arn:aws:s3:::{bucket_name}"
            try:
                logging_config = s3.get_bucket_logging(Bucket=bucket_name)
            except ClientError as e:
                self.record_error(arn, e)
                continue
            if "LoggingEnabled" not in logging_config:
                findings.append(self.finding(arn, region))

        return findings
