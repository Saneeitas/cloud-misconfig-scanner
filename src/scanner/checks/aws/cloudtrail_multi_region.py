"""AWS-CT-001: No multi-region CloudTrail trail is logging.

CloudTrail is the account's audit log of API calls. Without a multi-region
trail, activity in regions you don't use, which is where attackers often spin
up resources, leaves no trace, and incident response has nothing to work from.

A trail only counts if it is multi-region, currently logging, and records
management events. A trail that exists but was stopped (StopLogging is a
classic step in an attacker's playbook) does not count.
"""

from botocore.exceptions import BotoCoreError, ClientError

from scanner.base_check import BaseCheck
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class CloudTrailMultiRegionCheck(BaseCheck):
    """Detects accounts with no logging, multi-region CloudTrail trail."""

    @property
    def id(self) -> str:
        return "AWS-CT-001"

    @property
    def title(self) -> str:
        return "No multi-region CloudTrail trail is logging"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "The account has no CloudTrail trail that is multi-region, logging, and "
            "recording management events. API activity in some or all regions is not "
            "being recorded, leaving no audit trail for incident response."
        )

    @property
    def remediation(self) -> str:
        return (
            "Create a multi-region trail that logs management events to a dedicated, "
            "access-restricted S3 bucket. AWS Console: CloudTrail > Trails > Create trail. "
            "CLI: aws cloudtrail create-trail --name org-trail --s3-bucket-name <bucket> "
            "--is-multi-region-trail && aws cloudtrail start-logging --name org-trail"
        )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.aws_client:
            return []

        cloudtrail = context.aws_client.service("cloudtrail")
        # includeShadowTrails returns multi-region trails created in other regions.
        trails = cloudtrail.describe_trails(includeShadowTrails=True).get("trailList", [])

        problems = []
        for trail in trails:
            name = trail.get("Name", trail.get("TrailARN", "unknown"))
            if not trail.get("IsMultiRegionTrail"):
                problems.append(f"{name}: single-region")
                continue
            if self._is_active(context, trail):
                return []
            problems.append(f"{name}: not logging management events")

        account = context.aws_account_id or ""
        resource = f"arn:aws:cloudtrail:{context.aws_region}:{account}:trail/*"
        details = "; ".join(problems) if problems else "No trails exist"
        return [self.finding(resource, "global", details)]

    def _is_active(self, context: ScanContext, trail: dict) -> bool:
        """True if the trail is logging and captures management events."""
        assert context.aws_client is not None
        home = context.aws_client.service("cloudtrail", region=trail.get("HomeRegion"))
        arn = trail["TrailARN"]
        try:
            if not home.get_trail_status(Name=arn).get("IsLogging"):
                return False
            selectors = home.get_event_selectors(TrailName=arn)
        except (ClientError, BotoCoreError) as e:
            self.record_error(arn, e)
            return False

        if selectors.get("AdvancedEventSelectors"):
            return any(
                field.get("Field") == "eventCategory" and "Management" in field.get("Equals", [])
                for selector in selectors["AdvancedEventSelectors"]
                for field in selector.get("FieldSelectors", [])
            )
        basic = selectors.get("EventSelectors", [])
        if not basic:
            return True  # No selectors means the default: all management events.
        return any(selector.get("IncludeManagementEvents", True) for selector in basic)
