"""AWS-EC2-001: Security group allows SSH (22) or RDP (3389) from the internet.

Internet-wide scanners find an exposed admin port within minutes of an
instance launching, and then credential-stuff or exploit it. Remote admin
should go through SSM Session Manager, EC2 Instance Connect Endpoint, or a VPN,
so no security group needs 0.0.0.0/0 or ::/0 on these ports.

Rules with protocol -1 (all traffic) and port ranges that include 22 or 3389
count as exposure too, because they are the usual way this slips through review.
"""

from botocore.exceptions import BotoCoreError, ClientError

from scanner.base_check import BaseCheck
from scanner.checks.aws._helpers import (
    ADMIN_PORTS,
    OPEN_IPV4,
    OPEN_IPV6,
    exposed_admin_ports,
    paginate,
)
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class EC2OpenAdminPortsCheck(BaseCheck):
    """Detects security groups exposing SSH or RDP to 0.0.0.0/0 or ::/0."""

    @property
    def id(self) -> str:
        return "AWS-EC2-001"

    @property
    def title(self) -> str:
        return "Security group allows SSH/RDP from the internet"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    @property
    def cloud_provider(self) -> str:
        return "aws"

    @property
    def description(self) -> str:
        return (
            "An inbound security group rule allows port 22 (SSH) or 3389 (RDP) from "
            "0.0.0.0/0 or ::/0. Any host on the internet can attempt to log in or "
            "exploit the service on every instance using this group."
        )

    @property
    def remediation(self) -> str:
        return (
            "Remove the rule, or restrict its source to known CIDRs. Prefer SSM Session "
            "Manager so no inbound admin port is needed. AWS Console: EC2 > Security "
            "Groups > Inbound rules > Edit. CLI: aws ec2 revoke-security-group-ingress "
            "--group-id <sg-id> --protocol tcp --port 22 --cidr 0.0.0.0/0"
        )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.aws_client:
            return findings

        for region in context.regions:
            ec2 = context.aws_client.service("ec2", region=region)
            try:
                groups = list(paginate(ec2, "describe_security_groups", "SecurityGroups"))
            except (ClientError, BotoCoreError) as e:
                self.record_error(f"security groups in {region}", e)
                continue

            for group in groups:
                exposures = self._exposures(group.get("IpPermissions", []))
                if exposures:
                    arn = (f"arn:aws:ec2:{region}:{group.get('OwnerId', '')}:"
                           f"security-group/{group['GroupId']}")
                    details = f"{group.get('GroupName', '')}: " + ", ".join(exposures)
                    findings.append(self.finding(arn, region, details))

        return findings

    @staticmethod
    def _exposures(permissions: list[dict]) -> list[str]:
        exposures: set[str] = set()
        for rule in permissions:
            ports = exposed_admin_ports(
                rule.get("FromPort"), rule.get("ToPort"), str(rule.get("IpProtocol", ""))
            )
            if not ports:
                continue
            sources = [r.get("CidrIp") for r in rule.get("IpRanges", [])]
            sources += [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])]
            for source in (OPEN_IPV4, OPEN_IPV6):
                if source in sources:
                    exposures.update(f"{ADMIN_PORTS[p]} ({p}) from {source}" for p in ports)
        return sorted(exposures)
