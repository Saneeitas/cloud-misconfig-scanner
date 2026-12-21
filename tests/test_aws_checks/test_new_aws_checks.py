"""EC2, CloudTrail and root-user checks, plus per-resource error reporting."""

from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError

from scanner.checks.aws.cloudtrail_multi_region import CloudTrailMultiRegionCheck
from scanner.checks.aws.ec2_open_admin_ports import EC2OpenAdminPortsCheck
from scanner.checks.aws.iam_root_account import RootAccessKeysCheck, RootNoMFACheck
from scanner.checks.aws.s3_encryption import S3EncryptionCheck
from scanner.checks.aws.s3_versioning import S3VersioningCheck
from scanner.context import ScanContext

REGION = "us-east-1"


@pytest.fixture
def ec2(aws):
    return boto3.client("ec2", region_name=REGION)


def security_group(ec2, *permissions):
    vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    group_id = ec2.create_security_group(
        GroupName="web", Description="test", VpcId=vpc_id
    )["GroupId"]
    if permissions:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=list(permissions))
    return group_id


def tcp(from_port, to_port, cidr="0.0.0.0/0"):
    rule = {"IpProtocol": "tcp", "FromPort": from_port, "ToPort": to_port}
    if ":" in cidr:
        rule["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
    else:
        rule["IpRanges"] = [{"CidrIp": cidr}]
    return rule


# --- AWS-EC2-001 -----------------------------------------------------------


@pytest.mark.parametrize(
    ("permission", "expected"),
    [
        (tcp(22, 22), "SSH (22) from 0.0.0.0/0"),
        (tcp(3389, 3389), "RDP (3389) from 0.0.0.0/0"),
        (tcp(22, 22, "::/0"), "SSH (22) from ::/0"),
        (tcp(0, 65535), "RDP (3389) from 0.0.0.0/0"),
        ({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, "SSH (22) from 0.0.0.0/0"),
    ],
    ids=["ssh", "rdp", "ssh-ipv6", "port-range", "all-traffic"],
)
def test_ec2_flags_admin_ports_open_to_internet(ec2, context, permission, expected):
    group_id = security_group(ec2, permission)

    findings = EC2OpenAdminPortsCheck().run(context)

    assert len(findings) == 1
    assert findings[0].resource_id.endswith(f"security-group/{group_id}")
    assert expected in findings[0].details


@pytest.mark.parametrize(
    "permission",
    [tcp(22, 22, "10.0.0.0/8"), tcp(443, 443), {"IpProtocol": "udp", "FromPort": 22,
                                                 "ToPort": 22,
                                                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    ids=["ssh-private-cidr", "https-public", "udp-22"],
)
def test_ec2_ignores_safe_rules(ec2, context, permission):
    security_group(ec2, permission)

    assert EC2OpenAdminPortsCheck().run(context) == []


def test_ec2_scans_every_configured_region(aws, context):
    west = boto3.client("ec2", region_name="eu-west-1")
    security_group(west, tcp(22, 22))
    context.aws_regions = [REGION, "eu-west-1"]

    findings = EC2OpenAdminPortsCheck().run(context)

    assert [f.region for f in findings] == ["eu-west-1"]


# --- AWS-CT-001 ------------------------------------------------------------


@pytest.fixture
def cloudtrail(s3):
    s3.create_bucket(Bucket="trail-logs")
    return boto3.client("cloudtrail", region_name=REGION)


def test_cloudtrail_flags_account_without_trails(context):
    findings = CloudTrailMultiRegionCheck().run(context)

    assert len(findings) == 1
    assert findings[0].details == "No trails exist"


def test_cloudtrail_passes_with_logging_multi_region_trail(cloudtrail, context):
    cloudtrail.create_trail(Name="org", S3BucketName="trail-logs", IsMultiRegionTrail=True)
    cloudtrail.start_logging(Name="org")

    assert CloudTrailMultiRegionCheck().run(context) == []


def test_cloudtrail_flags_stopped_multi_region_trail(cloudtrail, context):
    cloudtrail.create_trail(Name="org", S3BucketName="trail-logs", IsMultiRegionTrail=True)

    findings = CloudTrailMultiRegionCheck().run(context)

    assert len(findings) == 1
    assert "org: not logging" in findings[0].details


def test_cloudtrail_flags_single_region_trail(cloudtrail, context):
    cloudtrail.create_trail(Name="local", S3BucketName="trail-logs")
    cloudtrail.start_logging(Name="local")

    findings = CloudTrailMultiRegionCheck().run(context)

    assert len(findings) == 1
    assert "local: single-region" in findings[0].details


# --- AWS-IAM-003 / AWS-IAM-004 ---------------------------------------------


def summary_context(**summary):
    iam = MagicMock()
    iam.get_account_summary.return_value = {"SummaryMap": summary}
    client = MagicMock()
    client.service.return_value = iam
    return ScanContext(aws_client=client, aws_account_id="111122223333")


def test_root_access_keys_are_flagged():
    findings = RootAccessKeysCheck().run(summary_context(AccountAccessKeysPresent=1))

    assert [f.resource_id for f in findings] == ["arn:aws:iam::111122223333:root"]


def test_no_root_access_keys_passes():
    assert RootAccessKeysCheck().run(summary_context(AccountAccessKeysPresent=0)) == []


def test_root_without_mfa_is_flagged():
    assert len(RootNoMFACheck().run(summary_context(AccountMFAEnabled=0))) == 1


def test_root_with_mfa_passes():
    assert RootNoMFACheck().run(summary_context(AccountMFAEnabled=1)) == []


# --- Per-resource errors ---------------------------------------------------


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "Operation")


class FailingS3:
    """Wraps a real moto S3 client, failing one operation with a given error."""

    def __init__(self, real, operation, code):
        self._real, self._operation, self._code = real, operation, code

    def __getattr__(self, name):
        if name == self._operation:
            def fail(**_kwargs):
                raise client_error(self._code)
            return fail
        return getattr(self._real, name)


def failing_context(context, operation, code):
    real_service = context.aws_client.service

    def service(name, region=None):
        proxy = real_service(name, region=region)
        return FailingS3(proxy, operation, code) if name == "s3" else proxy

    context.aws_client.service = service
    return context


def test_access_denied_on_a_bucket_is_reported_not_skipped(s3, context):
    s3.create_bucket(Bucket="locked")
    check = S3VersioningCheck()

    findings = check.run(failing_context(context, "get_bucket_versioning", "AccessDenied"))

    assert findings == []
    assert check.errors == [
        "Check AWS-S3-002 could not evaluate arn:aws:s3:::locked: "
        "An error occurred (AccessDenied) when calling the Operation operation: AccessDenied"
    ]


def test_encryption_access_denied_is_an_error_not_a_finding(s3, context):
    s3.create_bucket(Bucket="locked")
    check = S3EncryptionCheck()

    findings = check.run(failing_context(context, "get_bucket_encryption", "AccessDenied"))

    assert findings == []
    assert len(check.errors) == 1


def test_missing_encryption_config_is_still_a_finding(s3, context):
    s3.create_bucket(Bucket="plain")
    check = S3EncryptionCheck()

    findings = check.run(failing_context(
        context, "get_bucket_encryption", "ServerSideEncryptionConfigurationNotFoundError"
    ))

    assert [f.details for f in findings] == ["No default encryption configured"]
    assert check.errors == []
