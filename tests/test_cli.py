"""End-to-end CLI behaviour, focused on exit codes that CI pipelines rely on."""

import json

import pytest
from click.testing import CliRunner

from scanner import cli
from scanner.cli import main

PASS_MESSAGE = "all checks passed"
INCOMPLETE_MESSAGE = "Scan incomplete"

# Checks a freshly mocked account passes. The root-user and CloudTrail checks
# are excluded because a new moto account, like a real one, fails them.
RESOURCE_CHECKS = ",".join([
    "AWS-S3-001", "AWS-S3-002", "AWS-S3-003", "AWS-S3-004",
    "AWS-IAM-001", "AWS-IAM-002", "AWS-EC2-001",
])


def scan(*args):
    return CliRunner().invoke(main, ["scan", *args])


def no_credentials(*_args, **_kwargs):
    raise RuntimeError("DefaultAzureCredential failed to retrieve a token")


@pytest.mark.usefixtures("aws")
def test_clean_scan_exits_0():
    result = scan("--provider", "aws", "--checks", RESOURCE_CHECKS)

    assert result.exit_code == 0
    assert PASS_MESSAGE in result.output


def test_findings_exit_1(s3):
    s3.create_bucket(Bucket="test-bucket")

    result = scan("--provider", "aws", "--checks", RESOURCE_CHECKS)

    assert result.exit_code == 1
    assert "7 checks run, 3 findings" in result.output


@pytest.mark.usefixtures("aws")
def test_new_account_fails_root_and_cloudtrail_checks():
    result = scan("--provider", "aws", "--checks", "AWS-IAM-004,AWS-CT-001")

    assert result.exit_code == 1
    assert "AWS-IAM-004" in result.output
    assert "AWS-CT-001" in result.output


def test_severity_threshold_hides_lower_findings(s3):
    s3.create_bucket(Bucket="test-bucket")  # Only produces Medium findings

    result = scan("--provider", "aws", "--checks", RESOURCE_CHECKS,
                  "--severity-threshold", "high")

    assert result.exit_code == 0


@pytest.mark.parametrize("output", ["table", "json"])
def test_missing_credentials_are_not_reported_as_a_pass(monkeypatch, output):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")

    result = scan("--provider", "aws", "--output", output)

    assert result.exit_code == 2
    assert PASS_MESSAGE not in result.output
    assert INCOMPLETE_MESSAGE in result.output
    assert "credentials" in result.output


def test_azure_without_credentials_is_not_reported_as_a_pass(monkeypatch):
    monkeypatch.setattr(cli, "_connect_azure", no_credentials)

    result = scan("--provider", "azure")

    assert result.exit_code == 2
    assert PASS_MESSAGE not in result.output
    assert INCOMPLETE_MESSAGE in result.output
    assert "Could not connect to azure" in result.output


@pytest.mark.usefixtures("aws")
def test_all_skips_providers_without_credentials(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_connect_azure", no_credentials)
    monkeypatch.setattr(cli, "_connect_gcp", no_credentials)
    report = tmp_path / "findings.json"

    result = scan("--provider", "all", "--checks", RESOURCE_CHECKS,
                  "--output", "json", "--output-file", str(report))

    assert result.exit_code == 0
    assert "Skipping azure" in result.output
    assert "Skipping gcp" in result.output
    metadata = json.loads(report.read_text())["metadata"]
    assert metadata["skipped_providers"] == ["azure", "gcp"]
    assert metadata["targets"]["aws"]["account"] == "123456789012"


@pytest.mark.usefixtures("aws")
def test_unknown_check_id_is_not_reported_as_a_pass():
    result = scan("--provider", "aws", "--checks", "AWS-TYPO-001")

    assert result.exit_code == 2
    assert PASS_MESSAGE not in result.output


@pytest.mark.usefixtures("aws")
def test_all_regions_scans_every_enabled_region(monkeypatch, tmp_path):
    report = tmp_path / "findings.json"

    result = scan("--provider", "aws", "--checks", "AWS-EC2-001", "--all-regions",
                  "--output", "json", "--output-file", str(report))

    assert result.exit_code == 0
    assert json.loads(report.read_text())["metadata"]["targets"]["aws"]["regions"] > 10


def test_json_output_file_follows_schema(s3, tmp_path):
    s3.create_bucket(Bucket="test-bucket")
    report = tmp_path / "findings.json"

    result = scan(
        "--provider", "aws",
        "--checks", "AWS-S3-002",
        "--output", "json",
        "--output-file", str(report),
    )

    assert result.exit_code == 1
    data = json.loads(report.read_text())
    assert data["version"] == "1.1"
    assert data["metadata"]["checks_run"] == 1
    assert data["metadata"]["total_findings"] == 1
    assert data["metadata"]["findings_count"]["medium"] == 1
    assert data["findings"][0]["check_id"] == "AWS-S3-002"
    assert data["findings"][0]["resource_id"] == "arn:aws:s3:::test-bucket"
    assert data["findings"][0]["details"] == "Status: never enabled"
    assert data["errors"] == []
