"""CLI interface built with Click."""

import os
import sys
from typing import Any

import click
from rich.console import Console

from scanner.context import ScanContext
from scanner.engine import ScannerEngine
from scanner.errors import describe_error
from scanner.formatters import format_json, format_table
from scanner.models import ScanResult, Severity
from scanner.registry import PROVIDERS


@click.group()
def main() -> None:
    """Cloud Misconfiguration Scanner — multi-cloud security audit tool."""


@main.command()
@click.option("--provider", type=click.Choice([*PROVIDERS, "all"]), default="all",
              help="Cloud provider to scan. 'all' scans every provider with credentials.")
@click.option("--profile", default=None, help="AWS credential profile name.")
@click.option("--region", default="us-east-1", help="AWS home region for API calls.")
@click.option("--all-regions", is_flag=True,
              help="Scan regional AWS resources (security groups) in every enabled region.")
@click.option("--subscription-id", default=None, envvar="AZURE_SUBSCRIPTION_ID",
              help="Azure subscription ID. Auto-detected if you can see only one.")
@click.option("--project-id", default=None, envvar="GOOGLE_CLOUD_PROJECT",
              help="GCP project ID. Defaults to the Application Default Credentials project.")
@click.option("--output", "output_format", type=click.Choice(["table", "json"]),
              default="table", help="Output format.")
@click.option("--output-file", default=None, type=click.Path(),
              help="Write output to file (JSON mode).")
@click.option("--severity-threshold", default="low",
              type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
              help="Filter findings below this severity.")
@click.option("--checks", default=None,
              help="Comma-separated check IDs to run (e.g., AWS-S3-001,AWS-IAM-001).")
def scan(provider: str, profile: str | None, region: str, all_regions: bool,
         subscription_id: str | None, project_id: str | None, output_format: str,
         output_file: str | None, severity_threshold: str, checks: str | None) -> None:
    """Run security misconfiguration checks against cloud resources."""
    console = Console(stderr=True)
    threshold = Severity.from_string(severity_threshold)
    check_ids = [c.strip() for c in checks.split(",") if c.strip()] if checks else None

    requested = list(PROVIDERS) if provider == "all" else [provider]
    context = ScanContext()
    targets: dict[str, dict[str, Any]] = {}
    connection_errors: list[str] = []

    connectors = {
        "aws": lambda: _connect_aws(context, profile, region, all_regions, console),
        "azure": lambda: _connect_azure(context, subscription_id),
        "gcp": lambda: _connect_gcp(context, project_id),
    }
    for name in requested:
        try:
            targets[name] = connectors[name]()
        except Exception as e:  # noqa: BLE001 - any SDK/auth failure means "not connected"
            message = _first_line(e)
            if provider == "all":
                console.print(f"Skipping {name}: no usable credentials ({message})",
                              style="yellow", markup=False)
            else:
                connection_errors.append(f"Could not connect to {name}: {message}")
            continue
        identity = ", ".join(f"{k}={v}" for k, v in targets[name].items() if v)
        console.print(f"[bold]{name.upper()}[/bold] {identity}", highlight=False)

    engine = ScannerEngine(
        context=context,
        provider=provider,
        severity_threshold=threshold,
        check_ids=check_ids,
        enabled_providers=set(targets),
    )

    console.print(f"[bold]Scanning {', '.join(targets) or 'nothing'}...[/bold]")
    result = engine.run()
    result.errors[:0] = connection_errors
    skipped = [p for p in requested if p not in targets]

    # Output
    if output_format == "table":
        format_table(result, Console())
    else:
        json_str = format_json(result, provider, region, targets=targets, skipped=skipped)
        if output_file:
            with open(output_file, "w") as f:
                f.write(json_str)
            console.print(f"Results written to {output_file}")
        else:
            click.echo(json_str)

    _warn_if_incomplete(result, console)

    # Exit codes for CI gating: 1 = findings, 2 = no findings but the scan
    # can't be trusted, 0 = every selected check ran and found nothing.
    if result.findings:
        sys.exit(1)
    if result.incomplete:
        sys.exit(2)
    sys.exit(0)


def _warn_if_incomplete(result: ScanResult, console: Console) -> None:
    """Tell the user when a scan did not evaluate everything it was asked to."""
    if not result.incomplete:
        return
    if result.checks_run == 0:
        console.print("Scan incomplete: no checks ran, so nothing was evaluated.",
                      style="bold yellow", markup=False)
    else:
        console.print(f"Scan incomplete: {len(result.errors)} error(s) across "
                      f"{result.checks_run} checks, so results may be missing.",
                      style="bold yellow", markup=False)
    for error in result.errors:
        console.print(f"  {error}", style="yellow", markup=False)


def _first_line(exc: BaseException) -> str:
    return describe_error(exc)


def _connect_aws(context: ScanContext, profile: str | None, region: str,
                 all_regions: bool, console: Console) -> dict[str, Any]:
    """Create the AWS client and prove the credentials work with STS."""
    import boto3

    from scanner.clients.aws_client import ReadOnlyAWSClient

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    client = ReadOnlyAWSClient(session=session, region=region)
    identity = client.service("sts").get_caller_identity()

    context.aws_client = client
    context.aws_region = region
    context.aws_account_id = identity["Account"]
    if all_regions:
        regions = client.service("ec2").describe_regions().get("Regions", [])
        context.aws_regions = sorted(r["RegionName"] for r in regions)

    if identity["Arn"].endswith(":root"):
        console.print("Warning: scanning with root user credentials. Use a dedicated "
                      "read-only IAM role instead (see README, Least-privilege access).",
                      style="bold red", markup=False)
    return {"account": identity["Account"], "identity": identity["Arn"], "region": region,
            "regions": len(context.regions)}


def _connect_azure(context: ScanContext, subscription_id: str | None) -> dict[str, Any]:
    """Create the Azure client, prove the credential works, pick the subscription."""
    from azure.identity import DefaultAzureCredential

    from scanner.clients.azure_client import ARM_SCOPE, ReadOnlyAzureClient, list_subscriptions

    credential = DefaultAzureCredential(exclude_interactive_browser_credential=True)
    credential.get_token(ARM_SCOPE)

    if not subscription_id:
        subscriptions = list_subscriptions(credential)
        if len(subscriptions) != 1:
            listed = ", ".join(f"{sid} ({name})" for sid, name in subscriptions) or "none"
            raise click.UsageError(
                f"found {len(subscriptions)} subscriptions, pass --subscription-id. "
                f"Visible: {listed}"
            )
        subscription_id = subscriptions[0][0]

    context.azure_client = ReadOnlyAzureClient(credential=credential,
                                               subscription_id=subscription_id)
    context.azure_subscription_id = subscription_id
    return {"subscription": subscription_id}


def _connect_gcp(context: ScanContext, project_id: str | None) -> dict[str, Any]:
    """Load Application Default Credentials and resolve the project."""
    import google.auth
    from google.auth.transport.requests import Request

    from scanner.clients.gcp_client import ReadOnlyGCPClient

    credentials, default_project = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"]
    )
    credentials.refresh(Request())
    project = project_id or default_project or os.environ.get("CLOUDSDK_CORE_PROJECT")
    if not project:
        raise click.UsageError("no project found, pass --project-id")

    context.gcp_client = ReadOnlyGCPClient(credentials=credentials, project_id=project)
    context.gcp_project_id = project
    identity = getattr(credentials, "service_account_email", None)
    return {"project": project, "identity": identity}
