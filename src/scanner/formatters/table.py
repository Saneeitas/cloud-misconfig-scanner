"""Rich table formatter for human-readable terminal output."""

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from scanner.models import ScanResult, Severity

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "dark_orange",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
}


def format_table(result: ScanResult, console: Console | None = None) -> None:
    """Render scan results as a color-coded Rich table."""
    if console is None:
        console = Console()

    if not result.findings:
        # Never report a pass unless every selected check actually ran.
        if not result.incomplete:
            console.print("\n[green]✓ No findings — all checks passed.[/green]\n")
        return

    table = Table(title="Scan Findings", show_lines=True)
    table.add_column("Check ID", style="bold", min_width=11, no_wrap=True)
    table.add_column("Title / details", ratio=3, min_width=24, overflow="fold")
    table.add_column("Severity", min_width=8, no_wrap=True)
    table.add_column("Cloud", min_width=5, no_wrap=True)
    table.add_column("Resource", ratio=3, min_width=24, overflow="fold")
    table.add_column("Location", min_width=9, no_wrap=True)

    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
    findings = sorted(result.findings, key=lambda f: (order.index(f.severity), f.check_id))

    for finding in findings:
        color = SEVERITY_COLORS.get(finding.severity, "white")
        title = escape(finding.title)
        if finding.details:
            title += f"\n[dim]{escape(finding.details)}[/dim]"
        table.add_row(
            finding.check_id,
            title,
            f"[{color}]{finding.severity.value}[/{color}]",
            finding.cloud_provider.upper(),
            escape(finding.resource_id),
            finding.region,
        )

    console.print()
    console.print(table)

    # Summary
    summary = _severity_summary(result)
    console.print(f"\n[bold]Summary:[/bold] {result.checks_run} checks run, "
                  f"{len(result.findings)} findings")
    console.print(f"  Critical: {summary['Critical']} | High: {summary['High']} | "
                  f"Medium: {summary['Medium']} | Low: {summary['Low']}\n")


def _severity_summary(result: ScanResult) -> dict[str, int]:
    """Count findings by severity."""
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in result.findings:
        counts[f.severity.value] += 1
    return counts
