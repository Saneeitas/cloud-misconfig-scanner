"""JSON formatter for machine-readable output."""

import json
from datetime import UTC, datetime
from typing import Any

from scanner.models import ScanResult

# 1.1 added metadata.targets, metadata.skipped_providers and findings[].details.
# Changes are additive only, so 1.0 consumers keep working.
SCHEMA_VERSION = "1.1"


def format_json(result: ScanResult, provider: str, region: str = "",
                targets: dict[str, dict[str, Any]] | None = None,
                skipped: list[str] | None = None) -> str:
    """Render scan results as a stable JSON schema.

    The schema is versioned so downstream consumers (CI pipelines, dashboards)
    can rely on a stable contract.
    """
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in result.findings:
        severity_counts[f.severity.value.lower()] += 1

    output = {
        "version": SCHEMA_VERSION,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "provider": provider,
            "region": region,
            "targets": targets or {},
            "skipped_providers": skipped or [],
            "checks_run": result.checks_run,
            "findings_count": severity_counts,
            "total_findings": len(result.findings),
        },
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors,
    }

    return json.dumps(output, indent=2, default=str)
