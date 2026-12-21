"""Scanner engine — orchestrates check discovery, execution, and result collection."""

import logging
from collections.abc import Collection

from scanner.base_check import BaseCheck
from scanner.context import ScanContext
from scanner.errors import describe_error
from scanner.models import ScanResult, Severity
from scanner.registry import CheckRegistry

logger = logging.getLogger(__name__)


class ScannerEngine:
    """Orchestrates the scan: discover checks, filter, execute, collect findings."""

    def __init__(
        self,
        context: ScanContext,
        provider: str = "all",
        severity_threshold: Severity = Severity.LOW,
        check_ids: list[str] | None = None,
        enabled_providers: Collection[str] | None = None,
    ):
        """
        Args:
            provider: "all" or a single provider name.
            enabled_providers: Providers that have working credentials. With
                provider="all", checks for any other provider are skipped
                rather than run without a client. None means no restriction.
        """
        self._context = context
        self._provider = provider
        self._severity_threshold = severity_threshold
        self._check_ids = {c.upper() for c in check_ids} if check_ids else None
        self._enabled_providers = enabled_providers

    def run(self) -> ScanResult:
        """Execute the scan and return aggregated results."""
        all_checks = CheckRegistry.discover()
        filtered = self._filter_checks(all_checks)

        result = ScanResult()
        result.checks_run = len(filtered)
        result.errors.extend(CheckRegistry.import_errors)

        for check_cls in filtered:
            check = check_cls()
            try:
                findings = check.run(self._context)
                result.findings.extend(
                    f for f in findings if f.severity >= self._severity_threshold
                )
            except Exception as e:
                error_msg = f"Check {check.id} failed: {describe_error(e)}"
                # Reported to the user by the CLI via result.errors.
                logger.debug(error_msg, exc_info=True)
                result.errors.append(error_msg)
            result.errors.extend(getattr(check, "errors", []))

        return result

    def _filter_checks(self, checks: list[type[BaseCheck]]) -> list[type[BaseCheck]]:
        """Filter checks by provider, severity, and specific IDs."""
        filtered = []
        for check_cls in checks:
            check = check_cls()

            # Filter by provider
            if self._provider != "all" and check.cloud_provider != self._provider:
                continue
            if (
                self._enabled_providers is not None
                and check.cloud_provider not in self._enabled_providers
            ):
                continue

            # Filter by specific check IDs
            if self._check_ids and check.id.upper() not in self._check_ids:
                continue

            # Filter by severity threshold
            if check.severity < self._severity_threshold:
                continue

            filtered.append(check_cls)

        return filtered
