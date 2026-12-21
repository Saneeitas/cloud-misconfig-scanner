"""Abstract base class for all misconfiguration checks."""

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from scanner.errors import describe_error
from scanner.models import Finding, Severity

if TYPE_CHECKING:
    from scanner.context import ScanContext


class BaseCheck(ABC):
    """Abstract base for all security misconfiguration checks.

    Every check must implement all abstract properties and the run() method.
    Check classes are auto-discovered from the checks/ directory — no manual
    registration required.

    A check that cannot evaluate one resource (for example AccessDenied on a
    single bucket) calls record_error() and moves on. The engine reports those
    errors, so a partly evaluated account is never shown as a clean pass.
    """

    def __init__(self) -> None:
        self.errors: list[str] = []

    @property
    @abstractmethod
    def id(self) -> str:
        """Unique check identifier (e.g., 'AWS-S3-001')."""
        ...

    @property
    @abstractmethod
    def title(self) -> str:
        """Short human-readable title."""
        ...

    @property
    @abstractmethod
    def severity(self) -> Severity:
        """Severity level of findings produced by this check."""
        ...

    @property
    @abstractmethod
    def cloud_provider(self) -> str:
        """Cloud provider this check targets: 'aws', 'azure' or 'gcp'."""
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        """What this check evaluates and why it matters."""
        ...

    @property
    @abstractmethod
    def remediation(self) -> str:
        """Concrete fix guidance referencing the actual console or CLI action."""
        ...

    @abstractmethod
    def run(self, context: "ScanContext") -> list[Finding]:
        """Execute the check and return findings.

        Args:
            context: ScanContext containing the read-only client and targeting info.

        Returns:
            List of Finding objects (empty if resource is compliant).
        """
        ...

    def finding(self, resource_id: str, region: str, details: str = "") -> Finding:
        """Build a Finding carrying this check's metadata."""
        return Finding(
            check_id=self.id,
            title=self.title,
            severity=self.severity,
            resource_id=resource_id,
            region=region,
            description=self.description,
            remediation=self.remediation,
            cloud_provider=self.cloud_provider,
            details=details,
        )

    def record_error(self, resource_id: str, exc: BaseException) -> None:
        """Note that one resource could not be evaluated, without stopping the check."""
        self.errors.append(
            f"Check {self.id} could not evaluate {resource_id}: {describe_error(exc)}"
        )
