"""Scan context — runtime state passed to each check."""

from dataclasses import dataclass, field

from scanner.clients.aws_client import ReadOnlyAWSClient
from scanner.clients.azure_client import ReadOnlyAzureClient
from scanner.clients.gcp_client import ReadOnlyGCPClient


@dataclass
class ScanContext:
    """Runtime context provided to each check's run() method.

    Contains the read-only client(s) and targeting information.
    Checks access only the client for their provider.
    """

    aws_client: ReadOnlyAWSClient | None = None
    azure_client: ReadOnlyAzureClient | None = None
    gcp_client: ReadOnlyGCPClient | None = None
    aws_region: str | None = None
    aws_account_id: str | None = None
    # Regions scanned by regional checks (EC2, CloudTrail). Defaults to aws_region.
    aws_regions: list[str] = field(default_factory=list)
    azure_subscription_id: str | None = None
    gcp_project_id: str | None = None

    @property
    def regions(self) -> list[str]:
        """Regions regional AWS checks should cover."""
        if self.aws_regions:
            return self.aws_regions
        return [self.aws_region] if self.aws_region else []
