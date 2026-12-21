"""Read-only cloud SDK client wrappers."""

from scanner.clients.aws_client import ReadOnlyAWSClient, ReadOnlyViolationError
from scanner.clients.azure_client import ReadOnlyAzureClient
from scanner.clients.gcp_client import ReadOnlyGCPClient

__all__ = [
    "ReadOnlyAWSClient",
    "ReadOnlyAzureClient",
    "ReadOnlyGCPClient",
    "ReadOnlyViolationError",
]
