"""Shared helpers for AWS checks. Not a check module: it defines no BaseCheck."""

from collections.abc import Iterator
from typing import Any

from scanner.context import ScanContext


def iter_buckets(context: ScanContext) -> Iterator[tuple[str, str, Any]]:
    """Yield (bucket_name, bucket_region, s3_client_for_that_region) for every bucket.

    Bucket-level calls are sent to the bucket's own region: calling a bucket in
    an opt-in region through a us-east-1 client fails with a redirect.
    """
    assert context.aws_client is not None
    s3 = context.aws_client.service("s3")
    for bucket in s3.list_buckets().get("Buckets", []):
        region = bucket.get("BucketRegion") or context.aws_region or "us-east-1"
        yield bucket["Name"], region, context.aws_client.service("s3", region=region)


def paginate(client: Any, operation: str, result_key: str, **kwargs: Any) -> Iterator[Any]:
    """Yield every item of a paginated AWS list/describe call."""
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result_key, [])


# Ports whose exposure to the internet is a direct attack path.
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_IPV4 = "0.0.0.0/0"
OPEN_IPV6 = "::/0"


def exposed_admin_ports(from_port: int | None, to_port: int | None,
                        protocol: str) -> list[int]:
    """Admin ports covered by a rule's protocol and port range."""
    if protocol in ("-1", "all", "*"):
        return list(ADMIN_PORTS)
    if protocol.lower() not in ("tcp", "6"):
        return []
    low = 0 if from_port is None else from_port
    high = 65535 if to_port is None else to_port
    return [port for port in ADMIN_PORTS if low <= port <= high]
