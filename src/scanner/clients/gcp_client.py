"""Read-only GCP client wrapper.

GCP checks use the discovery-based google-api-python-client, which returns
plain dicts. That keeps the read-only boundary tight: the higher-level
google-cloud-* libraries return objects such as Bucket that carry their own
.delete() methods, so a proxy around the client would leak.

A discovery Resource has two kinds of attribute:
  * collections, such as compute.firewalls(), which return another Resource
  * methods, such as firewalls().list(...), which return an HttpRequest

The proxy wraps every collection it hands out, so the read-only check applies
at every level, and only lets through methods named get*, list* or
aggregatedList* (plus their generated *_next pagination helpers).
"""

from collections.abc import Iterator
from typing import Any

from scanner.clients.aws_client import ReadOnlyViolationError

# Collections whose read methods return customer data rather than configuration.
GCP_SENSITIVE_COLLECTIONS = frozenset({"objects"})


class ReadOnlyGCPResourceProxy:
    """Proxy over a googleapiclient Resource that only exposes read methods."""

    ALLOWED_PREFIXES = ("get", "list", "aggregatedList")

    def __init__(self, raw_resource: object):
        self._raw_resource = raw_resource

    def _collections(self) -> set[str]:
        description = vars(self._raw_resource).get("_resourceDesc") or {}
        return set(description.get("resources", {}))

    def __getattr__(self, name: str) -> Any:
        if name in self._collections():
            if name in GCP_SENSITIVE_COLLECTIONS:
                raise ReadOnlyViolationError(
                    f"Collection '{name}' holds customer data. "
                    "A configuration scanner never needs to read it."
                )
            factory = getattr(self._raw_resource, name)
            return lambda *args, **kwargs: ReadOnlyGCPResourceProxy(factory(*args, **kwargs))

        if not name.startswith(self.ALLOWED_PREFIXES):
            raise ReadOnlyViolationError(
                f"Method '{name}' is not a read-only operation. "
                f"Only methods starting with {self.ALLOWED_PREFIXES} are allowed. "
                f"This scanner is strictly read-only by design."
            )
        return getattr(self._raw_resource, name)


class ReadOnlyGCPClient:
    """Builds read-only proxies for GCP REST APIs.

    Usage:
        client = ReadOnlyGCPClient(credentials, project_id="my-project")
        compute = client.service("compute", "v1")
        compute.firewalls().list(project="my-project").execute()   # Works
        compute.firewalls().delete(...)                            # Raises
    """

    def __init__(self, credentials: Any = None, project_id: str = ""):
        self._credentials = credentials
        self._project_id = project_id
        self._services: dict[tuple[str, str], ReadOnlyGCPResourceProxy] = {}

    @property
    def project_id(self) -> str:
        return self._project_id

    def service(self, api: str, version: str) -> ReadOnlyGCPResourceProxy:
        """Get a read-only proxy for a GCP API, for example ("compute", "v1")."""
        key = (api, version)
        if key not in self._services:
            from googleapiclient.discovery import build

            raw = build(api, version, credentials=self._credentials, cache_discovery=False)
            self._services[key] = ReadOnlyGCPResourceProxy(raw)
        return self._services[key]


def paginate(collection: Any, items_key: str, method: str = "list",
             **kwargs: Any) -> Iterator[dict[str, Any]]:
    """Yield every item from a paged GCP list call, following list_next."""
    request = getattr(collection, method)(**kwargs)
    next_page = getattr(collection, f"{method}_next", None)
    while request is not None:
        response = request.execute()
        yield from response.get(items_key, [])
        request = next_page(request, response) if next_page else None


def gcp_api_disabled(exc: BaseException) -> bool:
    """True if the error means the API is not enabled in the project.

    A disabled API can hold no resources, so the check has nothing to evaluate.
    """
    content = getattr(exc, "content", b"") or b""
    if isinstance(content, bytes):
        content = content.decode("utf-8", "replace")
    return "SERVICE_DISABLED" in content or "accessNotConfigured" in content
