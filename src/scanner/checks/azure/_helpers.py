"""Shared helpers for Azure checks. Not a check module: it defines no BaseCheck."""

from typing import Any

# Well-known built-in role definition IDs (identical in every tenant).
OWNER_ROLE_ID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
CONTRIBUTOR_ROLE_ID = "b24988ac-6180-42a0-ab88-20f7382dd24c"
USER_ACCESS_ADMIN_ROLE_ID = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"

# NSG source values that mean "anywhere on the internet".
OPEN_SOURCES = {"*", "0.0.0.0", "0.0.0.0/0", "::/0", "internet", "any"}  # noqa: S104 - compared, never bound


def prop(resource: Any, name: str, default: Any = None) -> Any:
    """Read a property whether the SDK model nests it under .properties or not.

    Older azure-mgmt models flatten properties onto the resource; newer
    generated models keep them under .properties. Reading both keeps the
    checks working across SDK versions.
    """
    properties = getattr(resource, "properties", None)
    if properties is not None and getattr(properties, name, None) is not None:
        return getattr(properties, name)
    value = getattr(resource, name, None)
    return default if value is None else value


def enum_value(value: Any) -> str:
    """Normalize SDK enums and plain strings to a lowercase string."""
    return str(getattr(value, "value", value) or "").lower()


def port_spec_covers(spec: str, port: int) -> bool:
    """True if an NSG port spec ("*", "22", "20-30") includes the port."""
    spec = spec.strip()
    if spec in ("*", ""):
        return spec == "*"
    if "-" in spec:
        low, high = spec.split("-", 1)
        return int(low) <= port <= int(high)
    return int(spec) == port
