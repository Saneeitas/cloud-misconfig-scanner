"""Read-only AWS client wrapper.

This module provides the architectural enforcement of the read-only guarantee.
Check implementations receive a ReadOnlyAWSClient instance and can ONLY call
methods that begin with allowed prefixes (describe_, get_, list_, head_).

Any attempt to call a mutating method (create_, put_, delete_, update_, etc.)
raises ReadOnlyViolationError immediately, preventing accidental modifications.

"Read" is not the same as "harmless": some read APIs return secrets or customer
data (get_secret_value, get_object, get_password_data). Those are blocked by a
denylist on top of the allowlist, because a misconfiguration scanner never needs
to see the data itself, only the configuration around it.
"""

from typing import Any

import boto3
from botocore.exceptions import ClientError


class ReadOnlyViolationError(Exception):
    """Raised when a check attempts to call a non-read-only API method."""


# Read-prefixed methods that return secrets, credentials, or customer data.
AWS_SENSITIVE_METHODS = frozenset({
    "get_secret_value",            # Secrets Manager plaintext
    "get_parameter",               # SSM, may decrypt SecureString
    "get_parameters",
    "get_parameters_by_path",
    "get_object",                  # S3 object contents
    "get_object_torrent",
    "get_password_data",           # EC2 Windows admin password
    "get_session_token",           # STS credential minting
    "get_federation_token",
    "get_authorization_token",     # ECR registry credentials
    "get_credentials_for_identity",
    "get_open_id_token",
    "get_role_credentials",
})


class ReadOnlyServiceProxy:
    """Proxy that intercepts all calls and blocks non-read methods.

    This is the enforcement layer — it sits between check code and the
    actual boto3 client, filtering method access by name prefix.
    """

    ALLOWED_PREFIXES = ("describe_", "get_", "list_", "head_")
    SENSITIVE_METHODS = AWS_SENSITIVE_METHODS

    def __init__(self, raw_client: object):
        self._raw_client = raw_client

    def __getattr__(self, name: str) -> Any:
        self._check_allowed(name)
        if name == "get_paginator":
            # A paginator runs whichever operation it is named after, so the
            # operation name gets the same check as a direct call.
            def get_paginator(operation_name: str) -> Any:
                self._check_allowed(operation_name)
                return self._raw_client.get_paginator(operation_name)  # type: ignore[attr-defined]

            return get_paginator
        return getattr(self._raw_client, name)

    def _check_allowed(self, name: str) -> None:
        if not name.startswith(self.ALLOWED_PREFIXES):
            raise ReadOnlyViolationError(
                f"Method '{name}' is not a read-only operation. "
                f"Only methods starting with {self.ALLOWED_PREFIXES} are allowed. "
                f"This scanner is strictly read-only by design."
            )
        if name in self.SENSITIVE_METHODS:
            raise ReadOnlyViolationError(
                f"Method '{name}' returns secrets or customer data. "
                "A configuration scanner never needs to read them."
            )


class ReadOnlyAWSClient:
    """Wraps a boto3 session and exposes only read-style API methods.

    Usage:
        client = ReadOnlyAWSClient(session=boto3.Session(profile_name="..."), region="us-east-1")
        s3 = client.service("s3")
        buckets = s3.list_buckets()       # Works
        s3.delete_bucket(Bucket="x")      # Raises ReadOnlyViolationError
    """

    def __init__(self, session: boto3.Session | None = None, region: str = "us-east-1"):
        self._session = session or boto3.Session()
        self._region = region
        self._clients: dict[tuple[str, str], ReadOnlyServiceProxy] = {}

    @property
    def region(self) -> str:
        return self._region

    def service(self, service_name: str, region: str | None = None) -> ReadOnlyServiceProxy:
        """Get a read-only proxy for an AWS service, optionally in another region."""
        key = (service_name, region or self._region)
        if key not in self._clients:
            raw_client = self._session.client(service_name, region_name=key[1])  # type: ignore[call-overload]
            self._clients[key] = ReadOnlyServiceProxy(raw_client)
        return self._clients[key]


def aws_error_code(exc: BaseException) -> str | None:
    """Return the AWS error code of a botocore ClientError, or None."""
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code")
    return None
