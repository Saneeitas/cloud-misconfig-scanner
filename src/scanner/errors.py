"""Turn SDK exceptions into one-line, actionable error messages.

Raw SDK errors are written for SDK developers: a GCP HttpError, for example,
prints the request URL and a JSON dump of every error detail. Scan output
needs one line saying what couldn't be read and how to fix it.
"""


def describe_error(exc: BaseException) -> str:
    """One-line description of an exception, with a fix where one is known."""
    gcp = _describe_gcp_http_error(exc)
    if gcp:
        return gcp
    text = str(exc).strip()
    return text.splitlines()[0] if text else type(exc).__name__


def _describe_gcp_http_error(exc: BaseException) -> str | None:
    """Describe a googleapiclient HttpError (duck-typed, so no Google import)."""
    status = getattr(exc, "status_code", None)
    if status is None or not hasattr(exc, "error_details"):
        return None

    details = exc.error_details if isinstance(exc.error_details, list) else []
    for detail in details:
        if not isinstance(detail, dict) or detail.get("reason") != "SERVICE_DISABLED":
            continue
        metadata = detail.get("metadata", {})
        service = metadata.get("service", "the API")
        title = metadata.get("serviceTitle", service)
        project = str(metadata.get("consumer", "")).removeprefix("projects/")
        where = f" in project {project}" if project else ""
        project_flag = f" --project={project}" if project else ""
        return (f"{title} is disabled{where}. Enable it with: "
                f"gcloud services enable {service}{project_flag}")

    reason = str(getattr(exc, "reason", "") or "").strip()
    return f"HTTP {status}: {reason.splitlines()[0] if reason else 'request failed'}"
