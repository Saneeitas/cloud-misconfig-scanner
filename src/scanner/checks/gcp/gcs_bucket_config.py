"""GCP-GCS-001 / GCP-GCS-002: Cloud Storage public IAM bindings and ACL mode.

GCP-GCS-001: A bucket IAM binding to allUsers makes it readable (or worse,
writable) by anyone on the internet; allAuthenticatedUsers means anyone with
any Google account, which is no meaningful restriction. This is the GCP
equivalent of a public S3 bucket policy (CIS GCP 5.1).

GCP-GCS-002: With uniform bucket-level access off, every object can carry its
own ACL, so one object can be public even though the bucket's IAM policy
looks clean. Uniform access makes IAM the only authority, so auditing the
bucket policy is enough to know who can read the data (CIS GCP 5.2).
"""

from googleapiclient.errors import HttpError

from scanner.base_check import BaseCheck
from scanner.clients.gcp_client import paginate
from scanner.context import ScanContext
from scanner.models import Finding, Severity

PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")


def _buckets(context: ScanContext) -> list[dict]:
    assert context.gcp_client is not None
    storage = context.gcp_client.service("storage", "v1")
    return list(paginate(storage.buckets(), "items", project=context.gcp_project_id))


class GCSPublicBucketCheck(BaseCheck):
    """Detects buckets with IAM bindings for allUsers or allAuthenticatedUsers."""

    id = "GCP-GCS-001"
    title = "Cloud Storage bucket is publicly accessible"
    severity = Severity.CRITICAL
    cloud_provider = "gcp"
    description = (
        "The bucket's IAM policy grants a role to allUsers or allAuthenticatedUsers, "
        "so anyone on the internet (or anyone with a Google account) can access it."
    )
    remediation = (
        "Remove the public members from the bucket IAM policy and turn on public access "
        "prevention. Console: Cloud Storage > Bucket > Permissions. CLI: gcloud storage "
        "buckets remove-iam-policy-binding gs://<bucket> --member=allUsers --role=<role> "
        "&& gcloud storage buckets update gs://<bucket> --public-access-prevention"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.gcp_client:
            return findings

        storage = context.gcp_client.service("storage", "v1")
        for bucket in _buckets(context):
            name = bucket["name"]
            try:
                policy = storage.buckets().getIamPolicy(bucket=name).execute()
            except HttpError as e:
                self.record_error(f"gs://{name}", e)
                continue

            grants = [
                f"{binding['role']} to {member}"
                for binding in policy.get("bindings", [])
                for member in binding.get("members", [])
                if member in PUBLIC_MEMBERS
            ]
            if grants:
                findings.append(self.finding(
                    f"gs://{name}", bucket.get("location", "global").lower(), "; ".join(grants)
                ))

        return findings


class GCSUniformAccessCheck(BaseCheck):
    """Detects buckets with uniform bucket-level access disabled."""

    id = "GCP-GCS-002"
    title = "Cloud Storage bucket uses fine-grained ACLs"
    severity = Severity.MEDIUM
    cloud_provider = "gcp"
    description = (
        "Uniform bucket-level access is disabled, so individual objects can have their "
        "own ACLs. An object can be made public without any change to the bucket's IAM "
        "policy, which defeats bucket-level access reviews."
    )
    remediation = (
        "Enable uniform bucket-level access after moving any object ACL grants into "
        "bucket IAM. Console: Cloud Storage > Bucket > Permissions > Access control > "
        "Switch to uniform. CLI: gcloud storage buckets update gs://<bucket> "
        "--uniform-bucket-level-access"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.gcp_client:
            return []
        return [
            self.finding(f"gs://{bucket['name']}", bucket.get("location", "global").lower())
            for bucket in _buckets(context)
            if not bucket.get("iamConfiguration", {})
            .get("uniformBucketLevelAccess", {})
            .get("enabled", False)
        ]
