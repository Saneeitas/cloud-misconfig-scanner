"""GCP-FW-001: VPC firewall rule allows SSH (22) or RDP (3389) from the internet.

The "default" VPC that GCP creates in new projects ships with
default-allow-ssh and default-allow-rdp rules open to 0.0.0.0/0, so this is
usually present until someone deletes it. Identity-Aware Proxy TCP forwarding
(source range 35.235.240.0/20) gives admin access without exposing the ports
(CIS GCP 3.6 and 3.7).

Disabled rules are skipped. A rule with no "ports" list on tcp or "all"
covers every port, admin ports included.
"""

from googleapiclient.errors import HttpError

from scanner.base_check import BaseCheck
from scanner.clients.gcp_client import gcp_api_disabled, paginate
from scanner.context import ScanContext
from scanner.models import Finding, Severity

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_RANGES = {"0.0.0.0/0", "::/0"}


def _covers(port_spec: str, port: int) -> bool:
    if "-" in port_spec:
        low, high = port_spec.split("-", 1)
        return int(low) <= port <= int(high)
    return int(port_spec) == port


class FirewallOpenAdminPortsCheck(BaseCheck):
    """Detects ingress firewall rules exposing SSH or RDP to the internet."""

    id = "GCP-FW-001"
    title = "VPC firewall allows SSH/RDP from the internet"
    severity = Severity.HIGH
    cloud_provider = "gcp"
    description = (
        "An enabled ingress firewall rule allows port 22 (SSH) or 3389 (RDP) from "
        "0.0.0.0/0 or ::/0. Every instance the rule targets can be brute-forced or "
        "exploited from the internet."
    )
    remediation = (
        "Delete the rule or restrict its source ranges, and use IAP TCP forwarding for "
        "admin access (allow 35.235.240.0/20 only). Console: VPC network > Firewall. "
        "CLI: gcloud compute firewall-rules delete <rule>, or gcloud compute "
        "firewall-rules update <rule> --source-ranges=35.235.240.0/20"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.gcp_client:
            return findings

        compute = context.gcp_client.service("compute", "v1")
        try:
            rules = list(paginate(compute.firewalls(), "items", project=context.gcp_project_id))
        except HttpError as e:
            if gcp_api_disabled(e):
                return findings  # Compute API off: no VPCs, so no firewall rules.
            raise

        for rule in rules:
            ports = self._exposed_ports(rule)
            if ports:
                network = rule.get("network", "").rsplit("/", 1)[-1]
                details = f"network {network}: " + ", ".join(
                    f"{ADMIN_PORTS[p]} ({p})" for p in ports
                )
                findings.append(self.finding(rule.get("selfLink", rule["name"]), "global", details))

        return findings

    @staticmethod
    def _exposed_ports(rule: dict) -> list[int]:
        if rule.get("direction", "INGRESS") != "INGRESS" or rule.get("disabled"):
            return []
        if not OPEN_RANGES.intersection(rule.get("sourceRanges", [])):
            return []

        exposed: set[int] = set()
        for allowed in rule.get("allowed", []):
            protocol = str(allowed.get("IPProtocol", "")).lower()
            if protocol not in ("tcp", "all", "6"):
                continue
            port_specs = allowed.get("ports")
            if not port_specs:
                exposed.update(ADMIN_PORTS)  # No ports list = every port.
                continue
            exposed.update(p for p in ADMIN_PORTS if any(_covers(s, p) for s in port_specs))
        return sorted(exposed)
