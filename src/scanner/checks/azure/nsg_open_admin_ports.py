"""AZ-NSG-001: Network security group allows SSH (22) or RDP (3389) from the internet.

Exposed RDP has been the single most common initial-access vector for
ransomware, and exposed SSH draws constant credential-stuffing. Azure Bastion
or Just-in-Time VM access removes any need for these ports to face the
internet.

Sources "*", "Internet", "Any" and 0.0.0.0/0 all mean the whole internet, and
port specs such as "*" or "20-3400" cover the admin ports just as "22" does.
A higher-priority Deny rule could still shadow a flagged Allow rule; this check
reports the Allow rule so a human can confirm.
"""

from scanner.base_check import BaseCheck
from scanner.checks.azure._helpers import OPEN_SOURCES, enum_value, port_spec_covers, prop
from scanner.context import ScanContext
from scanner.models import Finding, Severity

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}


class NSGOpenAdminPortsCheck(BaseCheck):
    """Detects NSG inbound Allow rules exposing SSH or RDP to the internet."""

    id = "AZ-NSG-001"
    title = "NSG allows SSH/RDP from the internet"
    severity = Severity.HIGH
    cloud_provider = "azure"
    description = (
        "An inbound NSG rule allows port 22 (SSH) or 3389 (RDP) from any source. Every "
        "VM behind this NSG can be brute-forced or exploited from the internet."
    )
    remediation = (
        "Delete the rule or restrict its source to known IP ranges, and use Azure Bastion "
        "or Defender for Cloud Just-in-Time access instead. Azure Portal: Network security "
        "group > Settings > Inbound security rules. CLI: az network nsg rule delete -g "
        "<rg> --nsg-name <nsg> -n <rule>"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        if not context.azure_client:
            return findings

        for nsg in context.azure_client.network_security_groups().list_all():
            exposures = [
                f"rule '{rule.name}': {', '.join(f'{ADMIN_PORTS[p]} ({p})' for p in ports)}"
                for rule in prop(nsg, "security_rules", []) or []
                if (ports := self._exposed_ports(rule))
            ]
            if exposures:
                findings.append(self.finding(nsg.id, nsg.location, "; ".join(exposures)))

        return findings

    @staticmethod
    def _exposed_ports(rule: object) -> list[int]:
        if enum_value(prop(rule, "direction")) != "inbound":
            return []
        if enum_value(prop(rule, "access")) != "allow":
            return []
        if enum_value(prop(rule, "protocol")) not in ("tcp", "*"):
            return []

        sources = [
            prop(rule, "source_address_prefix"),
            *(prop(rule, "source_address_prefixes", []) or []),
        ]
        if not any(str(s).lower() in OPEN_SOURCES for s in sources if s):
            return []

        port_specs = [
            prop(rule, "destination_port_range"),
            *(prop(rule, "destination_port_ranges", []) or []),
        ]
        return [
            port for port in ADMIN_PORTS
            if any(port_spec_covers(str(spec), port) for spec in port_specs if spec)
        ]
