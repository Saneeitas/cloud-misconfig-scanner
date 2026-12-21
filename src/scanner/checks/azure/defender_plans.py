"""AZ-DEF-001: Microsoft Defender for Cloud paid plans are not enabled.

The free tier of Defender for Cloud gives posture recommendations only. The
paid plans add the detections, such as suspicious sign-ins to VMs, malware uploaded to
storage, anomalous Key Vault access, and crypto-mining in containers, which turn a
breach into an alert instead of a surprise.

Which plans are worth paying for depends on what the subscription runs, so
this is Low severity and reported once per subscription, listing the plans
still on the free tier.
"""

from typing import Any

from scanner.base_check import BaseCheck
from scanner.checks.azure._helpers import enum_value, prop
from scanner.context import ScanContext
from scanner.models import Finding, Severity


class DefenderPlansCheck(BaseCheck):
    """Detects Defender for Cloud plans left on the Free tier."""

    id = "AZ-DEF-001"
    title = "Defender for Cloud paid plans are not enabled"
    severity = Severity.LOW
    cloud_provider = "azure"
    description = (
        "One or more Microsoft Defender for Cloud plans are on the Free tier, so threat "
        "detection for those resource types is off. Attacks against them would not "
        "raise a security alert."
    )
    remediation = (
        "Enable the Defender plans that match the workloads in the subscription (at "
        "least Servers, Storage, Key Vault and Resource Manager for most). Azure Portal: "
        "Defender for Cloud > Environment settings > <subscription> > Defender plans. "
        "CLI: az security pricing create -n <plan> --tier standard"
    )

    def run(self, context: ScanContext) -> list[Finding]:
        if not context.azure_client:
            return []

        subscription_id = context.azure_client.subscription_id
        free_plans = sorted(
            str(plan.name)
            for plan in self._list_pricings(context.azure_client.pricings(), subscription_id)
            if enum_value(prop(plan, "pricing_tier")) == "free"
            and not prop(plan, "deprecated", False)
        )
        if not free_plans:
            return []

        resource = f"/subscriptions/{subscription_id}/providers/Microsoft.Security/pricings"
        return [self.finding(resource, "global", "Free tier: " + ", ".join(free_plans))]

    @staticmethod
    def _list_pricings(pricings: Any, subscription_id: str) -> list[Any]:
        """List plans across SDK versions: newer ones take a scope_id argument."""
        try:
            response = pricings.list(scope_id=f"subscriptions/{subscription_id}")
        except TypeError:
            response = pricings.list()
        return list(getattr(response, "value", response) or [])
