"""Azure checks, each tested against compliant and non-compliant resources.

The Azure SDK is mocked: each check gets a ReadOnlyAzureClient whose service
proxies return SimpleNamespace models shaped like the azure-mgmt ones.
"""

from types import SimpleNamespace as Model
from unittest.mock import MagicMock

import pytest

from scanner.checks.azure._helpers import CONTRIBUTOR_ROLE_ID, OWNER_ROLE_ID
from scanner.checks.azure.defender_plans import DefenderPlansCheck
from scanner.checks.azure.keyvault_config import KeyVaultPurgeProtectionCheck, KeyVaultRBACCheck
from scanner.checks.azure.nsg_open_admin_ports import NSGOpenAdminPortsCheck
from scanner.checks.azure.rbac_subscription_admins import SubscriptionAdminRoleCheck
from scanner.checks.azure.storage_public_access import StoragePublicAccessCheck
from scanner.checks.azure.storage_shared_key import StorageSharedKeyCheck
from scanner.clients.azure_client import ReadOnlyAzureClient, ReadOnlyAzureServiceProxy
from scanner.context import ScanContext

SUB = "00000000-0000-0000-0000-000000000001"
RG = f"/subscriptions/{SUB}/resourceGroups/rg"


def azure_context(**services):
    """A context whose Azure client returns the given mocked service methods."""
    client = ReadOnlyAzureClient(subscription_id=SUB)
    for service, methods in services.items():
        raw = MagicMock()
        for method, value in methods.items():
            getattr(raw, method).return_value = value
        proxy = ReadOnlyAzureServiceProxy(raw)
        setattr(client, service, lambda proxy=proxy: proxy)
    return ScanContext(azure_client=client, azure_subscription_id=SUB)


def storage_account(name="st1", **props):
    defaults = {
        "allow_blob_public_access": False,
        "enable_https_traffic_only": True,
        "minimum_tls_version": "TLS1_2",
        "allow_shared_key_access": False,
    }
    return Model(id=f"{RG}/providers/Microsoft.Storage/storageAccounts/{name}",
                 name=name, location="eastus", **{**defaults, **props})


def storage(*accounts):
    return azure_context(storage_accounts={"list": list(accounts)})


# --- AZ-ST-001 -------------------------------------------------------------


@pytest.mark.parametrize(
    ("props", "expected"),
    [
        ({"allow_blob_public_access": True}, "anonymous blob access allowed"),
        ({"allow_blob_public_access": None}, "anonymous blob access allowed"),
        ({"enable_https_traffic_only": False}, "HTTP allowed"),
        ({"minimum_tls_version": "TLS1_0"}, "minimum TLS version TLS1.0"),
    ],
    ids=["public", "unset-means-public", "http", "tls1.0"],
)
def test_storage_public_access_flags_insecure_accounts(props, expected):
    findings = StoragePublicAccessCheck().run(storage(storage_account(**props)))

    assert len(findings) == 1
    assert expected in findings[0].details
    assert findings[0].region == "eastus"


def test_storage_public_access_passes_hardened_account():
    assert StoragePublicAccessCheck().run(storage(storage_account())) == []


def test_storage_reads_properties_nested_by_newer_sdks():
    nested = Model(id="id", name="st", location="eastus",
                   properties=Model(allow_blob_public_access=True,
                                    enable_https_traffic_only=True,
                                    minimum_tls_version="TLS1_2"))

    assert len(StoragePublicAccessCheck().run(storage(nested))) == 1


# --- AZ-ST-002 -------------------------------------------------------------


@pytest.mark.parametrize("value", [True, None], ids=["enabled", "unset-defaults-to-enabled"])
def test_shared_key_access_is_flagged(value):
    findings = StorageSharedKeyCheck().run(storage(storage_account(allow_shared_key_access=value)))

    assert len(findings) == 1


def test_shared_key_disabled_passes():
    assert StorageSharedKeyCheck().run(storage(storage_account())) == []


# --- AZ-KV-001 / AZ-KV-002 -------------------------------------------------


def vault(rbac, purge):
    return Model(id=f"{RG}/providers/Microsoft.KeyVault/vaults/kv", location="westeurope",
                 properties=Model(enable_rbac_authorization=rbac, enable_purge_protection=purge))


def vaults(*items):
    return azure_context(vaults={"list_by_subscription": list(items)})


def test_keyvault_access_policy_model_is_flagged():
    assert len(KeyVaultRBACCheck().run(vaults(vault(rbac=False, purge=True)))) == 1


def test_keyvault_rbac_model_passes():
    assert KeyVaultRBACCheck().run(vaults(vault(rbac=True, purge=True))) == []


def test_keyvault_without_purge_protection_is_flagged():
    assert len(KeyVaultPurgeProtectionCheck().run(vaults(vault(rbac=True, purge=None)))) == 1


def test_keyvault_with_purge_protection_passes():
    assert KeyVaultPurgeProtectionCheck().run(vaults(vault(rbac=True, purge=True))) == []


# --- AZ-NSG-001 ------------------------------------------------------------


def rule(name="r", direction="Inbound", access="Allow", protocol="Tcp", source="*",
         port="22", ports=None, sources=None):
    return Model(name=name, direction=direction, access=access, protocol=protocol,
                 source_address_prefix=source, source_address_prefixes=sources or [],
                 destination_port_range=port, destination_port_ranges=ports or [])


def nsgs(*rules):
    nsg = Model(id=f"{RG}/providers/Microsoft.Network/networkSecurityGroups/nsg",
                location="eastus", security_rules=list(rules))
    return azure_context(network_security_groups={"list_all": [nsg]})


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"port": "22"}, "SSH (22)"),
        ({"port": "3389", "source": "Internet"}, "RDP (3389)"),
        ({"port": "*", "source": "0.0.0.0/0", "protocol": "*"}, "SSH (22), RDP (3389)"),
        ({"port": "20-30", "source": "Any"}, "SSH (22)"),
        ({"port": None, "ports": ["80", "3389"]}, "RDP (3389)"),
        ({"source": None, "sources": ["10.0.0.0/8", "0.0.0.0/0"]}, "SSH (22)"),
    ],
    ids=["ssh-star", "rdp-internet-tag", "all-ports", "range", "port-list", "source-list"],
)
def test_nsg_flags_admin_ports_open_to_internet(kwargs, expected):
    findings = NSGOpenAdminPortsCheck().run(nsgs(rule(name="bad", **kwargs)))

    assert len(findings) == 1
    assert findings[0].details == f"rule 'bad': {expected}"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"source": "10.0.0.0/8"},
        {"access": "Deny"},
        {"direction": "Outbound"},
        {"protocol": "Udp"},
        {"port": "443"},
    ],
    ids=["private-source", "deny", "outbound", "udp", "other-port"],
)
def test_nsg_ignores_safe_rules(kwargs):
    assert NSGOpenAdminPortsCheck().run(nsgs(rule(**kwargs))) == []


# --- AZ-RBAC-001 -----------------------------------------------------------


def assignment(role_id, scope, principal_type="User"):
    return Model(
        id=f"{scope}/providers/Microsoft.Authorization/roleAssignments/a1",
        scope=scope,
        role_definition_id=f"/subscriptions/{SUB}/providers/Microsoft.Authorization/"
                           f"roleDefinitions/{role_id}",
        principal_id="11111111-2222-3333-4444-555555555555",
        principal_type=principal_type,
    )


def assignments(*items):
    return azure_context(role_assignments={"list_for_subscription": list(items)})


def test_owner_at_subscription_scope_is_flagged():
    findings = SubscriptionAdminRoleCheck().run(
        assignments(assignment(OWNER_ROLE_ID, f"/subscriptions/{SUB}", "ServicePrincipal"))
    )

    assert len(findings) == 1
    assert findings[0].details.startswith("Owner to serviceprincipal")


def test_contributor_inherited_from_management_group_is_flagged():
    mg = "/providers/Microsoft.Management/managementGroups/root-mg"

    findings = SubscriptionAdminRoleCheck().run(assignments(assignment(CONTRIBUTOR_ROLE_ID, mg)))

    assert len(findings) == 1
    assert "inherited from" in findings[0].details


def test_owner_scoped_to_resource_group_passes():
    assert SubscriptionAdminRoleCheck().run(assignments(assignment(OWNER_ROLE_ID, RG))) == []


def test_reader_at_subscription_scope_passes():
    reader = "acdd72a7-3385-48ef-bd42-f606fba81ae7"

    assert SubscriptionAdminRoleCheck().run(
        assignments(assignment(reader, f"/subscriptions/{SUB}"))
    ) == []


# --- AZ-DEF-001 ------------------------------------------------------------


def pricings(*plans):
    return azure_context(pricings={"list": Model(value=[
        Model(name=name, pricing_tier=tier) for name, tier in plans
    ])})


def test_free_defender_plans_are_listed_in_one_finding():
    findings = DefenderPlansCheck().run(
        pricings(("VirtualMachines", "Free"), ("StorageAccounts", "Free"),
                 ("KeyVaults", "Standard"))
    )

    assert len(findings) == 1
    assert findings[0].details == "Free tier: StorageAccounts, VirtualMachines"


def test_all_defender_plans_on_standard_passes():
    assert DefenderPlansCheck().run(pricings(("VirtualMachines", "Standard"))) == []


# --- No client -------------------------------------------------------------


@pytest.mark.parametrize("check", [
    StoragePublicAccessCheck, StorageSharedKeyCheck, KeyVaultRBACCheck,
    KeyVaultPurgeProtectionCheck, NSGOpenAdminPortsCheck, SubscriptionAdminRoleCheck,
    DefenderPlansCheck,
])
def test_azure_checks_return_nothing_without_a_client(check):
    assert check().run(ScanContext()) == []
