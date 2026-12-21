# Cloud Misconfiguration Scanner

![CI](https://github.com/Saneeitas/cloud-misconfig-scanner/actions/workflows/ci.yml/badge.svg)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Version 0.2.0](https://img.shields.io/badge/version-0.2.0-blue)
![AWS checks: 10](https://img.shields.io/badge/AWS%20checks-10-FF9900)
![Azure checks: 7](https://img.shields.io/badge/Azure%20checks-7-0078D4)
![GCP checks: 5](https://img.shields.io/badge/GCP%20checks-5-4285F4)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A read-only Python CLI that audits AWS, Azure and GCP for security misconfigurations and tells you exactly how to fix each one.

I built it to automate the issues I found and fixed by hand in my cloud security labs. Each check comes from a control I applied in those labs or from the CIS Foundations Benchmarks: public storage, wildcard IAM, admin ports open to the internet, root and service-account credentials, and audit logging. Version 0.2 covers 22 checks across the three clouds.

## Read-only by design

A security scanner should be safe to point at a production account, so checks never receive a raw cloud SDK client. They get a proxy that only allows read methods. Anything else fails before a request is sent:

```python
s3 = ReadOnlyAWSClient(region="us-east-1").service("s3")

s3.list_buckets()                # OK
s3.delete_bucket(Bucket="demo")  # raises ReadOnlyViolationError
```

Each proxy is an allowlist of read methods, with a denylist on top:

| Cloud | Allowed | Also blocked, even though they are "reads" |
|---|---|---|
| AWS | `describe_*`, `get_*`, `list_*`, `head_*` | `get_secret_value`, `get_object`, `get_parameter*`, `get_password_data`, STS token minting. Paginators are checked by operation name, so `get_paginator()` can't be used to get around the rules. |
| Azure | `get*`, `list*` | `list_keys`, `list_account_sas`, `list_service_sas`, and anything returning secrets or credentials. These are POSTs that hand out storage account keys. |
| GCP | `get*`, `list*`, `aggregatedList*`, applied at every nested collection | the `objects` collection, which serves customer data |

Read is not the same as harmless. A configuration scanner needs to know a bucket is public, but it never needs the bucket's contents or the storage account's keys. The proxy protects against mistakes in check code; it is not a security boundary. Run the scanner with a [least-privilege read-only identity](#least-privilege-access) as well.

## What it detects

| Check ID | Severity | What it finds |
|---|---|---|
| **AWS** | | |
| `AWS-S3-001` | Critical | Bucket policy with a public or wildcard principal |
| `AWS-IAM-001` | Critical | Customer-managed IAM policy allowing `Action: *` on `Resource: *` |
| `AWS-IAM-003` | Critical | Root user has access keys (CIS 1.4) |
| `AWS-IAM-004` | Critical | Root user has no MFA (CIS 1.5) |
| `AWS-IAM-002` | High | IAM user with console access but no MFA |
| `AWS-EC2-001` | High | Security group open to `0.0.0.0/0` or `::/0` on SSH/RDP, including all-traffic rules and port ranges |
| `AWS-CT-001` | High | No multi-region CloudTrail trail that is logging management events |
| `AWS-S3-002` | Medium | Bucket versioning disabled or suspended |
| `AWS-S3-003` | Medium | Server access logging disabled |
| `AWS-S3-004` | Medium | Default encryption is not SSE-KMS |
| **Azure** | | |
| `AZ-ST-001` | High | Storage account allows anonymous blob access, HTTP, or TLS below 1.2 |
| `AZ-NSG-001` | High | NSG inbound rule open to `*`/`Internet`/`0.0.0.0/0` on SSH/RDP |
| `AZ-RBAC-001` | High | Owner, Contributor or User Access Administrator at subscription scope, inherited ones included |
| `AZ-ST-002` | Medium | Storage account allows Shared Key (account key) authorization |
| `AZ-KV-001` | Medium | Key Vault on legacy access policies instead of Azure RBAC |
| `AZ-KV-002` | Medium | Key Vault purge protection disabled |
| `AZ-DEF-001` | Low | Defender for Cloud plans left on the Free tier |
| **GCP** | | |
| `GCP-GCS-001` | Critical | Bucket IAM grants a role to `allUsers` or `allAuthenticatedUsers` (CIS 5.1) |
| `GCP-FW-001` | High | VPC firewall open to the internet on SSH/RDP, such as the `default-allow-ssh` rule (CIS 3.6, 3.7) |
| `GCP-IAM-001` | High | Basic Owner/Editor role on the project, with the default compute service account called out (CIS 1.5) |
| `GCP-GCS-002` | Medium | Uniform bucket-level access disabled (CIS 5.2) |
| `GCP-IAM-002` | Medium | Service account has a user-managed key, with its age (CIS 1.4) |

Every finding includes the affected resource, resource-specific details (which rule, which port, which principal), and remediation steps with console paths and CLI commands. Each check's docstring explains the attack path it closes.

## Sample output

From a scan of a mocked AWS account ([moto](https://github.com/getmoto/moto)) seeded with deliberately bad resources:

```console
$ scanner scan --provider aws --severity-threshold high
AWS account=123456789012, identity=arn:aws:sts::123456789012:user/moto, region=us-east-1, regions=1
Scanning aws...

                                                     Scan Findings
┏━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┓
┃ Check ID    ┃ Title / details                    ┃ Severity ┃ Cloud ┃ Resource                           ┃ Location  ┃
┡━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━┩
│ AWS-IAM-001 │ IAM policy grants full             │ Critical │ AWS   │ arn:aws:iam::123456789012:policy/d │ global    │
│             │ administrative access (Action:*    │          │       │ emo-admin-everything               │           │
│             │ Resource:*)                        │          │       │                                    │           │
│             │ Attached to 0 principal(s)         │          │       │                                    │           │
├─────────────┼────────────────────────────────────┼──────────┼───────┼────────────────────────────────────┼───────────┤
│ AWS-IAM-004 │ Root user does not have MFA        │ Critical │ AWS   │ arn:aws:iam::123456789012:root     │ global    │
│             │ enabled                            │          │       │                                    │           │
├─────────────┼────────────────────────────────────┼──────────┼───────┼────────────────────────────────────┼───────────┤
│ AWS-S3-001  │ S3 bucket policy allows            │ Critical │ AWS   │ arn:aws:s3:::demo-public-assets    │ us-east-1 │
│             │ public/wildcard principal access   │          │       │                                    │           │
│             │ Sid PublicRead                     │          │       │                                    │           │
├─────────────┼────────────────────────────────────┼──────────┼───────┼────────────────────────────────────┼───────────┤
│ AWS-EC2-001 │ Security group allows SSH/RDP from │ High     │ AWS   │ arn:aws:ec2:us-east-1:123456789012 │ us-east-1 │
│             │ the internet                       │          │       │ :security-group/sg-234245ac4161330 │           │
│             │ demo-bastion: SSH (22) from        │          │       │ 65                                 │           │
│             │ 0.0.0.0/0                          │          │       │                                    │           │
└─────────────┴────────────────────────────────────┴──────────┴───────┴────────────────────────────────────┴───────────┘

Summary: 7 checks run, 6 findings
  Critical: 3 | High: 3 | Medium: 0 | Low: 0
```

The table is shortened here to four of the six findings.

JSON output has a versioned schema for pipelines and dashboards, and includes the full description and remediation for each finding:

```json
{
  "version": "1.1",
  "metadata": {
    "timestamp": "2026-12-21T09:16:08.234431+00:00",
    "provider": "all",
    "region": "us-east-1",
    "targets": {
      "aws": { "account": "123456789012", "identity": "arn:aws:iam::123456789012:user/auditor", "region": "us-east-1", "regions": 17 },
      "gcp": { "project": "demo-project", "identity": null }
    },
    "skipped_providers": ["azure"],
    "checks_run": 15,
    "findings_count": { "critical": 1, "high": 1, "medium": 0, "low": 0 },
    "total_findings": 2
  },
  "findings": [
    {
      "check_id": "GCP-FW-001",
      "title": "VPC firewall allows SSH/RDP from the internet",
      "severity": "High",
      "resource_id": "https://www.googleapis.com/compute/v1/projects/demo-project/global/firewalls/default-allow-ssh",
      "region": "global",
      "description": "An enabled ingress firewall rule allows port 22 (SSH) or 3389 (RDP) from 0.0.0.0/0 or ::/0. ...",
      "remediation": "Delete the rule or restrict its source ranges, and use IAP TCP forwarding for admin access ...",
      "cloud_provider": "gcp",
      "details": "network default: SSH (22)"
    }
  ],
  "errors": []
}
```

Schema 1.1 adds `metadata.targets`, `metadata.skipped_providers` and `findings[].details`. All changes are additive, so 1.0 consumers keep working.

## Quickstart

Requires Python 3.11 or later.

```bash
git clone https://github.com/Saneeitas/cloud-misconfig-scanner.git
cd cloud-misconfig-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

Then authenticate to whichever clouds you want to scan, using each cloud's standard credential chain:

| Cloud | Sign in | Scan |
|---|---|---|
| AWS | `aws configure sso` or any profile boto3 supports | `scanner scan --provider aws --profile audit --all-regions` |
| Azure | `az login` (or a service principal via `AZURE_CLIENT_ID` / `AZURE_TENANT_ID` / `AZURE_CLIENT_SECRET`) | `scanner scan --provider azure --subscription-id <id>` |
| GCP | `gcloud auth application-default login` (or `GOOGLE_APPLICATION_CREDENTIALS`) | `scanner scan --provider gcp --project-id <id>` |

`scanner scan` with no `--provider` scans every cloud you have working credentials for, and lists the ones it skipped.

For a full walkthrough of each cloud, from creating a read-only identity to confirming a detection, see the [step-by-step guide](#step-by-step-scan-your-own-accounts).

Before scanning, the CLI proves each credential works (STS `GetCallerIdentity`, an ARM token, an ADC token refresh) and prints the identity and target it will scan, so you never audit the wrong account by accident. It warns if you are scanning as the AWS root user.

### Running a scan

Once you have set up an identity for a cloud (see the [step-by-step guide](#step-by-step-scan-your-own-accounts)), every scan works the same way.

**1. Open a terminal in the project and activate the virtual environment.**

```bash
cd cloud-misconfig-scanner
source .venv/bin/activate
```

**2. Check you are signed in as the identity you expect.**

```bash
aws sts get-caller-identity --profile scanner-audit   # AWS: Arn should not end in :root
gcloud auth application-default print-access-token > /dev/null && echo "GCP ADC OK"
az account show --output table                        # Azure
```

**3. Run the scan.**

```bash
# AWS, every enabled region
scanner scan --provider aws --profile scanner-audit --all-regions

# GCP, one project
scanner scan --provider gcp --project-id <project-id>

# Azure, one subscription
scanner scan --provider azure --subscription-id <subscription-id>

# Every cloud with working credentials, in one report
scanner scan --profile scanner-audit --all-regions \
  --project-id <project-id> --subscription-id <subscription-id> \
  --output json --output-file all-findings.json
```

**4. Narrow the results when you need to.**

```bash
# Only Critical and High findings
scanner scan --provider aws --profile scanner-audit --all-regions --severity-threshold high

# Only specific checks, for example after fixing something
scanner scan --provider gcp --project-id <project-id> --checks GCP-IAM-001,GCP-IAM-002

# Machine-readable report for a dashboard or ticketing
scanner scan --provider aws --profile scanner-audit --output json --output-file aws-findings.json
```

**5. Read the result.** Check the first lines of output for the account, project or subscription that was scanned. Check the exit code with `echo $?`:

- `0` means clean.
- `1` means there are findings.
- `2` means the scan was incomplete and shouldn't be trusted as clean. The output lists each error with how to fix it, for example an API that is disabled in the project.

If a provider shows `Skipping <cloud>: no usable credentials`, that cloud was not scanned at all.

### Options

| Option | Default | Purpose |
|---|---|---|
| `--provider [aws\|azure\|gcp\|all]` | `all` | Cloud provider to scan |
| `--profile TEXT` | Default credential chain | AWS credential profile |
| `--region TEXT` | `us-east-1` | AWS home region for API calls |
| `--all-regions` | Off | Scan security groups in every enabled AWS region |
| `--subscription-id TEXT` | `$AZURE_SUBSCRIPTION_ID`, or auto-detected if only one is visible | Azure subscription |
| `--project-id TEXT` | `$GOOGLE_CLOUD_PROJECT`, or the ADC default project | GCP project |
| `--output [table\|json]` | `table` | Output format |
| `--output-file PATH` | stdout | Write results to a file (JSON mode only) |
| `--severity-threshold [critical\|high\|medium\|low]` | `low` | Hide findings below this severity |
| `--checks TEXT` | All checks | Comma-separated check IDs to run |

### Use in a CI pipeline

Any non-zero exit code fails the pipeline step, so it can gate a deployment on serious issues:

```bash
scanner scan --provider aws --severity-threshold high --output json --output-file findings.json
```

| Exit code | Meaning |
|---|---|
| `0` | Every selected check ran and evaluated every resource, and none reported a finding at or above the threshold |
| `1` | At least one finding at or above the threshold |
| `2` | No findings, but the result can't be trusted: a check failed, a resource couldn't be read, a check module failed to load, no checks ran, or the command was invalid |

A scan never reports a pass if anything went unevaluated. That includes one unreadable bucket among hundreds:

```console
$ scanner scan --provider aws --checks AWS-S3-002
Scan incomplete: 1 error(s) across 1 checks, so results may be missing.
  Check AWS-S3-002 could not evaluate arn:aws:s3:::finance-archive: An error occurred (AccessDenied) ...
```

### Least-privilege access

**AWS.** These are the only permissions the checks call. Alternatively, attach the AWS-managed `SecurityAudit` policy.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketPolicy",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetEncryptionConfiguration",
        "iam:ListUsers",
        "iam:GetLoginProfile",
        "iam:ListMFADevices",
        "iam:ListPolicies",
        "iam:GetPolicyVersion",
        "iam:GetAccountSummary",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors"
      ],
      "Resource": "*"
    }
  ]
}
```

**Azure.** The built-in **Reader** role on the subscription covers every check: storage account, NSG and Key Vault properties, role assignments, and Defender pricing. Reader does not include `listKeys`, so storage account keys stay out of reach for the scanner's identity too.

```bash
az ad sp create-for-rbac --name cloud-misconfig-scanner --role Reader \
  --scopes /subscriptions/<subscription-id>
```

**GCP.** Grant **Viewer** (`roles/viewer`, for buckets and firewall rules) and **Security Reviewer** (`roles/iam.securityReviewer`, for bucket and project IAM policies and service account keys) on the project. The scanner also requests the `cloud-platform.read-only` OAuth scope. Service account credentials honour it, so even a more privileged service account gets a read-only token; user credentials keep the scopes granted at login, so IAM roles are what limit them. Impersonate a dedicated service account rather than downloading a key, since GCP-IAM-002 would flag one:

```bash
gcloud auth application-default login \
  --impersonate-service-account=scanner@<project>.iam.gserviceaccount.com
```

## Step-by-step: scan your own accounts

Each cloud follows the same five steps:

1. Install the cloud's CLI.
2. Create a read-only identity for the scanner.
3. Sign in as that identity and confirm it.
4. Run the scan.
5. Optionally, plant one known misconfiguration, check the scanner catches it, and clean it up.

Step 5 proves a detection works end to end against the real API, not just against mocks. The planted resources are attached to nothing, so they expose nothing.

You need admin rights once, to create the read-only identity and the test resources. The scan itself always runs as the read-only identity, never as an admin and never as the AWS root user.

### Step 0: install and run the offline tests

```bash
git clone https://github.com/Saneeitas/cloud-misconfig-scanner.git
cd cloud-misconfig-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

ruff check src tests && mypy src && pytest -q   # no cloud credentials needed
scanner --help
```

### AWS

**1. Install the CLI.** `brew install awscli`, or see the [AWS CLI install guide](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html).

**2. Create a read-only identity.** If your organization uses IAM Identity Center, create a permission set with the AWS-managed `SecurityAudit` policy and run `aws configure sso --profile scanner-audit`. For a personal lab account, a dedicated IAM user works too. Run this once as an admin, not as root:

```bash
aws iam create-user --user-name scanner-audit
aws iam attach-user-policy --user-name scanner-audit \
  --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam create-access-key --user-name scanner-audit   # note the key ID and secret
```

**3. Sign in and confirm.**

```bash
aws configure --profile scanner-audit                 # paste the key, region us-east-1
aws sts get-caller-identity --profile scanner-audit   # Arn must end in user/scanner-audit
```

**4. Scan.**

```bash
scanner scan --provider aws --profile scanner-audit --all-regions
scanner scan --provider aws --profile scanner-audit --all-regions \
  --output json --output-file aws-findings.json
```

The first line of output shows the account and identity being scanned. A red warning there means you are scanning as root.

**5. Prove a detection.** This creates a security group open on SSH. Nothing is attached to it, so nothing is exposed. Use your admin profile, because the scanner's profile can't create anything, which is the point:

```bash
aws ec2 create-security-group --group-name scanner-test-ssh \
  --description "scanner test, attached to nothing" --profile <admin-profile>
aws ec2 authorize-security-group-ingress --group-name scanner-test-ssh \
  --protocol tcp --port 22 --cidr 0.0.0.0/0 --profile <admin-profile>

scanner scan --provider aws --profile scanner-audit --checks AWS-EC2-001
# expect: AWS-EC2-001 ... scanner-test-ssh: SSH (22) from 0.0.0.0/0, exit code 1

aws ec2 delete-security-group --group-name scanner-test-ssh --profile <admin-profile>
```

### Azure

> The Azure checks haven't been run against a live subscription yet, only against mocked SDK models in the test suite. If a check reports an error on a real subscription, please open an issue with the message.

**1. Install the CLI.** `brew install azure-cli`, or see the [Azure CLI install guide](https://learn.microsoft.com/cli/azure/install-azure-cli).

**2. Create a read-only identity.** The scanner works with your own `az login` session, which is fine for a first run. For a dedicated identity, create a service principal with only the **Reader** role on one subscription:

```bash
az login
az account list --output table          # find the subscription ID
az ad sp create-for-rbac --name scanner-audit --role Reader \
  --scopes /subscriptions/<subscription-id>
# prints appId, password and tenant: treat the password as a secret
```

**3. Sign in and confirm.** Either keep your `az login` session, or use the service principal through environment variables:

```bash
export AZURE_CLIENT_ID=<appId>
export AZURE_TENANT_ID=<tenant>
export AZURE_CLIENT_SECRET=<password>
export AZURE_SUBSCRIPTION_ID=<subscription-id>
```

The scanner uses `DefaultAzureCredential`, which tries these environment variables first and then your `az login` session.

**4. Scan.**

```bash
scanner scan --provider azure --subscription-id <subscription-id>
```

If you can see only one subscription you can leave out `--subscription-id`. If you can see several, the scanner lists them and asks you to pick one.

**5. Prove a detection.** This creates a resource group holding one NSG with an open SSH rule. The NSG is attached to no subnet or NIC, so nothing is exposed:

```bash
az group create --name scanner-test-rg --location eastus
az network nsg create --resource-group scanner-test-rg --name scanner-test-nsg
az network nsg rule create --resource-group scanner-test-rg --nsg-name scanner-test-nsg \
  --name allow-ssh-anywhere --priority 100 --direction Inbound --access Allow \
  --protocol Tcp --source-address-prefixes '*' --destination-port-ranges 22

scanner scan --provider azure --subscription-id <subscription-id> --checks AZ-NSG-001
# expect: AZ-NSG-001 ... rule 'allow-ssh-anywhere': SSH (22), exit code 1

az group delete --name scanner-test-rg --yes --no-wait
```

### GCP

**1. Install the CLI.** `brew install --cask gcloud-cli`, or see the [gcloud install guide](https://cloud.google.com/sdk/docs/install).

**2. Sign in, and make sure the APIs the checks call are enabled.** Cloud Storage and Resource Manager are on in most projects. If Compute Engine or IAM is off, the project has no firewall rules or service accounts to check, and the scanner treats that as nothing to report.

```bash
gcloud init                                   # sign in and choose the project
gcloud config get-value project               # note the project ID
gcloud services list --enabled | grep -E "storage|compute|iam|cloudresourcemanager"
```

**3. Create a read-only identity and sign in as it.** The quickest start is your own user credentials:

```bash
gcloud auth application-default login
gcloud auth application-default set-quota-project <project-id>
```

For a dedicated identity, create a service account with **Viewer** and **Security Reviewer**, and impersonate it. That way no key file is ever downloaded, which GCP-IAM-002 would flag:

```bash
PROJECT=<project-id>
SA=scanner-audit@$PROJECT.iam.gserviceaccount.com

gcloud services enable iamcredentials.googleapis.com
gcloud iam service-accounts create scanner-audit --display-name "Misconfig scanner"
gcloud projects add-iam-policy-binding $PROJECT --member=serviceAccount:$SA --role=roles/viewer
gcloud projects add-iam-policy-binding $PROJECT --member=serviceAccount:$SA \
  --role=roles/iam.securityReviewer
gcloud iam service-accounts add-iam-policy-binding $SA \
  --member=user:$(gcloud config get-value account) --role=roles/iam.serviceAccountTokenCreator

gcloud auth application-default login --impersonate-service-account=$SA
```

IAM bindings can take a minute or two to apply.

**4. Scan.**

```bash
scanner scan --provider gcp --project-id <project-id>
```

Always pass `--project-id` when impersonating, because impersonated credentials don't carry a default project.

**5. Prove a detection.** This creates a firewall rule open on SSH. Its target tag matches no VM, so nothing is exposed. It needs the `default` network, so use `--network=<name>` with another network if you deleted it. Run it with your own account, not the scanner's:

```bash
gcloud compute firewall-rules create scanner-test-ssh --network=default \
  --direction=INGRESS --allow=tcp:22 --source-ranges=0.0.0.0/0 \
  --target-tags=scanner-test-no-such-vm

scanner scan --provider gcp --project-id <project-id> --checks GCP-FW-001
# expect: GCP-FW-001 ... network default: SSH (22), exit code 1

gcloud compute firewall-rules delete scanner-test-ssh --quiet
```

A new project's `default` network usually has `default-allow-ssh` and `default-allow-rdp` already. If so, GCP-FW-001 reports those before you plant anything.

### Scan all three at once

```bash
scanner scan --profile scanner-audit --all-regions \
  --subscription-id <azure-subscription-id> --project-id <gcp-project-id> \
  --output json --output-file all-findings.json
```

Clouds without working credentials are skipped with a warning and listed in `metadata.skipped_providers`, so check that list before reading a clean result as clean.

### Troubleshooting

| Message | Cause and fix |
|---|---|
| `Could not connect to aws: Unable to locate credentials` | No credentials for that profile. Check `aws sts get-caller-identity --profile <name>`. |
| `could not evaluate arn:aws:s3:::<bucket>: ... AccessDenied` | The bucket's own policy denies your identity. The scan is marked incomplete (exit code `2`) instead of passing. Grant read access or accept the gap. |
| `Could not connect to azure: DefaultAzureCredential failed to retrieve a token` | Not signed in. Run `az login`, or check the `AZURE_*` variables. |
| `found N subscriptions, pass --subscription-id` | You can see more than one subscription. The message lists them. |
| `Could not connect to gcp: ... default credentials were not found` | Run `gcloud auth application-default login`. |
| `no project found, pass --project-id` | No default project in your credentials. Pass `--project-id`. |
| GCP `403 ... requires a quota project` | User credentials need a project to bill API quota to. Run `gcloud auth application-default set-quota-project <project-id>`. |
| `Cloud Resource Manager API is disabled in project <id>. Enable it with: ...` | Projects created from the console often have this API off, and GCP-IAM-001 needs it to read the project IAM policy. Run the `gcloud services enable` command the message gives, wait a minute, and scan again. Enabling an API is a change to the project, so the scanner never does it itself. |
| GCP `403 ... Permission ... denied` | The identity lacks Viewer or Security Reviewer, or the bindings haven't applied yet. Wait a minute and retry. |

## Architecture

```mermaid
flowchart TD
    CLI["CLI (Click)<br/>verifies credentials, sets exit code"] --> Engine["ScannerEngine<br/>filters and runs checks"]
    Registry["CheckRegistry<br/>auto-discovers check classes"] --> Engine
    Engine --> Checks["Checks (BaseCheck)<br/>one class per misconfiguration"]
    Checks --> Proxy["Read-only proxies<br/>allowlist + secret denylist"]
    Proxy --> AWS["AWS<br/>S3, IAM, EC2, CloudTrail"]
    Proxy --> Azure["Azure<br/>Storage, Network, Key Vault, RBAC, Defender"]
    Proxy --> GCP["GCP<br/>Cloud Storage, Compute, IAM, Resource Manager"]
    Engine --> Output["Formatters<br/>Rich table or versioned JSON"]
```

Four design decisions shape the code:

- **Safety is built into the structure.** Checks reach the cloud only through a read-only proxy passed in via `ScanContext`, so read-only behaviour doesn't rely on each check's author remembering it.
- **Adding a check takes one file.** `CheckRegistry` finds every `BaseCheck` subclass in `checks/aws/`, `checks/azure/` and `checks/gcp/`, so there is no central list to edit. A module that fails to import is reported as a scan error, not silently dropped.
- **Nothing unevaluated passes as clean.** If a check fails, or can't read one resource, the engine records it and keeps scanning. The CLI then reports the scan as incomplete and exits with code `2` unless it has findings to report, and JSON output lists every error in an `errors` array.
- **GCP uses the discovery-based REST client, not the `google-cloud-*` libraries.** Those libraries return objects such as `Bucket` that carry their own `.delete()` method, so a proxy around the client would leak. The discovery client returns plain dicts.

```text
src/scanner/
├── cli.py            # Click command, credential checks, exit codes
├── engine.py         # Filters checks, runs them, collects results and errors
├── registry.py       # Auto-discovers check classes
├── base_check.py     # Interface every check implements, plus finding()/record_error()
├── context.py        # Clients and targeting passed to checks
├── models.py         # Finding, Severity, ScanResult
├── clients/          # Read-only AWS, Azure and GCP wrappers
├── checks/aws/       # One file per check (or per closely related pair)
├── checks/azure/
├── checks/gcp/
└── formatters/       # Rich table and JSON output
tests/                # pytest suite, no cloud credentials needed
```

## Running the tests

```bash
pip install -e ".[dev]"
ruff check src tests && mypy src && pytest
```

GitHub Actions runs the same three steps on Python 3.11, 3.12 and 3.13 for every push and pull request. The tests need no credentials or cloud account. They cover:

- Every check against both compliant and non-compliant resources: AWS with [moto](https://github.com/getmoto/moto), Azure with mocked SDK models, and GCP with real `googleapiclient` resources built from the bundled discovery documents, with only the HTTP layer mocked
- All three read-only proxies, including proof that a blocked call never reaches the account, that secret-returning reads are denied, and that paginators can't get around the allowlist
- Per-resource errors (such as `AccessDenied` on one bucket) being reported instead of passing silently
- Engine filtering, failure handling and check-module import failures
- CLI exit codes, including scans that must not be reported as a pass, and skipping providers without credentials

## Adding a check

Create one file in `src/scanner/checks/<provider>/` and the registry picks it up automatically. For example, a check for public RDS snapshots could look like this as `checks/aws/rds_public_snapshot.py`:

```python
from botocore.exceptions import ClientError

from scanner.base_check import BaseCheck
from scanner.checks.aws._helpers import paginate
from scanner.models import Severity


class RDSPublicSnapshotCheck(BaseCheck):
    """A public manual snapshot lets any AWS account restore a full copy of the database."""

    id = "AWS-RDS-001"
    title = "RDS snapshot is shared publicly"
    severity = Severity.CRITICAL
    cloud_provider = "aws"
    description = "A manual DB snapshot can be restored by any AWS account."
    remediation = "aws rds modify-db-snapshot-attribute --attribute-name restore --values-to-remove all"

    def run(self, context):
        if not context.aws_client:
            return []
        findings = []
        for region in context.regions:
            rds = context.aws_client.service("rds", region=region)  # read-only proxy
            for snap in paginate(rds, "describe_db_snapshots", "DBSnapshots", SnapshotType="manual"):
                try:
                    attrs = rds.describe_db_snapshot_attributes(
                        DBSnapshotIdentifier=snap["DBSnapshotIdentifier"]
                    )["DBSnapshotAttributesResult"]["DBSnapshotAttributes"]
                except ClientError as e:
                    self.record_error(snap["DBSnapshotArn"], e)  # reported, never a silent pass
                    continue
                if any("all" in a.get("AttributeValues", []) for a in attrs):
                    findings.append(self.finding(snap["DBSnapshotArn"], region))
        return findings
```

`self.finding()` fills in the check's metadata, and `self.record_error()` makes sure a resource the scanner couldn't read turns the scan incomplete instead of clean.

## Known limitations

A scanner's blind spots matter as much as its detections:

- **Azure is tested against mocks only so far.** The AWS and GCP checks have been run against real accounts. The Azure checks are covered by unit tests with mocked SDK models, but haven't yet been run against a live subscription.
- **Some findings need human judgement.** `AWS-S3-001` flags every wildcard `Allow`, even one with a `Condition` (the details say so), and doesn't yet take S3 Block Public Access into account. A bucket that serves a public website is flagged correctly, but on purpose. There is no suppression file yet.
- **`AWS-S3-004` is noisy on most accounts.** Since 2023 every bucket gets SSE-S3 by default, which this check reports because it requires a customer-managed KMS key.
- **`AWS-IAM-001` covers customer-managed policies only.** Inline policies on users, groups and roles aren't evaluated.
- **NSG and firewall checks evaluate rules one at a time.** A higher-priority Deny that shadows a flagged Allow isn't taken into account.
- **One subscription and one project per run.** Scan an Azure management group or GCP organization by looping over subscriptions or projects.
- **Only security groups are multi-region.** S3, IAM and CloudTrail are global or account-wide, but other regional services aren't covered yet.

## Roadmap

- [ ] SARIF output, so findings appear in GitHub code scanning
- [ ] Suppression file for accepted risks, with a reason and expiry date per entry
- [ ] Take S3 Block Public Access into account in `AWS-S3-001`, and add a check for it
- [ ] Inline IAM policies, IAM Access Analyzer integration
- [ ] Azure: SQL server firewall `0.0.0.0`, diagnostic settings / activity log export
- [ ] GCP: Cloud SQL public IP with `0.0.0.0/0`, audit logging config, org-level scans
- [ ] Map every check to its CIS Benchmark control in the JSON output

## Tech stack

Python 3.11+, boto3, Azure SDK for Python, Google API Python client, Click, Rich, and pytest with moto for testing.

## Author

**Muhammad Sani Ibrahim** ([@Saneeitas](https://github.com/Saneeitas))

## License

[MIT](LICENSE)
