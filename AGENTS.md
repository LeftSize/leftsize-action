# Agent Context: LeftSize GitHub Action

## Repository Overview

**Purpose**: GitHub Action for running LeftSize cloud cost scans  
**Location**: `https://github.com/LeftSize/leftsize-action`  
**Type**: Composite GitHub Action (setup-python 3.11 + pip install + run.py on the runner; Linux runners)  
**Distribution**: GitHub Marketplace (planned)

## How It Works

LeftSize is a "Dependabot for Cloud Waste" - it scans your cloud infrastructure for cost optimization opportunities and creates GitHub issues with actionable remediation steps.

**Flow**:
1. User installs LeftSize GitHub App on their repository
2. User adds the `leftsize-action` workflow to run on schedule (e.g., daily)
3. Action authenticates with cloud provider via OIDC (no long-lived secrets)
4. Action runs Cloud Custodian policies to detect waste/inefficiencies
5. Findings are submitted to LeftSize backend
6. Backend creates/updates GitHub issues with templated remediation guidance
7. Users can interact via comments (`@leftsize explain`, `@leftsize snooze 14d`, etc.)

## Key Technical Details

### Resource ID Formats

**Azure**: `/subscriptions/{sub}/resourceGroups/{rg}/providers/{provider}/{type}/{name}`
**AWS**: ARN format varies by service:
- S3 (global, no region): `arn:aws:s3:::bucket-name`
- EC2: `arn:aws:ec2:{region}::instance/{id}`
- RDS: `arn:aws:rds:{region}::db/{id}`
- EBS: `arn:aws:ec2:{region}::volume/{id}`

**Cloudflare** (zones): `cloudflare:account/{account_id}/zone/{zone_name}`. The zone name, not the zone ID, so a finding survives deleting and re-adding the zone.

### Scope Format

Scope is used to group findings and is derived from resource IDs:
- **Azure**: `azure:subscription/{id}/resourceGroup/{rg}`
- **AWS**: `aws:account/{account_id}/region/{region}` (e.g., `aws:account/123456789012/region/eu-west-1`)
- **Cloudflare**: `cloudflare:account/{account_id}`

**Multi-account AND multi-region support**: AWS scopes use the 12-digit account ID (retrieved via STS GetCallerIdentity at scan start) combined with the region to properly isolate findings. This prevents findings from one account/region being incorrectly marked as "resolved" when scanning a different account or region.

For regional resources (EC2, RDS, etc.), the region is extracted from the ARN. For global resources (S3, IAM), the configured scan region is used.

### Key Functions in run.py

- `extract_resource_id(resource, config)` - Extract ID from Cloud Custodian resource (handles Azure vs AWS differences)
- `build_scope_from_resource_id(resource_id, config)` - Build scope string for grouping findings
- `convert_resource_to_finding(policy_name, resource, config)` - Convert C7N resource to LeftSize finding format
- `extract_resource_metadata(resource, resource_id)` - Extract metadata for template rendering

### ⚠️ Adding a new Cloud Custodian rule — mandatory ARN checklist

**Before merging ANY new policy, verify `extract_resource_id()` in `run.py` can build a proper ARN for the resource type it targets.** If it cannot, the backend's `ExtractResourceName()` and `ExtractAwsRegion()` will both fail, and the generated GitHub issue will show `• unknown ()` and `--region ` (empty) — see bug playground-flux-prod#10 / commits `85fedae` and `4c61a2f` for history.

Every Cloud Custodian resource type exposes its identifier fields via `resource_type.id` / `resource_type.arn`. Inspect them before writing the rule:

```python
from c7n.resources import load_resources
from c7n.manager import resources
load_resources(("aws.*",))
cls = resources.get("vpc-endpoint")
print(cls.resource_type.id, cls.resource_type.arn)  # VpcEndpointId, None
```

Then ensure one of these three paths applies in `extract_resource_id()`:

1. **Resource already returns a full ARN** (field name is any of `Arn`, `ARN`, `arn`, `LoadBalancerArn`, `AutoScalingGroupARN`, `TableArn`, `CertificateArn`, `serviceArn`, `repositoryArn`, `DBSnapshotArn`, `ResourceARN`, `ResourceArn`, `ResourceId`) — the generic passthrough list picks it up automatically. If the new resource type uses a new casing, **add it to the list**.
2. **Resource has a typed identifier but no ARN** (e.g. `VpcId`, `FileSystemId`, `CacheClusterId`, `AllocationId`, `GroupId`) — add an explicit ARN builder:
   ```python
   if resource.get('MyNewId'):
       return f"arn:aws:SERVICE:{region}::RESOURCE-PATH/{resource['MyNewId']}"
   ```
   Match the canonical AWS ARN shape for that service — the backend parses `arn:aws:<svc>:<region>:<account>:<resource>` with region at index 3.
3. **Resource is name-only** — build an ARN from the name field (e.g. classic ELB → `LoadBalancerName`).

Also update the `resourceName` fallback chain in `convert_resource_to_finding()` with the same identifier, so UI/search shows meaningful labels even without a `Name` tag.

**Test coverage is mandatory**: add a case to `tests/test_resource_id_extraction.py` for every new branch. The suite must never fall through to the `aws:/unknown` path for a supported resource.

### Cloudflare provider (`c7n_cloudflare/`)

Cloud Custodian has no Cloudflare provider, so this repository ships one (read-only, API token in `CLOUDFLARE_API_TOKEN`; optional `CLOUDFLARE_ACCOUNT_IDS`).

- c7n 0.9.48 has no plugin loading: the stock `custodian` CLI never imports an out-of-tree provider or filter. `run.py` (~line 1228) runs `leftsize_custodian.py` (imports `c7n_cloudflare`, `leftsize_azure` and `leftsize_aws`, then calls `c7n.cli.main`) for all providers (aws, azure, cloudflare).
- `leftsize_aws.py`: LeftSize's AWS additions, registered on import: the `aws.bedrock-model-usage` resource with its `bedrock-end-of-life` filter, the `nat-gateway-no-traffic` filter (on `aws.nat-gateway`), a `metrics` filter on `aws.ec2-capacity-reservation` (c7n has none; dimension `CapacityReservationId`, the policy sets namespace `AWS/EC2CapacityReservations`), `serverless-v2-auto-pause` (on `aws.rds-cluster`; the Aurora engine versions that accept 0 ACUs live in `AURORA_*_AUTO_PAUSE`, review them when AWS adds versions), `idle-auto-stop-missing` (on `aws.sagemaker-notebook`), `sole-volume-snapshot` / `snapshot-not-shared` / `not-in-launch-template` / `no-volumes-from-snapshot` (on `aws.ebs-snapshot`), and the batch 5 filters `sagemaker-endpoint-idle` (on `aws.sagemaker-endpoint`), `firewall-no-traffic` (on `aws.firewall`), `dms-instance-no-task-activity` (on `aws.dms-instance`) and `efs-cold-tier-missing` (on `aws.efs`). The batch 5 CloudWatch filters sum every series that carries the resource's dimension (`series_total`; metrics published only when nonzero, so at most 14 days and the resource must be older than the window). `nat-gateway-no-traffic` sums its series the same way via `nat_gateway_total` and has no age guard. These filters raise on a failed API call (the rule fails for that Region). Stock `custodian validate` rejects policies using them; validate with `python leftsize_custodian.py validate`.
- `leftsize_azure.py`: LeftSize's filters on c7n-azure resource types, registered on import. `query-api-keys` (on `azure.app-insights`) lists a component's API keys (names and permissions only) and matches keys with query access (`.../components/<name>/api` in `linkedReadProperties`). Take the resource group from the resource id: the raw listing has no `resourceGroup`. A component whose keys can't be read is skipped with a warning on the `custodian.leftsize.azure` logger, which run.py shows and records as a scan problem (like the Cloudflare provider's warnings); if none can be read, the rule fails. Policies that use these filters fail `custodian validate` with the stock CLI; validate with `python leftsize_custodian.py validate`.
- `leftsize_azure.py` also registers the resource `azure.machine-learning-compute`: the computes of every Machine Learning workspace (also Foundry hubs; Foundry projects, kind `Project`, are skipped because their compute is listed on the hub; `Workspace.enable_additional_properties_sending()` keeps `kind`, which the installed SDK model drops), one resource per compute with its ARM id `.../workspaces/{ws}/computes/{name}` (child of `azure.machine-learning-workspace`; annotations `c7n:parent-id` and `c7n:workspace-name`). It lists them with REST api-version 2025-12-01, not the installed SDK (API 2023-04-01 has no `idleTimeBeforeShutdown`). A workspace that can't be listed is skipped with a warning (coverage is then degraded); if none can be listed, every rule on the resource fails (the check runs in `augment()`, before Custodian's scan-wide cache saves the empty list). A page without a `value` array counts as a failed listing, not as no computes; computes are deduplicated by id. Filter `no-idle-shutdown`: compute instances without idle shutdown and without an enabled stop schedule. `_scanned_where` in `leftsize_custodian.py` treats `leftsize_azure` managers like `c7n_azure` ones, so coverage names the subscription.
- Resources:
  - `cloudflare.zone` (`GET /zones`). Filters: `zone-setting` (any `/zones/{id}/settings/{setting}`), `zone-detail` (any `GET /zones/{id}/{path}`, e.g. `dnssec`), `page-rules`.
  - `cloudflare.worker-script` (settings summarised under `leftsize`; binding values are never stored). Filters: `invocations` (GraphQL request count), `plaintext-secrets`.
  - `cloudflare.api-token` (account-owned tokens; `leftsize.writePermissions`, `leftsize.ipRestricted`).
  - `cloudflare.r2-bucket` (default jurisdiction). Filters: `bucket-detail` (e.g. `domains/managed`, `cors`), `multipart-abort-rule`, `cold-standard-storage` (GraphQL `r2StorageAdaptiveGroups` + `r2OperationsAdaptiveGroups`, one query per account; needs Account Analytics Read).
  - Account-level resources scan `CLOUDFLARE_ACCOUNT_IDS`, else `/accounts`, else the accounts of the zones the token can read.
  - Every resource gets `c7n:cloudflare-id` (`account/{id}/{kind}/{name}`), which `extract_resource_id()` turns into the LeftSize resource ID. Plain `value` filters work on the API fields.
- New resource type: add a class in `c7n_cloudflare/resources/`, register it in `Cloudflare.resource_map` (`provider.py`), add `RESOURCE_FIELD_PATHS['cloudflare.<type>']` and a resource ID branch in `extract_resource_id()`.
- Policies live in `policies/cloudflare-*.yml`; each provider only runs files with its own prefix. Tests: `tests/test_cloudflare.py` (Custodian's real filter chain, HTTP replaced by a fake).
- Token permissions: see the `cloudflare-api-token` input in `action.yml`. A missing permission fails only the rules that need it (Custodian exit 2, recorded as a scan problem).

## Architecture

### Action Type

**Composite Action** (`action.yml` → `runs: using: composite`):
- `actions/setup-python` (3.11, pinned by SHA), `pip install -r requirements.txt`, then `python3 run.py` on the customer's runner
- There is no container image: the action only runs as a composite action (the old Dockerfile, `entrypoint.sh` and ghcr.io publish workflow were removed)
- Test tools live in `requirements-dev.txt`, not `requirements.txt` (that one is installed on customer runners)
- Safety: Custodian always runs with `--dry-run` and policies' `actions:` are stripped before running (`strip_policy_actions`)
- Failures: a policy file that can't run returns None; no file running at all fails the step (exit 1); partial failures go to `config['scan_problems']` → job summary + `failed-policies` output

### Entrypoint

```python
# run.py - Main action logic
1. Parse action inputs
2. Authenticate with cloud provider (Azure/AWS)
3. Run Cloud Custodian policies
4. Collect findings
5. Submit findings to LeftSize backend
6. Save findings as GitHub Action artifacts
7. Set action outputs
```

## Configuration

### Action Inputs

**Required**:
- `installation-id` - GitHub App installation ID (from onboarding)
- `repository-token` - Secure repository token (from onboarding)

**Optional**:
- `backend-url` - LeftSize backend API URL (default: `https://api.leftsize.com`)
- `cloud-provider` - Cloud provider: `azure`, `aws` or `cloudflare` (default: `azure`)
- `azure-subscription-ids` - Comma-separated Azure subscription IDs (default: all accessible)
- `aws-regions` - Comma-separated AWS regions (default: all accessible)
- `include-policies` - Policy categories: `cost-optimization`, `governance`, `security` (default: all)
- `exclude-policies` - Specific policy names to skip (default: none)
- `verbose` - Enable verbose logging (default: `false`)

### Action Outputs

- `findings-count` - Total number of findings detected
- `findings-submitted` - Whether findings were successfully submitted (`true`/`false`)
- `findings-json` - JSON string of all findings for custom processing

### Example Usage

```yaml
name: LeftSize Cost Optimization Scan

on:
  schedule:
    - cron: '0 0 * * *'  # Daily at midnight
  workflow_dispatch:

permissions:
  id-token: write        # Required for OIDC
  contents: read

jobs:
  leftsize-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Azure Login (OIDC)
        uses: azure/login@v1
        with:
          client-id: ${{ secrets.AZURE_CLIENT_ID }}
          tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}
      
      - name: Run LeftSize Scan
        uses: leftsize/leftsize-action@v1
        with:
          installation-id: ${{ secrets.LEFTSIZE_INSTALLATION_ID }}
          repository-token: ${{ secrets.LEFTSIZE_REPOSITORY_TOKEN }}
```

## Cloud Custodian Integration

### Policy Structure

```
policies/
├── azure/
│   ├── cost-optimization/
│   │   ├── idle-vm.yml              # Idle virtual machines
│   │   ├── unattached-disk.yml      # Unattached managed disks
│   │   ├── unused-public-ip.yml     # Unused public IPs
│   │   ├── idle-app-service-plan.yml # Idle App Service Plans
│   │   └── inactive-load-balancer.yml # Inactive load balancers
│   ├── governance/
│   │   ├── missing-tags.yml         # Resources without tags
│   │   └── encryption.yml           # Unencrypted resources
│   └── security/
│       └── security-groups.yml      # Open security groups
└── aws/
    ├── cost-optimization/
    │   ├── idle-ec2.yml             # Idle EC2 instances
    │   ├── unattached-ebs.yml       # Unattached EBS volumes
    │   ├── unused-elastic-ip.yml    # Unused Elastic IPs
    │   └── old-snapshots.yml        # Old EBS snapshots
    └── governance/
        └── ... (similar structure)
```

### Policy Format

```yaml
# Example: policies/azure/cost-optimization/idle-vm.yml
policies:
  - name: leftsize-idle-vm
    description: Detect idle Azure Virtual Machines
    resource: azure.vm
    filters:
      - type: metric
        metric: Percentage CPU
        op: lt
        threshold: 5
        interval: P1D
        timeframe: 168  # hours, not days (c7n-azure metric filter)
      - type: value
        key: powerState
        op: eq
        value: "PowerState/running"
    metadata:
      category: cost-optimization
      severity: medium
      estimated_savings: 100  # Per month in USD
      safe_action: true
```

## Authentication

### Azure OIDC Setup

**Prerequisites**:
1. Azure AD App Registration with federated credentials
2. Reader + Monitoring Reader roles on subscriptions
3. GitHub secrets configured

**Federated Credential**:
```json
{
  "issuer": "https://token.actions.githubusercontent.com",
  "subject": "repo:OWNER/REPO:ref:refs/heads/main",
  "audiences": ["api://AzureADTokenExchange"]
}
```

**GitHub Secrets**:
- `AZURE_CLIENT_ID` - App Registration client ID
- `AZURE_TENANT_ID` - Azure AD tenant ID
- `AZURE_SUBSCRIPTION_ID` - Subscription ID to scan
- `LEFTSIZE_INSTALLATION_ID` - From onboarding
- `LEFTSIZE_REPOSITORY_TOKEN` - From onboarding

### AWS OIDC Setup

**Prerequisites**:
1. IAM OIDC Provider for GitHub Actions
2. IAM Role with ReadOnlyAccess policy
3. GitHub secrets configured

**Trust Policy**:
```json
{
  "Effect": "Allow",
  "Principal": {
    "Federated": "arn:aws:iam::ACCOUNT-ID:oidc-provider/token.actions.githubusercontent.com"
  },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:OWNER/REPO:ref:refs/heads/main"
    }
  }
}
```

**GitHub Secrets**:
- `AWS_ROLE_ARN` - IAM role ARN to assume
- `LEFTSIZE_INSTALLATION_ID` - From onboarding
- `LEFTSIZE_REPOSITORY_TOKEN` - From onboarding

## Backend Integration

### API Endpoints

**Submit Findings**:
```http
POST https://api.leftsize.com/api/findings
Content-Type: application/json
X-Installation-Id: {installation-id}
X-Repository-Token: {repository-token}

{
  "repository": "owner/repo",
  "scan_time": "2025-12-15T19:00:00Z",
  "cloud_provider": "azure",
  "findings": [
    {
      "policy_name": "leftsize-idle-vm",
      "resource_id": "/subscriptions/.../resourceGroups/.../providers/Microsoft.Compute/virtualMachines/vm-1",
      "resource_name": "vm-1",
      "resource_type": "azure.vm",
      "severity": "medium",
      "category": "cost-optimization",
      "estimated_savings": 100,
      "details": { ... }
    }
  ]
}
```

**Response**:
```json
{
  "status": "success",
  "findings_received": 42,
  "issue_created": true,
  "issue_url": "https://github.com/owner/repo/issues/123"
}
```

## Development

### Local Testing

```bash
# Install dependencies
pip install -r requirements.txt

# Set environment variables
export INPUT_INSTALLATION_ID=123456
export INPUT_REPOSITORY_TOKEN=token_abc123
export INPUT_CLOUD_PROVIDER=azure
export INPUT_VERBOSE=true

# Run locally (requires Azure/AWS credentials)
python run.py
```

### Adding New Policies

1. Create YAML file in appropriate directory
2. Follow Cloud Custodian policy format
3. Add metadata (category, severity, savings estimate)
4. Test with `python leftsize_custodian.py validate` (the stock `custodian` CLI doesn't know LeftSize's Cloudflare provider or Azure filters)
5. Document in README

```bash
# Validate policy syntax
python leftsize_custodian.py validate policies/azure-deprecations.yml

# Dry-run policy
python leftsize_custodian.py run --dryrun -s out policies/azure-deprecations.yml
```

## Dependencies

```
# requirements.txt
c7n==0.9.x                 # Cloud Custodian core
c7n-azure==0.7.x          # Azure provider
c7n-aws==0.2.x            # AWS provider
requests==2.31.x          # HTTP client for backend API
pyyaml==6.0.x             # YAML parsing
azure-identity==1.15.x    # Azure authentication
azure-mgmt-monitor==6.0.x # Azure metrics
boto3==1.34.x             # AWS SDK
```

## Security

### Permissions Required

**Azure**:
- Reader (read resources)
- Monitoring Reader (read metrics)

**AWS**:
- ReadOnlyAccess (or custom read-only policy)

**GitHub**:
- `id-token: write` (for OIDC)
- `contents: read` (for action checkout)

### Safe by Default

- **No write operations** - All policies are read-only
- **No data exfiltration** - Findings sent to LeftSize backend only
- **Scoped tokens** - Repository token prevents cross-tenant attacks
- **OIDC authentication** - No long-lived secrets
- **Audit trail** - All scans logged in GitHub Actions

## Testing

### Unit Tests

CI (`.github/workflows/ci.yml`, on pull requests and pushes to main) installs `requirements-dev.txt`, validates every `policies/*.yml` with `python leftsize_custodian.py validate` and runs `python -m pytest -q`. Tests must be hermetic: `tests/conftest.py` makes any real c7n_azure `Session` fail the test (other credential paths, e.g. `DefaultAzureCredential` or boto3, are not guarded) and resets run.py's lookup globals per test, so pass a fake Resource Graph client (or monkeypatch `c7n_azure.session.Session`) instead of relying on `az login`.

```bash
# Run tests
pytest tests/

# Coverage report
pytest --cov=run --cov-report=html
```

### Integration Tests

```bash
# Test against real Azure/AWS (requires credentials)
pytest tests/integration/

# Mock backend responses
pytest tests/integration/ --mock-backend
```

## Distribution

### GitHub Marketplace

**Requirements**:
- `action.yml` metadata
- README with examples
- LICENSE file
- CHANGELOG
- Release tags (v1, v1.0, v1.0.0)

**Publishing**:
1. Tag release: `git tag -a v1.0.0 -m "Release v1.0.0"`
2. Push tag: `git push origin v1.0.0`
3. Create GitHub release with notes
4. Publish to Marketplace (automatic if tagged)

### Versioning

- **Major version**: `v1`, `v2` (breaking changes)
- **Minor version**: `v1.1`, `v1.2` (new features)
- **Patch version**: `v1.0.1`, `v1.0.2` (bug fixes)

**Users reference**: `uses: leftsize/leftsize-action@v1`

## Known Issues & Recent Fixes

### Recently Fixed (Jan 2026)

1. **✅ AWS S3 region extraction** - S3 ARNs are global (`arn:aws:s3:::bucket`) and don't contain region. Fixed to use configured `targets.aws.regions` instead of defaulting to `us-east-1`
2. **✅ AWS resource ID extraction** - Added `extract_resource_id()` function to handle AWS-specific fields (S3 uses `Name`, EC2 uses `InstanceId`, RDS uses `DBInstanceIdentifier`, etc.)

### Current Issues

1. **Linux runners only** - Docker actions don't work on Windows/macOS
2. **Long scan times** - Large subscriptions can take 5-10 minutes
3. **Rate limiting** - Cloud provider APIs may throttle requests
4. **Metrics data lag** - CPU metrics may be delayed by Azure/AWS

## Troubleshooting

### Authentication failures

```bash
# Azure: Test OIDC locally
az login --service-principal \
  --username $AZURE_CLIENT_ID \
  --tenant $AZURE_TENANT_ID \
  --federated-token $(curl -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL")

# AWS: Test OIDC locally
aws sts get-caller-identity
```

### No findings

**Possible causes**:
- Resources are well-optimized (good!)
- Policy filters too strict
- Insufficient permissions
- Metrics not available

**Debugging**:
- Run with `verbose: true`
- Check policy filters
- Verify Reader role assignment
- Test individual policies with `custodian run`

### Backend submission fails

**Possible causes**:
- Invalid installation ID or token
- Backend unreachable
- Findings format incorrect

**Debugging**:
- Check action outputs for error messages
- Verify secrets are set correctly
- Test backend endpoint with curl
- Check findings artifact in GitHub Actions

## Related Repositories

- **Backend API**: `https://github.com/LeftSize/leftsize`
- **Infrastructure**: `https://github.com/LeftSize/infra`
- **Website**: `https://github.com/LeftSize/website`

## Roadmap

**Current Status**: MVP - Basic scanning working

**Next Features**:
1. Cost estimation improvements (region-specific pricing)
2. More policy packs (GCP, security, compliance)
3. Custom policy support (user-defined)
4. Interactive approval flow (create PR instead of issue)
5. Baseline support (ignore known findings)
6. Scheduled remediation (auto-fix on schedule)
