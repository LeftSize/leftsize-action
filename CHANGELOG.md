# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **AWS:** `leftsize-ebs-snapshot-archive-candidate` no longer reports snapshots that become more expensive when archived (LeftSize/leftsize-action#55). A snapshot is skipped when its volume was created from a snapshot (its first snapshot is incremental on the source) or when any existing volume in the Region was created from it (a since-deleted restored volume is not visible to DescribeVolumes, so snapshots of it may still share blocks with the candidate). New filter `no-volumes-from-snapshot` (`ec2:DescribeVolumes`, covered by `ReadOnlyAccess`). The description now says archiving switches off fast snapshot restore.

## [1.0.41] - 2026-12-27

### Added
- **AWS:** five rules for reserved or running capacity nobody uses (LeftSize/leftsize-action#37). All read-only; `ReadOnlyAccess` covers the calls.
  - `leftsize-unused-ec2-capacity-reservation`: active On-Demand Capacity Reservations owned by the account, at least 7 days past their start, with every slot free now and a CloudWatch `UsedInstanceCount` maximum of 0 over 7 days. Capacity Blocks, interruptible and Outposts reservations are skipped. `leftsize_aws.py` adds the `metrics` filter c7n lacks for `aws.ec2-capacity-reservation` (namespace `AWS/EC2CapacityReservations`, dimension `CapacityReservationId`). Findings carry instance type, platform, counts, end date and commitment.
  - `leftsize-unused-ec2-dedicated-host`: Dedicated Hosts owned by the account, `available` with no instances, allocated more than 7 days ago (past the 24-hour Mac minimum). Outposts hosts are skipped. Findings carry `instanceType`/`instanceFamily`, `hostReservationId` and `hostResourceGroupMember`.
  - `leftsize-inactive-redshift-cluster`: available provisioned clusters older than 14 days with a `DatabaseConnections` maximum of 0 over 14 days. Findings carry `nodeType` and `numberOfNodes`.
  - `leftsize-idle-emr-cluster`: WAITING/RUNNING EMR clusters older than 7 days whose `IsIdle` minimum over 7 days is 1. Clusters with HBase, Presto, PrestoSQL or Trino (not visible to `IsIdle`) are skipped. Findings carry `state`, `applications` and `terminationProtected`.
  - `leftsize-inactive-workspace`: available or stopped WorkSpaces whose last user connection is more than 30 days old. Never-connected WorkSpaces (the API has no creation date) and WorkSpaces with a session open now (`ConnectionState` CONNECTED) are not reported. Findings carry `runningMode`, `computeType` and `lastUserConnection`.
- Resource IDs: Dedicated Hosts (`arn:aws:ec2:<region>::dedicated-host/<id>`) and Redshift clusters (`arn:aws:redshift:<region>::cluster:<name>`) get an ARN; Capacity Reservations use `CapacityReservationArn`.
- **AWS:** four rules for configuration that keeps capacity running (LeftSize/leftsize-action#38). All read-only; `ReadOnlyAccess` covers the calls.
  - `leftsize-aurora-serverless-v2-no-auto-pause`: non-production Aurora Serverless v2 clusters with a minimum capacity above 0 ACUs on an engine version that supports auto-pause (Aurora MySQL 3.08.0+ and 8.4.10+, Aurora PostgreSQL 13.15+, 14.12+, 15.7+, 16.3+, 17.4+, 18.3+), whose DB instances are all `db.serverless`. New filter `serverless-v2-auto-pause` (needs `rds:DescribeDBInstances`). Findings carry engine, version, min/max ACUs and the instance count.
  - `leftsize-sagemaker-notebook-no-auto-stop`: running notebook instances older than 7 days without an idle auto-stop in their lifecycle configuration's OnStart script (or without a lifecycle configuration). New filter `idle-auto-stop-missing` (needs `sagemaker:DescribeNotebookInstanceLifecycleConfig`; a lifecycle configuration deleted after it was attached counts as none). Notebook resource IDs keep the name's case and carry the account.
  - `leftsize-ebs-snapshot-archive-candidate`: standard-tier EBS snapshots older than 90 days holding at least 50 GB of data (`FullSnapshotSizeInBytes`, volume size as fallback) that are the only snapshot of a volume that still exists, not used by an AMI, a launch template (default or latest version) or an Auto Scaling launch configuration, not managed by AWS Backup or DLM, not shared and not a temporarily restored archive. New filters `sole-volume-snapshot`, `snapshot-not-shared` and `not-in-launch-template` (`ec2:DescribeSnapshots`, `ec2:DescribeSnapshotAttribute`, `ec2:DescribeLaunchTemplateVersions`).
  - `leftsize-batch-compute-min-vcpus`: managed EC2/Spot Batch compute environments with `minvCpus` above 0 (also when DISABLED: Batch keeps those instances running). Findings carry state, type and the vCPU settings.
- **AWS:** four rules with LeftSize filters for idle or misconfigured capacity (LeftSize/leftsize-action#39). All read-only; `ReadOnlyAccess` covers the calls.
  - `leftsize-idle-sagemaker-endpoint`: InService real-time endpoints older than 14 days with instance-based variants and no `Invocations` in 14 days, over every series of the endpoint (production and shadow variants, instance pools). Asynchronous endpoints, serverless-only endpoints and endpoints with inference components are skipped. New filter `sagemaker-endpoint-idle` (`cloudwatch:ListMetrics`, `cloudwatch:GetMetricStatistics`, `sagemaker:ListInferenceComponents`, `sagemaker:DescribeEndpointConfig`). Findings carry the endpoint configuration, variants and instance types.
  - `leftsize-idle-network-firewall`: READY firewalls whose `ReceivedPackets` summed over all their series is 0 for 14 days, with every firewall endpoint older than 14 days. Firewalls attached to a transit gateway or NAT gateway, or with VPC endpoint associations, are skipped. New filter `firewall-no-traffic` (`ec2:DescribeVpcEndpoints` for the endpoint age).
  - `leftsize-inactive-dms-replication-instance`: available replication instances older than 14 days whose tasks are all stopped, failed or ready with no start, stop or load in 14 days (or that have no tasks). Free-tier instances are skipped. New filter `dms-instance-no-task-activity` (`dms:DescribeReplicationTasks`).
  - `leftsize-efs-no-cold-storage-lifecycle`: available file systems older than 30 days with at least 100 GiB in Standard and no `TransitionToIA` or `TransitionToArchive` lifecycle policy. New filter `efs-cold-tier-missing` (`elasticfilesystem:DescribeLifecycleConfiguration`; the stock `lifecycle-policy` filter misses configurations with only `TransitionToPrimaryStorageClass`).
- **Azure:** `leftsize-ml-compute-cluster-min-nodes` finds Azure Machine Learning compute clusters (AmlCompute, provisioning state Succeeded) with a minimum node count above 0: those nodes stay allocated and billed at the VM price while no job runs (Azure Machine Learning adds no charge of its own). All environments. One finding per cluster.
- **Azure:** `leftsize-ml-compute-instance-no-idle-shutdown` finds running Azure Machine Learning compute instances with no idle shutdown (`idleTimeBeforeShutdown`) and no enabled stop schedule. All environments: a compute instance is a personal development workstation. Instances whose properties can't be read are skipped. One finding per compute instance.
- **Azure:** new resource type `azure.machine-learning-compute` (in `leftsize_azure.py`): the computes of every Machine Learning workspace and Foundry hub (Foundry projects are skipped: their compute is reported on the hub), listed with api-version 2025-12-01 (needs `Microsoft.MachineLearningServices/workspaces/computes/read`, part of Reader). A workspace whose computes can't be listed is skipped with a warning and recorded as a scan problem; if none can be listed, both rules fail.

## [1.0.40] - 2026-12-27

### Added
- **Azure:** five rules for production-grade tiers on non-production resources (LeftSize/leftsize-action#35). Like `leftsize-sql-business-critical-nonprod`, they only report resources with positive non-production evidence (environment tag on the resource, its resource group or subscription, or an environment word or suffix in the name); any production signal wins.
  - `leftsize-apim-premium-tier-nonprod`: API Management on Standard, Premium, Standard v2 or Premium v2. Findings carry `skuName`, `skuCapacity`, `additionalLocations` and `virtualNetworkType`.
  - `leftsize-servicebus-premium-nonprod`: Service Bus namespaces on Premium. Premium can't be downgraded in place; the fix is a new Standard namespace. Findings carry `skuName`, `messagingUnits` and `zoneRedundant`.
  - `leftsize-postgresql-flexible-ha-nonprod`: PostgreSQL flexible servers with zone-redundant or same-zone high availability (stopped servers are skipped). Findings also carry `standbyAvailabilityZone` and `storageSizeGB`.
  - `leftsize-cosmos-multi-region-nonprod`: Cosmos DB accounts in more than one region. Findings carry `regions`, `writeRegions`, `multipleWriteLocations` and `regionCount`.
  - `leftsize-search-replicas-partitions-nonprod`: dedicated AI Search services (Basic, S1-S3, L1, L2) with more than one replica or partition. Findings carry `skuName`, `replicaCount`, `partitionCount`, `hostingMode` and `searchUnits` (replicas x partitions).
- **Azure:** five storage, disk and network configuration rules (LeftSize/leftsize-action#36). All read-only, free plan.
  - `leftsize-snapshot-full-not-incremental`: managed disk snapshots (7+ days old) stored as full snapshots, reported when they are on Premium storage (movable to Standard HDD in place with `az snapshot update --sku Standard_LRS`) or when the same disk has two or more of them; a lone full snapshot on Standard HDD costs about what a first incremental one does and is skipped. Findings carry `sourceResourceId`, `sourceName`, `createOption` and `fullSnapshotsOfSource`.
  - `leftsize-storage-geo-redundant-nonprod`: non-production storage accounts on GRS, RA-GRS, GZRS or RA-GZRS. Findings carry `skuName`, `targetSku` (GRS/RA-GRS to `Standard_LRS`, GZRS/RA-GZRS to `Standard_ZRS`), `secondaryLocation` and `hierarchicalNamespace`.
  - `leftsize-app-gateway-min-capacity-high`: running Application Gateway v2 gateways whose autoscale minimum (2+) is above what the busiest hour of the last 30 days needed (hourly Current Capacity Units, 14+ days of data, 10 capacity units per instance). Findings carry `minCapacity`, `maxCapacity`, `peakCapacityUnits`, `suggestedMinCapacity`, `unusedReservedCapacityUnits` and `hoursOfData`.
  - `leftsize-vm-ultra-ssd-enabled-unused`: running VMs with Ultra Disk compatibility enabled and no Ultra Disk attached (per-vCPU reservation fee). Findings carry `vmSize`, `ultraSSDEnabled`, `dataDiskSkus` and `zones`.
  - `leftsize-sql-backup-geo-redundant-nonprod`: non-production vCore Azure SQL databases (General Purpose, Business Critical) with geo-redundant backup storage (`requestedBackupStorageRedundancy` Geo or GeoZone). DTU databases (PITR backup storage included in the price), Hyperscale and Basic (can't be changed), master and geo-secondaries are skipped. Findings carry the requested and current backup redundancy and `maxSizeGB`.

### Changed
- **Cloudflare:** `leftsize-cloudflare-worker-full-log-sampling` description is in the present tense: per-GB Workers Observability pricing applies since December 1, 2026 (50 GB ingest and 10 GB-month storage included, then $0.25/GB and $0.10/GB-month).
- **Action:** bumped the pinned `actions/setup-python` (v5 to v7.1.0) and `actions/cache` (v4 to v6.1.0) to releases that run on Node 24 (Node 20 actions are deprecated on GitHub runners). Inputs we use are unchanged; self-hosted runners need Actions runner v2.327.1 or later.
- **AWS:** `leftsize-lambda-deprecated-runtime` now also flags the Amazon Linux 2 runtimes `python3.11`, `java11`, `java17` and `java8.al2` (deprecated June 30, 2027; block create July 29, 2027, block update August 31, 2027). Their Amazon Linux 2023 counterparts (`java8.al2023`, `java11.al2023`, `java17.al2023`) are supported until June 30, 2029 and are not flagged. Next review: March 31, 2027.
- **Azure:** `leftsize-unused-public-ip` skips public IPv6 addresses: Azure doesn't charge for public IPv6 addresses or prefixes.
- **Action:** pull requests now run a CI workflow (tests, no Azure CLI or credentials needed) (LeftSize/leftsize-action#51).

### Fixed
- **AWS:** `leftsize-inactive-nat-gateway` no longer flags busy regional NAT gateways. Regional NAT gateways publish their CloudWatch metrics per Availability Zone (dimensions `NatGatewayId` + `AvailabilityZone`), so the rule's `NatGatewayId`-only query found no data and treated it as zero traffic. For regional gateways the rule now adds up `BytesOutToDestination` over all their Availability Zone series (new filter `nat-gateway-no-traffic`; needs `cloudwatch:ListMetrics`, part of ReadOnlyAccess). Zonal gateways are checked as before. The rule also checks the gateway's age before reading metrics.
- **Environment classification:** a production value in any environment-like tag now wins over a non-production value in another tag, regardless of tag order. This affects every rule that classifies non-production resources (for example `leftsize-vm-scheduled-shutdown-missing`, `leftsize-sql-business-critical-nonprod`, `leftsize-aks-dev-clusters-always-running`, `leftsize-rds-multiaz-nonprod`): a resource tagged `Environment=Dev, Stage=Production` is no longer reported.

### Removed
- **Cloudflare:** `leftsize-cloudflare-workers-ai-deprecated-model` is retired, together with its `cloudflare.ai-model` resource. Cloudflare removed the 24 models on November 20, 2026 (requests fail with HTTP 410) and announced no further removal round, so the rule has nothing left to warn about. The token no longer needs Account Analytics Read for it (the R2 and Worker rules still do).

## [1.0.39] - 2026-12-14

### Added
- **Cloudflare:** `leftsize-cloudflare-r2-cold-standard-storage` finds R2 buckets with at least 500 GB in Standard storage whose Standard objects were barely read in the last 30 days (bytes retrieved at most a quarter of the stored size). Cloudflare raises Standard storage from $0.015 to $0.0185 per GB-month (January 1, 2027 for new pay-as-you-go subscriptions, March 15, 2027 for existing ones, at renewal for contracts); Infrequent Access stays $0.01. Buckets younger than 30 days, buckets already moved to Infrequent Access by a bucket-wide lifecycle rule and buckets whose objects expire within 30 days are skipped. Storage and reads come from GraphQL Analytics (Account Analytics Read, already in the documented token permissions); an account whose analytics can't be read is skipped. Findings carry `standardStorageGB`, `standardReadGB` and `readDays` for the savings estimate.

## [1.0.38] - 2026-12-09

### Changed
- **AWS:** `leftsize-neptune-engine-end-of-life` reviewed (December 8, 2026): Neptune 1.1.1.0 and 1.2.0.0 - 1.2.1.2 reached end of life on December 4, 2026, and the description now says so (AWS upgrades them automatically in a maintenance window). The other dates on AWS's engine releases page are unchanged (1.3.0.0 - 1.4.6.1 March 6, 2027; 1.4.6.2 - 1.4.7.1 June 3, 2027; 1.4.8.0 October 27, 2027). Flagged versions and severity don't change. Next review: March 6, 2027.

### Security
- Dependencies: `click` 8.3.0 → 8.3.3 (CVE-2026-7246, flagged high by Aikido). `c7n-azure` 0.7.47 pins `click==8.3.0`, so this also moves `c7n` 0.9.48 → 0.9.51, `c7n-azure` 0.7.47 → 0.7.50, `azure-identity` 1.25.1 → 1.25.3 and `requests` 2.32.5 → 2.33.1.

## [1.0.37] - 2026-12-02

### Changed
- **AWS:** `leftsize-bedrock-model-end-of-life` also flags Claude Opus 4.5 (`anthropic.claude-opus-4-5-20251101-v1:0`, 33 Regions): Legacy since November 23, 2026, end of life May 23, 2027.
- **Azure:** `leftsize-functions-linux-language-end-of-support` now also flags Node.js 22 (end of support April 30, 2027; the last Node.js version on Linux Consumption). The description records the end of support for Java 8, 11 and 17 on September 1, 2027; Java is added to the rule closer to that date.
- **Rule dates reviewed (December 2, 2026):** dates that have passed are now described in the past tense and the rules have new review dates. Flagged versions are unchanged. This covers Lambda runtimes (`dotnet8` deprecated November 10, 2026), EKS (1.34 in extended support since December 2, 2026), OpenSearch (Extended Support charge equal to the instance cost since November 7, 2026), RDS PostgreSQL 14 (community end of life November 12, 2026), Functions .NET in-process (support ended November 10, 2026) and legacy storage accounts. `leftsize-rds-outdated-version` only gets a new review date (March 1, 2027, when PostgreSQL 14 Extended Support starts). Neptune's description adds 1.5.0.1 (no end-of-life date); its review date stays December 4, 2026, the end of life of 1.1.1.0 and 1.2.x.
- **AWS:** `leftsize-lambda-deprecated-runtime`: `nodejs22.x` is deprecated on 2027-05-30, not 2027-04-30 (the date on AWS's Lambda runtimes page changed). Block create and block update dates are unchanged.
- **Azure:** `leftsize-azure-openai-model-retirement`: fine-tuned `gpt-4.1-nano` `2025-04-14` deployments retire on 2028-04-13, not 2027-10-14 (Azure OpenAI model retirements page).
- **Azure:** `leftsize-aks-outdated-version`: Kubernetes 1.35 (end of life March 2027) is now flagged too; 1.34 reached end of life on November 30, 2026. The window runs to March 31, 2027.
- **Cloudflare:** `leftsize-cloudflare-workers-ai-deprecated-model` description: removed models fail with HTTP 410 Gone (5028) per Cloudflare's changelog, but its reminder email says 404 `model_not_found`; both are named. Adds that the suggested LLM replacements return OpenAI-style results and that Gemma 4 reasons by default.

## [1.0.36] - 2026-11-16

### Added
- **AWS:** `leftsize-idle-dynamodb-table` findings now include the table's storage (`storageBytes`: the table size plus its global secondary indexes), table class and, for provisioned tables, the read and write capacity units of the table and its global secondary indexes, so LeftSize can estimate the monthly savings. `billingMode` is now `PROVISIONED` when DynamoDB reports no billing mode summary (provisioned tables).

### Fixed
- **AWS:** `leftsize-ec2-scheduled-shutdown-missing` no longer reports instances with an `AutoStopStart` tag: like `Schedule`, `AutoStop` and `StopSchedule`, it marks an instance that a scheduler already stops and starts.

## [1.0.35] - 2026-11-14

### Added
- **Azure:** `leftsize-azure-openai-model-retirement` finds Azure OpenAI and Foundry (AI Services) deployments that stop working when their model version retires: gpt-4o 2024-05-13 (January 14, 2027), gpt-4o 2024-08-06 and 2024-11-20, gpt-4o-mini 2024-07-18 and gpt-4.1-mini 2025-04-14 (April 14, 2027), and fine-tuned deployments of retiring bases (October 2027). Provisioned and Batch deployments are flagged, other types only with auto-upgrade off (Microsoft upgrades them itself). Uses LeftSize's `retiring-model-deployments` filter (`leftsize_azure.py`; deployments/read is part of Reader).
- **AWS:** `leftsize-bedrock-model-end-of-life` finds Bedrock models a Region served in the last 14 days that AWS takes out of service there, e.g. Claude Opus 4.1 (January 8, 2027), about 30 open-weight and partner models (March 2027) and Claude Sonnet 4.5 (April 8, 2027); end-of-life dates before December 2026 aren't listed. Usage comes from CloudWatch (AWS/Bedrock Invocations by ModelId; calls through cross-Region inference profiles count towards their model) through LeftSize's new `aws.bedrock-model-usage` resource (`leftsize_aws.py`).

## [1.0.34] - 2026-11-13

### Fixed
- **Scan coverage:** a rule that failed outright (e.g. a service that isn't available in the account) no longer marks the coverage of every later rule as degraded; only Custodian's warnings about data it couldn't read do. A rule whose resources had reads denied (S3 records those on the bucket instead of logging them) is marked degraded itself.

## [1.0.33] - 2026-11-13

### Added
- **Scan coverage:** each submission says when the scan started and which rules ran where (the AWS account and region, or the Azure subscription), with how many resources each rule examined. LeftSize uses it to tell a problem that's gone from one that wasn't looked at, so it can mark findings resolved (and later close issues) without guessing. Rules that raised an error, and Cloudflare scans, aren't listed; runs with access warnings are marked as degraded.
- `auto-close` input (default `true`): LeftSize may close an issue once its problem is gone, after a warning comment and a week's grace. Set it to `false` to close issues yourself.
- A scan without findings is now submitted too, so LeftSize learns that what it reported earlier is no longer found. It never counts towards the plan's repository limit.

### Changed
- AWS scans run through `leftsize_custodian.py` too (as Azure and Cloudflare already did). The wrapper records each policy's unfiltered resource count in `leftsize-examined.json`.

## [1.0.32] - 2026-11-08

### Added
- **Cloudflare:** `leftsize-cloudflare-workers-ai-deprecated-model` finds Workers AI models an account called in the last 14 days that Cloudflare removes on November 20, 2026 (24 models; requests then fail with HTTP 410). It uses the new `cloudflare.ai-model` resource, which reads usage per model from GraphQL Analytics (Account Analytics Read, already part of the token setup). Usage is per account: Cloudflare doesn't say which Worker made the calls.
- **Azure:** `leftsize-appinsights-query-api-keys-retirement` finds Application Insights components with API keys that can query data; Microsoft retires those keys on March 31, 2027 (Entra ID instead). Keys that only serve Live Metrics or write annotations aren't flagged. It uses LeftSize's own `query-api-keys` filter (`leftsize_azure.py`), which reads key names and permissions, never the keys (part of Reader).
- **Azure:** `leftsize-fluid-relay-retirement` finds Azure Fluid Relay servers; the service retires on June 2, 2027.
- **AWS:** `leftsize-rds-auto-minor-version-upgrade-disabled` (governance) finds RDS, Aurora and Neptune instances with automatic minor version upgrades off. RDS still upgrades them when their minor version reaches end of support, then in a maintenance window nobody planned for. DocumentDB is skipped (it ignores the setting).

### Changed
- Azure scans run through `leftsize_custodian.py`, like Cloudflare scans, so LeftSize's Azure filters are registered. The Docker image now includes the wrapper, `leftsize_azure.py` and `c7n_cloudflare/`.
- Neptune engine rule: 1.4.6.2 - 1.4.7.1 (end of life 2027-06-03) and 1.4.8.0 (2027-10-27) are now flagged too.
- AKS version rule: the description follows the AKS calendar of 2026-10-21 (1.34 LTS until Nov 2027; platform-initiated upgrade months per version). Which versions are flagged is unchanged.

### Fixed
- **Cloudflare:** the Workers analytics windows (Worker request counts and Workers AI usage) use UTC dates, as Cloudflare's analytics do. A scan run outside UTC near midnight could ask for a day that hadn't started in UTC yet. Each window is N full days plus today so far.

## [1.0.31] - 2026-10-31

### Added
- **Cloudflare** (`cloud-provider: cloudflare`): 25 rules for zones, Workers, R2, API tokens, account 2FA, certificates, Registrar domains, Zero Trust, tunnels and load balancer pools (4 cost, 13 security, 6 governance, 2 deprecation). The action signs in with a read-only API token (`cloudflare-api-token`; Cloudflare has no OIDC), optionally limited to `cloudflare-account-ids`. Issues are grouped per Cloudflare account. Rules whose permission the token lacks are listed as not run. See support.leftsize.com/cloudflare-setup.
- README: scanning several clouds from one workflow as a matrix, next to the one-job-per-cloud example.

## [1.0.30] - 2026-10-31

### Fixed
- `LEFTSIZE_DEBUG` on its own now shows Custodian's output and the API response, as documented. Before, it also needed `verbose: true`.
- Resources that carry a `VpcId` but aren't VPCs, such as RDS snapshots, are no longer reported under their VPC's ID. Two orphaned RDS snapshots in one VPC showed up as one resource with the VPC's ARN.
- A resource is listed once per issue group. Custodian lists S3 buckets again in every region of a multi-region scan, and those findings share one scope.
- Azure currency detection uses the subscription being scanned (Custodian's session, the `azure/login` subscription) when `azure-subscription-ids` isn't set, instead of the first subscription the login can see.

### Changed
- Lambda runtime rule: `python3.10` is deprecated as of 2026-10-31; `nodejs22.x` (deprecated 2027-04-30) is now flagged.
- Amazon Pinpoint and AKS Azure Linux 2.0 rule descriptions describe their October 2026 dates in the past tense.

## [1.0.29] - 2026-10-31

### Changed
- **A scan that can't run now fails the step** instead of finishing green with 0 findings. Before, missing or expired credentials, a policy file that timed out or a broken install each looked like a clean account. Now the step exits 1 when no policy file could run; AWS credentials are checked with `sts:GetCallerIdentity` (a failure is fatal; it was a warning); for Azure a token is requested up front and a failure is logged as a warning (creating the credential alone always succeeded). Scans that were silently broken will turn red, which is the point.
- Checks that fail while the rest of the scan runs (missing read permissions, throttling, a lookup that failed) are listed in the job summary under **Incomplete scan** and in the new `failed-policies` output, instead of only in the log.
- `leftsize-public-s3-access` reports no bucket when the account-level Block Public Access setting can't be read, instead of flagging every bucket without its own block.
- Only the **names** of resource tags are sent (`tagKeys`), not their values: tag values can hold connection strings or e-mail addresses, and LeftSize doesn't use them. Environment detection still reads tag values, on the runner.
- Policy files of one scan share a Custodian resource cache (new per scan, 60 minutes): policies for the same resource type no longer list and augment it again (S3 was listed 7 times, RDS 18). Scans of large accounts make far fewer API calls.
- The policies' `actions:` blocks are removed before Custodian runs, on top of `--dry-run`, so no code path can change a resource.
- `verbose: true` turns on debug logging for LeftSize only; botocore, urllib3 and Azure SDK logs stay at warning level (their debug output includes request signing details).
- `backend-url` must be an https URL on a LeftSize domain (`leftsize.com`, `leftsize.io`), in scan and stats mode: the repository token is sent to it.

### Fixed
- Submitting findings retries network errors, timeouts and server errors (3 attempts, one `ScanId` for all of them) and waits up to 60 seconds per attempt. Client errors aren't retried. The daily submission limit (HTTP 429) is reported in the summary and keeps the step green, like the repository limit.
- `findings-json` is an empty array when it would exceed 512 KB (GitHub's output limit is 1 MB); the new `findings-file` output always has every finding. `limit-exceeded` is now a declared output.
- `cloud-provider` accepts any case (`AWS`), and an unknown `mode` is an error instead of running a scan.
- Text from the API in the job summary (rule names, links) is escaped; links only point to LeftSize domains.

### Security
- Third-party actions are pinned by commit SHA (`actions/setup-python`, `actions/cache`, and the image workflow's actions). `azure-identity` and `azure-mgmt-resource` are pinned to the versions c7n-azure pins; pytest is no longer installed on customer runners (`requirements-dev.txt`).
- Docker image (not used by the action itself): base image pinned by digest, unused Azure CLI (`curl | bash`) and AWS CLI downloads removed, `stats.py` included so stats mode works in the image.

## [1.0.28] - 2026-10-29

### Added
- Fields the LeftSize worker needs for savings estimates from list prices: EC2 platform, RDS Multi-AZ and license model, Azure VM OS type, public IP SKU, App Service Plan kind, snapshot SKU and type (incremental or full), and AKS node pools (`vmSize:count:os`).

## [1.0.27] - 2026-10-28

### Added
- The AWS account name (`account:GetAccountInformation` for the scanned account, read-only and part of ReadOnlyAccess) is used as an environment signal next to the account alias. In AWS Organizations this is the member account's name, such as `shop-acc`; most accounts have no alias.

## [1.0.26] - 2026-10-28

### Added
- Environment detection also uses the account a resource lives in, for setups with one account per environment: the AWS account alias (one read-only `iam:ListAccountAliases` call per scan) and the Azure subscription name and tags (one Resource Graph query per subscription). It is the weakest signal: tags and names of the resource itself come first, and any production signal still wins.

## [1.0.25] - 2026-10-27

### Fixed
- With `LEFTSIZE_DEBUG`, Custodian's own log (per-policy counts, access-denied warnings) is now shown for policy files that succeed too, not only for failed ones.

## [1.0.24] - 2026-10-27

### Fixed
- `public-s3-access` flagged every bucket in accounts that block public access at account level. Cloud Custodian's check only reads the bucket-level setting; the account-level Block Public Access setting is now read too (one read-only `s3:GetAccountPublicAccessBlock` call per account, covered by ReadOnlyAccess) and a setting counts as on when either level turns it on. Buckets whose own setting can't be read are skipped. Issues list the settings that are off on both levels.

## [1.0.23] - 2026-10-27

### Added
- Environment detection per resource: environment tags on the resource or its Azure resource group, then words in the resource, parent resource (such as a database's server) or resource group name (`prod`, `acc`, `uat`, `test`, `dev`, `staging`, …), then a one-letter resource group suffix (`-P`, `-A`, `-T`, `-D`). Any production signal wins; resources without clear non-production evidence count as unknown. Every finding carries `environment` and `environmentSource`, and issues show them.
- `environment-name` accepts `name=environment` pairs for subscriptions with several environments. Values that are not an environment (such as the onboarding matrix label `MAIN`) are ignored instead of overriding detection.
- Azure resource group tags are read with one Resource Graph query per subscription, using the same Azure sign-in as the scan (Reader is enough).

### Changed
- The non-production rules (`vm-scheduled-shutdown-missing`, `aks-dev-clusters-always-running`, `sql-business-critical-nonprod`, `ec2-scheduled-shutdown-missing`, `rds-multiaz-nonprod`) use this detection instead of tags only. `rds-multiaz-nonprod` no longer matches name fragments such as `devices` or `latest`.

## [1.0.22] - 2026-10-27

### Removed
- `orphaned-kubernetes-resources`, `multi-az-nonprod-ec2` and `s3-intelligent-tiering-missing`: they matched every AKS cluster, every non-prod EC2 instance and nearly every S3 bucket.

### Changed
- `inactive-eks-cluster` now only reports clusters with no managed node groups, no Fargate profiles and no running EC2 nodes tagged for the cluster (read-only `eks:ListNodegroups`, `eks:ListFargateProfiles`, `ec2:DescribeInstances`). Clusters younger than 7 days and EKS Auto Mode clusters are skipped.
- `overprovisioned-aks-nodes` now uses the AKS node CPU and memory platform metrics (7-day average under 20% CPU and 40% memory).
- `sql-database-dtu-model` is now a cost rule (Free) for Standard S3+ and Premium databases only.
- `standard-lrs-attached-disk` is now a governance rule (reliability, not a saving).
- `s3-bucket-logging-disabled` skips log destination buckets and has severity low.
- `orphaned-snapshots` skips snapshots made by the AKS disk CSI driver (Kubernetes VolumeSnapshots, e.g. Velero backups).
- `unencrypted-disks` (customer-managed key check): accurate description, severity low; all managed disks are encrypted at rest.
- `vm-scheduled-shutdown-missing` now skips VMs with an enabled auto-shutdown schedule (one read-only Resource Graph query per subscription, covered by Reader). If the query fails, no VM is reported.

## [1.0.3] - 2026-04-16

### Security
- Removed Cloud Custodian stdout/stderr from default logs; gate verbose output behind `LEFTSIZE_DEBUG`.
- Removed backend response body from default logs.
- Narrowed subprocess environment passed to Custodian to an allow-list (no GitHub/LeftSize secrets propagated).

### Docs
- README examples now show a minimum `permissions:` block.

## [1.0.0] - 2025-10-29

### Added
- Initial release of LeftSize GitHub Action
- Support for Azure cloud provider
- Support for AWS cloud provider
- OIDC authentication for both Azure and AWS
- Include/exclude policy filtering
- Multi-subscription/multi-region scanning
- Custom policy support
- GitHub Actions outputs (findings-count, findings-submitted, findings-json)
- Comprehensive README with setup guides
- Safe, read-only scanning (100% non-destructive)

### Policies Included
#### Azure
- azure-cost-optimization.yml (idle VMs, unattached disks, unused IPs, App Service Plans, Load Balancers)
- azure-governance.yml (security groups, tagging, encryption)
- azure-deprecations.yml (deprecated services)
- azure-aks-optimization.yml (AKS cost optimization)

#### AWS
- aws-cost-optimization.yml (idle instances, unattached volumes, unused IPs, snapshots)
- aws-governance.yml (security groups, tagging, encryption)

[1.0.0]: https://github.com/leftsize/leftsize-action/releases/tag/v1.0.0
