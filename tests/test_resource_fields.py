"""Tests for per-resource-type template fields, policy severity and partial custodian failures."""
import json
import subprocess
from pathlib import Path

import yaml
from unittest import mock

import run
from run import extract_resource_fields, extract_resource_metadata, read_policy_info


class TestExtractResourceFields:

    def test_aws_rds_fields(self):
        r = {"Engine": "mysql", "EngineVersion": "8.0.35", "DBInstanceClass": "db.r6g.large"}
        assert extract_resource_fields(r, "aws.rds") == {
            "engine": "mysql", "engineVersion": "8.0.35", "instanceClass": "db.r6g.large"}

    def test_ebs_volume_fields_for_templates(self):
        r = {"VolumeId": "vol-1", "VolumeType": "gp2", "Size": 100, "Iops": 300, "AvailabilityZone": "eu-west-1a",
             "Attachments": [{"InstanceId": "i-1", "Device": "/dev/xvda"}]}
        assert extract_resource_fields(r, "aws.ebs") == {
            "volumeId": "vol-1", "volumeType": "gp2", "volumeSize": 100, "iops": 300, "provisionedIops": 300,
            "availabilityZone": "eu-west-1a", "instanceId": "i-1", "deviceName": "/dev/xvda"}

    def test_azure_vm_os_disk_fields(self):
        r = {"properties": {"storageProfile": {"osDisk": {
            "name": "vm1-os", "diskSizeGB": 128, "managedDisk": {"id": "/subscriptions/s/disks/vm1-os",
                                                                 "storageAccountType": "Standard_LRS"}}}}}
        assert extract_resource_fields(r, "azure.vm") == {
            "osDiskName": "vm1-os", "osDiskId": "/subscriptions/s/disks/vm1-os", "osDiskSize": 128,
            "osDiskSku": "Standard_LRS"}

    def test_azure_cognitive_service_fields_and_account_aliases(self):
        r = {"kind": "OpenAI", "sku": {"name": "S0"}}
        assert extract_resource_fields(r, "azure.cognitiveservice") == {
            "kind": "OpenAI", "skuName": "S0", "accountKind": "OpenAI", "accountSku": "S0"}

    def test_azure_app_insights_query_api_keys(self):
        r = {"properties": {"Application_Type": "web"},
             "c7n:query-api-keys": [{"name": "dashboard", "createdDate": "x"}, {"name": "grafana", "createdDate": "y"}]}
        assert extract_resource_fields(r, "azure.app-insights") == {
            "queryApiKeys": "dashboard, grafana", "applicationType": "web"}

    def test_nested_and_list_paths(self):
        r = {"WorkspaceProperties": {"OperatingSystemName": "WINDOWS_SERVER_2019", "Protocols": ["PCOIP", "WSP"]}}
        fields = extract_resource_fields(r, "aws.workspaces")
        assert fields["operatingSystem"] == "WINDOWS_SERVER_2019"
        assert fields["protocol"] == "PCOIP, WSP"

    def test_fields_are_scoped_to_resource_type(self):
        # 'Name' maps to clusterName for EMR only, not for every resource with a Name
        assert extract_resource_fields({"Name": "x"}, "aws.emr") == {"clusterName": "x"}
        assert extract_resource_fields({"Name": "x"}, "aws.s3") == {}
        assert extract_resource_fields({"Name": "x"}, None) == {}

    def test_aks_node_pools_are_a_list_of_strings(self):
        r = {"properties": {"kubernetesVersion": "1.31.9", "agentPoolProfiles": [
            {"name": "sys", "osType": "Linux", "osSKU": "AzureLinux", "orchestratorVersion": "1.31.9",
             "nodeImageVersion": "AKSAzureLinux-V2gen2-202512.06.0"},
            {"name": "win", "osType": "Windows"},
        ]}}
        fields = extract_resource_fields(r, "azure.aks")
        assert fields["kubernetesVersion"] == "1.31.9"
        assert fields["nodePools"] == [
            "sys: Linux/AzureLinux, k8s 1.31.9, image AKSAzureLinux-V2gen2-202512.06.0",
            "win: Windows/-, k8s -, image -",
        ]

    def test_ami_name_date_and_snapshots(self):
        r = {"Name": "web-2026-05", "CreationDate": "2026-05-01T10:00:00.000Z",
             "BlockDeviceMappings": [{"Ebs": {"SnapshotId": "snap-1", "VolumeSize": 30}},
                                     {"DeviceName": "/dev/sdb", "VirtualName": "ephemeral0"},
                                     {"Ebs": {"SnapshotId": "snap-2", "VolumeSize": 100}}]}
        f = extract_resource_fields(r, "aws.ami")
        assert f["imageName"] == "web-2026-05"
        assert f["creationDate"] == "2026-05-01T10:00:00.000Z"
        assert f["snapshotIds"] == "snap-1, snap-2"
        assert f["volumeSizesGb"] == "30, 100"

    def test_bastion_sku_and_scale_units(self):
        r = {"sku": {"name": "Standard"}, "properties": {"scaleUnits": 2}}
        assert extract_resource_fields(r, "azure.bastion-host") == {"skuName": "Standard", "scaleUnits": 2}

    def test_apim_sku_units_and_regions(self):
        r = {"sku": {"name": "Premium", "capacity": 2},
             "properties": {"virtualNetworkType": "None",
                            "additionalLocations": [{"location": "North Europe"}, {"location": "East US"}]}}
        assert extract_resource_fields(r, "azure.api-management") == {
            "skuName": "Premium", "skuCapacity": 2, "additionalLocations": "North Europe, East US",
            "virtualNetworkType": "None"}

    def test_servicebus_messaging_units(self):
        r = {"sku": {"name": "Premium", "tier": "Premium", "capacity": 4}, "properties": {"zoneRedundant": True}}
        assert extract_resource_fields(r, "azure.servicebus-namespace") == {
            "skuName": "Premium", "messagingUnits": 4, "zoneRedundant": True}

    def test_postgresql_flexible_ha_fields(self):
        r = {"sku": {"name": "Standard_D2ds_v5", "tier": "GeneralPurpose"},
             "properties": {"version": "16", "state": "Ready", "storage": {"storageSizeGB": 128},
                            "highAvailability": {"mode": "ZoneRedundant", "standbyAvailabilityZone": "2"}}}
        fields = extract_resource_fields(r, "azure.postgresql-flexibleserver")
        assert fields["highAvailabilityMode"] == "ZoneRedundant"
        assert fields["standbyAvailabilityZone"] == "2"
        assert fields["storageSizeGB"] == 128

    def test_cosmos_regions_and_count(self):
        r = {"properties": {"locations": [{"locationName": "West Europe"}, {"locationName": "North Europe"}],
                            "writeLocations": [{"locationName": "West Europe"}],
                            "enableMultipleWriteLocations": False}}
        assert extract_resource_fields(r, "azure.cosmosdb") == {
            "regions": "West Europe, North Europe", "writeRegions": "West Europe",
            "multipleWriteLocations": False, "regionCount": 2}

    def test_cosmos_region_count_needs_locations(self):
        assert "regionCount" not in extract_resource_fields({"properties": {"locations": []}}, "azure.cosmosdb")
        assert "regionCount" not in extract_resource_fields({"properties": {}}, "azure.cosmosdb")
        assert extract_resource_fields({"properties": {"locations": [{"locationName": "x"}]}},
                                       "azure.cosmosdb")["regionCount"] == 1

    def test_search_units_are_replicas_times_partitions(self):
        r = {"sku": {"name": "standard"}, "properties": {"replicaCount": 3, "partitionCount": 2, "hostingMode": "default"}}
        assert extract_resource_fields(r, "azure.search") == {
            "skuName": "standard", "replicaCount": 3, "partitionCount": 2, "hostingMode": "default", "searchUnits": 6}

    def test_search_units_need_both_counts(self):
        for props in ({"replicaCount": 2}, {"partitionCount": 2}, {"replicaCount": 0, "partitionCount": 2},
                      {"replicaCount": "2", "partitionCount": 2}, {"replicaCount": True, "partitionCount": 2}):
            assert "searchUnits" not in extract_resource_fields({"properties": props}, "azure.search"), props
        assert extract_resource_fields({"properties": {"replicaCount": 1, "partitionCount": 1}},
                                       "azure.search")["searchUnits"] == 1

    def test_snapshot_source_and_sibling_count(self):
        src = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/data-disk-1"
        r = {"sku": {"name": "Standard_LRS"}, "c7n:leftsize-full-snapshots-of-source": 3,
             "properties": {"diskSizeGB": 256, "incremental": False, "timeCreated": "2026-11-01T00:00:00Z",
                            "creationData": {"createOption": "Copy", "sourceResourceId": src}}}
        assert extract_resource_fields(r, "azure.snapshot") == {
            "diskSizeGB": 256, "timeCreated": "2026-11-01T00:00:00Z", "skuName": "Standard_LRS",
            "incremental": False, "sourceResourceId": src, "createOption": "Copy",
            "fullSnapshotsOfSource": 3, "sourceName": "data-disk-1"}

    def test_snapshot_without_source(self):
        f = extract_resource_fields({"properties": {"creationData": {"createOption": "Import"}}}, "azure.snapshot")
        assert "sourceName" not in f and "sourceResourceId" not in f

    def test_storage_target_sku_drops_only_geo_replication(self):
        expected = {"Standard_GRS": "Standard_LRS", "Standard_RAGRS": "Standard_LRS",
                    "Standard_GZRS": "Standard_ZRS", "Standard_RAGZRS": "Standard_ZRS"}
        for sku, target in expected.items():
            assert extract_resource_fields({"sku": {"name": sku}}, "azure.storage")["targetSku"] == target
        for sku in ("Standard_LRS", "Standard_ZRS", "Premium_LRS"):
            assert "targetSku" not in extract_resource_fields({"sku": {"name": sku}}, "azure.storage")

    def test_storage_geo_fields(self):
        r = {"kind": "StorageV2", "sku": {"name": "Standard_RAGRS"},
             "properties": {"primaryLocation": "westeurope", "secondaryLocation": "northeurope", "isHnsEnabled": False}}
        assert extract_resource_fields(r, "azure.storage") == {
            "kind": "StorageV2", "skuName": "Standard_RAGRS", "primaryLocation": "westeurope",
            "secondaryLocation": "northeurope", "hierarchicalNamespace": False, "targetSku": "Standard_LRS"}

    def test_app_gateway_capacity_fields(self):
        r = {"properties": {"sku": {"name": "WAF_v2", "tier": "WAF_v2"}, "operationalState": "Running",
                            "autoscaleConfiguration": {"minCapacity": 5, "maxCapacity": 10}},
             "c7n:leftsize-capacity": {"peakCapacityUnits": 12.3, "suggestedMinCapacity": 2, "hoursOfData": 720}}
        f = extract_resource_fields(r, "azure.application-gateway")
        assert {k: f[k] for k in ("skuTier", "minCapacity", "maxCapacity", "peakCapacityUnits",
                                  "suggestedMinCapacity", "hoursOfData", "unusedReservedCapacityUnits")} == {
            "skuTier": "WAF_v2", "minCapacity": 5, "maxCapacity": 10, "peakCapacityUnits": 12.3,
            "suggestedMinCapacity": 2, "hoursOfData": 720, "unusedReservedCapacityUnits": 30}

    def test_app_gateway_unused_capacity_needs_both_values(self):
        def unused(minimum, capacity):
            r = {"properties": {"autoscaleConfiguration": {"minCapacity": minimum}}}
            if capacity is not None:
                r["c7n:leftsize-capacity"] = capacity
            return extract_resource_fields(r, "azure.application-gateway").get("unusedReservedCapacityUnits")
        assert unused(3, None) is None
        assert unused(3, {"suggestedMinCapacity": 3}) is None
        assert unused(3, {"suggestedMinCapacity": "1"}) is None
        assert unused(True, {"suggestedMinCapacity": 1}) is None
        assert unused(3, {"suggestedMinCapacity": 2}) == 10

    def test_vm_ultra_fields(self):
        r = {"zones": ["2"], "properties": {
            "hardwareProfile": {"vmSize": "Standard_E8s_v5"}, "additionalCapabilities": {"ultraSSDEnabled": True},
            "storageProfile": {"dataDisks": [{"managedDisk": {"storageAccountType": "Premium_LRS"}},
                                             {"managedDisk": {"storageAccountType": "PremiumV2_LRS"}}]}}}
        f = extract_resource_fields(r, "azure.vm")
        assert (f["vmSize"], f["ultraSSDEnabled"], f["dataDiskSkus"], f["zones"]) == (
            "Standard_E8s_v5", True, "Premium_LRS, PremiumV2_LRS", "2")

    def test_sql_backup_redundancy_fields(self):
        r = {"name": "shopdb", "sku": {"name": "GP_Gen5_2", "tier": "GeneralPurpose", "capacity": 2},
             "properties": {"requestedBackupStorageRedundancy": "Geo", "currentBackupStorageRedundancy": "Geo",
                            "maxSizeBytes": 34359738368}}
        f = extract_resource_fields(r, "azure.sql-database")
        assert (f["requestedBackupStorageRedundancy"], f["currentBackupStorageRedundancy"], f["maxSizeGB"]) == (
            "Geo", "Geo", 32.0)

    def test_sql_max_size_guards(self):
        for size in (None, 0, -1, "34359738368", True):
            assert "maxSizeGB" not in extract_resource_fields({"properties": {"maxSizeBytes": size}},
                                                              "azure.sql-database"), size

    def test_webapp_runtime_from_configuration_annotation(self):
        r = {"c7n:configuration": {"linuxFxVersion": "DOTNET|8.0"}}
        assert extract_resource_fields(r, "azure.webapp") == {"runtime": "DOTNET|8.0"}

    def test_metadata_includes_fields_without_overwriting_builtin_keys(self):
        rid = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct"
        r = {"kind": "Storage", "sku": {"name": "Standard_LRS"}, "location": "westeurope", "properties": {}}
        md = extract_resource_metadata(r, rid, "azure.storage")
        assert md["kind"] == "Storage"
        assert md["skuName"] == "Standard_LRS"


class TestReadPolicyInfo:

    def _write(self, tmp_path, policy):
        (tmp_path / "metadata.json").write_text(json.dumps({"policy": policy}))
        return tmp_path

    def test_reads_severity_and_resource_type(self, tmp_path):
        d = self._write(tmp_path, {"name": "p", "resource": "azure.vm", "metadata": {"severity": "High"}})
        assert read_policy_info(d) == {"severity": "high", "resource_type": "azure.vm"}

    def test_bare_aws_resource_names_get_prefix(self, tmp_path):
        d = self._write(tmp_path, {"name": "p", "resource": "ec2"})
        assert read_policy_info(d) == {"severity": None, "resource_type": "aws.ec2"}

    def test_invalid_severity_is_ignored(self, tmp_path):
        d = self._write(tmp_path, {"name": "p", "resource": "aws.rds", "metadata": {"severity": "urgent"}})
        assert read_policy_info(d)["severity"] is None

    def test_missing_metadata_file(self, tmp_path):
        assert read_policy_info(tmp_path) == {"severity": None, "resource_type": None}


class TestPartialCustodianFailure:

    def _run(self, tmp_path, returncode):
        policy_file = tmp_path / "p.yml"
        policy_file.write_text("policies: []\n")
        completed = subprocess.CompletedProcess([], returncode, stdout="", stderr=" - leftsize-broken\n")
        with mock.patch.object(run.subprocess, "run", return_value=completed), \
             mock.patch.object(run, "parse_custodian_output", return_value=[{"ruleId": "leftsize-ok"}]) as parse:
            findings = run.execute_single_policy_file(str(policy_file), {"cloud_provider": "azure"})
        return findings, parse

    def test_exit_code_2_keeps_results_of_other_policies(self, tmp_path):
        findings, parse = self._run(tmp_path, 2)
        assert parse.called
        assert findings == [{"ruleId": "leftsize-ok"}]

    def test_fatal_exit_code_is_a_failure_not_an_empty_result(self, tmp_path):
        findings, parse = self._run(tmp_path, 1)
        assert not parse.called
        assert findings is None

    def test_exit_code_2_records_the_failed_policies(self, tmp_path):
        policy_file = tmp_path / "p.yml"
        policy_file.write_text("policies: []\n")
        config = {"cloud_provider": "azure"}
        completed = subprocess.CompletedProcess([], 2, stdout="", stderr=" - leftsize-broken\n")
        with mock.patch.object(run.subprocess, "run", return_value=completed), \
             mock.patch.object(run, "parse_custodian_output", return_value=[]):
            run.execute_single_policy_file(str(policy_file), config)
        assert config["scan_problems"][0].startswith("leftsize-broken:")

    def test_azure_filter_warning_is_a_scan_problem(self, tmp_path):
        """A component whose API keys couldn't be read (leftsize_azure.py) makes the scan
        incomplete: it's shown and recorded, and the other findings are kept."""
        policy_file = tmp_path / "p.yml"
        policy_file.write_text("policies: []\n")
        config = {"cloud_provider": "azure"}
        stderr = ("2026-11-08 01:16:18,589: custodian.leftsize.azure:WARNING Could not list the API keys of "
                  "/subscriptions/s/resourceGroups/rg/providers/microsoft.insights/components/c (HTTP 403): Forbidden\n")
        completed = subprocess.CompletedProcess([], 0, stdout="", stderr=stderr)
        with mock.patch.object(run.subprocess, "run", return_value=completed), \
             mock.patch.object(run, "parse_custodian_output", return_value=[{"ruleId": "leftsize-ok"}]):
            findings = run.execute_single_policy_file(str(policy_file), config)
        assert findings == [{"ruleId": "leftsize-ok"}]
        assert config["scan_problems"] == [
            "Azure: Could not list the API keys of /subscriptions/s/resourceGroups/rg/providers/"
            "microsoft.insights/components/c (HTTP 403): Forbidden"]

    def test_timeout_is_a_failure(self, tmp_path):
        policy_file = tmp_path / "p.yml"
        policy_file.write_text("policies: []\n")
        with mock.patch.object(run.subprocess, "run", side_effect=subprocess.TimeoutExpired("custodian", 1)):
            assert run.execute_single_policy_file(str(policy_file), {"cloud_provider": "aws"}) is None

    def test_uses_the_shared_cache_and_always_dry_runs(self, tmp_path):
        policy_file = tmp_path / "p.yml"
        policy_file.write_text("policies: []\n")
        completed = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        config = {"cloud_provider": "aws", "_custodian_cache": str(tmp_path / "c.cache")}
        with mock.patch.object(run.subprocess, "run", return_value=completed) as sub, \
             mock.patch.object(run, "parse_custodian_output", return_value=[]):
            run.execute_single_policy_file(str(policy_file), config)
        cmd = sub.call_args.args[0]
        assert cmd[cmd.index("--cache") + 1] == str(tmp_path / "c.cache")
        assert cmd[cmd.index("--cache-period") + 1] == "60"
        assert cmd[-1] == "--dry-run"


    def test_debug_logs_custodian_stderr_on_success(self, tmp_path, monkeypatch):
        # Custodian logs per-policy counts and access warnings to stderr
        monkeypatch.setenv("LEFTSIZE_DEBUG", "true")
        with mock.patch.object(run, "logger") as logger:
            self._run(tmp_path, 0)
        events = [c.args[0] for c in logger.debug.call_args_list]
        assert "Custodian stderr" in events

    def test_no_custodian_output_without_debug(self, tmp_path, monkeypatch):
        monkeypatch.delenv("LEFTSIZE_DEBUG", raising=False)
        with mock.patch.object(run, "logger") as logger:
            self._run(tmp_path, 0)
        assert "Custodian stderr" not in [c.args[0] for c in logger.debug.call_args_list]


class TestScanFailures:

    def _scan(self, tmp_path, results):
        for name in ("aws-a.yml", "aws-b.yml"):
            (tmp_path / name).write_text("policies: []\n")
        config = {"cloud_provider": "aws"}
        with mock.patch.object(run, "execute_single_policy_file", side_effect=results):
            return run.execute_custodian_policies(str(tmp_path), config), config

    def test_all_files_failing_fails_the_scan(self, tmp_path):
        findings, config = self._scan(tmp_path, [None, None])
        assert findings is None
        assert len(config["scan_problems"]) == 2

    def test_one_file_failing_keeps_the_other_results(self, tmp_path):
        findings, config = self._scan(tmp_path, [None, [{"ruleId": "leftsize-ok"}]])
        assert findings == [{"ruleId": "leftsize-ok"}]
        assert len(config["scan_problems"]) == 1

    def test_clean_empty_scan_is_not_a_failure(self, tmp_path):
        findings, config = self._scan(tmp_path, [[], []])
        assert findings == []
        assert "scan_problems" not in config


class TestPolicyActionsStripped:

    def test_actions_are_removed_before_running(self, tmp_path):
        source = tmp_path / "p.yml"
        source.write_text(yaml.safe_dump({"policies": [
            {"name": "leftsize-a", "resource": "aws.ec2", "actions": [{"type": "tag", "key": "x", "value": "y"}]},
            {"name": "leftsize-b", "resource": "aws.ec2"},
        ]}))
        out = run.strip_policy_actions(str(source), str(tmp_path / "work"))
        assert out != str(source)
        policies = yaml.safe_load(open(out))["policies"]
        assert [p["name"] for p in policies] == ["leftsize-a", "leftsize-b"]
        assert not any("actions" in p for p in policies)

    def test_file_without_actions_is_used_as_is(self, tmp_path):
        source = tmp_path / "p.yml"
        source.write_text(yaml.safe_dump({"policies": [{"name": "leftsize-b", "resource": "aws.ec2"}]}))
        assert run.strip_policy_actions(str(source), str(tmp_path)) == str(source)

    def test_bundled_policies_run_without_actions(self, tmp_path):
        for policy_file in (Path(run.__file__).parent / "policies").glob("*.yml"):
            out = run.strip_policy_actions(str(policy_file), str(tmp_path))
            assert not any("actions" in p for p in yaml.safe_load(open(out))["policies"]), policy_file.name


class TestDerivedFields:

    def test_aks_counts_sizes_and_retiring_pools(self):
        r = {"properties": {"agentPoolProfiles": [
            {"name": "sys", "vmSize": "Standard_DS2_v2", "count": 3, "mode": "System"},
            {"name": "work", "vmSize": "Standard_D4s_v5", "count": 2, "mode": "User"},
            {"name": "old", "vmSize": "Standard_D8s_v3", "count": 1, "mode": "User"},
        ]}}
        f = extract_resource_fields(r, "azure.aks")
        assert f["nodeCount"] == 6
        assert f["vmSizes"] == "Standard_D4s_v5, Standard_D8s_v3, Standard_DS2_v2"
        assert f["retiringNodePools"] == [
            "sys: Standard_DS2_v2 × 3 nodes (System) — D/Ds/Dv2/Dsv2/Ls retires 2028-05-01",
            "old: Standard_D8s_v3 × 1 nodes (User) — Dv3/Dsv3/Ev3/Esv3 retires 2029-11-15",
        ]
        assert f["retirementDate"] == "2028-05-01"

    def test_aks_without_retiring_pools(self):
        r = {"properties": {"agentPoolProfiles": [{"name": "a", "vmSize": "Standard_D4s_v5", "count": 2}]}}
        f = extract_resource_fields(r, "azure.aks")
        assert "retiringNodePools" not in f and "retirementDate" not in f

    def test_vmss_retirement(self):
        r = {"sku": {"name": "Standard_F4s_v2", "capacity": 4},
             "properties": {"orchestrationMode": "Uniform", "upgradePolicy": {"mode": "Manual"}}}
        assert extract_resource_fields(r, "azure.vmss") == {
            "vmSize": "Standard_F4s_v2", "capacity": 4, "orchestrationMode": "Uniform",
            "upgradePolicyMode": "Manual", "retiringSeries": "Av2/Amv2/Bv1/F/Fs/Fsv2/G/Gs/Lsv2",
            "retirementDate": "2028-11-15"}

    def test_load_balancer_counts_keep_zero(self):
        r = {"properties": {"backendAddressPools": [], "frontendIPConfigurations": [
            {"properties": {"publicIPAddress": {"id": "pip"}}}, {"properties": {"privateIPAddress": "10.0.0.4"}}]}}
        assert extract_resource_fields(r, "azure.loadbalancer") == {"backendPoolCount": 0, "publicIpCount": 1}

    def test_asg_fields(self):
        r = {"MinSize": 3, "MaxSize": 10, "DesiredCapacity": 4,
             "Instances": [{"InstanceType": "m5.large"}, {"InstanceType": "m5.xlarge"}]}
        assert extract_resource_fields(r, "aws.asg") == {
            "minSize": 3, "maxSize": 10, "desiredCapacity": 4,
            "instanceTypes": "m5.large, m5.xlarge"}

    def test_dynamodb_on_demand_table(self):
        r = {"BillingModeSummary": {"BillingMode": "PAY_PER_REQUEST"}, "TableSizeBytes": 2_000_000_000,
             "ProvisionedThroughput": {"ReadCapacityUnits": 0, "WriteCapacityUnits": 0},
             "GlobalSecondaryIndexes": [{"IndexSizeBytes": 500_000_000,
                                         "ProvisionedThroughput": {"ReadCapacityUnits": 0}}]}
        assert extract_resource_fields(r, "aws.dynamodb-table") == {
            "billingMode": "PAY_PER_REQUEST", "tableClass": "STANDARD", "storageBytes": 2_500_000_000}

    def test_dynamodb_provisioned_table_counts_indexes(self):
        # BillingModeSummary may be absent for provisioned tables
        r = {"TableSizeBytes": 0, "TableClassSummary": {"TableClass": "STANDARD_INFREQUENT_ACCESS"},
             "ProvisionedThroughput": {"ReadCapacityUnits": 10, "WriteCapacityUnits": 5},
             "GlobalSecondaryIndexes": [
                 {"IndexSizeBytes": 0, "ProvisionedThroughput": {"ReadCapacityUnits": 4, "WriteCapacityUnits": 2}}]}
        assert extract_resource_fields(r, "aws.dynamodb-table") == {
            "billingMode": "PROVISIONED", "tableClass": "STANDARD_INFREQUENT_ACCESS",
            "readCapacityUnits": 14, "writeCapacityUnits": 7, "storageBytes": 0}

    def test_average_cpu_from_metrics_annotation(self):
        r = {"c7n.metrics": {"AWS/EC2.CPUUtilization.Average.14": [{"Average": 20.0}, {"Average": 30.0}]}}
        assert extract_resource_fields(r, "aws.ec2") == {"avgCpuPercent": 25.0}
        assert extract_resource_fields({}, "aws.ec2") == {}

    def test_vm_size_retirement_matches_policy_groups(self):
        assert run.vm_size_retirement("Standard_M192ims_v2") == ("M192i_v2", "2027-03-31")
        assert run.vm_size_retirement("Standard_HB120-96rs_v2") == ("NP/HC/HBv2", "2027-05-31")
        assert run.vm_size_retirement("Standard_DS11-1_v2") == ("D/Ds/Dv2/Dsv2/Ls", "2028-05-01")
        assert run.vm_size_retirement("Standard_B2ms") == ("Av2/Amv2/Bv1/F/Fs/Fsv2/G/Gs/Lsv2", "2028-11-15")
        assert run.vm_size_retirement("Standard_E4-2s_v3") == ("Dv3/Dsv3/Ev3/Esv3", "2029-11-15")
        for current in ("Standard_D4s_v5", "Standard_B2s_v2", "Standard_D4s_v7", None):
            assert run.vm_size_retirement(current) is None


def test_vm_retirement_table_matches_policies():
    """VM_SIZE_RETIREMENTS must classify sizes exactly like the leftsize-vm-*-retirement* policies."""
    import re
    from pathlib import Path
    import yaml
    policies = {p["name"]: p for p in yaml.safe_load(
        (Path(run.__file__).parent / "policies" / "azure-deprecations.yml").read_text())["policies"]}
    by_label = {label: pattern for label, pattern, _ in run.VM_SIZE_RETIREMENTS}
    pairs = {
        "leftsize-vm-hpc-fpga-retirement-2027": "NP/HC/HBv2",
        "leftsize-vm-series-retirement-2028-05": "D/Ds/Dv2/Dsv2/Ls",
        "leftsize-vm-series-retirement-2028-11": "Av2/Amv2/Bv1/F/Fs/Fsv2/G/Gs/Lsv2",
        "leftsize-vm-v3-series-retirement-2029": "Dv3/Dsv3/Ev3/Esv3",
    }
    for name, label in pairs.items():
        size_filter = next(f for f in policies[name]["filters"]
                           if isinstance(f, dict) and f.get("key") == "properties.hardwareProfile.vmSize")
        assert by_label[label].pattern.replace("\\\\", "\\") == size_filter["value"], name
    m192 = next(f for f in policies["leftsize-vm-m192i-v2-retirement"]["filters"]
                if isinstance(f, dict) and f.get("key") == "properties.hardwareProfile.vmSize")["value"]
    assert all(by_label["M192i_v2"].match(size) for size in m192)
    assert not by_label["M192i_v2"].match("standard_m192is_v3")


class TestS3Region:

    def test_bucket_region_from_location_constraint(self):
        assert extract_resource_fields({"Location": {"LocationConstraint": "eu-central-1"}}, "aws.s3") == {"region": "eu-central-1"}
        assert extract_resource_fields({"Location": {"LocationConstraint": None}}, "aws.s3") == {"region": "us-east-1"}
        assert extract_resource_fields({"Location": {"LocationConstraint": "EU"}}, "aws.s3") == {"region": "eu-west-1"}
        assert extract_resource_fields({"Name": "b"}, "aws.s3") == {}

    def test_s3_metadata_region(self):
        md = extract_resource_metadata({"Name": "b", "CreationDate": "x", "Location": {"LocationConstraint": "eu-west-1"}},
                                       "arn:aws:s3:::b", "aws.s3")
        assert md["region"] == "eu-west-1"


def test_aks_average_node_metrics_from_metric_filter_annotation() -> None:
    # c7n-azure MetricFilter stores {"<metric>, <aggregation>, <timeframe>, <interval>, <filter>": {..., "measurement": [...]}}
    resource = {
        'properties': {'agentPoolProfiles': [{'name': 'np1', 'count': 3, 'vmSize': 'Standard_D4s_v5'}]},
        'c7n:metrics': {
            'node_cpu_usage_percentage, average, 168.0, 12:00:00, None': {'measurement': [8.0, 10.0, None]},
            'node_memory_working_set_percentage, average, 168.0, 12:00:00, None': {'measurement': [30.0, 34.0]},
        },
    }
    fields = extract_resource_fields(resource, 'azure.aks')
    assert fields['avgNodeCpuPercent'] == 9.0
    assert fields['avgNodeMemoryPercent'] == 32.0


def test_aks_without_metrics_has_no_average_fields() -> None:
    fields = extract_resource_fields({'properties': {'agentPoolProfiles': []}}, 'azure.aks')
    assert 'avgNodeCpuPercent' not in fields


class TestPricingFields:
    """Fields the worker's savings estimates need (apps/api-worker/src/pricing/estimates.ts)."""

    def test_ec2_platform(self):
        fields = extract_resource_fields({'InstanceType': 't3.medium', 'PlatformDetails': 'Windows'}, 'aws.ec2')
        assert fields['platform'] == 'Windows'

    def test_rds_multi_az_and_license(self):
        fields = extract_resource_fields({'DBInstanceClass': 'db.t3.medium', 'Engine': 'postgres', 'MultiAZ': True,
                                          'LicenseModel': 'postgresql-license'}, 'aws.rds')
        assert fields['multiAZ'] is True and fields['licenseModel'] == 'postgresql-license'

    def test_azure_vm_os_type(self):
        vm = {'properties': {'storageProfile': {'osDisk': {'osType': 'Linux', 'diskSizeGB': 30}}}}
        assert extract_resource_fields(vm, 'azure.vm')['osType'] == 'Linux'

    def test_azure_snapshot_sku_and_incremental_false_is_kept(self):
        snap = {'sku': {'name': 'Standard_LRS'}, 'properties': {'diskSizeGB': 128, 'incremental': False}}
        fields = extract_resource_fields(snap, 'azure.snapshot')
        assert fields['skuName'] == 'Standard_LRS' and fields['incremental'] is False

    def test_azure_public_ip_sku_and_plan_kind(self):
        assert extract_resource_fields({'sku': {'name': 'Standard'}, 'properties': {}}, 'azure.publicip')['skuName'] == 'Standard'
        assert extract_resource_fields({'kind': 'linux', 'properties': {}}, 'azure.appserviceplan')['kind'] == 'linux'

    def test_aks_node_pool_sizes(self):
        aks = {'properties': {'agentPoolProfiles': [
            {'name': 'system', 'vmSize': 'Standard_B2ms', 'count': 3, 'osType': 'Linux'},
            {'name': 'win', 'vmSize': 'Standard_D4s_v5', 'count': 2, 'osType': 'Windows'}]}}
        assert extract_resource_fields(aks, 'azure.aks')['nodePoolSizes'] == 'Standard_B2ms:3:Linux,Standard_D4s_v5:2:Windows'

    def test_aks_node_pool_sizes_incomplete(self):
        aks = {'properties': {'agentPoolProfiles': [{'name': 'p', 'vmSize': 'Standard_B2ms'}]}}
        assert 'nodePoolSizes' not in extract_resource_fields(aks, 'azure.aks')


class TestAzureMetricValues:
    """c7n:metrics measurements: numbers only (None = empty interval, bools aren't values)."""

    def test_values_skip_none_and_bools(self):
        r = {"c7n:metrics": {"CapacityUnits, average, 720.0, 1:00:00, None":
                             {"measurement": [1.5, None, True, False, 3, "4"]}}}
        assert run._azure_metric_values(r, "CapacityUnits") == [1.5, 3]
        assert run._azure_metric_average(r, "CapacityUnits") == 2.2

    def test_only_bools_count_as_no_data(self):
        r = {"c7n:metrics": {"CapacityUnits, average": {"measurement": [True, False]}}}
        assert run._azure_metric_values(r, "CapacityUnits") == []
        assert run._azure_metric_average(r, "CapacityUnits") is None

    def test_other_metric_is_ignored(self):
        r = {"c7n:metrics": {"CapacityUnitsX, average": {"measurement": [5.0]}}}
        assert run._azure_metric_values(r, "CapacityUnits") == []


class TestUnusedCapacityFields:
    """Template fields for the batch 3 rules (#37)."""

    def test_capacity_reservation_fields(self):
        r = {'InstanceType': 'p5.48xlarge', 'InstancePlatform': 'Linux/UNIX', 'AvailabilityZone': 'us-east-1a',
             'Tenancy': 'default', 'TotalInstanceCount': 4, 'AvailableInstanceCount': 4,
             'InstanceMatchCriteria': 'targeted', 'EndDateType': 'unlimited',
             'CommitmentInfo': {'CommittedInstanceCount': 2, 'CommitmentEndDate': '2027-03-01T00:00:00Z'},
             'UnusedReservationBillingOwnerId': '210987654321'}
        assert extract_resource_fields(r, 'aws.ec2-capacity-reservation') == {
            'instanceType': 'p5.48xlarge', 'platform': 'Linux/UNIX', 'availabilityZone': 'us-east-1a',
            'tenancy': 'default', 'totalInstanceCount': 4, 'availableInstanceCount': 4,
            'instanceMatchCriteria': 'targeted', 'endDateType': 'unlimited',
            'commitmentEndDate': '2027-03-01T00:00:00Z', 'committedInstanceCount': 2,
            'unusedReservationBillingOwnerId': '210987654321'}

    def test_dedicated_host_fields(self):
        r = {'HostProperties': {'InstanceType': 'mac2.metal', 'InstanceFamily': 'mac2'}, 'AvailabilityZone': 'us-east-1b',
             'AllocationTime': '2026-11-01T10:00:00+00:00', 'HostReservationId': 'hr-1',
             'MemberOfServiceLinkedResourceGroup': False}
        assert extract_resource_fields(r, 'aws.ec2-host') == {
            'instanceType': 'mac2.metal', 'instanceFamily': 'mac2', 'availabilityZone': 'us-east-1b',
            'allocationTime': '2026-11-01T10:00:00+00:00', 'hostReservationId': 'hr-1',
            'hostResourceGroupMember': False}

    def test_redshift_fields(self):
        r = {'NodeType': 'ra3.xlplus', 'NumberOfNodes': 2, 'ClusterVersion': '1.0', 'MultiAZ': 'Disabled'}
        assert extract_resource_fields(r, 'aws.redshift') == {
            'nodeType': 'ra3.xlplus', 'numberOfNodes': 2, 'clusterVersion': '1.0', 'multiAZ': 'Disabled'}

    def test_emr_fields(self):
        r = {'Name': 'etl', 'ReleaseLabel': 'emr-7.5.0', 'Status': {'State': 'WAITING'},
             'Applications': [{'Name': 'Hadoop'}, {'Name': 'Spark'}], 'TerminationProtected': True,
             'NormalizedInstanceHours': 1344}
        assert extract_resource_fields(r, 'aws.emr') == {
            'releaseLabel': 'emr-7.5.0', 'clusterName': 'etl', 'state': 'WAITING', 'applications': 'Hadoop, Spark',
            'terminationProtected': True, 'normalizedInstanceHours': 1344}

    def test_workspace_running_mode_and_last_connection(self):
        r = {'UserName': 'jdoe', 'State': 'STOPPED',
             'WorkspaceProperties': {'RunningMode': 'AUTO_STOP', 'ComputeTypeName': 'STANDARD',
                                     'RootVolumeSizeGib': 80, 'UserVolumeSizeGib': 50},
             'c7n:ConnectionStatus': {'LastKnownUserConnectionTimestamp': '2026-10-01T08:00:00+00:00'}}
        fields = extract_resource_fields(r, 'aws.workspaces')
        assert fields['runningMode'] == 'AUTO_STOP'
        assert fields['computeType'] == 'STANDARD'
        assert fields['state'] == 'STOPPED'
        assert fields['rootVolumeSizeGib'] == 80 and fields['userVolumeSizeGib'] == 50
        assert fields['lastUserConnection'] == '2026-10-01T08:00:00+00:00'


class TestConfigurationRuleFields:
    """Template fields for the batch 4 rules (#38)."""

    def test_aurora_cluster_fields(self):
        r = {'Engine': 'aurora-postgresql', 'EngineVersion': '16.6', 'StorageType': 'aurora-iopt1',
             'ServerlessV2ScalingConfiguration': {'MinCapacity': 0.5, 'MaxCapacity': 16.0},
             'c7n:serverless-instances': 2}
        assert extract_resource_fields(r, 'aws.rds-cluster') == {
            'engine': 'aurora-postgresql', 'engineVersion': '16.6', 'minCapacity': 0.5, 'maxCapacity': 16.0,
            'serverlessInstances': 2, 'storageType': 'aurora-iopt1'}

    def test_sagemaker_notebook_fields(self):
        r = {'InstanceType': 'ml.g4dn.xlarge', 'NotebookInstanceLifecycleConfigName': 'conda',
             'DirectInternetAccess': 'Disabled', 'RoleArn': 'arn:aws:iam::123456789012:role/nb',
             'VolumeSizeInGB': 50, 'PlatformIdentifier': 'notebook-al2-v3'}
        assert extract_resource_fields(r, 'aws.sagemaker-notebook') == {
            'instanceType': 'ml.g4dn.xlarge', 'lifecycleConfig': 'conda', 'directInternetAccess': 'Disabled',
            'roleArn': 'arn:aws:iam::123456789012:role/nb', 'volumeSizeGb': 50,
            'platformIdentifier': 'notebook-al2-v3'}

    def test_ebs_snapshot_fields(self):
        r = {'VolumeId': 'vol-1', 'VolumeSize': 200, 'StorageTier': 'standard',
             'StartTime': '2026-08-01T00:00:00+00:00', 'FullSnapshotSizeInBytes': 120000000000,
             'Description': 'before upgrade'}
        assert extract_resource_fields(r, 'aws.ebs-snapshot') == {
            'volumeId': 'vol-1', 'volumeSize': 200, 'storageTier': 'standard',
            'startTime': '2026-08-01T00:00:00+00:00', 'fullSnapshotSizeBytes': 120000000000,
            'description': 'before upgrade'}

    def test_batch_compute_fields(self):
        r = {'state': 'DISABLED', 'containerOrchestrationType': 'ECS',
             'computeResources': {'type': 'SPOT', 'minvCpus': 4, 'maxvCpus': 64, 'desiredvCpus': 4,
                                  'instanceTypes': ['c6i', 'm6i'], 'allocationStrategy': 'SPOT_PRICE_CAPACITY_OPTIMIZED'}}
        assert extract_resource_fields(r, 'aws.batch-compute') == {
            'allocationStrategy': 'SPOT_PRICE_CAPACITY_OPTIMIZED', 'orchestrationType': 'ECS', 'state': 'DISABLED',
            'computeType': 'SPOT', 'minvCpus': 4, 'maxvCpus': 64, 'desiredvCpus': 4, 'instanceTypes': 'c6i, m6i'}
