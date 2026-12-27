"""Tests for extract_resource_id with new AWS resource types.

Regression guard for issue #10 on playground-flux-prod: VPC findings showed
'unknown' as the affected resource because VpcId had no ARN-builder case.
"""
import pytest
import run as run_module
from run import extract_resource_id


AWS_CFG = {"cloud_provider": "aws"}


class TestExtractResourceIdNewAwsResources:

    def test_vpc_builds_arn_from_vpcid(self):
        r = {"VpcId": "vpc-0abc123", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-east-1::vpc/vpc-0abc123"

    def test_vpc_endpoint_builds_arn(self):
        r = {"VpcEndpointId": "vpce-0deadbeef", "VpcId": "vpc-0abc", "Region": "eu-west-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:eu-west-1::vpc-endpoint/vpce-0deadbeef"

    def test_ami_builds_arn(self):
        r = {"ImageId": "ami-0123", "Region": "us-west-2"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-west-2::image/ami-0123"

    def test_efs_builds_arn(self):
        r = {"FileSystemId": "fs-0abc", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:elasticfilesystem:us-east-1::file-system/fs-0abc"

    def test_elasticache_builds_arn(self):
        r = {"CacheClusterId": "redis-prod-001", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:elasticache:us-east-1::cluster/redis-prod-001"

    def test_rds_snapshot_prefers_arn(self):
        r = {
            "DBSnapshotArn": "arn:aws:rds:us-east-1:123:snapshot:my-snap",
            "DBSnapshotIdentifier": "my-snap",
            "Region": "us-east-1",
        }
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:rds:us-east-1:123:snapshot:my-snap"

    def test_rds_snapshot_falls_back_to_id(self):
        r = {"DBSnapshotIdentifier": "nightly-snap", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:rds:us-east-1::snapshot/nightly-snap"

    def test_iam_user_arn_wins(self):
        r = {"UserName": "alice", "Arn": "arn:aws:iam::123456789012:user/alice"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:iam::123456789012:user/alice"

    def test_iam_user_without_arn_builds_one(self):
        r = {"UserName": "alice"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:iam:::user/alice"

    def test_vpc_region_falls_back_to_env(self, monkeypatch):
        monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
        r = {"VpcId": "vpc-xyz"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:ap-southeast-2::vpc/vpc-xyz"


class TestExtractResourceIdArnFallbacks:
    """Ensure the ARN-like field fallback matches c7n's varied casing."""

    @pytest.mark.parametrize("field,arn", [
        ("LoadBalancerArn", "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/foo/abc"),
        ("AutoScalingGroupARN", "arn:aws:autoscaling:us-east-1:1:autoScalingGroup:uuid:autoScalingGroupName/foo"),
        ("TableArn", "arn:aws:dynamodb:us-east-1:1:table/foo"),
        ("CertificateArn", "arn:aws:acm:us-east-1:1:certificate/uuid"),
        ("serviceArn", "arn:aws:ecs:us-east-1:1:service/cluster/foo"),
        ("repositoryArn", "arn:aws:ecr:us-east-1:1:repository/foo"),
        ("arn", "arn:aws:logs:us-east-1:1:log-group:foo"),
    ])
    def test_arn_field_passthrough(self, field, arn):
        assert extract_resource_id({field: arn}, AWS_CFG) == arn


class TestExtractResourceIdBuiltFromName:
    """Resources without ARNs should still get a synthetic ARN, never 'unknown'."""

    def test_classic_elb_builds_arn(self):
        r = {"LoadBalancerName": "my-legacy-elb", "Region": "us-east-1"}
        rid = extract_resource_id(r, AWS_CFG)
        assert "elasticloadbalancing" in rid and rid.endswith("my-legacy-elb")

    def test_eip_builds_arn(self):
        r = {"AllocationId": "eipalloc-0abc", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-east-1::elastic-ip/eipalloc-0abc"

    def test_security_group_builds_arn(self):
        r = {"GroupId": "sg-0abc", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-east-1::security-group/sg-0abc"

    def test_opensearch_builds_arn(self):
        r = {"DomainName": "logs", "Region": "eu-west-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:es:eu-west-1::domain/logs"

    def test_dynamodb_without_arn(self):
        r = {"TableName": "users", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:dynamodb:us-east-1::table/users"

    def test_log_group_builds_arn(self):
        r = {"logGroupName": "/aws/lambda/foo", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:logs:us-east-1::log-group//aws/lambda/foo"

    def test_ecr_repo_builds_arn(self):
        r = {"repositoryName": "my-svc", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ecr:us-east-1::repository/my-svc"

    def test_asg_without_arn_builds_one(self):
        # ASG has AutoScalingGroupARN normally, but test the name fallback too
        r = {"AutoScalingGroupName": "web-asg", "Region": "us-east-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:autoscaling:us-east-1::autoScalingGroup/web-asg"



class TestExtractResourceIdDeprecationRuleTypes:
    """Resource types used by the deprecation rules (Oct 2026). Several of them
    carry a 'Name' field and used to be mistaken for S3 buckets."""

    def test_s3_bucket_still_uses_name(self):
        r = {"Name": "my-bucket", "CreationDate": "2020-01-01T00:00:00Z"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:s3:::my-bucket"

    def test_glue_job_is_not_an_s3_bucket(self):
        r = {"Name": "nightly-etl", "Command": {"Name": "glueetl"}, "CreatedOn": "x", "Region": "eu-west-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:glue:eu-west-1::job/nightly-etl"

    def test_emr_cluster_uses_cluster_arn(self):
        arn = "arn:aws:elasticmapreduce:eu-west-1:123456789012:cluster/j-ABC"
        r = {"Name": "spark", "Id": "j-ABC", "ClusterArn": arn}
        assert extract_resource_id(r, AWS_CFG) == arn

    def test_mwaa_environment_arn_wins_over_name(self):
        arn = "arn:aws:airflow:eu-west-1:123456789012:environment/prod"
        r = {"Name": "prod", "Arn": arn, "CreatedAt": "x"}
        assert extract_resource_id(r, AWS_CFG) == arn

    def test_cloud_directory_uses_directory_arn(self):
        arn = "arn:aws:clouddirectory:eu-west-1:123456789012:directory/AXQ"
        r = {"Name": "people", "DirectoryArn": arn, "CreationDateTime": "x"}
        assert extract_resource_id(r, AWS_CFG) == arn

    def test_kendra_index_builds_arn(self):
        r = {"Name": "docs", "Id": "abc-123", "Edition": "ENTERPRISE_EDITION", "Region": "eu-west-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:kendra:eu-west-1::index/abc-123"

    def test_directory_service_builds_arn(self):
        r = {"Name": "corp.example.com", "DirectoryId": "d-1234567890", "Type": "SimpleAD", "Region": "eu-west-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ds:eu-west-1::directory/d-1234567890"

    def test_workspace_is_not_an_iam_user(self):
        r = {"WorkspaceId": "ws-abc", "UserName": "jdoe", "DirectoryId": "d-1", "Region": "eu-west-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:workspaces:eu-west-1::workspace/ws-abc"

    def test_iam_user_still_builds_user_arn(self):
        assert extract_resource_id({"UserName": "bob"}, AWS_CFG) == "arn:aws:iam:::user/bob"

    @pytest.mark.parametrize("field,arn", [
        ("ClusterArn", "arn:aws:kafka:eu-west-1:123456789012:cluster/k/uuid"),
        ("ReplicationInstanceArn", "arn:aws:dms:eu-west-1:123456789012:rep:ABC"),
        ("ReadinessCheckArn", "arn:aws:route53-recovery-readiness::123456789012:readiness-check/r"),
        ("nodegroupArn", "arn:aws:eks:eu-west-1:123456789012:nodegroup/c/n/uuid"),
        ("computeEnvironmentArn", "arn:aws:batch:eu-west-1:123456789012:compute-environment/ce"),
        ("EnvironmentArn", "arn:aws:elasticbeanstalk:eu-west-1:123456789012:environment/app/env"),
        ("DBClusterArn", "arn:aws:rds:eu-west-1:123456789012:cluster:aurora"),
    ])
    def test_arn_passthrough_fields(self, field, arn):
        assert extract_resource_id({field: arn}, AWS_CFG) == arn


class TestResourcesThatAlsoCarryAVpcOrVolumeId:

    def test_ebs_snapshot_is_not_reported_as_its_source_volume(self):
        r = {"SnapshotId": "snap-1", "VolumeId": "vol-1", "Progress": "100%", "StartTime": "2026-01-01"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-east-1::snapshot/snap-1"

    def test_volume_created_from_a_snapshot_stays_a_volume(self):
        r = {"VolumeId": "vol-1", "SnapshotId": "snap-1", "Attachments": []}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-east-1::volume/vol-1"

    def test_alb_uses_its_arn_not_the_vpc(self):
        arn = "arn:aws:elasticloadbalancing:us-east-1:123:loadbalancer/app/web/abc"
        assert extract_resource_id({"LoadBalancerArn": arn, "VpcId": "vpc-1"}, AWS_CFG) == arn

    def test_nat_gateway_is_not_reported_as_the_vpc(self):
        r = {"NatGatewayId": "nat-1", "VpcId": "vpc-1"}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-east-1::natgateway/nat-1"

    def test_security_group_is_not_reported_as_the_vpc(self):
        r = {"GroupId": "sg-1", "VpcId": "vpc-1", "IpPermissions": []}
        assert extract_resource_id(r, AWS_CFG) == "arn:aws:ec2:us-east-1::security-group/sg-1"


class TestVpcIdOnOtherResources:
    """Resources that carry a VpcId must not be reported as their VPC."""

    def test_rds_snapshot_with_vpc_id_keeps_its_own_arn(self):
        from run import extract_resource_id
        snap = {
            'DBSnapshotIdentifier': 'final-snap-1',
            'DBSnapshotArn': 'arn:aws:rds:eu-west-1:123456789012:snapshot:final-snap-1',
            'VpcId': 'vpc-03ace170b0609e0f0',
        }
        config = {'cloud_provider': 'aws', 'targets': {'aws': {'regions': ['eu-west-1']}}}
        assert extract_resource_id(snap, config) == 'arn:aws:rds:eu-west-1:123456789012:snapshot:final-snap-1'

    def test_real_vpc_still_maps_to_vpc(self):
        from run import extract_resource_id
        vpc = {'VpcId': 'vpc-1', 'DhcpOptionsId': 'dopt-1', 'IsDefault': False, 'CidrBlock': '10.0.0.0/16'}
        config = {'cloud_provider': 'aws', 'targets': {'aws': {'regions': ['eu-west-1']}}}
        assert extract_resource_id(vpc, config) == 'arn:aws:ec2:eu-west-1::vpc/vpc-1'


class TestAzureRuleResourceIds:
    """Azure resources carry their ARM ID in `id`; the non-production tier (#35) and storage, disk and network (#36) rules rely on it."""

    @pytest.mark.parametrize("provider_path", [
        "Microsoft.ApiManagement/service/apim-dev",
        "Microsoft.ServiceBus/namespaces/sb-dev",
        "Microsoft.DBforPostgreSQL/flexibleServers/pg-dev",
        "Microsoft.DocumentDB/databaseAccounts/cosmos-dev",
        "Microsoft.Search/searchServices/search-dev",
        "Microsoft.Compute/snapshots/snap-1",
        "Microsoft.Storage/storageAccounts/stshopdev",
        "Microsoft.Network/applicationGateways/agw-shop",
        "Microsoft.Compute/virtualMachines/vm-db-1",
        "Microsoft.Sql/servers/sql-shop-dev/databases/shopdb",
    ])
    def test_arm_id_is_used(self, provider_path):
        rid = f"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-dev/providers/{provider_path}"
        assert extract_resource_id({"id": rid, "name": provider_path.rsplit('/', 1)[1]},
                                   {"cloud_provider": "azure"}) == rid


class TestUnusedCapacityResources:
    """Batch 3 (#37): every resource type gets a real ARN, never the aws:/unknown fallback."""

    CFG = {'cloud_provider': 'aws', 'targets': {'aws': {'regions': ['eu-west-1']}}}

    def test_capacity_reservation_uses_its_arn(self):
        arn = 'arn:aws:ec2:eu-west-1:123456789012:capacity-reservation/cr-0abc'
        r = {'CapacityReservationId': 'cr-0abc', 'CapacityReservationArn': arn, 'OwnerId': '123456789012',
             'InstanceType': 'm5.large', 'AvailabilityZone': 'eu-west-1a', 'State': 'active',
             'PlacementGroupArn': 'arn:aws:ec2:eu-west-1:123456789012:placement-group/pg'}
        assert extract_resource_id(r, self.CFG) == arn

    def test_dedicated_host_builds_arn(self):
        r = {'HostId': 'h-0abc', 'HostProperties': {'InstanceType': 'm5.large'}, 'Instances': [],
             'AvailabilityZone': 'eu-west-1a', 'OwnerId': '123456789012', 'State': 'available'}
        assert extract_resource_id(r, self.CFG) == 'arn:aws:ec2:eu-west-1::dedicated-host/h-0abc'

    def test_redshift_cluster_builds_arn(self):
        # Redshift clusters carry a VpcId; they must not become a VPC finding
        r = {'ClusterIdentifier': 'analytics', 'NodeType': 'ra3.xlplus', 'ClusterStatus': 'available',
             'VpcId': 'vpc-1', 'ClusterNamespaceArn': 'arn:aws:redshift:eu-west-1:123456789012:namespace:abc'}
        assert extract_resource_id(r, self.CFG) == 'arn:aws:redshift:eu-west-1::cluster:analytics'

    def test_redshift_snapshot_is_not_a_cluster(self):
        r = {'SnapshotIdentifier': 's1', 'ClusterIdentifier': 'analytics', 'NodeType': 'ra3.xlplus', 'Status': 'available'}
        assert extract_resource_id(r, self.CFG) != 'arn:aws:redshift:eu-west-1::cluster:analytics'

    def test_emr_cluster_uses_cluster_arn(self):
        arn = 'arn:aws:elasticmapreduce:eu-west-1:123456789012:cluster/j-ABC123'
        r = {'Id': 'j-ABC123', 'Name': 'etl', 'ClusterArn': arn, 'Status': {'State': 'WAITING'}}
        assert extract_resource_id(r, self.CFG) == arn

    def test_workspace_builds_arn(self):
        r = {'WorkspaceId': 'ws-abc', 'UserName': 'jdoe', 'DirectoryId': 'd-1'}
        assert extract_resource_id(r, self.CFG) == 'arn:aws:workspaces:eu-west-1::workspace/ws-abc'

    @pytest.mark.parametrize('resource, name', [
        ({'CapacityReservationId': 'cr-0abc'}, 'cr-0abc'),
        ({'HostId': 'h-0abc'}, 'h-0abc'),
        ({'ClusterIdentifier': 'analytics'}, 'analytics'),
        # a Redshift cluster carries a VpcId: the cluster name wins over the VPC it sits in
        ({'ClusterIdentifier': 'analytics', 'VpcId': 'vpc-1'}, 'analytics'),
        ({'ClusterIdentifier': 'analytics', 'VpcId': 'vpc-1', 'Tags': [{'Key': 'Name', 'Value': 'bi'}]}, 'bi'),
        ({'HostId': 'h-0abc', 'Tags': [{'Key': 'Name', 'Value': 'mac-builders'}]}, 'mac-builders'),
    ])
    def test_display_names(self, resource, name):
        from run import resource_display_name
        assert resource_display_name(resource) == name


class TestConfigurationRuleResources:
    """Batch 4 (#38): every resource type gets a real ARN (with its account where the ARN format has one), never aws:/unknown."""

    CFG = {'cloud_provider': 'aws', 'targets': {'aws': {'regions': ['eu-west-1']}}}

    def test_aurora_cluster_uses_its_arn(self):
        arn = 'arn:aws:rds:eu-west-1:123456789012:cluster:orders-dev'
        r = {'DBClusterIdentifier': 'orders-dev', 'DBClusterArn': arn, 'Engine': 'aurora-postgresql',
             'VpcSecurityGroups': [{'VpcSecurityGroupId': 'sg-1'}], 'DBSubnetGroup': 'default',
             'ServerlessV2ScalingConfiguration': {'MinCapacity': 0.5, 'MaxCapacity': 8}}
        assert extract_resource_id(r, self.CFG) == arn

    def test_sagemaker_notebook_keeps_the_name_case_and_account(self):
        r = {'NotebookInstanceName': 'DataScience-1', 'NotebookInstanceStatus': 'InService',
             'NotebookInstanceArn': 'arn:aws:sagemaker:eu-west-1:123456789012:notebook-instance/datascience-1',
             'InstanceType': 'ml.m5.xlarge', 'SubnetId': 'subnet-1', 'NetworkInterfaceId': 'eni-1',
             'SecurityGroups': ['sg-1'], 'Region': 'eu-west-1'}
        assert extract_resource_id(r, self.CFG) == \
            'arn:aws:sagemaker:eu-west-1:123456789012:notebook-instance/DataScience-1'

    def test_sagemaker_notebook_without_arn(self):
        r = {'NotebookInstanceName': 'nb', 'NotebookInstanceStatus': 'InService'}
        assert extract_resource_id(r, self.CFG) == 'arn:aws:sagemaker:eu-west-1::notebook-instance/nb'

    def test_ebs_snapshot(self):
        r = {'SnapshotId': 'snap-0abc', 'VolumeId': 'vol-0abc', 'Progress': '100%', 'StorageTier': 'standard'}
        assert extract_resource_id(r, self.CFG) == 'arn:aws:ec2:eu-west-1::snapshot/snap-0abc'

    def test_batch_compute_environment_uses_its_arn(self):
        arn = 'arn:aws:batch:eu-west-1:123456789012:compute-environment/nightly'
        r = {'computeEnvironmentName': 'nightly', 'computeEnvironmentArn': arn, 'type': 'MANAGED',
             'computeResources': {'type': 'EC2', 'minvCpus': 4, 'subnets': ['subnet-1']}}
        assert extract_resource_id(r, self.CFG) == arn

    def test_display_names(self):
        assert run_module.resource_display_name({'NotebookInstanceName': 'DataScience-1'}) == 'DataScience-1'
        assert run_module.resource_display_name({'computeEnvironmentName': 'nightly', 'tags': {}}) == 'nightly'

