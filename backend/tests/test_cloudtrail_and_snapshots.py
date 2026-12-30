"""CloudTrail recording, snapshot export/import, and deterministic reset tests."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.cloudtrail import get_event_stats, list_events, record_event
from app.moto_client import boto_client
from app.snapshots import export_snapshot, full_reset, import_snapshot, list_saved_snapshots


def test_cloudtrail_record_filter_stats(sim_env):
    record_event(
        event_source="s3.amazonaws.com",
        event_name="CreateBucket",
        aws_region="us-east-1",
        principal_arn="arn:aws:iam::123456789012:root",
        resource_arn="arn:aws:s3:::audit-bkt",
        decision="ALLOWED",
        request_source="console",
    )
    record_event(
        event_source="s3.amazonaws.com",
        event_name="DeleteObject",
        aws_region="us-east-1",
        principal_arn="arn:aws:iam::123456789012:user/alice",
        resource_arn="arn:aws:s3:::audit-bkt/secret.txt",
        decision="EXPLICIT_DENY",
        error_code="AccessDenied",
        error_message="Explicit deny",
        request_source="cli",
        trace_id="tr-deadbeef",
    )
    stats = get_event_stats()
    assert stats["totalEvents"] == 2
    assert stats["allowedEvents"] == 1
    assert stats["deniedEvents"] == 1

    denied = list_events(decision="EXPLICIT_DENY")
    assert len(denied) == 1
    assert denied[0]["traceId"] == "tr-deadbeef"
    assert denied[0]["requestSource"] == "cli"


def test_snapshot_export_wipe_import_roundtrip(sim_env):
    iam = boto_client("iam")
    s3 = boto_client("s3", region="us-east-1")
    kms = boto_client("kms", region="us-east-1")

    iam.create_user(UserName="snap-user")
    s3.create_bucket(Bucket="snap-bucket-123456789012")
    s3.put_object(Bucket="snap-bucket-123456789012", Key="hello.txt", Body=b"snapshot-payload")
    key = kms.create_key(Description="snap-key")["KeyMetadata"]
    kms.create_alias(AliasName="alias/snap-key", TargetKeyId=key["KeyId"])

    exported = export_snapshot(name="test-snap", description="roundtrip check", save=True)
    snap_payload = exported["snapshot"]
    assert len(list_saved_snapshots()) == 1

    # Wipe everything
    full_reset(seed=False, keep_snapshots=True)
    assert s3.list_buckets()["Buckets"] == []
    assert iam.list_users()["Users"] == []

    # Re-import snapshot
    imp = import_snapshot(snap_payload)
    assert imp["imported"] is True
    assert [u["UserName"] for u in iam.list_users()["Users"]] == ["snap-user"]
    assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["snap-bucket-123456789012"]
    assert s3.get_object(Bucket="snap-bucket-123456789012", Key="hello.txt")["Body"].read() == b"snapshot-payload"
    aliases = [a["AliasName"] for a in kms.list_aliases()["Aliases"]]
    assert "alias/snap-key" in aliases


def test_invalid_snapshot_does_not_wipe_state(sim_env):
    import pytest
    from app.scenarios import load_scenario, check_scenario

    s3 = boto_client("s3", region="us-east-1")
    s3.create_bucket(Bucket="keep-me-safe-123456")

    # Invalid region
    with pytest.raises(ValueError):
        import_snapshot({"s3": [{"Name": "valid-bucket-123", "Region": "mars-west-1", "Objects": []}]})
    assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["keep-me-safe-123456"]

    # Path traversal object key
    with pytest.raises(ValueError):
        import_snapshot({
            "s3": [{"Name": "valid-bucket-123", "Region": "us-east-1", "Objects": [{"Key": "../escape.txt", "BodyBase64": "aGk="}]}]
        })
    assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["keep-me-safe-123456"]

    # Invalid bucket name
    with pytest.raises(ValueError):
        import_snapshot({"s3": [{"Name": "INVALID_UPPERCASE", "Region": "us-east-1", "Objects": []}]})
    assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["keep-me-safe-123456"]

    # Scenario 04 snapshot preserves RTB, IGW route, SG Name tag & rules, instance subnet/SG
    load_scenario("04-vpc-sg-connectivity")
    ec2 = boto_client("ec2", region="us-east-1")
    rtb_id = ec2.describe_route_tables(Filters=[{"Name": "tag:Name", "Values": ["lab-public-rtb"]}])["RouteTables"][0]["RouteTableId"]
    igw_id = ec2.describe_internet_gateways(Filters=[{"Name": "tag:Name", "Values": ["lab-web-igw"]}])["InternetGateways"][0]["InternetGatewayId"]
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    sg_id = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["lab-web-sg"]}])["SecurityGroups"][0]["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    ec2.revoke_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    assert check_scenario("04-vpc-sg-connectivity")["allPassed"] is True

    snap = export_snapshot(name="s04-fixed", save=False)["snapshot"]
    full_reset(seed=False)
    import_snapshot(snap)
    assert check_scenario("04-vpc-sg-connectivity")["allPassed"] is True


def test_v15_snapshot_roundtrip_and_secret_redaction(sim_env):
    import json
    import pytest

    iam = boto_client("iam")
    s3 = boto_client("s3", region="us-east-1")
    s3c = boto_client("s3control", region="us-east-1")
    sqs = boto_client("sqs", region="us-east-1")
    sns = boto_client("sns", region="us-east-1")
    ddb = boto_client("dynamodb", region="us-east-1")
    ssm = boto_client("ssm", region="us-east-1")
    r53 = boto_client("route53", region="us-east-1")
    ecr = boto_client("ecr", region="us-east-1")
    logs = boto_client("logs", region="us-east-1")
    cw = boto_client("cloudwatch", region="us-east-1")

    # IAM Group + member
    iam.create_user(UserName="grp-alice")
    iam.create_group(GroupName="Developers")
    iam.put_group_policy(
        GroupName="Developers",
        PolicyName="DevRead",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
        ),
    )
    iam.add_user_to_group(GroupName="Developers", UserName="grp-alice")

    # S3 Account BPA + Lifecycle
    s3c.put_public_access_block(
        AccountId="123456789012",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": False,
        },
    )
    s3.create_bucket(Bucket="v15-lc-bucket-123456789012")
    s3.put_bucket_lifecycle_configuration(
        Bucket="v15-lc-bucket-123456789012",
        LifecycleConfiguration={
            "Rules": [
                {"ID": "expire-logs", "Filter": {"Prefix": "logs/"}, "Status": "Enabled", "Expiration": {"Days": 30}}
            ]
        },
    )

    # SQS + SNS subscription
    qurl = sqs.create_queue(QueueName="v15-worker-q")["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    tarn = sns.create_topic(Name="v15-events")["TopicArn"]
    sns.subscribe(TopicArn=tarn, Protocol="sqs", Endpoint=qarn)

    # DynamoDB
    ddb.create_table(
        TableName="v15-orders",
        AttributeDefinitions=[{"AttributeName": "orderId", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "orderId", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ddb.put_item(TableName="v15-orders", Item={"orderId": {"S": "ord-1"}, "total": {"N": "42"}})

    # SSM non-secret + SecureString (must NOT leak secret!)
    ssm.put_parameter(Name="/v15/env", Value="staging", Type="String", Description="non-secret env")
    ssm.put_parameter(Name="/v15/secret-token", Value="SUPER-SECRET-SHOULD-NOT-EXPORT", Type="SecureString")

    # CloudWatch Log Group + Alarm
    logs.create_log_group(logGroupName="/aws/app/v15")
    cw.put_metric_alarm(
        AlarmName="v15-err-alarm",
        Namespace="Custom/V15",
        MetricName="ErrorCount",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=2.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
    )

    # Route 53 hosted zone + record
    hz = r53.create_hosted_zone(Name="v15.internal.", CallerReference="v15-ref")["HostedZone"]
    r53.change_resource_record_sets(
        HostedZoneId=hz["Id"],
        ChangeBatch={
            "Changes": [
                {
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": "api.v15.internal.",
                        "Type": "A",
                        "TTL": 300,
                        "ResourceRecords": [{"Value": "10.0.2.25"}],
                    },
                }
            ]
        },
    )

    # ECR nested repo + synthetic image + repo policy
    ecr.create_repository(repositoryName="platform/v15-svc")
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "config": {
                "mediaType": "application/vnd.docker.container.image.v1+json",
                "size": 128,
                "digest": "sha256:" + "b" * 64,
            },
            "layers": [],
        }
    )
    ecr.put_image(repositoryName="platform/v15-svc", imageManifest=manifest, imageTag="1.5.0")
    ecr.set_repository_policy(
        repositoryName="platform/v15-svc",
        policyText=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyDelete",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "ecr:DeleteRepository",
                        "Resource": "arn:aws:ecr:us-east-1:123456789012:repository/platform/v15-svc",
                    }
                ],
            }
        ),
    )

    exported = export_snapshot(name="v15-full", save=True)
    snap = exported["snapshot"]
    assert exported["schemaVersion"] == "1.5"
    assert snap["schemaVersion"] == "1.5"
    # Verify SecureString value is NEVER leaked anywhere in exported JSON
    serialized = json.dumps(snap)
    assert "SUPER-SECRET-SHOULD-NOT-EXPORT" not in serialized
    sec_param = next(p for p in snap["ssmParameters"] if p["Name"] == "/v15/secret-token")
    assert sec_param["valueExcluded"] is True
    assert "Value" not in sec_param
    assert exported["securityMetadata"]["ssmSecureStringsExcluded"] == [
        {"name": "/v15/secret-token", "region": "us-east-1"}
    ]

    # Invalid v1.5 snapshot fails BEFORE wiping state
    with pytest.raises(ValueError):
        import_snapshot({"ecrRepositories": [{"RepositoryName": "../escape", "Region": "us-east-1"}]})
    assert [r["repositoryName"] for r in ecr.describe_repositories()["repositories"]] == ["platform/v15-svc"]

    # Wipe and restore v1.5 snapshot
    full_reset(seed=False, keep_snapshots=True)
    imp = import_snapshot(snap)
    assert imp["imported"] is True
    assert imp["schemaVersion"] == "1.5"
    assert any(x["name"] == "/v15/secret-token" for x in imp["excludedSensitiveItems"])

    # Assert restored resources
    groups = [g["GroupName"] for g in iam.list_groups()["Groups"]]
    assert groups == ["Developers"]
    members = [u["UserName"] for u in iam.get_group(GroupName="Developers")["Users"]]
    assert members == ["grp-alice"]

    bpa = s3c.get_public_access_block(AccountId="123456789012")["PublicAccessBlockConfiguration"]
    assert bpa["BlockPublicPolicy"] is True
    assert bpa["BlockPublicAcls"] is True
    assert bpa["IgnorePublicAcls"] is False

    rules = s3.get_bucket_lifecycle_configuration(Bucket="v15-lc-bucket-123456789012")["Rules"]
    assert rules[0]["ID"] == "expire-logs"

    restored_qurl = sqs.get_queue_url(QueueName="v15-worker-q")["QueueUrl"]
    restored_tarn = next(t["TopicArn"] for t in sns.list_topics()["Topics"] if t["TopicArn"].endswith(":v15-events"))
    subs = sns.list_subscriptions_by_topic(TopicArn=restored_tarn)["Subscriptions"]
    assert len(subs) == 1 and subs[0]["Protocol"] == "sqs" and restored_qurl.endswith("/v15-worker-q")

    assert ddb.list_tables()["TableNames"] == ["v15-orders"]
    assert ddb.get_item(TableName="v15-orders", Key={"orderId": {"S": "ord-1"}})["Item"]["total"] == {"N": "42"}

    assert ssm.get_parameter(Name="/v15/env")["Parameter"]["Value"] == "staging"
    # SecureString must NOT be recreated with a bogus secret value
    with pytest.raises(Exception):
        ssm.get_parameter(Name="/v15/secret-token")

    assert any(lg["logGroupName"] == "/aws/app/v15" for lg in logs.describe_log_groups()["logGroups"])
    assert any(al["AlarmName"] == "v15-err-alarm" for al in cw.describe_alarms()["MetricAlarms"])

    zones = r53.list_hosted_zones()["HostedZones"]
    assert len(zones) == 1 and zones[0]["Name"] == "v15.internal."
    rrs = r53.list_resource_record_sets(HostedZoneId=zones[0]["Id"])["ResourceRecordSets"]
    assert any(r["Name"] == "api.v15.internal." and r["Type"] == "A" for r in rrs)

    repos = [r["repositoryName"] for r in ecr.describe_repositories()["repositories"]]
    assert repos == ["platform/v15-svc"]
    imgs = ecr.describe_images(repositoryName="platform/v15-svc")["imageDetails"]
    assert any("1.5.0" in (img.get("imageTags") or []) for img in imgs)
    rpol = json.loads(ecr.get_repository_policy(repositoryName="platform/v15-svc")["policyText"])
    assert rpol["Statement"][0]["Sid"] == "DenyDelete"

    # Backward compatibility: importing a legacy v1.0 snapshot still works cleanly
    v10_snap = {
        "schemaVersion": "1.0",
        "name": "legacy-v10",
        "iam": {"users": [{"UserName": "legacy-u", "AttachedPolicies": [], "InlinePolicies": {}}], "groups": [], "roles": [], "localPolicies": []},
        "s3": [{"Name": "legacy-bucket-123456789012", "Region": "us-east-1", "Objects": []}],
        "kms": [],
        "networkCompute": {"vpcs": [], "instances": []},
    }
    imp10 = import_snapshot(v10_snap)
    assert imp10["imported"] is True
    assert imp10["schemaVersion"] == "1.0"
    assert [u["UserName"] for u in iam.list_users()["Users"]] == ["legacy-u"]
    assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["legacy-bucket-123456789012"]
