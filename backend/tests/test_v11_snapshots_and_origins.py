"""Tests for configurable SIM_ALLOWED_ORIGINS and extended RDS + Billing snapshot coverage."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.cloudshell import _is_origin_allowed
from app.config import DEFAULT_ALLOWED_ORIGINS, _parse_allowed_origins, settings
from app.db import get_sim_meta, set_sim_meta
from app.moto_client import boto_client
from app.snapshots import (
    export_snapshot,
    full_reset,
    import_snapshot,
    validate_snapshot_payload,
)


def test_parse_allowed_origins_defaults_and_csv(monkeypatch):
    monkeypatch.delenv("SIM_ALLOWED_ORIGINS", raising=False)
    assert _parse_allowed_origins() == DEFAULT_ALLOWED_ORIGINS
    assert _parse_allowed_origins("") == DEFAULT_ALLOWED_ORIGINS
    assert _parse_allowed_origins("   ,  , ") == DEFAULT_ALLOWED_ORIGINS

    custom = _parse_allowed_origins(
        "  http://127.0.0.1:9000 , http://localhost:9000 , , http://127.0.0.1:9000  "
    )
    assert custom == ("http://127.0.0.1:9000", "http://localhost:9000")

    monkeypatch.setenv("SIM_ALLOWED_ORIGINS", "http://127.0.0.1:3000, http://localhost:3000")
    assert _parse_allowed_origins() == ("http://127.0.0.1:3000", "http://localhost:3000")


@pytest.mark.parametrize(
    "bad_value",
    [
        "*",
        "http://127.0.0.1:8080, *",
        "http://*.localhost:8080",
        "https://example.*",
    ],
)
def test_parse_allowed_origins_rejects_wildcards(bad_value):
    with pytest.raises(ValueError, match="Wildcard origin"):
        _parse_allowed_origins(bad_value)


def test_cloudshell_origin_allowlist_uses_settings(monkeypatch):
    monkeypatch.setattr(
        settings,
        "allowed_origins",
        ("http://127.0.0.1:9123", "http://localhost:9123"),
    )
    assert _is_origin_allowed("http://127.0.0.1:9123") is True
    assert _is_origin_allowed("http://localhost:9123") is True
    assert _is_origin_allowed("http://127.0.0.1:5173") is False
    assert _is_origin_allowed("https://evil.example") is False
    assert _is_origin_allowed("") is False
    assert _is_origin_allowed(None) is False
    # Even if mutated to contain '*', fail closed
    monkeypatch.setattr(settings, "allowed_origins", ("*",))
    assert _is_origin_allowed("*") is False


def test_full_snapshot_roundtrip_sqs_sns_ddb_rds_billing(sim_env):
    ec2 = boto_client("ec2", region="us-east-1")
    sqs = boto_client("sqs", region="us-east-1")
    sns = boto_client("sns", region="us-east-1")
    ddb = boto_client("dynamodb", region="us-east-1")
    rds = boto_client("rds", region="us-east-1")
    budgets = boto_client("budgets", region="us-east-1")

    # SQS + SNS topic & subscription
    qurl = sqs.create_queue(QueueName="v11-jobs-q")["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    tarn = sns.create_topic(Name="v11-alerts")["TopicArn"]
    sns.subscribe(TopicArn=tarn, Protocol="sqs", Endpoint=qarn)

    # DynamoDB table + item (snapshots.py currently exports core schema, billing mode & items — not GSI/TTL/PITR)
    ddb.create_table(
        TableName="v11-sessions",
        AttributeDefinitions=[{"AttributeName": "sessionId", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sessionId", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ddb.put_item(
        TableName="v11-sessions",
        Item={"sessionId": {"S": "sess-001"}, "user": {"S": "alice"}},
    )

    # VPC + 2 subnets + SG for RDS
    vpc = ec2.create_vpc(
        CidrBlock="10.20.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": "v11-db-vpc"}]}],
    )["Vpc"]
    s1 = ec2.create_subnet(
        VpcId=vpc["VpcId"],
        CidrBlock="10.20.1.0/24",
        AvailabilityZone="us-east-1a",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": "v11-db-sub-a"}]}],
    )["Subnet"]
    s2 = ec2.create_subnet(
        VpcId=vpc["VpcId"],
        CidrBlock="10.20.2.0/24",
        AvailabilityZone="us-east-1b",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": "v11-db-sub-b"}]}],
    )["Subnet"]
    sg = ec2.create_security_group(
        GroupName="v11-db-sg",
        Description="Allow Postgres internally",
        VpcId=vpc["VpcId"],
    )

    # RDS parameter group + subnet group + DB instance
    rds.create_db_parameter_group(
        DBParameterGroupName="v11-pg16",
        DBParameterGroupFamily="postgres16",
        Description="Custom Postgres 16 settings",
    )
    rds.modify_db_parameter_group(
        DBParameterGroupName="v11-pg16",
        Parameters=[
            {
                "ParameterName": "max_connections",
                "ParameterValue": "250",
                "ApplyMethod": "pending-reboot",
            }
        ],
    )
    rds.create_db_subnet_group(
        DBSubnetGroupName="v11-subgrp",
        DBSubnetGroupDescription="v11 private DB subnets",
        SubnetIds=[s1["SubnetId"], s2["SubnetId"]],
    )
    rds.create_db_instance(
        DBInstanceIdentifier="v11-app-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        EngineVersion="16.4",
        MasterUsername="dbadmin",
        MasterUserPassword="RealSecretPassword123!",
        AllocatedStorage=25,
        DBName="appdb",
        DBSubnetGroupName="v11-subgrp",
        DBParameterGroupName="v11-pg16",
        VpcSecurityGroupIds=[sg["GroupId"]],
        PubliclyAccessible=False,
        StorageEncrypted=True,
        MultiAZ=False,
        BackupRetentionPeriod=7,
        Port=5432,
        Tags=[{"Key": "Env", "Value": "lab"}],
    )

    # Billing budget + notification + local billing preferences
    budgets.create_budget(
        AccountId="123456789012",
        Budget={
            "BudgetName": "v11-monthly-cap",
            "BudgetType": "COST",
            "TimeUnit": "MONTHLY",
            "BudgetLimit": {"Amount": "250", "Unit": "USD"},
        },
        NotificationsWithSubscribers=[
            {
                "Notification": {
                    "NotificationType": "ACTUAL",
                    "ComparisonOperator": "GREATER_THAN",
                    "Threshold": 85.0,
                    "ThresholdType": "PERCENTAGE",
                },
                "Subscribers": [{"SubscriptionType": "EMAIL", "Address": "ops@example.com"}],
            }
        ],
    )
    prefs = {
        "pdfInvoiceDelivery": True,
        "freeTierAlerts": True,
        "billingAlerts": False,
        "alertEmail": "billing@example.com",
        "creditSharing": True,
        "localOnly": True,
    }
    set_sim_meta("billing_preferences_json", json.dumps(prefs))

    exported = export_snapshot(name="v11-roundtrip", save=True)
    snap = exported["snapshot"]

    # Ensure DB password and notification subscriber email are NOT leaked
    serialized = json.dumps(snap)
    assert "RealSecretPassword123!" not in serialized
    assert "ops@example.com" not in serialized
    assert exported["securityMetadata"]["billingSubscribersExported"] is False
    assert snap["rds"]["instances"][0]["passwordExcluded"] is True

    # Full reset without seeding
    full_reset(seed=False, keep_snapshots=True)
    assert sqs.list_queues().get("QueueUrls", []) == []
    assert sns.list_topics().get("Topics", []) == []
    assert ddb.list_tables()["TableNames"] == []
    assert rds.describe_db_instances()["DBInstances"] == []
    assert rds.describe_db_subnet_groups()["DBSubnetGroups"] == []
    assert rds.describe_db_parameter_groups()["DBParameterGroups"] == []
    assert budgets.describe_budgets(AccountId="123456789012").get("Budgets", []) == []
    assert get_sim_meta("billing_preferences_json") is None

    # Restore snapshot
    imp = import_snapshot(snap)
    assert imp["imported"] is True

    # Verify SQS + SNS
    restored_qurl = sqs.get_queue_url(QueueName="v11-jobs-q")["QueueUrl"]
    assert restored_qurl.endswith("/v11-jobs-q")
    restored_tarn = next(t["TopicArn"] for t in sns.list_topics()["Topics"] if t["TopicArn"].endswith(":v11-alerts"))
    subs = sns.list_subscriptions_by_topic(TopicArn=restored_tarn)["Subscriptions"]
    assert len(subs) == 1 and subs[0]["Protocol"] == "sqs" and subs[0]["Endpoint"].endswith(":v11-jobs-q")

    # Verify DynamoDB table & item
    assert ddb.list_tables()["TableNames"] == ["v11-sessions"]
    assert ddb.get_item(TableName="v11-sessions", Key={"sessionId": {"S": "sess-001"}})["Item"]["user"] == {
        "S": "alice"
    }

    # Verify RDS parameter group + parameter + subnet group + instance
    pgs = rds.describe_db_parameter_groups()["DBParameterGroups"]
    assert [p["DBParameterGroupName"] for p in pgs] == ["v11-pg16"]
    pg_params = rds.describe_db_parameters(DBParameterGroupName="v11-pg16")["Parameters"]
    assert any(p["ParameterName"] == "max_connections" and p["ParameterValue"] == "250" for p in pg_params)

    subgrps = rds.describe_db_subnet_groups()["DBSubnetGroups"]
    assert len(subgrps) == 1 and subgrps[0]["DBSubnetGroupName"] == "v11-subgrp"
    assert len(subgrps[0]["Subnets"]) == 2

    db_insts = rds.describe_db_instances()["DBInstances"]
    assert len(db_insts) == 1
    db = db_insts[0]
    assert db["DBInstanceIdentifier"] == "v11-app-db"
    assert db["Engine"] == "postgres"
    assert db["EngineVersion"] == "16.4"
    assert db["DBInstanceClass"] == "db.t3.micro"
    assert db["AllocatedStorage"] == 25
    assert db["DBName"] == "appdb"
    assert db["MasterUsername"] == "dbadmin"
    assert db["StorageEncrypted"] is True
    assert db["PubliclyAccessible"] is False
    assert db["BackupRetentionPeriod"] == 7
    assert db["DBSubnetGroup"]["DBSubnetGroupName"] == "v11-subgrp"
    assert any(p["DBParameterGroupName"] == "v11-pg16" for p in db["DBParameterGroups"])
    assert len(db["VpcSecurityGroups"]) == 1
    db_tags = rds.list_tags_for_resource(ResourceName=db["DBInstanceArn"])["TagList"]
    assert {"Key": "Env", "Value": "lab"} in db_tags

    # Verify Billing budget + notification + preferences
    restored_budgets = budgets.describe_budgets(AccountId="123456789012")["Budgets"]
    assert len(restored_budgets) == 1
    b = restored_budgets[0]
    assert b["BudgetName"] == "v11-monthly-cap"
    assert b["BudgetLimit"]["Amount"] == "250"
    assert b["BudgetLimit"]["Unit"] == "USD"
    restored_notifs = budgets.describe_notifications_for_budget(
        AccountId="123456789012", BudgetName="v11-monthly-cap"
    )["Notifications"]
    assert len(restored_notifs) == 1
    assert restored_notifs[0]["NotificationType"] == "ACTUAL"
    assert restored_notifs[0]["ComparisonOperator"] == "GREATER_THAN"
    assert restored_notifs[0]["Threshold"] == 85.0
    assert restored_notifs[0]["ThresholdType"] == "PERCENTAGE"

    restored_prefs = json.loads(get_sim_meta("billing_preferences_json") or "{}")
    assert restored_prefs == prefs


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"rds": "not-a-dict"},
        {"rds": {"subnetGroups": ["not-a-dict"]}},
        {"rds": {"subnetGroups": [{"DBSubnetGroupName": "../escape", "Region": "us-east-1"}]}},
        {"rds": {"subnetGroups": [{"DBSubnetGroupName": "ok-sg", "Region": "mars-1"}]}},
        {"rds": {"parameterGroups": [{"DBParameterGroupName": "bad/pg", "DBParameterGroupFamily": "postgres16"}]}},
        {"rds": {"parameterGroups": [{"DBParameterGroupName": "ok-pg", "DBParameterGroupFamily": "pg/../../etc"}]}},
        {
            "rds": {
                "parameterGroups": [
                    {"DBParameterGroupName": "ok-pg", "DBParameterGroupFamily": "postgres16", "Parameters": [{}]}
                ]
            }
        },
        {"rds": {"instances": ["bad"]}},
        {
            "rds": {
                "instances": [
                    {
                        "DBInstanceIdentifier": "bad..id",
                        "Region": "us-east-1",
                        "Engine": "postgres",
                        "DBInstanceClass": "db.t3.micro",
                    }
                ]
            }
        },
        {
            "rds": {
                "instances": [
                    {
                        "DBInstanceIdentifier": "ok-db",
                        "Region": "us-east-1",
                        "Engine": "postgres",
                        "DBInstanceClass": "db.t3.micro",
                        "Port": 99999,
                    }
                ]
            }
        },
        {
            "rds": {
                "instances": [
                    {
                        "DBInstanceIdentifier": "ok-db",
                        "Region": "us-east-1",
                        "Engine": "postgres",
                        "DBInstanceClass": "db.t3.micro",
                        "AllocatedStorage": True,
                    }
                ]
            }
        },
        {"billing": "not-a-dict"},
        {"billing": {"budgets": ["bad"]}},
        {
            "billing": {
                "budgets": [
                    {
                        "BudgetName": "../bad",
                        "BudgetLimit": {"Amount": "10", "Unit": "USD"},
                    }
                ]
            }
        },
        {
            "billing": {
                "budgets": [
                    {
                        "BudgetName": "ok-b",
                        "BudgetLimit": {"Amount": "-5", "Unit": "USD"},
                    }
                ]
            }
        },
        {
            "billing": {
                "budgets": [
                    {
                        "BudgetName": "ok-b",
                        "BudgetLimit": {"Amount": "10", "Unit": "USD"},
                        "Notifications": [
                            {
                                "NotificationType": "INVALID",
                                "ComparisonOperator": "GREATER_THAN",
                                "Threshold": 50,
                                "ThresholdType": "PERCENTAGE",
                            }
                        ],
                    }
                ]
            }
        },
        {"billing": {"preferences": "not-a-dict"}},
        {"billing": {"preferences": {"unknownKey": True}}},
        {"billing": {"preferences": {"alertEmail": "not-an-email"}}},
        {"billing": {"preferences": {"alertEmail": "a@example.com\r\nbcc:evil@example.com"}}},
        {"billing": {"preferences": {"freeTierAlerts": "yes"}}},
    ],
)
def test_validate_snapshot_payload_rejects_malformed_rds_and_billing(bad_payload):
    with pytest.raises(ValueError):
        validate_snapshot_payload(bad_payload)
