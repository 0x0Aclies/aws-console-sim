"""Wave 18 verification: Labs vs Challenges split, solution visibility, hint coverage,
and full Moto-backed fresh-seed FAIL -> real fix PASS grading for scenarios 16-23.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.main import app
from app.moto_client import boto_client
from app.scenarios import check_scenario, get_scenario_raw, list_scenarios, load_scenario


def test_wave18_inventory_kinds_and_hint_counts():
    items = list_scenarios()
    assert len(items) == 23, f"Expected 23 scenarios, got {len(items)}"
    labs = [s for s in items if s.get("kind") == "lab"]
    challenges = [s for s in items if s.get("kind") == "challenge"]
    assert len(labs) == 9, f"Expected 9 labs, got {len(labs)}: {[s['id'] for s in labs]}"
    assert len(challenges) == 14, f"Expected 14 challenges, got {len(challenges)}: {[s['id'] for s in challenges]}"

    # list_scenarios() must never leak solutionSteps or solutionNotes
    for s in items:
        assert "solutionSteps" not in s, f"solutionSteps leaked in list for {s['id']}"
        assert "solutionNotes" not in s, f"solutionNotes leaked in list for {s['id']}"

    # Every challenge objective must have >= 2 hints; 20-23 must have >= 3
    for s in challenges:
        raw = get_scenario_raw(s["id"])
        assert raw is not None
        min_hints = 3 if s["id"].startswith(("20-", "21-", "22-", "23-")) else 2
        for obj in raw.get("objectives", []):
            hcount = len(obj.get("hints", []))
            assert hcount >= min_hints, (
                f"Challenge {s['id']} objective {obj['id']} has {hcount} hints (expected >= {min_hints})"
            )


def test_wave18_solution_visibility_contract(sim_env):
    with TestClient(app) as client:
        # Lab exposes solutionSteps & solutionNotes on detail and active endpoints
        lab_id = "16-rds-subnet-param-db-lab"
        r_lab = client.get(f"/api/scenarios/{lab_id}")
        assert r_lab.status_code == 200
        lab_data = r_lab.json()
        assert lab_data["kind"] == "lab"
        assert isinstance(lab_data.get("solutionSteps"), list) and len(lab_data["solutionSteps"]) > 0
        assert "solutionNotes" in lab_data

        r_load_lab = client.post(f"/api/scenarios/{lab_id}/load")
        assert r_load_lab.status_code == 200
        r_active_lab = client.get("/api/scenarios/active")
        assert r_active_lab.status_code == 200
        assert len(r_active_lab.json()["scenario"]["solutionSteps"]) > 0

        # Every lab returns non-empty solutionSteps in GET /api/scenarios/{id}
        for s in list_scenarios():
            if s["kind"] == "lab":
                d = client.get(f"/api/scenarios/{s['id']}").json()
                assert len(d.get("solutionSteps", [])) > 0, f"Lab {s['id']} missing solutionSteps"

        # Challenge hides solutionSteps & solutionNotes in detail, list, and active
        chal_id = "20-rds-snapshot-iam-challenge"
        r_chal = client.get(f"/api/scenarios/{chal_id}")
        assert r_chal.status_code == 200
        chal_data = r_chal.json()
        assert chal_data["kind"] == "challenge"
        assert "solutionSteps" not in chal_data
        assert "solutionNotes" not in chal_data

        assert client.post(f"/api/scenarios/{chal_id}/load").status_code == 200
        r_active_chal = client.get("/api/scenarios/active")
        assert r_active_chal.status_code == 200
        active_scen = r_active_chal.json()["scenario"]
        assert active_scen["kind"] == "challenge"
        assert "solutionSteps" not in active_scen
        assert "solutionNotes" not in active_scen

        # Solution endpoint still reveals walkthrough on demand
        r_sol = client.get(f"/api/scenarios/{chal_id}/solution")
        assert r_sol.status_code == 200
        sol = r_sol.json()
        assert len(sol.get("solutionSteps", [])) > 0
        assert sol.get("solutionNotes", "")


def test_scenario_16_rds_subnet_param_db_lab(sim_env):
    sid = "16-rds-subnet-param-db-lab"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False
    assert all(not o["passed"] for o in before["objectives"])

    ec2 = boto_client("ec2", region="us-east-1")
    subs = ec2.describe_subnets(
        Filters=[{"Name": "tag:Name", "Values": ["orders-db-a", "orders-db-b"]}]
    )["Subnets"]
    subnet_ids = [s["SubnetId"] for s in subs]
    assert len(subnet_ids) == 2

    rds = boto_client("rds", region="us-east-1")
    rds.create_db_subnet_group(
        DBSubnetGroupName="app-db-subnets",
        DBSubnetGroupDescription="Orders DB subnets",
        SubnetIds=subnet_ids,
    )
    rds.create_db_parameter_group(
        DBParameterGroupName="app-pg16-params",
        DBParameterGroupFamily="postgres16",
        Description="Orders PG16 parameters",
    )
    rds.create_db_instance(
        DBInstanceIdentifier="app-orders-db",
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="dbadmin",
        MasterUserPassword="LabPass1234!",
        DBSubnetGroupName="app-db-subnets",
        DBParameterGroupName="app-pg16-params",
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])


def test_scenario_17_sqs_dlq_redrive_lab(sim_env):
    sid = "17-sqs-dlq-redrive-lab"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False
    assert all(not o["passed"] for o in before["objectives"])

    sqs = boto_client("sqs", region="us-east-1")
    dlq_url = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.create_queue(
        QueueName="orders-main",
        Attributes={
            "ReceiveMessageWaitTimeSeconds": "10",
            "RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 3}),
        },
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])


def test_scenario_18_dynamodb_ttl_pitr_gsi_lab(sim_env):
    sid = "18-dynamodb-ttl-pitr-gsi-lab"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False
    assert all(not o["passed"] for o in before["objectives"])

    ddb = boto_client("dynamodb", region="us-east-1")
    ddb.update_table(
        TableName="sessions",
        AttributeDefinitions=[
            {"AttributeName": "sessionId", "AttributeType": "S"},
            {"AttributeName": "userId", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexUpdates=[
            {
                "Create": {
                    "IndexName": "userId-index",
                    "KeySchema": [{"AttributeName": "userId", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            }
        ],
    )
    ddb.update_time_to_live(
        TableName="sessions",
        TimeToLiveSpecification={"Enabled": True, "AttributeName": "expiresAt"},
    )
    ddb.update_continuous_backups(
        TableName="sessions",
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])


def test_scenario_19_billing_budget_alerts_lab(sim_env):
    sid = "19-billing-budget-alerts-lab"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False

    budgets = boto_client("budgets", region="us-east-1")
    budgets.create_budget(
        AccountId=settings.account_id,
        Budget={
            "BudgetName": "monthly-dev-budget",
            "BudgetLimit": {"Amount": "100", "Unit": "USD"},
            "TimeUnit": "MONTHLY",
            "BudgetType": "COST",
        },
        NotificationsWithSubscribers=[
            {
                "Notification": {
                    "NotificationType": "ACTUAL",
                    "ComparisonOperator": "GREATER_THAN",
                    "Threshold": 80.0,
                    "ThresholdType": "PERCENTAGE",
                },
                "Subscribers": [{"SubscriptionType": "EMAIL", "Address": "alerts@example.com"}],
            },
            {
                "Notification": {
                    "NotificationType": "FORECASTED",
                    "ComparisonOperator": "GREATER_THAN",
                    "Threshold": 100.0,
                    "ThresholdType": "PERCENTAGE",
                },
                "Subscribers": [{"SubscriptionType": "EMAIL", "Address": "alerts@example.com"}],
            },
        ],
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])


def test_scenario_20_rds_snapshot_iam_challenge(sim_env):
    sid = "20-rds-snapshot-iam-challenge"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["grant-snapshot-and-describe"] is False
    assert obj_map["create-pre-release-snapshot"] is False

    iam = boto_client("iam")
    iam.put_user_policy(
        UserName="db-operator",
        PolicyName="RestrictedRdsAccess",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyDeleteDb",
                        "Effect": "Deny",
                        "Action": "rds:DeleteDBInstance",
                        "Resource": "arn:aws:rds:us-east-1:123456789012:db:prod-orders-db",
                    },
                    {
                        "Sid": "AllowSnapshotProdOrders",
                        "Effect": "Allow",
                        "Action": "rds:CreateDBSnapshot",
                        "Resource": "arn:aws:rds:us-east-1:123456789012:db:prod-orders-db",
                    },
                    {
                        "Sid": "AllowDescribeInstances",
                        "Effect": "Allow",
                        "Action": "rds:DescribeDBInstances",
                        "Resource": "*",
                    },
                ],
            }
        ),
    )
    rds = boto_client("rds", region="us-east-1")
    rds.create_db_snapshot(
        DBInstanceIdentifier="prod-orders-db",
        DBSnapshotIdentifier="prod-orders-pre-release",
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])


def test_scenario_21_sqs_sns_filter_challenge(sim_env):
    sid = "21-sqs-sns-filter-challenge"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False
    assert all(not o["passed"] for o in before["objectives"])

    sns = boto_client("sns", region="us-east-1")
    topics = sns.list_topics()["Topics"]
    tarn = next(t["TopicArn"] for t in topics if t["TopicArn"].endswith(":order-topic"))
    sub_arn = sns.list_subscriptions_by_topic(TopicArn=tarn)["Subscriptions"][0]["SubscriptionArn"]
    sns.set_subscription_attributes(
        SubscriptionArn=sub_arn,
        AttributeName="FilterPolicy",
        AttributeValue=json.dumps({"priority": ["high"]}),
    )
    sns.set_subscription_attributes(
        SubscriptionArn=sub_arn,
        AttributeName="RawMessageDelivery",
        AttributeValue="true",
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])


def test_scenario_22_dynamodb_partiql_access_challenge(sim_env):
    sid = "22-dynamodb-partiql-access-challenge"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["allow-partiql-select-orders"] is False

    iam = boto_client("iam")
    iam.put_user_policy(
        UserName="analytics-reader",
        PolicyName="LegacyPartiQLGuardrail",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyPartiQLWrites",
                        "Effect": "Deny",
                        "Action": [
                            "dynamodb:PartiQLInsert",
                            "dynamodb:PartiQLUpdate",
                            "dynamodb:PartiQLDelete",
                        ],
                        "Resource": "*",
                    },
                    {
                        "Sid": "DenySecretsPartiQL",
                        "Effect": "Deny",
                        "Action": "dynamodb:PartiQL*",
                        "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/secrets-table",
                    },
                ],
            }
        ),
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])


def test_scenario_23_billing_budget_iam_challenge(sim_env):
    sid = "23-billing-budget-iam-challenge"
    load_scenario(sid)
    before = check_scenario(sid)
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["allow-dev-budget-and-ce"] is False
    assert obj_map["preserve-finance-budget"] is True

    iam = boto_client("iam")
    iam.put_user_policy(
        UserName="dev-lead",
        PolicyName="DevSandboxCostReadOnly",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "ViewDevBudgetOnly",
                        "Effect": "Allow",
                        "Action": "budgets:ViewBudget",
                        "Resource": "arn:aws:budgets::123456789012:budget/dev-sandbox-budget",
                    },
                    {
                        "Sid": "ReadCostExplorer",
                        "Effect": "Allow",
                        "Action": "ce:GetCostAndUsage",
                        "Resource": "*",
                    },
                ],
            }
        ),
    )

    after = check_scenario(sid)
    assert after["allPassed"] is True, after
    assert all(o["passed"] for o in after["objectives"])

    # Over-broad grant must fail the least-privilege guardrail objective
    iam.put_user_policy(
        UserName="dev-lead",
        PolicyName="OverbroadBilling",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "budgets:*", "Resource": "*"}],
            }
        ),
    )
    overbroad = check_scenario(sid)
    assert overbroad["allPassed"] is False
    assert {o["id"]: o["passed"] for o in overbroad["objectives"]}["deny-finance-and-modify"] is False
