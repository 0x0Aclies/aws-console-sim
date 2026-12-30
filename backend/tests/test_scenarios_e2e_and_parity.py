"""End-to-end verification of all 15 practice labs (01-15) including full
cross-service solution flows and SigV4 wire-proxy / Moto parity for Labs 13-15.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def test_all_15_scenarios_load_and_start_unsolved(sim_env):
    with TestClient(app) as client:
        r_list = client.get("/api/scenarios")
        assert r_list.status_code == 200
        items = r_list.json()["scenarios"]
        ids = [s["id"] for s in items]
        assert len(ids) >= 15, f"Expected >= 15 scenarios, got {len(ids)}: {ids}"
        for expected in (
            "13-eventbridge-sqs-routing",
            "14-cloudwatch-logs-metric-filter-alarm",
            "15-cloudformation-s3-sqs-stack",
        ):
            assert expected in ids

        for sid in ids:
            assert client.post(f"/api/scenarios/{sid}/load").status_code == 200
            chk = client.post(f"/api/scenarios/{sid}/check")
            assert chk.status_code == 200, f"Check failed HTTP on {sid}: {chk.text}"
            body = chk.json()
            assert body["allPassed"] is False, f"Scenario {sid} unexpectedly pre-passed: {body}"
            sol = client.get(f"/api/scenarios/{sid}/solution")
            assert sol.status_code == 200


def test_solve_lab13_eventbridge_sqs_routing_and_live_dispatch(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/scenarios/13-eventbridge-sqs-routing/load").status_code == 200
        assert client.post("/api/scenarios/13-eventbridge-sqs-routing/check").json()["allPassed"] is False

        # Create EventBridge rule via Console API
        r_rule = client.post(
            "/api/services/events/rules",
            json={
                "name": "order-created-rule",
                "eventBusName": "default",
                "description": "Route OrderCreated events to SQS",
                "eventPattern": json.dumps({"source": ["app.orders"], "detail-type": ["OrderCreated"]}),
                "state": "ENABLED",
            },
        )
        assert r_rule.status_code == 200, r_rule.text

        # Attach SQS queue target
        q_arn = "arn:aws:sqs:us-east-1:123456789012:order-events-queue"
        r_tgt = client.post(
            "/api/services/events/rules/order-created-rule/targets",
            json={
                "eventBusName": "default",
                "targets": [{"id": "order-q", "arn": q_arn}],
            },
        )
        assert r_tgt.status_code == 200, r_tgt.text

        # Grade passes 100%
        chk = client.post("/api/scenarios/13-eventbridge-sqs-routing/check").json()
        assert chk["allPassed"] is True, chk

        # Verify live cross-service EventBridge -> SQS dispatch (matching delivered, non-matching ignored)
        r_ev = client.post(
            "/api/services/events/events",
            json={
                "entries": [
                    {
                        "source": "app.orders",
                        "detailType": "OrderCreated",
                        "detail": {"orderId": "ord-999", "total": 42.5},
                    },
                    {
                        "source": "app.unrelated",
                        "detailType": "OtherEvent",
                        "detail": {"ignored": True},
                    },
                ]
            },
        )
        assert r_ev.status_code == 200, r_ev.text

        msgs = client.get("/api/services/sqs/queues/order-events-queue/messages?maxMessages=5")
        assert msgs.status_code == 200, msgs.text
        received = msgs.json().get("messages", [])
        assert len(received) == 1, f"Expected 1 matching message, got {received}"
        assert "ord-999" in str(received[0].get("body", ""))


def test_solve_lab14_cloudwatch_logs_metric_filter_alarm(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/scenarios/14-cloudwatch-logs-metric-filter-alarm/load").status_code == 200
        assert client.post("/api/scenarios/14-cloudwatch-logs-metric-filter-alarm/check").json()["allPassed"] is False

        # Step 1: Set retention to 14 days
        assert client.put(
            "/api/services/cloudwatch/log-groups/retention",
            json={"logGroupName": "/aws/app/checkout", "retentionInDays": 14},
        ).status_code == 200

        # Step 2: Create metric filter
        assert client.post(
            "/api/services/cloudwatch/log-groups/metric-filters",
            json={
                "logGroupName": "/aws/app/checkout",
                "filterName": "checkout-error-filter",
                "filterPattern": "ERROR",
                "metricNamespace": "Checkout/Errors",
                "metricName": "ErrorCount",
                "metricValue": "1",
            },
        ).status_code == 200

        # Verify enriched metricFilterCount on log groups list
        groups = client.get("/api/services/cloudwatch/log-groups").json()["logGroups"]
        grp = next(g for g in groups if g["logGroupName"] == "/aws/app/checkout")
        assert grp["metricFilterCount"] == 1
        assert grp["retentionInDays"] == 14

        # Step 3: Create alarm
        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "checkout-error-alarm",
                "namespace": "Checkout/Errors",
                "metricName": "ErrorCount",
                "statistic": "Sum",
                "comparisonOperator": "GreaterThanOrEqualToThreshold",
                "threshold": 1.0,
                "period": 60,
                "evaluationPeriods": 1,
            },
        ).status_code == 200

        chk = client.post("/api/scenarios/14-cloudwatch-logs-metric-filter-alarm/check").json()
        assert chk["allPassed"] is True, chk


def test_solve_lab15_cloudformation_s3_sqs_stack(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/scenarios/15-cloudformation-s3-sqs-stack/load").status_code == 200
        assert client.post("/api/scenarios/15-cloudformation-s3-sqs-stack/check").json()["allPassed"] is False

        template = """AWSTemplateFormatVersion: '2010-09-09'
Description: Lab 15 storage and messaging stack
Resources:
  ArtifactsBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: app-artifacts-123456789012
  JobsQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: app-jobs-queue
"""
        r_stack = client.post(
            "/api/services/cloudformation/stacks",
            json={"stackName": "app-storage-stack", "templateBody": template},
        )
        assert r_stack.status_code == 200, r_stack.text

        # Verify real cross-service resources created in S3 and SQS
        buckets = [b["name"] for b in client.get("/api/services/s3/buckets").json()["buckets"]]
        queues = [q["queueName"] for q in client.get("/api/services/sqs/queues").json()["queues"]]
        assert "app-artifacts-123456789012" in buckets
        assert "app-jobs-queue" in queues

        # Grade passes 100%
        chk = client.post("/api/scenarios/15-cloudformation-s3-sqs-stack/check").json()
        assert chk["allPassed"] is True, chk


def test_close_active_scenario_keep_and_reset(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/scenarios/13-eventbridge-sqs-routing/load").status_code == 200
        assert client.get("/api/scenarios/active").json()["activeScenarioId"] == "13-eventbridge-sqs-routing"

        # Close without reset clears active scenario while keeping seeded queue
        r_keep = client.post("/api/scenarios/close", json={"resetEnv": False})
        assert r_keep.status_code == 200, r_keep.text
        assert r_keep.json()["closed"] is True
        assert r_keep.json()["reset"] is False
        assert client.get("/api/scenarios/active").json()["activeScenarioId"] is None
        queues = [q["queueName"] for q in client.get("/api/services/sqs/queues").json()["queues"]]
        assert "order-events-queue" in queues

        # Reload and close with resetEnv=True clears active scenario AND resets resources
        assert client.post("/api/scenarios/13-eventbridge-sqs-routing/load").status_code == 200
        r_rst = client.post("/api/scenarios/close", json={"resetEnv": True})
        assert r_rst.status_code == 200, r_rst.text
        assert r_rst.json()["closed"] is True
        assert r_rst.json()["reset"] is True
        assert client.get("/api/scenarios/active").json()["activeScenarioId"] is None
        queues_after = [q["queueName"] for q in client.get("/api/services/sqs/queues").json()["queues"]]
        assert "order-events-queue" not in queues_after

