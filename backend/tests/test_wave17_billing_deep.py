from __future__ import annotations

import datetime
import hashlib
import json
import socket
import threading
import time

import boto3
import pytest
import uvicorn
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from app.cloudtrail import list_events
from app.config import settings
from app.db import get_conn
from app.main import app
from app.moto_client import boto_client

REGION = "us-east-1"
ACCT = settings.account_id
ROOT_HEADERS = {"X-Sim-Principal-Arn": settings.root_arn, "X-Sim-Region": REGION}


def _headers(principal_arn: str, region: str = REGION) -> dict[str, str]:
    return {"X-Sim-Principal-Arn": principal_arn, "X-Sim-Region": region}


def _create_user_with_policy(
    username: str,
    policy_name: str,
    policy_doc: dict,
) -> tuple[str, str, str]:
    iam = boto_client("iam")
    u = iam.create_user(UserName=username)["User"]
    user_arn = u["Arn"]
    iam.put_user_policy(
        UserName=username,
        PolicyName=policy_name,
        PolicyDocument=json.dumps(policy_doc),
    )
    key = iam.create_access_key(UserName=username)["AccessKey"]
    return user_arn, key["AccessKeyId"], key["SecretAccessKey"]


def _signed_json_rpc(
    client: TestClient,
    access_key: str,
    service: str,
    target_prefix: str,
    op: str,
    raw_body: str,
    *,
    region: str = REGION,
):
    now = datetime.datetime(2026, 12, 30, 7, 45, 0, tzinfo=datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    cred_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    auth = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, "
        f"SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature={'0' * 64}"
    )
    return client.post(
        "/",
        content=raw_body,
        headers={
            "Content-Type": "application/x-amz-json-1.1",
            "Host": "127.0.0.1:8000",
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_hash,
            "X-Amz-Target": f"{target_prefix}.{op}",
            "Authorization": auth,
        },
    )


def _clear_billing_prefs() -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM sim_meta WHERE key = 'billing_preferences_json'")


@pytest.fixture
def live_proxy_url(sim_env):
    """Run FastAPI app briefly on an ephemeral 127.0.0.1 port for real boto3 parity tests."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 5.0
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "Ephemeral FastAPI proxy failed to start"
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_wave17_version_health_and_search(sim_env):
    assert tuple(int(p) for p in app.version.split(".")) >= (1, 16, 0)

    denied_arn, _, _ = _create_user_with_policy(
        "w17-search-deny",
        "NoBilling",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": ["budgets:*"], "Resource": "*"}],
        },
    )
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["version"] == "1.16.0"
        svcs = h.json()["services"]
        assert "budgets" in svcs
        assert "ce" in svcs

        r = client.post(
            "/api/services/billing/budgets",
            headers=ROOT_HEADERS,
            json={"budgetName": "w17-search-finops", "limitAmount": "250.00", "limitUnit": "USD"},
        )
        assert r.status_code == 200, r.text

        s_root = client.get("/api/search?q=finops", headers=ROOT_HEADERS)
        assert s_root.status_code == 200
        assert any(
            item["type"] == "AWS Budget" and item["name"] == "w17-search-finops"
            for item in s_root.json()["resources"]
        )

        s_denied = client.get("/api/search?q=finops", headers=_headers(denied_arn))
        assert s_denied.status_code == 200
        assert not any(item["type"] == "AWS Budget" for item in s_denied.json()["resources"])


def test_wave17_overview_allowed_and_denied(sim_env):
    budgets_only_arn, _, _ = _create_user_with_policy(
        "w17-ov-budgets",
        "BudgetsView",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["budgets:ViewBudget"], "Resource": "*"}],
        },
    )
    ce_only_arn, _, _ = _create_user_with_policy(
        "w17-ov-ce",
        "CEView",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["ce:GetCostAndUsage"], "Resource": "*"}],
        },
    )
    none_arn, _, _ = _create_user_with_policy(
        "w17-ov-none",
        "Empty",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:ListAllMyBuckets"], "Resource": "*"}],
        },
    )

    with TestClient(app) as client:
        cb = client.post(
            "/api/services/billing/budgets",
            headers=ROOT_HEADERS,
            json={"budgetName": "w17-ov-budget", "limitAmount": "100", "limitUnit": "USD"},
        )
        assert cb.status_code == 200, cb.text

        ov_root = client.get("/api/services/billing/overview", headers=ROOT_HEADERS)
        assert ov_root.status_code == 200
        d = ov_root.json()
        assert d["accountId"] == ACCT
        assert d["currency"] == "USD"
        assert d["mode"] == "local-simulator"
        assert d["monthToDateCost"] == 0.0
        assert d["forecastedMonthEndCost"] == 0.0
        assert d["creditsRemaining"] == 0.0
        assert d["budgetsDenied"] is False
        assert d["budgetsCount"] == 1
        assert d["budgetsAlarmedCount"] == 0
        assert isinstance(d["budgets"], list) and len(d["budgets"]) == 1
        assert d["costExplorerDenied"] is False
        assert isinstance(d["costExplorerResults"], list)
        assert isinstance(d["serviceSupportMatrix"], list) and len(d["serviceSupportMatrix"]) == 10
        expected_matrix_keys = {"feature", "status", "api", "notes"}
        allowed_statuses = {"live", "modeled", "preview"}
        for item in d["serviceSupportMatrix"]:
            assert set(item.keys()) == expected_matrix_keys, f"Unexpected keys: {item}"
            assert isinstance(item["feature"], str) and item["feature"]
            assert item["status"] in allowed_statuses
            assert isinstance(item["api"], str) and item["api"]
            assert isinstance(item["notes"], str) and item["notes"]
        by_feature = {item["feature"]: item["status"] for item in d["serviceSupportMatrix"]}
        assert by_feature["AWS Budgets"] == "live"
        assert by_feature["Cost Explorer GetCostAndUsage"] == "modeled"
        assert by_feature["CloudTrail & IAM wire proxy"] == "live"
        assert by_feature["Bills / Credits / Payments"] == "modeled"
        assert by_feature["Billing Preferences"] == "modeled"
        for preview_feat in (
            "Cost Anomaly Detection",
            "Data Exports / CUR",
            "Cost Categories",
            "Savings Plans & Reservations",
            "Pricing Calculator",
        ):
            assert by_feature[preview_feat] == "preview"

        ov_b = client.get("/api/services/billing/overview", headers=_headers(budgets_only_arn)).json()
        assert ov_b["budgetsDenied"] is False
        assert ov_b["budgetsCount"] == 1
        assert ov_b["costExplorerDenied"] is True
        assert ov_b["costExplorerResults"] is None

        ov_ce = client.get("/api/services/billing/overview", headers=_headers(ce_only_arn)).json()
        assert ov_ce["budgetsDenied"] is True
        assert ov_ce["budgets"] is None
        assert ov_ce["budgetsCount"] == 0
        assert ov_ce["costExplorerDenied"] is False
        assert isinstance(ov_ce["costExplorerResults"], list)

        ov_none = client.get("/api/services/billing/overview", headers=_headers(none_arn)).json()
        assert ov_none["budgetsDenied"] is True
        assert ov_none["budgets"] is None
        assert ov_none["costExplorerDenied"] is True
        assert ov_none["costExplorerResults"] is None


def test_wave17_budgets_crud_notifications_and_validation(sim_env):
    ro_arn, _, _ = _create_user_with_policy(
        "w17-b-ro",
        "BudgetsRO",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["budgets:ViewBudget"], "Resource": "*"}],
        },
    )

    with TestClient(app) as client:
        # Missing 404
        assert client.get("/api/services/billing/budgets/does-not-exist", headers=ROOT_HEADERS).status_code == 404
        assert client.delete("/api/services/billing/budgets/does-not-exist", headers=ROOT_HEADERS).status_code == 404

        # Validation 400 checks
        bad_payloads = [
            {"budgetName": "bad..name", "limitAmount": "10", "limitUnit": "USD"},
            {"budgetName": "bad/name", "limitAmount": "10", "limitUnit": "USD"},
            {"budgetName": "bad name", "limitAmount": "10", "limitUnit": "USD"},
            {"budgetName": "a" * 101, "limitAmount": "10", "limitUnit": "USD"},
            {"budgetName": "neg-lim", "limitAmount": "-5", "limitUnit": "USD"},
            {"budgetName": "zero-lim", "limitAmount": "0", "limitUnit": "USD"},
            {"budgetName": "nan-lim", "limitAmount": "NaN", "limitUnit": "USD"},
            {"budgetName": "inf-lim", "limitAmount": "Infinity", "limitUnit": "USD"},
            {"budgetName": "huge-lim", "limitAmount": "1000000000001", "limitUnit": "USD"},
            {"budgetName": "bad-unit", "limitAmount": "10", "limitUnit": "USD$!"},
            {"budgetName": "bad-date-fmt", "limitAmount": "10", "startDate": "2026/01/01", "endDate": "2026-12-01"},
            {"budgetName": "bad-date-order", "limitAmount": "10", "startDate": "2026-06-01", "endDate": "2026-05-01"},
            {"budgetName": "bad-date-span", "limitAmount": "10", "startDate": "2024-01-01", "endDate": "2027-01-01"},
            {"budgetName": "one-date", "limitAmount": "10", "startDate": "2026-01-01"},
            {"budgetName": "bad-cost-key", "limitAmount": "10", "costTypes": {"BogusKey": True}},
            {"budgetName": "bad-cost-val", "limitAmount": "10", "costTypes": {"IncludeTax": "yes"}},
            {
                "budgetName": "bad-email",
                "limitAmount": "10",
                "notifications": [
                    {
                        "notificationType": "ACTUAL",
                        "comparisonOperator": "GREATER_THAN",
                        "threshold": 80,
                        "thresholdType": "PERCENTAGE",
                        "subscribers": [{"subscriptionType": "EMAIL", "address": "not-an-email"}],
                    }
                ],
            },
            {
                "budgetName": "empty-subs-budget",
                "limitAmount": "10",
                "notifications": [
                    {
                        "notificationType": "ACTUAL",
                        "comparisonOperator": "GREATER_THAN",
                        "threshold": 80,
                        "thresholdType": "PERCENTAGE",
                        "subscribers": [],
                    }
                ],
            },
            {
                "budgetName": "omitted-subs-budget",
                "limitAmount": "10",
                "notifications": [
                    {
                        "notificationType": "ACTUAL",
                        "comparisonOperator": "GREATER_THAN",
                        "threshold": 80,
                        "thresholdType": "PERCENTAGE",
                    }
                ],
            },
        ]
        for bp in bad_payloads:
            resp = client.post("/api/services/billing/budgets", headers=ROOT_HEADERS, json=bp)
            assert resp.status_code == 400, f"Expected 400 for {bp}, got {resp.status_code}: {resp.text}"
            if bp["budgetName"] in ("empty-subs-budget", "omitted-subs-budget"):
                assert resp.json()["detail"] == "At least one notification subscriber is required"

        # Create valid budget with initial notification
        cr = client.post(
            "/api/services/billing/budgets",
            headers=ROOT_HEADERS,
            json={
                "budgetName": "w17-prod-budget",
                "budgetType": "COST",
                "timeUnit": "MONTHLY",
                "limitAmount": "500.50",
                "limitUnit": "USD",
                "startDate": "2026-01-01",
                "endDate": "2027-01-01",
                "costTypes": {"IncludeTax": True, "UseBlended": False},
                "notifications": [
                    {
                        "notificationType": "ACTUAL",
                        "comparisonOperator": "GREATER_THAN",
                        "threshold": 80.0,
                        "thresholdType": "PERCENTAGE",
                        "subscribers": [{"subscriptionType": "EMAIL", "address": "ops@example.com"}],
                    }
                ],
            },
        )
        assert cr.status_code == 200, cr.text
        body = cr.json()
        assert body["budgetName"] == "w17-prod-budget"
        assert body["limitAmount"] == "500.5"
        assert body["limitUnit"] == "USD"
        assert body["actualSpend"] == "0"
        assert body["forecastedSpend"] == "0"
        assert body["arn"] == f"arn:aws:budgets::{ACCT}:budget/w17-prod-budget"
        assert body["timePeriod"] == {"start": "2026-01-01", "end": "2027-01-01"}
        assert len(body["notifications"]) == 1

        # Duplicate -> 409
        dup = client.post(
            "/api/services/billing/budgets",
            headers=ROOT_HEADERS,
            json={"budgetName": "w17-prod-budget", "limitAmount": "100", "limitUnit": "USD"},
        )
        assert dup.status_code == 409

        # List & Detail
        ls = client.get("/api/services/billing/budgets", headers=ROOT_HEADERS)
        assert ls.status_code == 200
        assert len(ls.json()["budgets"]) == 1
        dt = client.get("/api/services/billing/budgets/w17-prod-budget", headers=ROOT_HEADERS)
        assert dt.status_code == 200
        assert dt.json()["budgetName"] == "w17-prod-budget"

        # Add notification & delete notification
        cn_missing = client.post(
            "/api/services/billing/budgets/no-such-budget/notifications",
            headers=ROOT_HEADERS,
            json={
                "notificationType": "FORECASTED",
                "comparisonOperator": "GREATER_THAN",
                "threshold": 90,
                "thresholdType": "PERCENTAGE",
                "subscribers": [{"subscriptionType": "EMAIL", "address": "finops@example.com"}],
            },
        )
        assert cn_missing.status_code == 404

        # Empty/omitted subscribers on create_budget_notification -> 400 (never 500)
        for bad_notif in (
            {
                "notificationType": "FORECASTED",
                "comparisonOperator": "GREATER_THAN",
                "threshold": 95,
                "thresholdType": "PERCENTAGE",
                "subscribers": [],
            },
            {
                "notificationType": "FORECASTED",
                "comparisonOperator": "GREATER_THAN",
                "threshold": 95,
                "thresholdType": "PERCENTAGE",
            },
        ):
            r_empty = client.post(
                "/api/services/billing/budgets/w17-prod-budget/notifications",
                headers=ROOT_HEADERS,
                json=bad_notif,
            )
            assert r_empty.status_code == 400, r_empty.text
            assert r_empty.json()["detail"] == "At least one notification subscriber is required"

        cn = client.post(
            "/api/services/billing/budgets/w17-prod-budget/notifications",
            headers=ROOT_HEADERS,
            json={
                "notificationType": "FORECASTED",
                "comparisonOperator": "GREATER_THAN",
                "threshold": 95,
                "thresholdType": "PERCENTAGE",
                "subscribers": [{"subscriptionType": "EMAIL", "address": "finops@example.com"}],
            },
        )
        assert cn.status_code == 200, cn.text
        assert len(cn.json()["notifications"]) == 2

        dn = client.request(
            "DELETE",
            "/api/services/billing/budgets/w17-prod-budget/notifications",
            headers=ROOT_HEADERS,
            json={
                "notificationType": "FORECASTED",
                "comparisonOperator": "GREATER_THAN",
                "threshold": 95,
                "thresholdType": "PERCENTAGE",
            },
        )
        assert dn.status_code == 200, dn.text
        assert len(dn.json()["notifications"]) == 1

        # Read-only IAM can view but not modify
        assert client.get("/api/services/billing/budgets", headers=_headers(ro_arn)).status_code == 200
        deny_create = client.post(
            "/api/services/billing/budgets",
            headers=_headers(ro_arn),
            json={"budgetName": "w17-nope", "limitAmount": "20", "limitUnit": "USD"},
        )
        assert deny_create.status_code == 403
        det = deny_create.json()["detail"]
        assert det["code"] == "AccessDeniedException"
        assert det["decision"] == "IMPLICIT_DENY"
        assert "trace" in det

        deny_del = client.delete("/api/services/billing/budgets/w17-prod-budget", headers=_headers(ro_arn))
        assert deny_del.status_code == 403

        # Delete budget as root
        dl = client.delete("/api/services/billing/budgets/w17-prod-budget", headers=ROOT_HEADERS)
        assert dl.status_code == 200
        assert dl.json() == {"deleted": True, "budgetName": "w17-prod-budget"}
        assert client.get("/api/services/billing/budgets/w17-prod-budget", headers=ROOT_HEADERS).status_code == 404


def test_wave17_cost_explorer_query(sim_env):
    deny_arn, _, _ = _create_user_with_policy(
        "w17-ce-deny",
        "NoCE",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": ["ce:*"], "Resource": "*"}],
        },
    )

    with TestClient(app) as client:
        ok = client.post(
            "/api/services/billing/cost-explorer/query",
            headers=ROOT_HEADERS,
            json={
                "startDate": "2026-12-01",
                "endDate": "2026-12-30",
                "granularity": "MONTHLY",
                "metrics": ["UnblendedCost"],
                "groupByDimension": "SERVICE",
            },
        )
        assert ok.status_code == 200, ok.text
        d = ok.json()
        assert d["timePeriod"] == {"start": "2026-12-01", "end": "2026-12-30"}
        assert d["granularity"] == "MONTHLY"
        assert d["groupByDimension"] == "SERVICE"
        assert d["totalCostUsd"] == 0.0
        assert d["simulatedZeroCost"] is True
        assert d["motoBackend"] is True
        assert isinstance(d["resultsByTime"], list)

        # Invalid inputs -> 400
        for bad in (
            {"startDate": "2026-12-30", "endDate": "2026-12-01"},
            {"startDate": "bad", "endDate": "2026-12-01"},
            {"startDate": "2023-01-01", "endDate": "2026-01-01"},
            {"startDate": "2026-12-01", "endDate": "2026-12-30", "granularity": "YEARLY"},
            {"startDate": "2026-12-01", "endDate": "2026-12-30", "metrics": ["FakeMetric"]},
            {"startDate": "2026-12-01", "endDate": "2026-12-30", "metrics": []},
            {"startDate": "2026-12-01", "endDate": "2026-12-30", "groupByDimension": "BAD_DIM"},
        ):
            r = client.post("/api/services/billing/cost-explorer/query", headers=ROOT_HEADERS, json=bad)
            assert r.status_code == 400, f"Expected 400 for {bad}, got {r.status_code}: {r.text}"

        # Denied -> 403
        den = client.post(
            "/api/services/billing/cost-explorer/query",
            headers=_headers(deny_arn),
            json={"startDate": "2026-12-01", "endDate": "2026-12-30"},
        )
        assert den.status_code == 403
        assert den.json()["detail"]["code"] == "AccessDeniedException"


def test_wave17_bills_and_non_leak(sim_env):
    boto_client("s3", region=REGION).create_bucket(Bucket="w17-bill-bucket")
    boto_client("sqs", region=REGION).create_queue(QueueName="w17-bill-queue")

    partial_arn, _, _ = _create_user_with_policy(
        "w17-bills-partial",
        "BillsAndS3Only",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["aws-portal:ViewBilling", "s3:ListAllMyBuckets"], "Resource": "*"}
            ],
        },
    )
    deny_arn, _, _ = _create_user_with_policy(
        "w17-bills-deny",
        "NoBills",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": ["aws-portal:*"], "Resource": "*"}],
        },
    )

    with TestClient(app) as client:
        root_b = client.get("/api/services/billing/bills", headers=ROOT_HEADERS)
        assert root_b.status_code == 200
        bd = root_b.json()
        assert bd["currency"] == "USD"
        assert bd["simulatedZeroCost"] is True
        assert len(bd["months"]) == 4
        assert all(m["totalUsd"] == 0.0 and m["charges"] == [] for m in bd["months"])
        assert bd["activeResourcesSummary"]["s3Buckets"] == 1
        assert bd["activeResourcesSummary"]["sqsQueues"] == 1

        part_b = client.get("/api/services/billing/bills", headers=_headers(partial_arn))
        assert part_b.status_code == 200
        ps = part_b.json()["activeResourcesSummary"]
        assert ps["s3Buckets"] == 1
        assert ps["sqsQueues"] is None
        assert ps["ec2Instances"] is None
        assert ps["rdsInstances"] is None
        assert ps["dynamoTables"] is None
        assert ps["snsTopics"] is None
        assert ps["lambdaFunctions"] is None

        den = client.get("/api/services/billing/bills", headers=_headers(deny_arn))
        assert den.status_code == 403
        assert den.json()["detail"]["code"] == "AccessDeniedException"


def test_wave17_preferences_persistence_validation_and_iam(sim_env):
    _clear_billing_prefs()
    ro_arn, _, _ = _create_user_with_policy(
        "w17-prefs-ro",
        "ViewAccountOnly",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["aws-portal:ViewAccount"], "Resource": "*"}],
        },
    )
    none_arn, _, _ = _create_user_with_policy(
        "w17-prefs-none",
        "NoAccount",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": ["aws-portal:*"], "Resource": "*"}],
        },
    )

    try:
        with TestClient(app) as client:
            dflt = client.get("/api/services/billing/preferences", headers=ROOT_HEADERS)
            assert dflt.status_code == 200
            assert dflt.json() == {
                "pdfInvoiceDelivery": False,
                "freeTierAlerts": True,
                "billingAlerts": True,
                "alertEmail": "",
                "creditSharing": True,
                "localOnly": True,
            }

            for bad_email in ("bad-email", "a b@example.com", "x@y\n.com", ("a" * 245) + "@example.com"):
                r = client.put(
                    "/api/services/billing/preferences",
                    headers=ROOT_HEADERS,
                    json={"alertEmail": bad_email},
                )
                assert r.status_code == 400, f"Expected 400 for {bad_email!r}, got {r.status_code}"

            upd = client.put(
                "/api/services/billing/preferences",
                headers=ROOT_HEADERS,
                json={
                    "pdfInvoiceDelivery": True,
                    "freeTierAlerts": False,
                    "billingAlerts": True,
                    "alertEmail": "billing@example.com",
                    "creditSharing": False,
                },
            )
            assert upd.status_code == 200, upd.text
            assert upd.json()["localOnly"] is True
            assert upd.json()["alertEmail"] == "billing@example.com"

            # Persisted in SQLite across reads
            rd = client.get("/api/services/billing/preferences", headers=ROOT_HEADERS)
            assert rd.status_code == 200
            assert rd.json()["pdfInvoiceDelivery"] is True
            assert rd.json()["freeTierAlerts"] is False
            assert rd.json()["creditSharing"] is False
            assert rd.json()["alertEmail"] == "billing@example.com"
            assert rd.json()["localOnly"] is True

            # IAM enforcement
            assert client.get("/api/services/billing/preferences", headers=_headers(ro_arn)).status_code == 200
            assert (
                client.put(
                    "/api/services/billing/preferences",
                    headers=_headers(ro_arn),
                    json={"alertEmail": "x@example.com"},
                ).status_code
                == 403
            )
            assert client.get("/api/services/billing/preferences", headers=_headers(none_arn)).status_code == 403
            assert (
                client.put(
                    "/api/services/billing/preferences",
                    headers=_headers(none_arn),
                    json={"alertEmail": "x@example.com"},
                ).status_code
                == 403
            )
    finally:
        _clear_billing_prefs()


def test_wave17_wire_proxy_boto3_parity_and_cloudtrail(sim_env, live_proxy_url):
    _, ak_allow, sk_allow = _create_user_with_policy(
        "w17-wire-allow",
        "AllowBillingOps",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["budgets:ViewBudget", "budgets:ModifyBudget", "ce:GetCostAndUsage"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["budgets:ModifyBudget"],
                    "Resource": f"arn:aws:budgets::{ACCT}:budget/w17-protected",
                },
            ],
        },
    )
    _, ak_deny, sk_deny = _create_user_with_policy(
        "w17-wire-deny",
        "DenyBillingOps",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": ["budgets:*", "ce:*"], "Resource": "*"}],
        },
    )

    bc_allow = boto3.client(
        "budgets",
        region_name=REGION,
        endpoint_url=live_proxy_url,
        aws_access_key_id=ak_allow,
        aws_secret_access_key=sk_allow,
    )
    bc_deny = boto3.client(
        "budgets",
        region_name=REGION,
        endpoint_url=live_proxy_url,
        aws_access_key_id=ak_deny,
        aws_secret_access_key=sk_deny,
    )
    ce_allow = boto3.client(
        "ce",
        region_name=REGION,
        endpoint_url=live_proxy_url,
        aws_access_key_id=ak_allow,
        aws_secret_access_key=sk_allow,
    )
    ce_deny = boto3.client(
        "ce",
        region_name=REGION,
        endpoint_url=live_proxy_url,
        aws_access_key_id=ak_deny,
        aws_secret_access_key=sk_deny,
    )

    # Create / describe / delete via real boto3
    bc_allow.create_budget(
        AccountId=ACCT,
        Budget={
            "BudgetName": "w17-boto-budget",
            "BudgetLimit": {"Amount": "120.00", "Unit": "USD"},
            "TimeUnit": "MONTHLY",
            "BudgetType": "COST",
        },
    )
    listed = bc_allow.describe_budgets(AccountId=ACCT)["Budgets"]
    assert any(b["BudgetName"] == "w17-boto-budget" for b in listed)

    # Explicit resource-level deny on protected budget name
    with pytest.raises(ClientError) as exc_prot:
        bc_allow.create_budget(
            AccountId=ACCT,
            Budget={
                "BudgetName": "w17-protected",
                "BudgetLimit": {"Amount": "50.00", "Unit": "USD"},
                "TimeUnit": "MONTHLY",
                "BudgetType": "COST",
            },
        )
    assert exc_prot.value.response["Error"]["Code"] == "AccessDeniedException"

    # Full IAM deny on budgets
    with pytest.raises(ClientError) as exc_b:
        bc_deny.describe_budgets(AccountId=ACCT)
    assert exc_b.value.response["Error"]["Code"] == "AccessDeniedException"

    bc_allow.delete_budget(AccountId=ACCT, BudgetName="w17-boto-budget")
    assert bc_allow.describe_budgets(AccountId=ACCT)["Budgets"] == []

    # Cost Explorer allowed & denied via real boto3
    ce_res = ce_allow.get_cost_and_usage(
        TimePeriod={"Start": "2026-12-01", "End": "2026-12-30"},
        Granularity="MONTHLY",
        Metrics=["UnblendedCost"],
    )
    assert isinstance(ce_res["ResultsByTime"], list)

    with pytest.raises(ClientError) as exc_ce:
        ce_deny.get_cost_and_usage(
            TimePeriod={"Start": "2026-12-01", "End": "2026-12-30"},
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
        )
    assert exc_ce.value.response["Error"]["Code"] == "AccessDeniedException"

    # Malformed JSON & unknown op fail closed
    with TestClient(app) as client:
        bad_b = _signed_json_rpc(
            client, ak_allow, "budgets", "AWSBudgetServiceGateway", "DescribeBudgets", "{not-json"
        )
        assert bad_b.status_code == 400

        bad_ce = _signed_json_rpc(
            client, ak_allow, "ce", "AWSInsightsIndexService", "GetCostAndUsage", "[1,2,3]"
        )
        assert bad_ce.status_code == 400

        unk_b = _signed_json_rpc(
            client, ak_allow, "budgets", "AWSBudgetServiceGateway", "SomeUnknownOp", "{}"
        )
        assert unk_b.status_code in (400, 403)
        assert "AccessDeniedException" in unk_b.text

    # Verify CloudTrail recorded both ALLOWED and DENY events
    events = list_events(limit=200)
    assert any(e["eventSource"] == "budgets.amazonaws.com" and e["decision"] == "ALLOWED" for e in events)
    assert any(e["eventSource"] == "budgets.amazonaws.com" and e["decision"] == "EXPLICIT_DENY" for e in events)
    assert any(e["eventSource"] == "ce.amazonaws.com" and e["decision"] == "ALLOWED" for e in events)
    assert any(e["eventSource"] == "ce.amazonaws.com" and e["decision"] == "EXPLICIT_DENY" for e in events)


def test_wave17_security_audit_regressions(sim_env):
    from app.aws_proxy import _json_access_denied
    from app.db import reset_runtime_tables, set_sim_meta

    # MEDIUM #7: _json_access_denied must NOT match bare "ce" inside unrelated targets
    fake_resp = _json_access_denied("denied", "FakeService.Op", status_code=403)
    fake_body = json.loads(fake_resp.body.decode("utf-8"))
    assert fake_body["__type"] == "AccessDenied"
    assert fake_resp.headers["x-amzn-errortype"] == "AccessDenied"

    ce_resp = _json_access_denied("denied", "AWSInsightsIndexService.GetCostAndUsage", status_code=400)
    assert json.loads(ce_resp.body.decode("utf-8"))["__type"] == "AccessDeniedException"

    ce_exact = _json_access_denied("denied", "ce", status_code=400)
    assert json.loads(ce_exact.body.decode("utf-8"))["__type"] == "AccessDeniedException"

    # LOW #9: reset_runtime_tables clears billing_preferences_json; invalid stored email sanitized
    set_sim_meta(
        "billing_preferences_json",
        json.dumps({"alertEmail": "bad<script>@example.com", "billingAlerts": False}),
    )
    with TestClient(app) as client:
        prefs_sanitized = client.get("/api/services/billing/preferences", headers=ROOT_HEADERS)
        assert prefs_sanitized.status_code == 200
        assert prefs_sanitized.json()["alertEmail"] == ""
        assert prefs_sanitized.json()["billingAlerts"] is False

        set_sim_meta("billingXkeep", "1")
        try:
            reset_runtime_tables(keep_snapshots=True)
            with get_conn() as conn:
                kept = conn.execute("SELECT value FROM sim_meta WHERE key = 'billingXkeep'").fetchone()
            assert kept is not None and kept["value"] == "1"
        finally:
            with get_conn() as conn:
                conn.execute("DELETE FROM sim_meta WHERE key = 'billingXkeep'")
        prefs_after_reset = client.get("/api/services/billing/preferences", headers=ROOT_HEADERS)
        assert prefs_after_reset.status_code == 200
        assert prefs_after_reset.json()["billingAlerts"] is True
        assert prefs_after_reset.json()["alertEmail"] == ""

    # IAM users for resource-level deny & aws:RequestedRegion tests
    partial_arn, ak_partial, _ = _create_user_with_policy(
        "w17-sec-partial",
        "PartialBudgets",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["budgets:ViewBudget", "budgets:ModifyBudget", "ce:GetCostAndUsage"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["budgets:ViewBudget", "budgets:ModifyBudget"],
                    "Resource": f"arn:aws:budgets::{ACCT}:budget/w17-sec-secret",
                },
            ],
        },
    )
    _, ak_east_only, _ = _create_user_with_policy(
        "w17-sec-eastonly",
        "EastOnlyBilling",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["budgets:ViewBudget", "ce:GetCostAndUsage"],
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
                },
            ],
        },
    )

    with TestClient(app) as client:
        # Seed two budgets (one public, one secret)
        for name in ("w17-sec-public", "w17-sec-secret"):
            cr = client.post(
                "/api/services/billing/budgets",
                headers=ROOT_HEADERS,
                json={"budgetName": name, "limitAmount": "100", "limitUnit": "USD"},
            )
            assert cr.status_code == 200, cr.text

        # HIGH #1: UpdateBudget extracts NewBudget.BudgetName and enforces resource-level Deny
        upd_deny = _signed_json_rpc(
            client,
            ak_partial,
            "budgets",
            "AWSBudgetServiceGateway",
            "UpdateBudget",
            json.dumps(
                {
                    "AccountId": ACCT,
                    "NewBudget": {
                        "BudgetName": "w17-sec-secret",
                        "BudgetType": "COST",
                        "TimeUnit": "MONTHLY",
                        "BudgetLimit": {"Amount": "200", "Unit": "USD"},
                    },
                }
            ),
        )
        assert upd_deny.status_code in (400, 403)
        assert "AccessDeniedException" in upd_deny.text

        # HIGH #1: trailing-space / traversal / wildcard / missing / non-string BudgetName -> 400
        for bad_name in ("w17-sec-secret ", " w17-sec-secret", "a..b", "a/b", "a\\b", "a*", "a?", "a:b", "a%2f", "", 123, None):
            r_del = _signed_json_rpc(
                client,
                ak_partial,
                "budgets",
                "AWSBudgetServiceGateway",
                "DeleteBudget",
                json.dumps({"AccountId": ACCT, "BudgetName": bad_name}),
            )
            assert r_del.status_code == 400, f"Expected 400 for DeleteBudget name={bad_name!r}, got {r_del.status_code}"

        r_upd_missing = _signed_json_rpc(
            client,
            ak_partial,
            "budgets",
            "AWSBudgetServiceGateway",
            "UpdateBudget",
            json.dumps({"AccountId": ACCT, "NewBudget": {}}),
        )
        assert r_upd_missing.status_code == 400

        # Tag ops require valid ResourceARN (missing -> 400 IMPLICIT_DENY)
        r_tag_missing = _signed_json_rpc(
            client,
            ak_partial,
            "budgets",
            "AWSBudgetServiceGateway",
            "ListTagsForResource",
            json.dumps({}),
        )
        assert r_tag_missing.status_code == 400
        assert "AccessDeniedException" in r_tag_missing.text
        tag_missing_events = [
            e
            for e in list_events(limit=50)
            if e["eventSource"] == "budgets.amazonaws.com"
            and e["eventName"] == "ListTagsForResource"
            and e["decision"] == "IMPLICIT_DENY"
        ]
        assert tag_missing_events

        r_tag_bad = _signed_json_rpc(
            client,
            ak_partial,
            "budgets",
            "AWSBudgetServiceGateway",
            "ListTagsForResource",
            json.dumps({"ResourceARN": "arn:aws:budgets::999999999999:budget/w17-sec-public"}),
        )
        assert r_tag_bad.status_code == 400

        # MEDIUM #3: Cross-account or missing AccountId -> 400
        for bad_acct in ("999999999999", "", 123456789012, None):
            r_acct = _signed_json_rpc(
                client,
                ak_partial,
                "budgets",
                "AWSBudgetServiceGateway",
                "DescribeBudgets",
                json.dumps({"AccountId": bad_acct}),
            )
            assert r_acct.status_code == 400, f"Expected 400 for AccountId={bad_acct!r}, got {r_acct.status_code}"

        # MEDIUM #4: Non-us-east-1 SigV4 region forced to us-east-1 for both budgets and ce
        r_b_eu = _signed_json_rpc(
            client,
            ak_east_only,
            "budgets",
            "AWSBudgetServiceGateway",
            "DescribeBudgets",
            json.dumps({"AccountId": ACCT}),
            region="eu-west-1",
        )
        assert r_b_eu.status_code == 200, r_b_eu.text

        r_ce_eu = _signed_json_rpc(
            client,
            ak_east_only,
            "ce",
            "AWSInsightsIndexService",
            "GetCostAndUsage",
            json.dumps(
                {
                    "TimePeriod": {"Start": "2026-12-01", "End": "2026-12-30"},
                    "Granularity": "MONTHLY",
                    "Metrics": ["UnblendedCost"],
                }
            ),
            region="eu-west-1",
        )
        assert r_ce_eu.status_code == 200, r_ce_eu.text

        eu_events = [
            e
            for e in list_events(limit=100)
            if e["eventSource"] in ("budgets.amazonaws.com", "ce.amazonaws.com")
            and e["principalArn"].endswith("w17-sec-eastonly")
        ]
        assert len(eu_events) >= 2
        assert all(e["awsRegion"] == "us-east-1" for e in eu_events)

        # HIGH #2: Per-budget explicit Deny filtering across REST list/overview/search & wire DescribeBudgets
        ls = client.get("/api/services/billing/budgets", headers=_headers(partial_arn))
        assert ls.status_code == 200
        names_ls = [b["budgetName"] for b in ls.json()["budgets"]]
        assert "w17-sec-public" in names_ls
        assert "w17-sec-secret" not in names_ls

        ov = client.get("/api/services/billing/overview", headers=_headers(partial_arn))
        assert ov.status_code == 200
        ovd = ov.json()
        assert ovd["budgetsDenied"] is False
        assert ovd["budgetsCount"] == 1
        assert ovd["budgetsAlarmedCount"] == 0
        assert [b["budgetName"] for b in ovd["budgets"]] == ["w17-sec-public"]

        sr = client.get("/api/search?q=w17-sec", headers=_headers(partial_arn))
        assert sr.status_code == 200
        sr_names = [item["name"] for item in sr.json()["resources"] if item["type"] == "AWS Budget"]
        assert "w17-sec-public" in sr_names
        assert "w17-sec-secret" not in sr_names

        wire_db = _signed_json_rpc(
            client,
            ak_partial,
            "budgets",
            "AWSBudgetServiceGateway",
            "DescribeBudgets",
            json.dumps({"AccountId": ACCT}),
        )
        assert wire_db.status_code == 200, wire_db.text
        wire_names = [b["BudgetName"] for b in wire_db.json()["Budgets"]]
        assert "w17-sec-public" in wire_names
        assert "w17-sec-secret" not in wire_names

        # MEDIUM #5: DoS / scientific notation / excessive precision in limitAmount -> 400
        for bad_lim in ("1e-9999999", "1e5", "1." + "0" * 15, "9" * 41, "100.12345678901"):
            r_lim = client.post(
                "/api/services/billing/budgets",
                headers=ROOT_HEADERS,
                json={"budgetName": "w17-bad-lim", "limitAmount": bad_lim, "limitUnit": "USD"},
            )
            assert r_lim.status_code == 400, f"Expected 400 for limitAmount={bad_lim!r}, got {r_lim.status_code}"

        # MEDIUM #6: Collection caps (>20 notifications, >16 metrics) & strict SNS subscriber ARN
        too_many_notifs = [
            {
                "notificationType": "ACTUAL",
                "comparisonOperator": "GREATER_THAN",
                "threshold": float(i + 1),
                "thresholdType": "PERCENTAGE",
                "subscribers": [],
            }
            for i in range(21)
        ]
        r_notifs = client.post(
            "/api/services/billing/budgets",
            headers=ROOT_HEADERS,
            json={"budgetName": "w17-many-notif", "limitAmount": "10", "notifications": too_many_notifs},
        )
        assert r_notifs.status_code in (400, 422)

        r_metrics = client.post(
            "/api/services/billing/cost-explorer/query",
            headers=ROOT_HEADERS,
            json={
                "startDate": "2026-12-01",
                "endDate": "2026-12-30",
                "metrics": ["UnblendedCost"] * 17,
            },
        )
        assert r_metrics.status_code in (400, 422)

        for bad_sns in (
            f"arn:aws:sns:us-east-1:999999999999:alerts",
            f"arn:aws:sns:fake-region-9:{ACCT}:alerts",
            f"arn:aws:sns:us-east-1:{ACCT}:alerts*",
            f"arn:aws:sns:us-east-1:{ACCT}:alerts?",
            f"arn:aws:sns:us-east-1:{ACCT}:bad..topic",
            f"arn:aws:sns:us-east-1:{ACCT}:alerts\n",
            f"arn:aws:sns:us-east-1:{ACCT}:alerts ",
            f"arn:aws:sns:us-east-1:{ACCT}:alerts\x00x",
        ):
            r_sns = client.post(
                "/api/services/billing/budgets",
                headers=ROOT_HEADERS,
                json={
                    "budgetName": "w17-bad-sns",
                    "limitAmount": "10",
                    "notifications": [
                        {
                            "notificationType": "ACTUAL",
                            "comparisonOperator": "GREATER_THAN",
                            "threshold": 80,
                            "thresholdType": "PERCENTAGE",
                            "subscribers": [{"subscriptionType": "SNS", "address": bad_sns}],
                        }
                    ],
                },
            )
            assert r_sns.status_code == 400, f"Expected 400 for SNS ARN={bad_sns!r}, got {r_sns.status_code}"

        # INFO: tightened _EMAIL_RE rejects angle brackets / quotes / backslashes in local-part and domain
        for bad_em in (
            'a<b>@example.com',
            'a"b@example.com',
            "a'b@example.com",
            "a\\b@example.com",
            "a@<b.com",
            "a@ex>ample.com",
            'a@ex"ample.com',
            "a@ex'ample.com",
            "a@ex\\ample.com",
            "a@example.co<m",
        ):
            r_em = client.put("/api/services/billing/preferences", headers=ROOT_HEADERS, json={"alertEmail": bad_em})
            assert r_em.status_code == 400, f"Expected 400 for email={bad_em!r}, got {r_em.status_code}"

        # INFO: >4300-digit integer limitAmount returns 400 (guards Python 3.11+ int->str limit)
        from fastapi import HTTPException
        from app.routers.billing import _validate_limit_amount

        with pytest.raises(HTTPException) as exc_huge_int:
            _validate_limit_amount(10 ** 4500)
        assert exc_huge_int.value.status_code == 400

        # LOW #10: Oversized wire body (>256 KB) and NaN/Infinity JSON -> 400
        big_body = json.dumps({"AccountId": ACCT, "pad": "x" * (257 * 1024)})
        r_big_b = _signed_json_rpc(
            client, ak_partial, "budgets", "AWSBudgetServiceGateway", "DescribeBudgets", big_body
        )
        assert r_big_b.status_code == 400

        r_big_ce = _signed_json_rpc(
            client, ak_partial, "ce", "AWSInsightsIndexService", "GetCostAndUsage", big_body
        )
        assert r_big_ce.status_code == 400

        r_nan_b = _signed_json_rpc(
            client, ak_partial, "budgets", "AWSBudgetServiceGateway", "DescribeBudgets", '{"AccountId": "123456789012", "x": NaN}'
        )
        assert r_nan_b.status_code == 400

        r_inf_ce = _signed_json_rpc(
            client, ak_partial, "ce", "AWSInsightsIndexService", "GetCostAndUsage", '{"x": Infinity}'
        )
        assert r_inf_ce.status_code == 400

    reset_runtime_tables(keep_snapshots=True)
