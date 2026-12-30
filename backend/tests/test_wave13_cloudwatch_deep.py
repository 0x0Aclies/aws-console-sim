"""Wave 13 (v1.12.0) integration tests: Deep CloudWatch Console Parity.

Covers:
- App version 1.12.0
- Overview summary (alarms breakdown, dashboardsCount, logGroupsCount,
  metricNamespacesCount, recentAlarms) + secondary IAM fail-closed gating
- Dashboards CRUD + name regex + 256 KB size cap + invalid JSON/non-object rejection
- Alarm set-state validation & alarm tags sync (including UntagResource check)
- Logs deep operations: retention set/clear/validation, filter-events, metric filters CRUD,
  subscription filters, log group tags sync (including UntagLogGroup check), delete log stream
- Logs Insights start_query + get_query_results + missing queryId clean 404
- IAM explicit-deny (403 + CloudTrail) across new console routes and wire-proxy
  (ListDashboards, GetDashboard, SetAlarmState, DescribeMetricFilters, StartQuery)
- Wire-proxy duplicate parameter rejection (CopySnapshot SourceRegion, DeleteDashboards)
- /api/dashboard and /api/search IAM gating for cwDashboards
"""
from __future__ import annotations

import json
import sys
import time
import urllib.parse
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _sigv4(service: str = "monitoring", access_key: str = "test", region: str = "us-east-1") -> str:
    return (
        f"AWS4-HMAC-SHA256 Credential={access_key}/20261229/{region}/{service}/aws4_request, "
        "SignedHeaders=host, Signature=deadbeef"
    )


def _create_user_with_policy(
    client: TestClient, username: str, statements: list[dict]
) -> tuple[str, str]:
    assert client.post("/api/services/iam/users", json={"userName": username}).status_code == 200
    assert (
        client.put(
            f"/api/services/iam/users/{username}/inline-policies",
            json={
                "policyName": "TestPolicy",
                "document": {"Version": "2012-10-17", "Statement": statements},
            },
        ).status_code
        == 200
    )
    ak = client.post(f"/api/services/iam/users/{username}/access-keys").json()["accessKeyId"]
    return f"arn:aws:iam::123456789012:user/{username}", ak


def _has_denied_ct(client: TestClient, event_name: str, principal_arn: str) -> bool:
    events = client.get("/api/services/cloudtrail/events?limit=400").json()["events"]
    return any(
        e.get("eventName") == event_name
        and e.get("principalArn") == principal_arn
        and e.get("decision") in ("EXPLICIT_DENY", "IMPLICIT_DENY")
        for e in events
    )


def _wire_form_post(
    client: TestClient,
    service: str,
    version: str,
    action: str,
    params: list[tuple[str, str]] | dict[str, str],
    access_key: str = "test",
    region: str = "us-east-1",
):
    if isinstance(params, dict):
        items = [("Action", action), ("Version", version), *params.items()]
    else:
        items = [("Action", action), ("Version", version), *params]
    return client.post(
        "/",
        content=urllib.parse.urlencode(items),
        headers={
            "Authorization": _sigv4(service=service, access_key=access_key, region=region),
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )


def _wire_json_post(
    client: TestClient,
    service: str,
    target: str,
    payload: dict,
    access_key: str = "test",
    region: str = "us-east-1",
):
    content_type = "application/x-amz-json-1.1" if service == "logs" else "application/x-amz-json-1.0"
    return client.post(
        "/",
        content=json.dumps(payload),
        headers={
            "Authorization": _sigv4(service=service, access_key=access_key, region=region),
            "X-Amz-Target": target,
            "Content-Type": content_type,
        },
    )


def test_wave13_version(sim_env):
    assert tuple(int(p) for p in app.version.split(".")) >= (1, 12, 0)


def test_wave13_overview_and_secondary_iam_gating(sim_env):
    with TestClient(app) as client:
        # Seed alarm, dashboard, log group, metric
        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "ov-alarm-ok",
                "metricName": "Latency",
                "namespace": "Sim/W13Overview",
                "threshold": 100.0,
            },
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/alarms/ov-alarm-ok/state",
            json={"stateValue": "OK", "stateReason": "healthy"},
        ).status_code == 200

        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "ov-alarm-fire",
                "metricName": "Errors",
                "namespace": "Sim/W13Overview",
                "threshold": 1.0,
            },
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/alarms/ov-alarm-fire/state",
            json={"stateValue": "ALARM", "stateReason": "spike"},
        ).status_code == 200

        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "ov-alarm-insuff",
                "metricName": "QueueDepth",
                "namespace": "Sim/W13Overview",
                "threshold": 10.0,
            },
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/alarms/ov-alarm-insuff/state",
            json={"stateValue": "INSUFFICIENT_DATA", "stateReason": "no data"},
        ).status_code == 200

        assert client.put(
            "/api/services/cloudwatch/dashboards/ov-dash-1",
            json={"dashboardBody": {"widgets": []}},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": "/aws/sim/w13-ov"},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/metrics",
            json={
                "namespace": "Sim/W13Overview",
                "metricData": [{"metricName": "Hits", "value": 42.0}],
            },
        ).status_code == 200

        # Root overview has all counts populated
        r_root = client.get("/api/services/cloudwatch/overview")
        assert r_root.status_code == 200
        ov = r_root.json()
        assert ov["region"] == "us-east-1"
        assert ov["alarms"]["total"] >= 3
        assert ov["alarms"]["ok"] >= 1
        assert ov["alarms"]["alarm"] >= 1
        assert ov["alarms"]["insufficientData"] >= 1
        assert ov["dashboardsCount"] >= 1
        assert ov["logGroupsCount"] >= 1
        assert ov["metricNamespacesCount"] >= 1
        assert isinstance(ov["recentAlarms"], list) and len(ov["recentAlarms"]) >= 3

        # User with ONLY DescribeAlarms gets null for secondary counts
        alarms_only_arn, _ = _create_user_with_policy(
            client,
            "w13-ov-alarms-only",
            [{"Effect": "Allow", "Action": ["cloudwatch:DescribeAlarms"], "Resource": "*"}],
        )
        r_lim = client.get(
            "/api/services/cloudwatch/overview",
            headers={"X-Sim-Principal-Arn": alarms_only_arn},
        )
        assert r_lim.status_code == 200
        lim_ov = r_lim.json()
        assert lim_ov["alarms"]["total"] >= 3
        assert lim_ov["dashboardsCount"] is None
        assert lim_ov["logGroupsCount"] is None
        assert lim_ov["metricNamespacesCount"] is None

        # User explicitly denied DescribeAlarms gets 403 + CloudTrail
        deny_arn, _ = _create_user_with_policy(
            client,
            "w13-ov-deny",
            [
                {"Effect": "Allow", "Action": ["cloudwatch:*"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["cloudwatch:DescribeAlarms"], "Resource": "*"},
            ],
        )
        r_deny = client.get(
            "/api/services/cloudwatch/overview",
            headers={"X-Sim-Principal-Arn": deny_arn},
        )
        assert r_deny.status_code == 403
        assert _has_denied_ct(client, "DescribeAlarms", deny_arn)


def test_wave13_dashboards_crud_validation_and_iam(sim_env):
    with TestClient(app) as client:
        # Invalid name rejected
        assert client.put(
            "/api/services/cloudwatch/dashboards/bad%20name",
            json={"dashboardBody": {"widgets": []}},
        ).status_code == 400
        assert client.put(
            f"/api/services/cloudwatch/dashboards/{'a' * 256}",
            json={"dashboardBody": {"widgets": []}},
        ).status_code == 400

        # Invalid JSON string & non-object rejected
        assert client.put(
            "/api/services/cloudwatch/dashboards/val-dash",
            json={"dashboardBody": "{not-valid-json"},
        ).status_code == 400
        assert client.put(
            "/api/services/cloudwatch/dashboards/val-dash",
            json={"dashboardBody": "[1, 2, 3]"},
        ).status_code == 400
        assert client.put(
            "/api/services/cloudwatch/dashboards/val-dash",
            json={"dashboardBody": "null"},
        ).status_code == 400

        # Oversized body (> 256 KB) rejected
        big_str = json.dumps({"widgets": [], "pad": "x" * (256 * 1024 + 64)})
        assert client.put(
            "/api/services/cloudwatch/dashboards/big-dash",
            json={"dashboardBody": big_str},
        ).status_code == 400
        assert client.put(
            "/api/services/cloudwatch/dashboards/big-dash",
            json={"dashboardBody": {"pad": "x" * (256 * 1024 + 64)}},
        ).status_code == 400

        # Put with dict body
        r_put1 = client.put(
            "/api/services/cloudwatch/dashboards/w13-dash-alpha",
            json={"dashboardBody": {"widgets": [{"type": "text", "properties": {"markdown": "# Hi"}}]}},
        )
        assert r_put1.status_code == 200
        assert r_put1.json()["saved"] is True
        assert r_put1.json()["dashboardArn"] == "arn:aws:cloudwatch::123456789012:dashboard/w13-dash-alpha"

        # Put with JSON string body
        raw_str = json.dumps({"widgets": [], "start": "-PT3H"})
        r_put2 = client.put(
            "/api/services/cloudwatch/dashboards/w13-dash-beta",
            json={"dashboardBody": raw_str},
        )
        assert r_put2.status_code == 200

        # List dashboards
        r_list = client.get("/api/services/cloudwatch/dashboards", params={"prefix": "w13-dash-"})
        assert r_list.status_code == 200
        names = [d["dashboardName"] for d in r_list.json()["dashboards"]]
        assert "w13-dash-alpha" in names and "w13-dash-beta" in names

        # Get dashboard
        r_get = client.get("/api/services/cloudwatch/dashboards/w13-dash-alpha")
        assert r_get.status_code == 200
        body = r_get.json()
        assert body["dashboardName"] == "w13-dash-alpha"
        assert isinstance(body["dashboardBody"], dict)
        assert len(body["dashboardBody"]["widgets"]) == 1
        assert isinstance(body["rawBody"], str)

        # Missing dashboard -> 404
        assert client.get("/api/services/cloudwatch/dashboards/does-not-exist-w13").status_code == 404
        assert client.delete("/api/services/cloudwatch/dashboards/does-not-exist-w13").status_code == 404

        # IAM deny across all dashboard ops
        deny_arn, _ = _create_user_with_policy(
            client,
            "w13-dash-deny",
            [
                {"Effect": "Allow", "Action": ["cloudwatch:*"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "cloudwatch:ListDashboards",
                        "cloudwatch:GetDashboard",
                        "cloudwatch:PutDashboard",
                        "cloudwatch:DeleteDashboards",
                    ],
                    "Resource": "*",
                },
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": deny_arn}
        assert client.get("/api/services/cloudwatch/dashboards", headers=hdrs).status_code == 403
        assert client.get("/api/services/cloudwatch/dashboards/w13-dash-alpha", headers=hdrs).status_code == 403
        assert client.put(
            "/api/services/cloudwatch/dashboards/w13-dash-alpha",
            json={"dashboardBody": {"widgets": []}},
            headers=hdrs,
        ).status_code == 403
        assert client.delete("/api/services/cloudwatch/dashboards/w13-dash-alpha", headers=hdrs).status_code == 403
        for ev in ("ListDashboards", "GetDashboard", "PutDashboard", "DeleteDashboards"):
            assert _has_denied_ct(client, ev, deny_arn), f"Missing CloudTrail deny for {ev}"

        # Delete allowed
        assert client.delete("/api/services/cloudwatch/dashboards/w13-dash-beta").status_code == 200
        assert client.get("/api/services/cloudwatch/dashboards/w13-dash-beta").status_code == 404


def test_wave13_alarm_state_and_tags_sync(sim_env):
    with TestClient(app) as client:
        aname = "w13-tagged-alarm"
        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": aname,
                "metricName": "Errors",
                "namespace": "Sim/W13",
                "threshold": 5.0,
            },
        ).status_code == 200

        # Invalid state & reason validation
        assert client.post(
            f"/api/services/cloudwatch/alarms/{aname}/state",
            json={"stateValue": "BROKEN", "stateReason": "nope"},
        ).status_code == 422
        assert client.post(
            f"/api/services/cloudwatch/alarms/{aname}/state",
            json={"stateValue": "OK", "stateReason": ""},
        ).status_code == 422
        assert client.post(
            f"/api/services/cloudwatch/alarms/{aname}/state",
            json={"stateValue": "ALARM", "stateReason": "x" * 1025},
        ).status_code == 422

        # Valid state transition
        r_st = client.post(
            f"/api/services/cloudwatch/alarms/{aname}/state",
            json={"stateValue": "ALARM", "stateReason": "threshold breached"},
        )
        assert r_st.status_code == 200
        assert r_st.json()["stateValue"] == "ALARM"

        # Tag alarm
        r_t1 = client.put(
            f"/api/services/cloudwatch/alarms/{aname}/tags",
            json={"tags": [{"Key": "env", "Value": "prod"}, {"Key": "owner", "Value": "sre"}]},
        )
        assert r_t1.status_code == 200
        assert r_t1.json()["tags"] == [
            {"Key": "env", "Value": "prod"},
            {"Key": "owner", "Value": "sre"},
        ]

        r_tg = client.get(f"/api/services/cloudwatch/alarms/{aname}/tags")
        assert r_tg.status_code == 200
        assert len(r_tg.json()["tags"]) == 2

        # Removing a tag without UntagResource must fail closed BEFORE mutating
        no_untag_arn, _ = _create_user_with_policy(
            client,
            "w13-alarm-no-untag",
            [
                {
                    "Effect": "Allow",
                    "Action": ["cloudwatch:TagResource", "cloudwatch:ListTagsForResource"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["cloudwatch:UntagResource"],
                    "Resource": "*",
                },
            ],
        )
        r_blocked = client.put(
            f"/api/services/cloudwatch/alarms/{aname}/tags",
            json={"tags": [{"Key": "env", "Value": "staging"}]},
            headers={"X-Sim-Principal-Arn": no_untag_arn},
        )
        assert r_blocked.status_code == 403
        assert _has_denied_ct(client, "UntagResource", no_untag_arn)
        # Verify original tags are untouched
        after_tags = client.get(f"/api/services/cloudwatch/alarms/{aname}/tags").json()["tags"]
        assert {t["Key"]: t["Value"] for t in after_tags} == {"env": "prod", "owner": "sre"}

        # Root sync removes owner & updates env
        r_t2 = client.put(
            f"/api/services/cloudwatch/alarms/{aname}/tags",
            json={"tags": [{"Key": "env", "Value": "staging"}]},
        )
        assert r_t2.status_code == 200
        assert r_t2.json()["tags"] == [{"Key": "env", "Value": "staging"}]

        # Max 50 tags bound
        assert client.put(
            f"/api/services/cloudwatch/alarms/{aname}/tags",
            json={"tags": [{"Key": f"k{i}", "Value": "v"} for i in range(51)]},
        ).status_code == 422

        # Explicit deny on ListTagsForResource & TagResource & SetAlarmState
        deny_arn, _ = _create_user_with_policy(
            client,
            "w13-alarm-deny",
            [
                {"Effect": "Allow", "Action": ["cloudwatch:*"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "cloudwatch:ListTagsForResource",
                        "cloudwatch:TagResource",
                        "cloudwatch:SetAlarmState",
                    ],
                    "Resource": "*",
                },
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": deny_arn}
        assert client.get(f"/api/services/cloudwatch/alarms/{aname}/tags", headers=hdrs).status_code == 403
        assert client.put(
            f"/api/services/cloudwatch/alarms/{aname}/tags",
            json={"tags": [{"Key": "x", "Value": "y"}]},
            headers=hdrs,
        ).status_code == 403
        assert client.post(
            f"/api/services/cloudwatch/alarms/{aname}/state",
            json={"stateValue": "OK", "stateReason": "nope"},
            headers=hdrs,
        ).status_code == 403


def test_wave13_logs_deep_operations_and_insights(sim_env):
    with TestClient(app) as client:
        lg = "/aws/sim/w13-deep-app"
        ls1 = "stream-alpha"
        ls2 = "stream-beta"

        # Invalid retention on create -> 400
        assert client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": lg, "retentionInDays": 42},
        ).status_code == 400

        # Create log group + streams + events
        assert client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": lg},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups/streams",
            json={"logGroupName": lg, "logStreamName": ls1},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups/streams",
            json={"logGroupName": lg, "logStreamName": ls2},
        ).status_code == 200

        now_ms = int(time.time() * 1000)
        assert client.post(
            "/api/services/cloudwatch/log-groups/events",
            json={
                "logGroupName": lg,
                "logStreamName": ls1,
                "events": [
                    {"timestamp": now_ms - 5000, "message": "INFO server booted"},
                    {"timestamp": now_ms - 2000, "message": "ERROR database timeout"},
                ],
            },
        ).status_code == 200

        # Retention set / clear / invalid / missing
        assert client.put(
            "/api/services/cloudwatch/log-groups/retention",
            json={"logGroupName": lg, "retentionInDays": 42},
        ).status_code == 400
        assert client.put(
            "/api/services/cloudwatch/log-groups/retention",
            json={"logGroupName": lg, "retentionInDays": True},
        ).status_code == 422
        r_ret = client.put(
            "/api/services/cloudwatch/log-groups/retention",
            json={"logGroupName": lg, "retentionInDays": 14},
        )
        assert r_ret.status_code == 200
        assert r_ret.json()["retentionInDays"] == 14
        groups = client.get("/api/services/cloudwatch/log-groups", params={"prefix": lg}).json()["logGroups"]
        assert groups[0]["retentionInDays"] == 14

        r_clr = client.put(
            "/api/services/cloudwatch/log-groups/retention",
            json={"logGroupName": lg, "retentionInDays": None},
        )
        assert r_clr.status_code == 200
        assert r_clr.json()["retentionInDays"] is None
        groups2 = client.get("/api/services/cloudwatch/log-groups", params={"prefix": lg}).json()["logGroups"]
        assert groups2[0]["retentionInDays"] is None

        assert client.put(
            "/api/services/cloudwatch/log-groups/retention",
            json={"logGroupName": "/aws/sim/missing-w13", "retentionInDays": 7},
        ).status_code == 404

        # Filter events deep
        r_fe = client.get(
            "/api/services/cloudwatch/log-groups/filter-events",
            params={
                "logGroupName": lg,
                "filterPattern": "ERROR",
                "limit": 50,
                "startTime": now_ms - 10000,
                "endTime": now_ms + 10000,
            },
        )
        assert r_fe.status_code == 200
        evs = r_fe.json()["events"]
        assert len(evs) == 1
        assert "ERROR database timeout" in evs[0]["message"]
        assert evs[0]["logStreamName"] == ls1

        assert client.get(
            "/api/services/cloudwatch/log-groups/filter-events",
            params={"logGroupName": lg, "startTime": 200, "endTime": 100},
        ).status_code == 400
        assert client.get(
            "/api/services/cloudwatch/log-groups/filter-events",
            params={"logGroupName": lg, "limit": 501},
        ).status_code == 422
        assert client.get(
            "/api/services/cloudwatch/log-groups/filter-events",
            params={"logGroupName": "/aws/sim/missing-w13"},
        ).status_code == 404

        # Metric filters CRUD
        r_mf_put = client.post(
            "/api/services/cloudwatch/log-groups/metric-filters",
            json={
                "logGroupName": lg,
                "filterName": "err-filter",
                "filterPattern": "ERROR",
                "metricNamespace": "Sim/W13App",
                "metricName": "ErrorCount",
                "metricValue": "1",
            },
        )
        assert r_mf_put.status_code == 200
        assert r_mf_put.json()["created"] is True

        r_mf_list = client.get(
            "/api/services/cloudwatch/log-groups/metric-filters",
            params={"logGroupName": lg},
        )
        assert r_mf_list.status_code == 200
        mfs = r_mf_list.json()["metricFilters"]
        assert len(mfs) == 1
        assert mfs[0]["filterName"] == "err-filter"
        assert mfs[0]["metricTransformations"][0]["metricName"] == "ErrorCount"

        r_mf_del = client.delete(
            "/api/services/cloudwatch/log-groups/metric-filters",
            params={"logGroupName": lg, "filterName": "err-filter"},
        )
        assert r_mf_del.status_code == 200
        assert r_mf_del.json()["deleted"] is True
        assert client.get(
            "/api/services/cloudwatch/log-groups/metric-filters",
            params={"logGroupName": lg},
        ).json()["metricFilters"] == []

        # Subscription filters
        r_sf = client.get(
            "/api/services/cloudwatch/log-groups/subscription-filters",
            params={"logGroupName": lg},
        )
        assert r_sf.status_code == 200
        assert r_sf.json()["subscriptionFilters"] == []
        assert client.get(
            "/api/services/cloudwatch/log-groups/subscription-filters",
            params={"logGroupName": "/aws/sim/missing-w13"},
        ).status_code == 404

        # Log group tags sync + UntagLogGroup check
        r_lgt1 = client.put(
            "/api/services/cloudwatch/log-groups/tags",
            json={
                "logGroupName": lg,
                "tags": [{"Key": "app", "Value": "orders"}, {"Key": "tier", "Value": "api"}],
            },
        )
        assert r_lgt1.status_code == 200
        assert len(r_lgt1.json()["tags"]) == 2
        assert client.get(
            "/api/services/cloudwatch/log-groups/tags",
            params={"logGroupName": lg},
        ).json()["tags"] == [
            {"Key": "app", "Value": "orders"},
            {"Key": "tier", "Value": "api"},
        ]

        no_untag_lg_arn, _ = _create_user_with_policy(
            client,
            "w13-lg-no-untag",
            [
                {
                    "Effect": "Allow",
                    "Action": ["logs:TagLogGroup", "logs:ListTagsLogGroup"],
                    "Resource": "*",
                },
                {"Effect": "Deny", "Action": ["logs:UntagLogGroup"], "Resource": "*"},
            ],
        )
        r_lg_blocked = client.put(
            "/api/services/cloudwatch/log-groups/tags",
            json={"logGroupName": lg, "tags": [{"Key": "app", "Value": "billing"}]},
            headers={"X-Sim-Principal-Arn": no_untag_lg_arn},
        )
        assert r_lg_blocked.status_code == 403
        assert _has_denied_ct(client, "UntagLogGroup", no_untag_lg_arn)
        assert {
            t["Key"]: t["Value"]
            for t in client.get("/api/services/cloudwatch/log-groups/tags", params={"logGroupName": lg}).json()["tags"]
        } == {"app": "orders", "tier": "api"}

        # Root removes tier
        assert client.put(
            "/api/services/cloudwatch/log-groups/tags",
            json={"logGroupName": lg, "tags": [{"Key": "app", "Value": "billing"}]},
        ).json()["tags"] == [{"Key": "app", "Value": "billing"}]

        # Logs Insights query
        now_s = int(time.time())
        assert client.post(
            "/api/services/cloudwatch/insights/query",
            json={
                "logGroupNames": [lg],
                "queryString": "fields @timestamp, @message | limit 20",
                "startTime": now_s + 100,
                "endTime": now_s - 100,
            },
        ).status_code == 400
        assert client.post(
            "/api/services/cloudwatch/insights/query",
            json={
                "logGroupNames": [],
                "queryString": "fields @message",
                "startTime": now_s - 60,
                "endTime": now_s + 60,
            },
        ).status_code == 422

        r_sq = client.post(
            "/api/services/cloudwatch/insights/query",
            json={
                "logGroupNames": [lg],
                "queryString": "fields @timestamp, @message | limit 20",
                "startTime": now_s - 300,
                "endTime": now_s + 300,
            },
        )
        assert r_sq.status_code == 200
        qid = r_sq.json()["queryId"]
        assert qid

        r_qr = client.get(f"/api/services/cloudwatch/insights/query/{qid}")
        assert r_qr.status_code == 200
        qr_data = r_qr.json()
        assert qr_data["queryId"] == qid
        assert qr_data["status"] == "Complete"
        assert isinstance(qr_data["statistics"], dict)
        assert len(qr_data["results"]) >= 2

        # Missing queryId -> clean 404 (no 500 stack trace!)
        r_q404 = client.get("/api/services/cloudwatch/insights/query/00000000-0000-0000-0000-000000000000")
        assert r_q404.status_code == 404
        assert "Traceback" not in r_q404.text
        # Invalid queryId chars -> 400
        assert client.get("/api/services/cloudwatch/insights/query/bad$query!").status_code == 400

        # Delete log stream
        r_ds = client.delete(
            "/api/services/cloudwatch/log-groups/streams",
            params={"logGroupName": lg, "logStreamName": ls2},
        )
        assert r_ds.status_code == 200
        assert r_ds.json()["deleted"] is True
        streams = client.get("/api/services/cloudwatch/log-groups/streams", params={"logGroupName": lg}).json()["logStreams"]
        assert [s["logStreamName"] for s in streams] == [ls1]
        assert client.delete(
            "/api/services/cloudwatch/log-groups/streams",
            params={"logGroupName": lg, "logStreamName": "no-such-stream"},
        ).status_code == 404

        # Explicit IAM Deny across all new Logs endpoints
        deny_arn, _ = _create_user_with_policy(
            client,
            "w13-logs-deny",
            [
                {"Effect": "Allow", "Action": ["logs:*"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "logs:PutRetentionPolicy",
                        "logs:DeleteRetentionPolicy",
                        "logs:FilterLogEvents",
                        "logs:DescribeMetricFilters",
                        "logs:PutMetricFilter",
                        "logs:DeleteMetricFilter",
                        "logs:DescribeSubscriptionFilters",
                        "logs:ListTagsLogGroup",
                        "logs:TagLogGroup",
                        "logs:DeleteLogStream",
                        "logs:StartQuery",
                        "logs:GetQueryResults",
                    ],
                    "Resource": "*",
                },
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": deny_arn}
        assert client.put("/api/services/cloudwatch/log-groups/retention", json={"logGroupName": lg, "retentionInDays": 7}, headers=hdrs).status_code == 403
        assert client.put("/api/services/cloudwatch/log-groups/retention", json={"logGroupName": lg, "retentionInDays": None}, headers=hdrs).status_code == 403
        assert client.get("/api/services/cloudwatch/log-groups/filter-events", params={"logGroupName": lg}, headers=hdrs).status_code == 403
        assert client.get("/api/services/cloudwatch/log-groups/metric-filters", params={"logGroupName": lg}, headers=hdrs).status_code == 403
        assert client.post(
            "/api/services/cloudwatch/log-groups/metric-filters",
            json={"logGroupName": lg, "filterName": "f", "filterPattern": "E", "metricNamespace": "N", "metricName": "M"},
            headers=hdrs,
        ).status_code == 403
        assert client.delete("/api/services/cloudwatch/log-groups/metric-filters", params={"logGroupName": lg, "filterName": "f"}, headers=hdrs).status_code == 403
        assert client.get("/api/services/cloudwatch/log-groups/subscription-filters", params={"logGroupName": lg}, headers=hdrs).status_code == 403
        assert client.get("/api/services/cloudwatch/log-groups/tags", params={"logGroupName": lg}, headers=hdrs).status_code == 403
        assert client.put("/api/services/cloudwatch/log-groups/tags", json={"logGroupName": lg, "tags": [{"Key": "a", "Value": "b"}]}, headers=hdrs).status_code == 403
        assert client.delete("/api/services/cloudwatch/log-groups/streams", params={"logGroupName": lg, "logStreamName": ls1}, headers=hdrs).status_code == 403
        assert client.post("/api/services/cloudwatch/insights/query", json={"logGroupNames": [lg], "queryString": "fields @message", "startTime": now_s - 60, "endTime": now_s + 60}, headers=hdrs).status_code == 403
        assert client.get(f"/api/services/cloudwatch/insights/query/{qid}", headers=hdrs).status_code == 403

        for ev in (
            "PutRetentionPolicy",
            "DeleteRetentionPolicy",
            "FilterLogEvents",
            "DescribeMetricFilters",
            "PutMetricFilter",
            "DeleteMetricFilter",
            "DescribeSubscriptionFilters",
            "ListTagsLogGroup",
            "DeleteLogStream",
            "StartQuery",
            "GetQueryResults",
        ):
            assert _has_denied_ct(client, ev, deny_arn), f"Missing CloudTrail deny for {ev}"

        # With ListTagsLogGroup allowed, TagLogGroup explicit deny stops before mutating & logs CloudTrail
        tag_deny_arn, _ = _create_user_with_policy(
            client,
            "w13-logs-tag-deny",
            [
                {"Effect": "Allow", "Action": ["logs:ListTagsLogGroup", "logs:UntagLogGroup"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["logs:TagLogGroup"], "Resource": "*"},
            ],
        )
        assert client.put(
            "/api/services/cloudwatch/log-groups/tags",
            json={"logGroupName": lg, "tags": [{"Key": "a", "Value": "b"}]},
            headers={"X-Sim-Principal-Arn": tag_deny_arn},
        ).status_code == 403
        assert _has_denied_ct(client, "TagLogGroup", tag_deny_arn), "Missing CloudTrail deny for TagLogGroup"


def test_wave13_wire_proxy_and_global_gating(sim_env):
    with TestClient(app) as client:
        # Setup dashboard, alarm, log group
        assert client.put(
            "/api/services/cloudwatch/dashboards/wp-dash-1",
            json={"dashboardBody": {"widgets": []}},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "wp-alarm-1",
                "metricName": "CPU",
                "namespace": "Sim/WP",
                "threshold": 80.0,
            },
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": "/aws/sim/wp-lg"},
        ).status_code == 200

        # Root wire-proxy allowed
        r_ld_ok = _wire_json_post(client, "monitoring", "GraniteServiceVersion20100801.ListDashboards", {})
        assert r_ld_ok.status_code == 200
        assert "wp-dash-1" in r_ld_ok.text

        r_mf_ok = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.DescribeMetricFilters",
            {"logGroupName": "/aws/sim/wp-lg"},
        )
        assert r_mf_ok.status_code == 200

        # Duplicate SourceRegion on CopySnapshot rejected -> 400
        r_dup_src = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "CopySnapshot",
            [
                ("SourceSnapshotId", "snap-12345678"),
                ("SourceRegion", "us-east-1"),
                ("SourceRegion", "us-west-2"),
            ],
        )
        assert r_dup_src.status_code == 400
        assert "sourceregion" in r_dup_src.text.lower()

        # Duplicate DashboardNames.member.1 rejected -> 400
        r_dup_dash = _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "DeleteDashboards",
            [
                ("DashboardNames.member.1", "wp-dash-1"),
                ("DashboardNames.member.1", "wp-dash-other"),
            ],
        )
        assert r_dup_dash.status_code == 400
        assert "dashboardnames.member.1" in r_dup_dash.text.lower()

        # Duplicate LogGroupName rejected -> 400
        r_dup_lg = _wire_form_post(
            client,
            "logs",
            "2014-03-28",
            "DescribeMetricFilters",
            [
                ("logGroupName", "/aws/sim/wp-lg"),
                ("logGroupName", "/aws/sim/other"),
            ],
        )
        assert r_dup_lg.status_code == 400
        assert "loggroupname" in r_dup_lg.text.lower()

        # Wire-proxy IAM explicit denies (JSON protocol)
        wp_deny_arn, wp_ak = _create_user_with_policy(
            client,
            "w13-wp-deny",
            [
                {"Effect": "Allow", "Action": ["cloudwatch:*", "logs:*"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["cloudwatch:ListDashboards"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["cloudwatch:GetDashboard"],
                    "Resource": "arn:aws:cloudwatch::123456789012:dashboard/wp-dash-1",
                },
                {
                    "Effect": "Deny",
                    "Action": ["cloudwatch:SetAlarmState"],
                    "Resource": "arn:aws:cloudwatch:us-east-1:123456789012:alarm:wp-alarm-1",
                },
                {
                    "Effect": "Deny",
                    "Action": ["logs:DescribeMetricFilters"],
                    "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:/aws/sim/wp-lg",
                },
                {
                    "Effect": "Deny",
                    "Action": ["logs:StartQuery"],
                    "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:/aws/sim/wp-lg",
                },
            ],
        )
        r_j1 = _wire_json_post(
            client, "monitoring", "GraniteServiceVersion20100801.ListDashboards", {}, access_key=wp_ak
        )
        assert r_j1.status_code == 400 and "AccessDeniedException" in r_j1.text
        r_j2 = _wire_json_post(
            client,
            "monitoring",
            "GraniteServiceVersion20100801.GetDashboard",
            {"DashboardName": "wp-dash-1"},
            access_key=wp_ak,
        )
        assert r_j2.status_code == 400 and "AccessDeniedException" in r_j2.text
        r_j3 = _wire_json_post(
            client,
            "monitoring",
            "GraniteServiceVersion20100801.SetAlarmState",
            {"AlarmName": "wp-alarm-1", "StateValue": "ALARM", "StateReason": "test"},
            access_key=wp_ak,
        )
        assert r_j3.status_code == 400 and "AccessDeniedException" in r_j3.text
        r_j4 = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.DescribeMetricFilters",
            {"logGroupName": "/aws/sim/wp-lg"},
            access_key=wp_ak,
        )
        assert r_j4.status_code == 400 and "AccessDeniedException" in r_j4.text
        r_j5 = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.StartQuery",
            {
                "logGroupNames": ["/aws/sim/other", "/aws/sim/wp-lg"],
                "queryString": "fields @message",
                "startTime": 1,
                "endTime": 100,
            },
            access_key=wp_ak,
        )
        assert r_j5.status_code == 400 and "AccessDeniedException" in r_j5.text

        # Query-protocol explicit denies return 403 XML AccessDenied
        assert _wire_form_post(
            client, "monitoring", "2010-08-01", "ListDashboards", {}, access_key=wp_ak
        ).status_code == 403
        assert _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "GetDashboard",
            {"DashboardName": "wp-dash-1"},
            access_key=wp_ak,
        ).status_code == 403
        assert _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "SetAlarmState",
            {"AlarmName": "wp-alarm-1", "StateValue": "ALARM", "StateReason": "test"},
            access_key=wp_ak,
        ).status_code == 403

        for ev in ("ListDashboards", "GetDashboard", "SetAlarmState", "DescribeMetricFilters", "StartQuery"):
            assert _has_denied_ct(client, ev, wp_deny_arn), f"Missing wire-proxy CloudTrail deny for {ev}"

        # /api/dashboard & /api/search IAM gating for cwDashboards
        root_dash = client.get("/api/dashboard").json()["counts"]
        assert root_dash["cwDashboards"] >= 1

        root_search = client.get("/api/search", params={"q": "wp-dash-1"}).json()["resources"]
        assert any(r["type"] == "CloudWatch Dashboard" and r["name"] == "wp-dash-1" and r["href"] == "/cloudwatch/dashboards" for r in root_search)

        root_kw = client.get("/api/search", params={"q": "dashboard"}).json()["resources"]
        assert any(r["type"] == "CloudWatch Dashboard" and r["name"] == "wp-dash-1" for r in root_kw)

        short_kw = client.get("/api/search", params={"q": "bo"}).json()["resources"]
        assert not any(r["type"] == "CloudWatch Dashboard" and r["name"] == "wp-dash-1" for r in short_kw)

        lim_dash = client.get("/api/dashboard", headers={"X-Sim-Principal-Arn": wp_deny_arn}).json()["counts"]
        assert lim_dash["cwDashboards"] == 0

        lim_search = client.get(
            "/api/search",
            params={"q": "wp-dash-1"},
            headers={"X-Sim-Principal-Arn": wp_deny_arn},
        ).json()["resources"]
        assert not any(r["type"] == "CloudWatch Dashboard" for r in lim_search)


# ==================== Wave 13 Hardening Regression Tests ====================


def test_wave13_decoy_alarm_params_cannot_shadow_dashboard_ops(sim_env):
    with TestClient(app) as client:
        # Seed a protected dashboard and an allowed decoy alarm
        assert client.put(
            "/api/services/cloudwatch/dashboards/secret-dash",
            json={"dashboardBody": {"widgets": []}},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "decoy-alarm",
                "metricName": "CPUUtilization",
                "namespace": "AWS/EC2",
            },
        ).status_code == 200

        _, ak = _create_user_with_policy(
            client,
            "w13-decoy-user",
            [
                {"Effect": "Allow", "Action": ["cloudwatch:*"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "cloudwatch:GetDashboard",
                        "cloudwatch:PutDashboard",
                        "cloudwatch:DeleteDashboards",
                    ],
                    "Resource": "arn:aws:cloudwatch::123456789012:dashboard/secret-dash",
                },
            ],
        )

        # Query protocol: GetDashboard / PutDashboard with decoy AlarmName
        r_q_get = _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "GetDashboard",
            {"DashboardName": "secret-dash", "AlarmName": "decoy-alarm"},
            access_key=ak,
        )
        assert r_q_get.status_code == 403 and "AccessDenied" in r_q_get.text

        r_q_put = _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "PutDashboard",
            {
                "DashboardName": "secret-dash",
                "DashboardBody": json.dumps({"widgets": []}),
                "AlarmName": "decoy-alarm",
            },
            access_key=ak,
        )
        assert r_q_put.status_code == 403 and "AccessDenied" in r_q_put.text

        # Query protocol: DeleteDashboards with decoy AlarmNames.member.1
        r_q_del = _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "DeleteDashboards",
            {"DashboardNames.member.1": "secret-dash", "AlarmNames.member.1": "decoy-alarm"},
            access_key=ak,
        )
        assert r_q_del.status_code == 403 and "AccessDenied" in r_q_del.text

        # JSON protocol (GraniteServiceVersion20100801)
        r_j_get = _wire_json_post(
            client,
            "monitoring",
            "GraniteServiceVersion20100801.GetDashboard",
            {"DashboardName": "secret-dash", "AlarmName": "decoy-alarm"},
            access_key=ak,
        )
        assert r_j_get.status_code == 400 and "AccessDeniedException" in r_j_get.text

        r_j_put = _wire_json_post(
            client,
            "monitoring",
            "GraniteServiceVersion20100801.PutDashboard",
            {
                "DashboardName": "secret-dash",
                "DashboardBody": json.dumps({"widgets": []}),
                "AlarmName": "decoy-alarm",
            },
            access_key=ak,
        )
        assert r_j_put.status_code == 400 and "AccessDeniedException" in r_j_put.text

        r_j_del = _wire_json_post(
            client,
            "monitoring",
            "GraniteServiceVersion20100801.DeleteDashboards",
            {"DashboardNames": ["secret-dash"], "AlarmNames": ["decoy-alarm"]},
            access_key=ak,
        )
        assert r_j_del.status_code == 400 and "AccessDeniedException" in r_j_del.text

        # Confirm dashboard still exists
        assert client.get("/api/services/cloudwatch/dashboards/secret-dash").status_code == 200


def test_wave13_startquery_rejects_singular_plus_plural(sim_env):
    with TestClient(app) as client:
        assert client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": "/aws/sim/sq-a"},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": "/aws/sim/sq-b"},
        ).status_code == 200

        r_mix1 = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.StartQuery",
            {
                "logGroupName": "/aws/sim/sq-a",
                "logGroupNames": ["/aws/sim/sq-b"],
                "queryString": "fields @message",
                "startTime": 1,
                "endTime": 100,
            },
        )
        assert r_mix1.status_code == 400 and "InvalidRequest" in r_mix1.text

        r_mix2 = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.StartQuery",
            {
                "logGroupName": "/aws/sim/sq-a",
                "logGroupIdentifiers": ["/aws/sim/sq-b"],
                "queryString": "fields @message",
                "startTime": 1,
                "endTime": 100,
            },
        )
        assert r_mix2.status_code == 400 and "InvalidRequest" in r_mix2.text

        # Blank entry rejected
        r_blank = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.StartQuery",
            {
                "logGroupNames": ["/aws/sim/sq-a", "   "],
                "queryString": "fields @message",
                "startTime": 1,
                "endTime": 100,
            },
        )
        assert r_blank.status_code == 400 and "InvalidRequest" in r_blank.text


def test_wave13_cw_resource_arn_tagging_scoping(sim_env):
    with TestClient(app) as client:
        for nm in ("tag-open", "tag-secret"):
            assert client.post(
                "/api/services/cloudwatch/alarms",
                json={"alarmName": nm, "metricName": "CPU", "namespace": "Custom"},
            ).status_code == 200
        open_arn = "arn:aws:cloudwatch:us-east-1:123456789012:alarm:tag-open"
        secret_arn = "arn:aws:cloudwatch:us-east-1:123456789012:alarm:tag-secret"

        _, ak = _create_user_with_policy(
            client,
            "w13-tag-scoper",
            [
                {
                    "Effect": "Allow",
                    "Action": [
                        "cloudwatch:TagResource",
                        "cloudwatch:UntagResource",
                        "cloudwatch:ListTagsForResource",
                    ],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": [
                        "cloudwatch:TagResource",
                        "cloudwatch:UntagResource",
                        "cloudwatch:ListTagsForResource",
                    ],
                    "Resource": secret_arn,
                },
            ],
        )

        # Query protocol: denied on secret_arn, allowed on open_arn
        assert _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "TagResource",
            {"ResourceARN": secret_arn, "Tags.member.1.Key": "k", "Tags.member.1.Value": "v"},
            access_key=ak,
        ).status_code == 403
        assert _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "UntagResource",
            {"ResourceARN": secret_arn, "TagKeys.member.1": "k"},
            access_key=ak,
        ).status_code == 403
        assert _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "ListTagsForResource",
            {"ResourceARN": secret_arn},
            access_key=ak,
        ).status_code == 403
        assert _wire_form_post(
            client,
            "monitoring",
            "2010-08-01",
            "ListTagsForResource",
            {"ResourceARN": open_arn},
            access_key=ak,
        ).status_code == 200

        # JSON protocol (GraniteServiceVersion20100801)
        for op, extra in (
            ("TagResource", {"Tags": [{"Key": "k", "Value": "v"}]}),
            ("UntagResource", {"TagKeys": ["k"]}),
            ("ListTagsForResource", {}),
        ):
            r_deny = _wire_json_post(
                client,
                "monitoring",
                f"GraniteServiceVersion20100801.{op}",
                {"ResourceARN": secret_arn, **extra},
                access_key=ak,
            )
            assert r_deny.status_code == 400 and "AccessDeniedException" in r_deny.text

        assert _wire_json_post(
            client,
            "monitoring",
            "GraniteServiceVersion20100801.ListTagsForResource",
            {"ResourceARN": open_arn},
            access_key=ak,
        ).status_code == 200


def test_wave13_malformed_and_non_object_json_return_400(sim_env):
    with TestClient(app) as client:
        for svc, target in (
            ("monitoring", "GraniteServiceVersion20100801.GetDashboard"),
            ("logs", "Logs_20140328.DescribeLogGroups"),
        ):
            ct = "application/x-amz-json-1.1" if svc == "logs" else "application/x-amz-json-1.0"
            for bad_body in ("[]", '"x"', "{bad"):
                r = client.post(
                    "/",
                    content=bad_body,
                    headers={
                        "Authorization": _sigv4(service=svc),
                        "X-Amz-Target": target,
                        "Content-Type": ct,
                    },
                )
                assert r.status_code == 400, f"Expected 400 for {target} body={bad_body!r}, got {r.status_code}"
                assert "InvalidRequest" in r.text


def test_wave13_create_log_group_with_retention_enforces_put_retention(sim_env):
    with TestClient(app) as client:
        arn, _ = _create_user_with_policy(
            client,
            "w13-no-retention",
            [
                {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["logs:PutRetentionPolicy"], "Resource": "*"},
            ],
        )
        r = client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": "/aws/sim/ret-denied", "retentionInDays": 14},
            headers={"X-Sim-Principal-Arn": arn},
        )
        assert r.status_code == 403
        assert _has_denied_ct(client, "PutRetentionPolicy", arn)
        # Ensure log group was NOT created before PutRetentionPolicy failed
        names = [g["logGroupName"] for g in client.get("/api/services/cloudwatch/log-groups").json()["logGroups"]]
        assert "/aws/sim/ret-denied" not in names


def test_wave13_get_query_results_cross_principal_denial(sim_env):
    with TestClient(app) as client:
        lg = "/aws/sim/q-iso"
        assert client.post("/api/services/cloudwatch/log-groups", json={"logGroupName": lg}).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups/streams",
            json={"logGroupName": lg, "logStreamName": "s1"},
        ).status_code == 200
        now_ms = int(time.time() * 1000)
        assert client.post(
            "/api/services/cloudwatch/log-groups/events",
            json={"logGroupName": lg, "logStreamName": "s1", "events": [{"timestamp": now_ms, "message": "secret-line"}]},
        ).status_code == 200

        arn_a, ak_a = _create_user_with_policy(
            client,
            "w13-qa-owner",
            [
                {
                    "Effect": "Allow",
                    "Action": ["logs:StartQuery", "logs:GetQueryResults"],
                    "Resource": "*",
                }
            ],
        )
        arn_b, ak_b = _create_user_with_policy(
            client,
            "w13-qb-reader",
            [
                {"Effect": "Allow", "Action": ["logs:GetQueryResults"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["logs:StartQuery"],
                    "Resource": f"arn:aws:logs:us-east-1:123456789012:log-group:{lg}",
                },
            ],
        )

        now_s = int(time.time())
        # Start query via REST as A
        r_rest = client.post(
            "/api/services/cloudwatch/insights/query",
            json={"logGroupNames": [lg], "queryString": "fields @message", "startTime": now_s - 60, "endTime": now_s + 60},
            headers={"X-Sim-Principal-Arn": arn_a},
        )
        assert r_rest.status_code == 200
        qid_rest = r_rest.json()["queryId"]

        # A can read; B is denied 403 on both REST and wire proxy
        assert client.get(
            f"/api/services/cloudwatch/insights/query/{qid_rest}",
            headers={"X-Sim-Principal-Arn": arn_a},
        ).status_code == 200
        r_b_rest = client.get(
            f"/api/services/cloudwatch/insights/query/{qid_rest}",
            headers={"X-Sim-Principal-Arn": arn_b},
        )
        assert r_b_rest.status_code == 403
        assert _has_denied_ct(client, "GetQueryResults", arn_b)

        r_b_proxy = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.GetQueryResults",
            {"queryId": qid_rest},
            access_key=ak_b,
        )
        assert r_b_proxy.status_code == 403 and "AccessDeniedException" in r_b_proxy.text

        # Start query via wire proxy as A -> B is denied 403 on wire proxy and REST
        r_wp = _wire_json_post(
            client,
            "logs",
            "Logs_20140328.StartQuery",
            {"logGroupNames": [lg], "queryString": "fields @message", "startTime": now_s - 60, "endTime": now_s + 60},
            access_key=ak_a,
        )
        assert r_wp.status_code == 200
        qid_wp = r_wp.json()["queryId"]
        assert _wire_json_post(
            client,
            "logs",
            "Logs_20140328.GetQueryResults",
            {"queryId": qid_wp},
            access_key=ak_a,
        ).status_code == 200
        assert _wire_json_post(
            client,
            "logs",
            "Logs_20140328.GetQueryResults",
            {"queryId": qid_wp},
            access_key=ak_b,
        ).status_code == 403
        assert client.get(
            f"/api/services/cloudwatch/insights/query/{qid_wp}",
            headers={"X-Sim-Principal-Arn": arn_b},
        ).status_code == 403


def test_wave13_log_groups_metric_filter_count_enrichment(sim_env):
    with TestClient(app) as client:
        lg = "/aws/sim/mf-count"
        assert client.post("/api/services/cloudwatch/log-groups", json={"logGroupName": lg}).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups/metric-filters",
            json={
                "logGroupName": lg,
                "filterName": "err-cnt",
                "filterPattern": "ERROR",
                "metricNamespace": "Custom/App",
                "metricName": "Errors",
                "metricValue": "1",
            },
        ).status_code == 200
        groups = client.get("/api/services/cloudwatch/log-groups").json()["logGroups"]
        target = next(g for g in groups if g["logGroupName"] == lg)
        assert target["metricFilterCount"] == 1


def test_wave13_pure_tag_removal_untag_only_and_invalid_tag_keys(sim_env):
    with TestClient(app) as client:
        aname = "w13-untag-only-alarm"
        lg = "/aws/sim/untag-only-lg"
        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={"alarmName": aname, "metricName": "CPU", "namespace": "Custom"},
        ).status_code == 200
        assert client.put(
            f"/api/services/cloudwatch/alarms/{aname}/tags",
            json={"tags": [{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}]},
        ).status_code == 200
        assert client.post("/api/services/cloudwatch/log-groups", json={"logGroupName": lg}).status_code == 200
        assert client.put(
            "/api/services/cloudwatch/log-groups/tags",
            json={"logGroupName": lg, "tags": [{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}]},
        ).status_code == 200

        # Duplicate & whitespace-only tag keys -> 400
        for bad_tags in (
            [{"Key": "   ", "Value": "x"}],
            [{"Key": "dup", "Value": "1"}, {"Key": "dup", "Value": "2"}],
        ):
            assert client.put(f"/api/services/cloudwatch/alarms/{aname}/tags", json={"tags": bad_tags}).status_code == 400
            assert client.put(
                "/api/services/cloudwatch/log-groups/tags",
                json={"logGroupName": lg, "tags": bad_tags},
            ).status_code == 400

        untag_arn, _ = _create_user_with_policy(
            client,
            "w13-untag-only",
            [
                {
                    "Effect": "Allow",
                    "Action": [
                        "cloudwatch:ListTagsForResource",
                        "cloudwatch:UntagResource",
                        "logs:ListTagsLogGroup",
                        "logs:UntagLogGroup",
                    ],
                    "Resource": "*",
                }
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": untag_arn}

        # Pure removal succeeds with Untag*-only principal
        assert client.put(
            f"/api/services/cloudwatch/alarms/{aname}/tags",
            json={"tags": [{"Key": "a", "Value": "1"}]},
            headers=hdrs,
        ).status_code == 200
        assert client.put(
            "/api/services/cloudwatch/log-groups/tags",
            json={"logGroupName": lg, "tags": [{"Key": "a", "Value": "1"}]},
            headers=hdrs,
        ).status_code == 200

        # No phantom TagResource / TagLogGroup CloudTrail events for untag_arn
        events = client.get("/api/services/cloudtrail/events?limit=400").json()["events"]
        assert not any(
            e.get("principalArn") == untag_arn and e.get("eventName") in ("TagResource", "TagLogGroup")
            for e in events
        )
        assert any(
            e.get("principalArn") == untag_arn and e.get("eventName") == "UntagResource" and e.get("decision") == "ALLOWED"
            for e in events
        )
        assert any(
            e.get("principalArn") == untag_arn and e.get("eventName") == "UntagLogGroup" and e.get("decision") == "ALLOWED"
            for e in events
        )


def test_wave13_filter_events_ingestion_time_and_stream_filter(sim_env):
    with TestClient(app) as client:
        lg = "/aws/sim/fe-stream"
        assert client.post("/api/services/cloudwatch/log-groups", json={"logGroupName": lg}).status_code == 200
        for st in ("s-alpha", "s-beta"):
            assert client.post(
                "/api/services/cloudwatch/log-groups/streams",
                json={"logGroupName": lg, "logStreamName": st},
            ).status_code == 200
        now_ms = int(time.time() * 1000)
        assert client.post(
            "/api/services/cloudwatch/log-groups/events",
            json={"logGroupName": lg, "logStreamName": "s-alpha", "events": [{"timestamp": now_ms, "message": "alpha ERROR"}]},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups/events",
            json={"logGroupName": lg, "logStreamName": "s-beta", "events": [{"timestamp": now_ms + 1, "message": "beta ERROR"}]},
        ).status_code == 200

        r = client.get(
            "/api/services/cloudwatch/log-groups/filter-events",
            params={"logGroupName": lg, "logStreamName": "s-alpha", "filterPattern": "ERROR"},
        )
        assert r.status_code == 200
        evs = r.json()["events"]
        assert len(evs) == 1
        assert evs[0]["logStreamName"] == "s-alpha"
        assert "ingestionTime" in evs[0] and evs[0]["ingestionTime"] is not None


def test_wave13_trailing_newline_rejected_and_search_hrefs(sim_env):
    with TestClient(app) as client:
        # Trailing \n must be rejected by fullmatch
        assert client.get("/api/services/cloudwatch/dashboards/valid-name%0A").status_code == 400
        assert client.put(
            "/api/services/cloudwatch/dashboards/valid-name%0A",
            json={"dashboardBody": {"widgets": []}},
        ).status_code == 400
        assert client.delete("/api/services/cloudwatch/dashboards/valid-name%0A").status_code == 400
        assert client.get("/api/services/cloudwatch/insights/query/00000000-0000-0000-0000-000000000000%0A").status_code == 400

        # Search hrefs for Alarm -> /cloudwatch/alarms, Log Group -> /cloudwatch/logs
        assert client.post(
            "/api/services/cloudwatch/alarms",
            json={"alarmName": "href-alarm-1", "metricName": "CPU", "namespace": "Custom"},
        ).status_code == 200
        assert client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": "/aws/sim/href-lg-1"},
        ).status_code == 200
        res_alarm = client.get("/api/search", params={"q": "href-alarm-1"}).json()["resources"]
        assert any(r["type"] == "CloudWatch Alarm" and r["href"] == "/cloudwatch/alarms" for r in res_alarm)
        res_lg = client.get("/api/search", params={"q": "href-lg-1"}).json()["resources"]
        assert any(r["type"] == "Log Group" and r["href"] == "/cloudwatch/logs" for r in res_lg)

        # set_alarm_state without DescribeAlarms still succeeds with minimal dict
        no_desc_arn, _ = _create_user_with_policy(
            client,
            "w13-set-no-desc",
            [{"Effect": "Allow", "Action": ["cloudwatch:SetAlarmState"], "Resource": "*"}],
        )
        r_set = client.post(
            "/api/services/cloudwatch/alarms/href-alarm-1/state",
            json={"stateValue": "ALARM", "stateReason": "test"},
            headers={"X-Sim-Principal-Arn": no_desc_arn},
        )
        assert r_set.status_code == 200
        assert r_set.json() == {"alarmName": "href-alarm-1", "stateValue": "ALARM", "stateReason": "test"}

        # Wildcard alarm name rejected
        assert client.post(
            "/api/services/cloudwatch/alarms/*/state",
            json={"stateValue": "ALARM", "stateReason": "nope"},
        ).status_code == 400
        assert client.delete("/api/services/cloudwatch/alarms/*").status_code == 400
