"""Wave 11 (v1.10.0) integration tests: Deep Lambda Console Parity.

Covers:
- App version 1.10.0, /api/dashboard (lambdaLayers, lambdaEventSourceMappings), /api/search (Lambda Layer)
- Lambda dashboard summary (counts, runtimes, invocations, secondary IAM gating -> None)
- Blueprints starter metadata
- CreateFunction architectures + iam:PassRole enforcement on create & update configuration
- Versions (publish, list)
- Aliases CRUD & regex validation
- Function URL CRUD (200 configured: false when absent, upsert create/update, idempotent delete)
- Resource-based policy CRUD (200 hasPolicy: false when absent, duplicate statementId 409)
- Concurrency CRUD & bounds validation
- Function tags sync diff (requires lambda:UntagResource when removing keys)
- Layers publish/list/versions/delete & code size validation
- Event source mappings CRUD (SQS queue ARN, cross-account/invalid ARN 400)
- IAM explicit-deny (403 + CloudTrail) across new console routes
- Wire-proxy REST routing & IAM explicit-deny (list_layers, list_event_source_mappings,
  list_versions_by_function, list_aliases, get_function_url_config, get_function_concurrency,
  list_tags, iam:PassRole on CreateFunction, unmapped path fail-closed)
"""
from __future__ import annotations

import json
import sys
import urllib.parse
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _sigv4(service: str = "lambda", access_key: str = "test", region: str = "us-east-1") -> str:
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


def _create_lambda_role(client: TestClient, role_name: str = "lambda-exec-role") -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    r = client.post(
        "/api/services/iam/roles",
        json={"roleName": role_name, "trustPolicy": trust},
    )
    assert r.status_code == 200, r.text
    return r.json()["arn"]


def _has_denied_ct(client: TestClient, event_name: str, principal_arn: str) -> bool:
    events = client.get("/api/services/cloudtrail/events?limit=300").json()["events"]
    return any(
        e.get("eventName") == event_name
        and e.get("principalArn") == principal_arn
        and e.get("decision") in ("EXPLICIT_DENY", "IMPLICIT_DENY")
        for e in events
    )


def _create_fn(client: TestClient, name: str, role_arn: str, **extra) -> dict:
    payload = {
        "functionName": name,
        "runtime": "python3.12",
        "roleArn": role_arn,
        "handler": "lambda_function.lambda_handler",
        "description": "wave11 test",
        **extra,
    }
    r = client.post("/api/services/lambda/functions", json=payload)
    assert r.status_code == 200, r.text
    return r.json()


def test_wave11_version_and_blueprints(sim_env):
    assert tuple(int(p) for p in app.version.split(".")) >= (1, 10, 0)
    with TestClient(app) as client:
        r = client.get("/api/services/lambda/blueprints")
        assert r.status_code == 200
        bps = r.json()["blueprints"]
        assert len(bps) >= 4
        ids = {b["id"] for b in bps}
        assert "python-hello-api" in ids
        assert "python-sqs-consumer" in ids
        assert "nodejs-hello-http" in ids
        assert "python-error-demo" in ids
        for bp in bps:
            assert {"id", "name", "runtime", "handler", "description", "filename", "code"} <= set(bp.keys())
            assert bp["code"].strip()

        counts = client.get("/api/dashboard").json()["counts"]
        assert "lambdaLayers" in counts
        assert "lambdaEventSourceMappings" in counts


def test_wave11_dashboard_and_architectures(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client)
        fn = _create_fn(client, "w11-arm-fn", role_arn, architectures=["arm64"])
        assert fn["architectures"] == ["arm64"]

        # Invoke once ok, once error
        assert (
            client.post("/api/services/lambda/functions/w11-arm-fn/invoke", json={"payload": {"a": 1}}).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/lambda/functions/w11-arm-fn/invoke",
                json={"payload": {"_simulateError": "boom"}},
            ).status_code
            == 200
        )

        # Publish a layer & create ESM
        lr = client.post(
            "/api/services/lambda/layers",
            json={"layerName": "w11-dash-layer", "compatibleRuntimes": ["python3.12"]},
        )
        assert lr.status_code == 200, lr.text
        q = client.post("/api/services/sqs/queues", json={"queueName": "w11-dash-q"})
        assert q.status_code == 200, q.text
        q_arn = q.json()["queueArn"]
        esm = client.post(
            "/api/services/lambda/event-source-mappings",
            json={"functionName": "w11-arm-fn", "eventSourceArn": q_arn},
        )
        assert esm.status_code == 200, esm.text

        dash = client.get("/api/services/lambda/dashboard")
        assert dash.status_code == 200
        d = dash.json()
        assert d["functionCount"] >= 1
        assert d["totalCodeBytes"] > 0
        assert d["layersCount"] >= 1
        assert d["eventSourceMappingsCount"] >= 1
        assert d["runtimes"].get("python3.12", 0) >= 1
        assert d["totalInvocations"] >= 2
        assert d["errorInvocations"] >= 1
        assert len(d["recentInvocations"]) >= 2

        # Secondary IAM gating -> None when denied
        u_arn, _ = _create_user_with_policy(
            client,
            "lam-dash-only",
            [
                {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["lambda:ListLayers", "lambda:ListEventSourceMappings"],
                    "Resource": "*",
                },
            ],
        )
        gated = client.get("/api/services/lambda/dashboard", headers={"X-Sim-Principal-Arn": u_arn})
        assert gated.status_code == 200
        gd = gated.json()
        assert gd["functionCount"] >= 1
        assert gd["layersCount"] is None
        assert gd["eventSourceMappingsCount"] is None


def test_wave11_pass_role_enforcement(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-passrole-a")
        role_arn_b = _create_lambda_role(client, "w11-passrole-b")
        _create_fn(client, "w11-pr-existing", role_arn)

        # Invalid roleArn rejected 400
        bad = client.post(
            "/api/services/lambda/functions",
            json={
                "functionName": "w11-bad-role-fn",
                "roleArn": "arn:aws:iam::999999999999:role/evil",
            },
        )
        assert bad.status_code == 400

        # User allowed lambda:* but denied iam:PassRole
        u_arn, _ = _create_user_with_policy(
            client,
            "lam-no-passrole",
            [
                {"Effect": "Allow", "Action": "lambda:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"},
            ],
        )
        r_create = client.post(
            "/api/services/lambda/functions",
            json={"functionName": "w11-denied-pr", "roleArn": role_arn},
            headers={"X-Sim-Principal-Arn": u_arn},
        )
        assert r_create.status_code == 403
        assert _has_denied_ct(client, "PassRole", u_arn)

        r_upd = client.put(
            "/api/services/lambda/functions/w11-pr-existing/configuration",
            json={"roleArn": role_arn_b},
            headers={"X-Sim-Principal-Arn": u_arn},
        )
        assert r_upd.status_code == 403


def test_wave11_versions_and_aliases_crud(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-ver-role")
        _create_fn(client, "w11-ver-fn", role_arn)

        vs0 = client.get("/api/services/lambda/functions/w11-ver-fn/versions")
        assert vs0.status_code == 200
        assert [v["version"] for v in vs0.json()["versions"]] == ["$LATEST"]

        pub = client.post(
            "/api/services/lambda/functions/w11-ver-fn/versions",
            json={"description": "Release 1"},
        )
        assert pub.status_code == 200, pub.text
        v1 = pub.json()
        assert v1["version"] == "1"
        assert v1["description"] == "Release 1"
        assert ":1" in v1["functionArn"]

        vs1 = client.get("/api/services/lambda/functions/w11-ver-fn/versions").json()["versions"]
        assert "$LATEST" in [v["version"] for v in vs1]
        assert "1" in [v["version"] for v in vs1]

        # Alias regex check
        bad_al = client.post(
            "/api/services/lambda/functions/w11-ver-fn/aliases",
            json={"name": "bad alias!", "functionVersion": "1"},
        )
        assert bad_al.status_code == 422

        # Alias CRUD
        c_al = client.post(
            "/api/services/lambda/functions/w11-ver-fn/aliases",
            json={"name": "prod", "functionVersion": "1", "description": "prod alias"},
        )
        assert c_al.status_code == 200, c_al.text
        assert c_al.json()["name"] == "prod"
        assert c_al.json()["functionVersion"] == "1"

        # Duplicate alias -> 409
        dup_al = client.post(
            "/api/services/lambda/functions/w11-ver-fn/aliases",
            json={"name": "prod", "functionVersion": "1"},
        )
        assert dup_al.status_code == 409

        l_al = client.get("/api/services/lambda/functions/w11-ver-fn/aliases")
        assert l_al.status_code == 200
        assert len(l_al.json()["aliases"]) == 1

        u_al = client.put(
            "/api/services/lambda/functions/w11-ver-fn/aliases/prod",
            json={"functionVersion": "$LATEST", "description": "updated"},
        )
        assert u_al.status_code == 200
        assert u_al.json()["functionVersion"] == "$LATEST"
        assert u_al.json()["description"] == "updated"

        d_al = client.delete("/api/services/lambda/functions/w11-ver-fn/aliases/prod")
        assert d_al.status_code == 200
        assert client.get("/api/services/lambda/functions/w11-ver-fn/aliases").json()["aliases"] == []


def test_wave11_function_url_crud(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-url-role")
        _create_fn(client, "w11-url-fn", role_arn)

        # Absent -> 200 configured: false
        g0 = client.get("/api/services/lambda/functions/w11-url-fn/url")
        assert g0.status_code == 200
        assert g0.json()["configured"] is False
        assert g0.json()["functionUrl"] is None

        # Upsert create
        p1 = client.put(
            "/api/services/lambda/functions/w11-url-fn/url",
            json={"authType": "NONE", "cors": {"AllowOrigins": ["https://example.local"]}},
        )
        assert p1.status_code == 200, p1.text
        d1 = p1.json()
        assert d1["configured"] is True
        assert d1["authType"] == "NONE"
        assert d1["functionUrl"].startswith("https://")
        assert d1["cors"]["AllowOrigins"] == ["https://example.local"]

        # Upsert update
        p2 = client.put(
            "/api/services/lambda/functions/w11-url-fn/url",
            json={"authType": "AWS_IAM"},
        )
        assert p2.status_code == 200, p2.text
        assert p2.json()["authType"] == "AWS_IAM"

        # Invalid authType -> 422
        assert (
            client.put("/api/services/lambda/functions/w11-url-fn/url", json={"authType": "BASIC"}).status_code
            == 422
        )

        # Delete + idempotent delete
        assert client.delete("/api/services/lambda/functions/w11-url-fn/url").status_code == 200
        assert client.delete("/api/services/lambda/functions/w11-url-fn/url").status_code == 200
        assert client.get("/api/services/lambda/functions/w11-url-fn/url").json()["configured"] is False


def test_wave11_policy_crud(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-pol-role")
        _create_fn(client, "w11-pol-fn", role_arn)

        # Absent -> 200 hasPolicy: false
        g0 = client.get("/api/services/lambda/functions/w11-pol-fn/policy")
        assert g0.status_code == 200
        assert g0.json()["hasPolicy"] is False
        assert g0.json()["statements"] == []

        # Add statement
        a1 = client.post(
            "/api/services/lambda/functions/w11-pol-fn/policy/statements",
            json={
                "statementId": "allow-apigw",
                "action": "lambda:InvokeFunction",
                "principal": "apigateway.amazonaws.com",
                "sourceArn": "arn:aws:execute-api:us-east-1:123456789012:abc/*",
            },
        )
        assert a1.status_code == 200, a1.text

        # Duplicate statementId -> 409
        dup = client.post(
            "/api/services/lambda/functions/w11-pol-fn/policy/statements",
            json={
                "statementId": "allow-apigw",
                "action": "lambda:InvokeFunction",
                "principal": "apigateway.amazonaws.com",
            },
        )
        assert dup.status_code == 409

        # Invalid statementId -> 422
        bad = client.post(
            "/api/services/lambda/functions/w11-pol-fn/policy/statements",
            json={"statementId": "bad sid!", "principal": "apigateway.amazonaws.com"},
        )
        assert bad.status_code == 422

        g1 = client.get("/api/services/lambda/functions/w11-pol-fn/policy").json()
        assert g1["hasPolicy"] is True
        assert len(g1["statements"]) == 1
        assert g1["statements"][0]["Sid"] == "allow-apigw"

        # Remove statement
        rm = client.delete("/api/services/lambda/functions/w11-pol-fn/policy/statements/allow-apigw")
        assert rm.status_code == 200
        g2 = client.get("/api/services/lambda/functions/w11-pol-fn/policy").json()
        assert g2["hasPolicy"] is False or g2["statements"] == []


def test_wave11_concurrency_and_tags_crud(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-ct-role")
        _create_fn(client, "w11-ct-fn", role_arn)

        # Concurrency
        assert client.get("/api/services/lambda/functions/w11-ct-fn/concurrency").json()["reservedConcurrentExecutions"] is None
        assert (
            client.put(
                "/api/services/lambda/functions/w11-ct-fn/concurrency",
                json={"reservedConcurrentExecutions": 1001},
            ).status_code
            == 422
        )
        p_c = client.put(
            "/api/services/lambda/functions/w11-ct-fn/concurrency",
            json={"reservedConcurrentExecutions": 25},
        )
        assert p_c.status_code == 200
        assert p_c.json()["reservedConcurrentExecutions"] == 25
        assert client.get("/api/services/lambda/functions/w11-ct-fn/concurrency").json()["reservedConcurrentExecutions"] == 25
        assert client.delete("/api/services/lambda/functions/w11-ct-fn/concurrency").status_code == 200
        assert client.get("/api/services/lambda/functions/w11-ct-fn/concurrency").json()["reservedConcurrentExecutions"] is None

        # Tags CRUD + UntagResource enforcement on removal
        assert client.get("/api/services/lambda/functions/w11-ct-fn/tags").json()["tags"] == []
        t1 = client.put(
            "/api/services/lambda/functions/w11-ct-fn/tags",
            json={"tags": [{"Key": "env", "Value": "dev"}, {"Key": "owner", "Value": "platform"}]},
        )
        assert t1.status_code == 200
        assert len(t1.json()["tags"]) == 2

        u_arn, _ = _create_user_with_policy(
            client,
            "lam-tag-no-untag",
            [
                {"Effect": "Allow", "Action": ["lambda:TagResource", "lambda:ListTags"], "Resource": "*"},
                {"Effect": "Deny", "Action": "lambda:UntagResource", "Resource": "*"},
            ],
        )
        # Removing "owner" requires lambda:UntagResource -> 403
        t_denied = client.put(
            "/api/services/lambda/functions/w11-ct-fn/tags",
            json={"tags": [{"Key": "env", "Value": "prod"}]},
            headers={"X-Sim-Principal-Arn": u_arn},
        )
        assert t_denied.status_code == 403
        assert _has_denied_ct(client, "UntagResource", u_arn)

        # Updating without removal succeeds
        t_ok = client.put(
            "/api/services/lambda/functions/w11-ct-fn/tags",
            json={"tags": [{"Key": "env", "Value": "prod"}, {"Key": "owner", "Value": "platform"}]},
            headers={"X-Sim-Principal-Arn": u_arn},
        )
        assert t_ok.status_code == 200

        # Root removes tag
        t2 = client.put(
            "/api/services/lambda/functions/w11-ct-fn/tags",
            json={"tags": [{"Key": "env", "Value": "prod"}]},
        )
        assert t2.status_code == 200
        assert t2.json()["tags"] == [{"Key": "env", "Value": "prod"}]


def test_wave11_layers_and_esm_crud(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-le-role")
        _create_fn(client, "w11-le-fn", role_arn)

        # Layer validation (oversized code 400, bad name 422)
        assert (
            client.post("/api/services/lambda/layers", json={"layerName": "bad layer!"}).status_code == 422
        )
        assert (
            client.post(
                "/api/services/lambda/layers",
                json={"layerName": "w11-big", "code": "a" * (260 * 1024)},
            ).status_code
            == 400
        )

        # Layer publish/list/versions/delete
        l1 = client.post(
            "/api/services/lambda/layers",
            json={
                "layerName": "w11-utils",
                "description": "shared utils v1",
                "compatibleRuntimes": ["python3.12"],
                "filename": "utils.py",
                "code": "def add(a, b):\n    return a + b\n",
            },
        )
        assert l1.status_code == 200, l1.text
        assert l1.json()["version"] == 1

        layers = client.get("/api/services/lambda/layers").json()["layers"]
        assert any(l["layerName"] == "w11-utils" and l["latestVersion"] == 1 for l in layers)

        # Search indexes Lambda Layer (respecting >=3 char keyword threshold)
        s_short = client.get("/api/search?q=la").json()["resources"]
        assert not any(r["type"] == "Lambda Layer" for r in s_short)
        s_hit = client.get("/api/search?q=w11-utils").json()["resources"]
        assert any(r["type"] == "Lambda Layer" and r["href"] == "/lambda/layers" for r in s_hit)

        vers = client.get("/api/services/lambda/layers/w11-utils/versions").json()["versions"]
        assert len(vers) == 1
        assert client.delete("/api/services/lambda/layers/w11-utils/versions/1").status_code == 200

        # Event source mapping validation
        bad_esm = client.post(
            "/api/services/lambda/event-source-mappings",
            json={
                "functionName": "w11-le-fn",
                "eventSourceArn": "arn:aws:sqs:us-east-1:999999999999:evil-q",
            },
        )
        assert bad_esm.status_code == 400
        bad_svc = client.post(
            "/api/services/lambda/event-source-mappings",
            json={
                "functionName": "w11-le-fn",
                "eventSourceArn": "arn:aws:s3:us-east-1:123456789012:my-bucket",
            },
        )
        assert bad_svc.status_code == 400

        q_arn = client.post("/api/services/sqs/queues", json={"queueName": "w11-esm-q"}).json()["queueArn"]
        c_esm = client.post(
            "/api/services/lambda/event-source-mappings",
            json={"functionName": "w11-le-fn", "eventSourceArn": q_arn, "batchSize": 5, "enabled": True},
        )
        assert c_esm.status_code == 200, c_esm.text
        esm_data = c_esm.json()
        esm_uuid = esm_data["uuid"]
        assert esm_data["functionName"] == "w11-le-fn"
        assert esm_data["batchSize"] == 5
        assert esm_data["state"] == "Enabled"

        listed = client.get("/api/services/lambda/event-source-mappings?functionName=w11-le-fn").json()["eventSourceMappings"]
        assert any(m["uuid"] == esm_uuid for m in listed)

        upd = client.put(
            f"/api/services/lambda/event-source-mappings/{esm_uuid}",
            json={"enabled": False, "batchSize": 25},
        )
        assert upd.status_code == 200
        assert upd.json()["state"] == "Disabled"
        assert upd.json()["batchSize"] == 25

        assert client.delete(f"/api/services/lambda/event-source-mappings/{esm_uuid}").status_code == 200


def test_wave11_iam_deny_console_and_wire_proxy(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-deny-role")
        fn = _create_fn(client, "w11-deny-fn", role_arn)
        fn_arn = fn["functionArn"]
        client.post("/api/services/lambda/layers", json={"layerName": "w11-deny-layer"})

        u_arn, ak = _create_user_with_policy(
            client,
            "lam-denied-all",
            [{"Effect": "Deny", "Action": ["lambda:*", "iam:PassRole"], "Resource": "*"}],
        )
        hdrs = {"X-Sim-Principal-Arn": u_arn}

        # Console explicit denies
        for method, path, body in [
            ("GET", "/api/services/lambda/dashboard", None),
            ("GET", "/api/services/lambda/functions/w11-deny-fn/versions", None),
            ("POST", "/api/services/lambda/functions/w11-deny-fn/versions", {}),
            ("GET", "/api/services/lambda/functions/w11-deny-fn/aliases", None),
            ("GET", "/api/services/lambda/functions/w11-deny-fn/url", None),
            ("PUT", "/api/services/lambda/functions/w11-deny-fn/url", {"authType": "NONE"}),
            ("DELETE", "/api/services/lambda/functions/w11-deny-fn/url", None),
            ("GET", "/api/services/lambda/functions/w11-deny-fn/policy", None),
            ("GET", "/api/services/lambda/functions/w11-deny-fn/concurrency", None),
            ("PUT", "/api/services/lambda/functions/w11-deny-fn/concurrency", {"reservedConcurrentExecutions": 5}),
            ("DELETE", "/api/services/lambda/functions/w11-deny-fn/concurrency", None),
            ("GET", "/api/services/lambda/functions/w11-deny-fn/tags", None),
            ("GET", "/api/services/lambda/layers", None),
            ("GET", "/api/services/lambda/layers/w11-deny-layer/versions", None),
            ("POST", "/api/services/lambda/layers", {"layerName": "x"}),
            ("GET", "/api/services/lambda/event-source-mappings", None),
        ]:
            resp = client.request(method, path, json=body, headers=hdrs)
            assert resp.status_code == 403, f"{method} {path} returned {resp.status_code}: {resp.text}"

        # Global dashboard & search gating
        d_counts = client.get("/api/dashboard", headers=hdrs).json()["counts"]
        assert d_counts["lambdaLayers"] == 0
        assert d_counts["lambdaEventSourceMappings"] == 0
        s_res = client.get("/api/search?q=w11-deny-layer", headers=hdrs).json()["resources"]
        assert not any(r["type"] == "Lambda Layer" for r in s_res)

        # Wire proxy explicit denies (403 + CloudTrail)
        wire_hdrs = {"Authorization": _sigv4("lambda", access_key=ak, region="us-east-1")}
        enc_arn = urllib.parse.quote(fn_arn, safe="")
        for path, expected_ev in [
            ("/2018-10-31/layers", "ListLayers"),
            ("/2015-03-31/event-source-mappings", "ListEventSourceMappings"),
            ("/2015-03-31/functions/w11-deny-fn/versions", "ListVersionsByFunction"),
            ("/2015-03-31/functions/w11-deny-fn/aliases", "ListAliases"),
            ("/2021-10-31/functions/w11-deny-fn/url", "GetFunctionUrlConfig"),
            ("/2019-09-30/functions/w11-deny-fn/concurrency", "GetFunctionConcurrency"),
            (f"/2017-03-31/tags/{enc_arn}", "ListTags"),
        ]:
            wr = client.get(path, headers=wire_hdrs)
            assert wr.status_code == 403, f"wire GET {path} returned {wr.status_code}: {wr.text}"
            assert _has_denied_ct(client, expected_ev, u_arn), f"missing denied CT for {expected_ev}"

        # Wire proxy unmapped Lambda path fails closed 403
        unmapped = client.get("/2015-03-31/functions/w11-deny-fn/unknown-sub", headers=wire_hdrs)
        assert unmapped.status_code == 403

        # Wire proxy CreateFunction enforces iam:PassRole
        u2_arn, ak2 = _create_user_with_policy(
            client,
            "lam-wire-no-pr",
            [
                {"Effect": "Allow", "Action": "lambda:CreateFunction", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"},
            ],
        )
        wr_pr = client.post(
            "/2015-03-31/functions",
            content=json.dumps(
                {
                    "FunctionName": "w11-wire-pr",
                    "Runtime": "python3.12",
                    "Role": role_arn,
                    "Handler": "lambda_function.lambda_handler",
                    "Code": {"ZipFile": ""},
                }
            ),
            headers={
                "Authorization": _sigv4("lambda", access_key=ak2, region="us-east-1"),
                "Content-Type": "application/json",
            },
        )
        assert wr_pr.status_code == 403
        assert _has_denied_ct(client, "PassRole", u2_arn)

        # Wire proxy allowed root reads succeed
        root_hdrs = {"Authorization": _sigv4("lambda", access_key="test", region="us-east-1")}
        for path in [
            "/2018-10-31/layers",
            "/2015-03-31/event-source-mappings",
            "/2015-03-31/functions/w11-deny-fn/versions",
            "/2015-03-31/functions/w11-deny-fn/aliases",
            "/2019-09-30/functions/w11-deny-fn/concurrency",
        ]:
            rr = client.get(path, headers=root_hdrs)
            assert rr.status_code == 200, f"root wire GET {path} returned {rr.status_code}: {rr.text}"


def test_wave11_regression_wire_proxy_create_and_update_fail_closed(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-reg-pr-role")
        _create_fn(client, "w11-reg-fn", role_arn)
        hdrs = {
            "Authorization": _sigv4("lambda", access_key="test", region="us-east-1"),
            "Content-Type": "application/json",
        }

        # Malformed JSON, non-UTF-8, non-object, empty body on CreateFunction -> 400
        for bad_body in [b"{bad-json", b"\xff\xfe", b'["not-an-object"]', b""]:
            r = client.post("/2015-03-31/functions", content=bad_body, headers=hdrs)
            assert r.status_code == 400, f"Expected 400 for body={bad_body!r}, got {r.status_code}: {r.text}"

        # Missing/invalid FunctionName -> 400
        for bad_name in [None, "", "bad name!", "fn*"]:
            payload = {"Runtime": "python3.12", "Role": role_arn, "Handler": "lambda_function.lambda_handler"}
            if bad_name is not None:
                payload["FunctionName"] = bad_name
            r = client.post("/2015-03-31/functions", content=json.dumps(payload), headers=hdrs)
            assert r.status_code == 400, f"Expected 400 for FunctionName={bad_name!r}, got {r.status_code}"

        # Missing/invalid Role -> 400
        for bad_role in [
            None,
            "",
            "arn:aws:iam::999999999999:role/evil",
            "arn:aws:iam::123456789012:role/bad*role",
            "arn:aws:iam::123456789012:role/bad?role",
            "arn:aws:iam::123456789012:role/a/../b",
            "arn:aws:iam::123456789012:role/has space",
            f"{role_arn}\n",
        ]:
            payload = {"FunctionName": "w11-valid-fn", "Runtime": "python3.12", "Handler": "lambda_function.lambda_handler"}
            if bad_role is not None:
                payload["Role"] = bad_role
            r = client.post("/2015-03-31/functions", content=json.dumps(payload), headers=hdrs)
            assert r.status_code == 400, f"Expected 400 for Role={bad_role!r}, got {r.status_code}"

        # UpdateFunctionConfiguration fails closed on malformed JSON / non-UTF-8 / bad Role -> 400
        for bad_body in [b"{bad-json", b"\x80\x81", b"[1,2]", json.dumps({"Role": "arn:aws:iam::123456789012:role/bad*"}).encode()]:
            r = client.put("/2015-03-31/functions/w11-reg-fn/configuration", content=bad_body, headers=hdrs)
            assert r.status_code == 400, f"Expected 400 for update body={bad_body!r}, got {r.status_code}"

        # Wrong path version for event-source-mappings and extra trailing segments fail closed -> 403
        assert client.get("/2017-03-31/event-source-mappings", headers=hdrs).status_code == 403
        assert client.get("/2015-03-31/functions/w11-reg-fn/configuration/extra", headers=hdrs).status_code == 403
        assert client.put("/2015-03-31/functions/w11-reg-fn/code/extra", headers=hdrs).status_code == 403
        assert client.post("/2015-03-31/functions/w11-reg-fn/invocations/extra", headers=hdrs).status_code == 403


def test_wave11_regression_tags_arn_fail_closed(sim_env):
    with TestClient(app) as client:
        hdrs = {"Authorization": _sigv4("lambda", access_key="test", region="us-east-1")}
        bad_paths = [
            "/2017-03-31/tags",
            "/2017-03-31/tags/",
            "/2017-03-31/tags/not-an-arn",
            f"/2017-03-31/tags/{urllib.parse.quote('arn:aws:lambda:us-west-2:123456789012:function:fn', safe='')}",
            f"/2017-03-31/tags/{urllib.parse.quote('arn:aws:lambda:us-east-1:999999999999:function:fn', safe='')}",
            f"/2017-03-31/tags/{urllib.parse.quote('arn:aws:s3:::my-bucket', safe='')}",
        ]
        for path in bad_paths:
            r = client.get(path, headers=hdrs)
            assert r.status_code in (400, 403), f"Expected 400/403 for {path}, got {r.status_code}: {r.text}"


def test_wave11_regression_dashboard_omits_payloads_and_logs(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-reg-dash-role")
        _create_fn(client, "w11-secret-fn", role_arn)
        inv = client.post(
            "/api/services/lambda/functions/w11-secret-fn/invoke",
            json={"payload": {"secret": "super-secret-value"}},
        )
        assert inv.status_code == 200

        u_arn, _ = _create_user_with_policy(
            client,
            "lam-list-only-dash",
            [{"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"}],
        )
        dash = client.get("/api/services/lambda/dashboard", headers={"X-Sim-Principal-Arn": u_arn})
        assert dash.status_code == 200
        recent = dash.json()["recentInvocations"]
        assert len(recent) >= 1
        for item in recent:
            assert {"requestId", "region", "functionName", "invokedAt", "statusCode", "isError", "durationMs"} <= set(item.keys())
            assert "requestPayload" not in item
            assert "responsePayload" not in item
            assert "logOutput" not in item


def test_wave11_regression_function_url_cors_clear_and_authz_ordering(sim_env, monkeypatch):
    from unittest.mock import MagicMock

    from botocore.exceptions import ClientError

    from app.routers import lambda_svc

    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-reg-url-role")
        _create_fn(client, "w11-reg-url-fn", role_arn)

        # Strict CORS model rejects unknown keys & out-of-range MaxAge
        assert (
            client.put(
                "/api/services/lambda/functions/w11-reg-url-fn/url",
                json={"authType": "NONE", "cors": {"BogusKey": ["x"]}},
            ).status_code
            == 422
        )
        assert (
            client.put(
                "/api/services/lambda/functions/w11-reg-url-fn/url",
                json={"authType": "NONE", "cors": {"MaxAge": 999999}},
            ).status_code
            == 422
        )

        # Create with CORS, then explicitly clear with cors: {}
        c = client.put(
            "/api/services/lambda/functions/w11-reg-url-fn/url",
            json={"authType": "NONE", "cors": {"AllowOrigins": ["https://example.local"], "MaxAge": 60}},
        )
        assert c.status_code == 200, c.text
        assert c.json()["cors"]["AllowOrigins"] == ["https://example.local"]

        cleared = client.put(
            "/api/services/lambda/functions/w11-reg-url-fn/url",
            json={"authType": "AWS_IAM", "cors": {}},
        )
        assert cleared.status_code == 200, cleared.text
        assert cleared.json()["authType"] == "AWS_IAM"
        assert cleared.json()["cors"] in (None, {})
        fetched = client.get("/api/services/lambda/functions/w11-reg-url-fn/url").json()
        assert fetched["cors"] in (None, {})

        # Unauthorized caller (neither Create nor Update) must NOT probe Moto
        u_arn, _ = _create_user_with_policy(
            client,
            "lam-url-none",
            [
                {
                    "Effect": "Deny",
                    "Action": ["lambda:CreateFunctionUrlConfig", "lambda:UpdateFunctionUrlConfig"],
                    "Resource": "*",
                }
            ],
        )
        real_boto_client = lambda_svc.boto_client
        spy_client = MagicMock(side_effect=real_boto_client)
        monkeypatch.setattr(lambda_svc, "boto_client", spy_client)
        denied = client.put(
            "/api/services/lambda/functions/w11-reg-url-fn/url",
            json={"authType": "NONE"},
            headers={"X-Sim-Principal-Arn": u_arn},
        )
        assert denied.status_code == 403
        spy_client.assert_not_called()

        # Non-NotFound ClientError from get_function_url_config must propagate (fail closed)
        fake_lam = MagicMock()
        fake_lam.get_function_url_config.side_effect = ClientError(
            {"Error": {"Code": "ServiceException", "Message": "moto boom"}},
            "GetFunctionUrlConfig",
        )
        monkeypatch.setattr(lambda_svc, "boto_client", lambda *a, **kw: fake_lam)
        err_resp = client.put(
            "/api/services/lambda/functions/w11-reg-url-fn/url",
            json={"authType": "NONE"},
        )
        assert err_resp.status_code == 400
        assert "moto boom" in err_resp.text


def test_wave11_regression_add_permission_validation(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-reg-perm-role")
        _create_fn(client, "w11-reg-perm-fn", role_arn)

        # Invalid principal
        for bad_principal in ["evil.com", "*.amazonaws.com", "12345", "arn:aws:iam::123456789012:group/devs", "arn:aws:iam::123456789012:role/bad*"]:
            r = client.post(
                "/api/services/lambda/functions/w11-reg-perm-fn/policy/statements",
                json={"statementId": "s1", "action": "lambda:InvokeFunction", "principal": bad_principal},
            )
            assert r.status_code == 422, f"Expected 422 for principal={bad_principal!r}, got {r.status_code}"

        # Invalid action
        for bad_action in ["s3:GetObject", "*", "lambda:Invoke Function", "lambda:InvokeFunction\n"]:
            r = client.post(
                "/api/services/lambda/functions/w11-reg-perm-fn/policy/statements",
                json={"statementId": "s2", "action": bad_action, "principal": "apigateway.amazonaws.com"},
            )
            assert r.status_code == 422, f"Expected 422 for action={bad_action!r}, got {r.status_code}"

        # Invalid sourceArn
        for bad_src in ["not-an-arn", "arn:aws:s3:::bad bucket", "arn:aws:s3:::bucket\n"]:
            r = client.post(
                "/api/services/lambda/functions/w11-reg-perm-fn/policy/statements",
                json={
                    "statementId": "s3",
                    "action": "lambda:InvokeFunction",
                    "principal": "s3.amazonaws.com",
                    "sourceArn": bad_src,
                },
            )
            assert r.status_code == 422, f"Expected 422 for sourceArn={bad_src!r}, got {r.status_code}"

        # Valid principal forms accepted
        for idx, ok_principal in enumerate(
            ["*", "events.amazonaws.com", "123456789012", "arn:aws:iam::123456789012:role/invoker"]
        ):
            r = client.post(
                "/api/services/lambda/functions/w11-reg-perm-fn/policy/statements",
                json={"statementId": f"ok-{idx}", "action": "lambda:InvokeFunction", "principal": ok_principal},
            )
            assert r.status_code == 200, f"Expected 200 for principal={ok_principal!r}, got {r.status_code}: {r.text}"


def test_wave11_regression_dryrun_and_bounds_and_esm_region(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-reg-dry-role")
        _create_fn(client, "w11-reg-dry-fn", role_arn)

        # Out-of-range timeout & memorySize rejected 422 (no silent clamping)
        assert (
            client.post(
                "/api/services/lambda/functions",
                json={"functionName": "w11-bad-to", "roleArn": role_arn, "timeout": 901},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/lambda/functions",
                json={"functionName": "w11-bad-mem", "roleArn": role_arn, "memorySize": 64},
            ).status_code
            == 422
        )
        assert (
            client.put(
                "/api/services/lambda/functions/w11-reg-dry-fn/configuration",
                json={"timeout": 0},
            ).status_code
            == 422
        )
        assert (
            client.put(
                "/api/services/lambda/functions/w11-reg-dry-fn/configuration",
                json={"memorySize": 20000},
            ).status_code
            == 422
        )

        # Invalid invocationType -> 422 (console) / 400 (wire)
        assert (
            client.post(
                "/api/services/lambda/functions/w11-reg-dry-fn/invoke",
                json={"payload": {}, "invocationType": "Bogus"},
            ).status_code
            == 422
        )
        # DryRun -> 204 empty response (console)
        dr = client.post(
            "/api/services/lambda/functions/w11-reg-dry-fn/invoke",
            json={"payload": {"a": 1}, "invocationType": "DryRun"},
        )
        assert dr.status_code == 204
        assert dr.content == b""

        # DryRun -> 204 empty response (wire proxy)
        wr = client.post(
            "/2015-03-31/functions/w11-reg-dry-fn/invocations",
            content=json.dumps({"a": 1}),
            headers={
                "Authorization": _sigv4("lambda", access_key="test", region="us-east-1"),
                "X-Amz-Invocation-Type": "DryRun",
            },
        )
        assert wr.status_code == 204
        assert wr.content == b""

        # Cross-region ESM ARN rejected 400
        bad_reg = client.post(
            "/api/services/lambda/event-source-mappings",
            json={
                "functionName": "w11-reg-dry-fn",
                "eventSourceArn": "arn:aws:sqs:us-west-2:123456789012:wrong-region-q",
            },
        )
        assert bad_reg.status_code == 400

        # Invalid path params rejected by Path(pattern=...) -> 422
        assert client.get("/api/services/lambda/functions/bad!fn").status_code == 422
        assert client.get("/api/services/lambda/layers/bad!layer/versions").status_code == 422
        assert client.delete("/api/services/lambda/functions/w11-reg-dry-fn/aliases/bad!alias").status_code == 422
        assert client.delete("/api/services/lambda/functions/w11-reg-dry-fn/policy/statements/bad!sid").status_code == 422


def test_wave11_regression_sync_tags_checks_list_tags_and_empty_no_tag_log(sim_env):
    from unittest.mock import MagicMock

    from app.routers import lambda_svc

    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "w11-reg-tag-role")
        _create_fn(client, "w11-reg-tag-fn", role_arn)
        assert (
            client.put(
                "/api/services/lambda/functions/w11-reg-tag-fn/tags",
                json={"tags": [{"Key": "env", "Value": "dev"}]},
            ).status_code
            == 200
        )

        # User with TagResource + UntagResource but denied ListTags -> 403 without probing Moto
        u_arn, _ = _create_user_with_policy(
            client,
            "lam-no-list-tags",
            [
                {"Effect": "Allow", "Action": ["lambda:TagResource", "lambda:UntagResource"], "Resource": "*"},
                {"Effect": "Deny", "Action": "lambda:ListTags", "Resource": "*"},
            ],
        )
        spy_lam = MagicMock()
        orig_boto = lambda_svc.boto_client
        try:
            lambda_svc.boto_client = lambda *a, **kw: spy_lam
            r = client.put(
                "/api/services/lambda/functions/w11-reg-tag-fn/tags",
                json={"tags": [{"Key": "env", "Value": "prod"}]},
                headers={"X-Sim-Principal-Arn": u_arn},
            )
            assert r.status_code == 403
            spy_lam.list_tags.assert_not_called()
        finally:
            lambda_svc.boto_client = orig_boto

        # Clearing tags with empty list must NOT log TagResource
        ct_before = client.get("/api/services/cloudtrail/events?limit=200").json()["events"]
        tag_before_count = sum(1 for e in ct_before if e.get("eventName") == "TagResource")
        clr = client.put(
            "/api/services/lambda/functions/w11-reg-tag-fn/tags",
            json={"tags": []},
        )
        assert clr.status_code == 200
        assert clr.json()["tags"] == []
        ct_after = client.get("/api/services/cloudtrail/events?limit=200").json()["events"]
        tag_after_count = sum(1 for e in ct_after if e.get("eventName") == "TagResource")
        assert tag_after_count == tag_before_count


def test_wave11_regression_zip_paths_preserved_and_traversal_rejected(sim_env):
    import io
    import zipfile

    import pytest
    from fastapi import HTTPException

    from app.routers.lambda_svc import _build_zip_bytes

    # Unit check on _build_zip_bytes
    zb = _build_zip_bytes("python/helpers.py", "X = 1\n")
    with zipfile.ZipFile(io.BytesIO(zb), "r") as zf:
        assert zf.namelist() == ["python/helpers.py"]
        assert zf.read("python/helpers.py") == b"X = 1\n"

    for bad_path in ["../evil.py", "python/../evil.py", "/etc/passwd", "python\\helpers.py"]:
        with pytest.raises(HTTPException) as exc:
            _build_zip_bytes(bad_path, "pass\n")
        assert exc.value.status_code == 400

    # End-to-end layer publish preserves python/helpers.py in zip passed to Moto
    from unittest.mock import patch

    from app.routers import lambda_svc

    captured_zips: list[bytes] = []
    real_boto_client = lambda_svc.boto_client

    def _wrapping_client(service_name: str, *args, **kwargs):
        cli = real_boto_client(service_name, *args, **kwargs)
        if service_name == "lambda":
            real_pub = cli.publish_layer_version

            def _spy_pub(**pub_kwargs):
                zf_bytes = (pub_kwargs.get("Content") or {}).get("ZipFile")
                if zf_bytes is not None:
                    captured_zips.append(zf_bytes)
                return real_pub(**pub_kwargs)

            cli.publish_layer_version = _spy_pub
        return cli

    with TestClient(app) as client:
        with patch.object(lambda_svc, "boto_client", side_effect=_wrapping_client):
            pub = client.post(
                "/api/services/lambda/layers",
                json={
                    "layerName": "w11-nested-layer",
                    "compatibleRuntimes": ["python3.12"],
                    "filename": "python/helpers.py",
                    "code": "def greet():\n    return 'hi'\n",
                },
            )
            assert pub.status_code == 200, pub.text

        assert len(captured_zips) == 1
        with zipfile.ZipFile(io.BytesIO(captured_zips[0]), "r") as zf:
            assert zf.namelist() == ["python/helpers.py"]
            assert zf.read("python/helpers.py") == b"def greet():\n    return 'hi'\n"

        # Traversal rejected 400 on layer publish
        bad = client.post(
            "/api/services/lambda/layers",
            json={"layerName": "w11-bad-layer", "filename": "../escape.py", "code": "pass\n"},
        )
        assert bad.status_code == 400

        lv = client.get(
            "/2018-10-31/layers/w11-nested-layer/versions/1",
            headers={"Authorization": _sigv4("lambda", access_key="test", region="us-east-1")},
        )
        assert lv.status_code == 200, lv.text
