"""FastAPI REST API, IAM enforcement, CloudTrail audit, and AWS Wire-Protocol proxy parity tests."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import boto3
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def test_health_and_meta(sim_env):
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["motoReachable"] is True
        assert body["sqliteOk"] is True
        assert body["accountId"] == "123456789012"

        m = client.get("/api/meta")
        assert m.status_code == 200
        assert "AWS_ENDPOINT_URL" in m.json()["cliSnippet"]


def test_s3_console_crud_and_iam_deny(sim_env):
    with TestClient(app) as client:
        # Create bucket as root
        r = client.post("/api/services/s3/buckets", json={"name": "api-test-bucket-123", "region": "us-east-1"})
        assert r.status_code == 200

        # Upload object with HTML-like content and confirm safe download headers
        r = client.post(
            "/api/services/s3/buckets/api-test-bucket-123/objects",
            json={"key": "xss.html", "content": "<script>alert(1)</script>", "contentType": "text/html"},
        )
        assert r.status_code == 200
        dl = client.get("/api/services/s3/buckets/api-test-bucket-123/object/download?key=xss.html")
        assert dl.status_code == 200
        assert dl.headers.get("x-content-type-options") == "nosniff"
        assert "attachment" in dl.headers.get("content-disposition", "")

        # Create read-only user
        client.post("/api/services/iam/users", json={"userName": "ro-user"})
        client.put(
            "/api/services/iam/users/ro-user/inline-policies",
            json={
                "policyName": "ReadOnly",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::api-test-bucket-123/*"}],
                },
            },
        )

        # Allowed read as ro-user
        ok_read = client.get(
            "/api/services/s3/buckets/api-test-bucket-123/object?key=xss.html",
            headers={"X-Sim-Principal-Arn": "arn:aws:iam::123456789012:user/ro-user"},
        )
        assert ok_read.status_code == 200

        # Denied delete as ro-user
        denied_del = client.delete(
            "/api/services/s3/buckets/api-test-bucket-123/object?key=xss.html",
            headers={"X-Sim-Principal-Arn": "arn:aws:iam::123456789012:user/ro-user"},
        )
        assert denied_del.status_code == 403
        assert denied_del.json()["detail"]["code"] == "AccessDenied"
        assert denied_del.json()["detail"]["decision"] == "IMPLICIT_DENY"

        # Confirm CloudTrail recorded the denial
        ct = client.get("/api/services/cloudtrail/events?decision=IMPLICIT_DENY")
        assert ct.status_code == 200
        assert any(e["eventName"] == "DeleteObject" for e in ct.json()["events"])


def test_wire_proxy_fail_closed_and_s3_access_denied(sim_env):
    with TestClient(app) as client:
        # Block /moto-api/reset on external wire proxy
        r_block = client.post("/moto-api/reset")
        assert r_block.status_code == 403

        # Create bucket via REST API
        assert client.post("/api/services/s3/buckets", json={"name": "wire-parity-bkt"}).status_code == 200
        assert client.post(
            "/api/services/s3/buckets/wire-parity-bkt/objects",
            json={"key": "data.txt", "content": "parity-ok"},
        ).status_code == 200

        # Unknown access key MUST fail closed (403 AccessDenied), NOT escalate to root!
        r_anon = client.get(
            "/wire-parity-bkt/data.txt",
            headers={
                "Authorization": "AWS4-HMAC-SHA256 Credential=AKIAUNKNOWNKEY9999/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
            },
        )
        assert r_anon.status_code == 403
        assert b"AccessDenied" in r_anon.content

        # Synthetic root key succeeds via wire proxy
        r_root = client.get(
            "/wire-parity-bkt/data.txt",
            headers={
                "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
            },
        )
        assert r_root.status_code == 200
        assert r_root.text == "parity-ok"

        # Verify CloudTrail logged both CLI events
        ev = client.get("/api/services/cloudtrail/events?requestSource=cli").json()["events"]
        decisions = {e["decision"] for e in ev}
        assert "ALLOWED" in decisions
        assert "IMPLICIT_DENY" in decisions


def test_wire_proxy_security_hardening(sim_env):
    from datetime import datetime, timedelta, timezone
    import pytest
    from starlette.websockets import WebSocketDisconnect
    from app.db import get_conn, utc_now_iso

    with TestClient(app) as client:
        # Setup bucket + HTML object
        assert client.post("/api/services/s3/buckets", json={"name": "sec-test-bkt-123"}).status_code == 200
        assert client.post(
            "/api/services/s3/buckets/sec-test-bkt-123/objects",
            json={"key": "page.html", "content": "<h1>hi</h1>", "contentType": "text/html"},
        ).status_code == 200

        # 1. Missing Authorization header -> 403 fail-closed
        r_no_auth = client.get("/sec-test-bkt-123/page.html")
        assert r_no_auth.status_code == 403
        assert b"AccessDenied" in r_no_auth.content

        # 2. X-Sim-Principal-Arn spoofing ignored on wire proxy
        r_spoof = client.get(
            "/sec-test-bkt-123/page.html",
            headers={"X-Sim-Principal-Arn": "arn:aws:iam::123456789012:root"},
        )
        assert r_spoof.status_code == 403
        assert b"AccessDenied" in r_spoof.content

        # 3. Invalid STS session token -> 403 fail-closed (even with root access key!)
        r_bad_tok = client.get(
            "/sec-test-bkt-123/page.html",
            headers={
                "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
                "X-Amz-Security-Token": "FwoGZXIvINVALIDTOKEN",
            },
        )
        assert r_bad_tok.status_code == 403
        assert b"AccessDenied" in r_bad_tok.content

        # 4. Expired STS session token -> 403 fail-closed
        expired_ts = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with get_conn() as conn:
            conn.execute(
                """
                INSERT INTO sts_sessions (
                    session_token, access_key_id, secret_access_key, role_arn, role_session_name,
                    assumed_role_arn, caller_arn, session_policy_json, external_id, expiration, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "EXPIRED_TOK_123",
                    "ASIAEXPIRED12345",
                    "secret",
                    "arn:aws:iam::123456789012:role/Admin",
                    "sess",
                    "arn:aws:sts::123456789012:assumed-role/Admin/sess",
                    "arn:aws:iam::123456789012:root",
                    None,
                    None,
                    expired_ts,
                    utc_now_iso(),
                ),
            )
        r_exp = client.get(
            "/sec-test-bkt-123/page.html",
            headers={
                "Authorization": "AWS4-HMAC-SHA256 Credential=ASIAEXPIRED12345/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
                "X-Amz-Security-Token": "EXPIRED_TOK_123",
            },
        )
        assert r_exp.status_code == 403
        assert b"AccessDenied" in r_exp.content

        # 5. Query-string GET /?Action=ListUsers&Version=2010-05-08 -> IAM enforced (403)
        r_qs = client.get("/?Action=ListUsers&Version=2010-05-08")
        assert r_qs.status_code == 403
        assert b"AccessDenied" in r_qs.content

        # 6. Duplicate Action parameter -> 400
        r_dup = client.get("/?Action=ListUsers&action=ListRoles&Version=2010-05-08")
        assert r_dup.status_code == 400
        assert b"Duplicate Action" in r_dup.content

        # 7. Encoded / traversal /moto-api path -> 403
        assert client.post("/moto%2Dapi/reset").status_code == 403
        assert client.post("/foo/../moto-api/reset").status_code == 403
        assert client.post("/%6doto%252Dapi/reset").status_code == 403

        # 8. Active MIME GET via wire proxy includes nosniff + attachment
        r_html = client.get(
            "/sec-test-bkt-123/page.html",
            headers={
                "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
            },
        )
        assert r_html.status_code == 200
        assert r_html.headers.get("x-content-type-options") == "nosniff"
        assert "attachment" in r_html.headers.get("content-disposition", "")

        # 9. S3 POST /<bucket>?delete mapped to s3:DeleteObject (denied for anon)
        r_batch_del = client.post(
            "/sec-test-bkt-123?delete",
            content=b"<Delete><Object><Key>page.html</Key></Object></Delete>",
        )
        assert r_batch_del.status_code == 403
        assert b"s3:DeleteObject" in r_batch_del.content

        # 10. CloudShell WebSocket rejects disallowed/missing Origin with close code 1008
        with pytest.raises(WebSocketDisconnect) as exc_bad:
            with client.websocket_connect("/ws/cloudshell", headers={"Origin": "https://evil.example"}):
                pass
        assert exc_bad.value.code == 1008

        with pytest.raises(WebSocketDisconnect) as exc_missing:
            with client.websocket_connect("/ws/cloudshell"):
                pass
        assert exc_missing.value.code == 1008


def test_inactive_key_and_upload_and_sts_validation(sim_env):
    with TestClient(app) as client:
        # Create user with inactive access key -> fail-closed 403
        assert client.post("/api/services/s3/buckets", json={"name": "key-test-bkt-123"}).status_code == 200
        client.post("/api/services/iam/users", json={"userName": "inactive-user"})
        client.put(
            "/api/services/iam/users/inactive-user/inline-policies",
            json={
                "policyName": "AllowAll",
                "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]},
            },
        )
        key_res = client.post("/api/services/iam/users/inactive-user/access-keys").json()
        import boto3
        from app.moto_client import boto_client
        boto_client("iam").update_access_key(
            UserName="inactive-user",
            AccessKeyId=key_res["accessKeyId"],
            Status="Inactive",
        )
        r_inact = client.get(
            "/key-test-bkt-123",
            headers={
                "Authorization": f"AWS4-HMAC-SHA256 Credential={key_res['accessKeyId']}/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
            },
        )
        assert r_inact.status_code == 403

        # Upload CSRF check (missing header & Origin -> 403)
        r_csrf = client.post(
            "/api/services/s3/buckets/key-test-bkt-123/upload",
            files={"file": ("hello.txt", b"hello", "text/plain")},
        )
        assert r_csrf.status_code == 403

        # Upload with valid header succeeds
        r_ok = client.post(
            "/api/services/s3/buckets/key-test-bkt-123/upload",
            files={"file": ("hello.txt", b"hello", "text/plain")},
            headers={"X-Sim-Principal-Arn": "arn:aws:iam::123456789012:root"},
        )
        assert r_ok.status_code == 200

        # STS durationSeconds out of range -> 400
        client.post(
            "/api/services/iam/roles",
            json={"roleName": "DurTestRole", "trustPolicy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"}]}},
        )
        r_dur = client.post(
            "/api/services/sts/assume-role",
            json={"roleArn": "arn:aws:iam::123456789012:role/DurTestRole", "durationSeconds": 60},
        )
        assert r_dur.status_code == 400


def test_s3_list_buckets_without_policy_and_backslash_key(sim_env):
    with TestClient(app) as client:
        # Bucket with NO bucket policy must return HTTP 200 from list_buckets & get_bucket_detail
        assert client.post(
            "/api/services/s3/buckets",
            json={"name": "no-policy-bucket-123", "region": "us-east-1"},
        ).status_code == 200

        r_list = client.get("/api/services/s3/buckets")
        assert r_list.status_code == 200
        assert any(b["name"] == "no-policy-bucket-123" for b in r_list.json()["buckets"])

        r_detail = client.get("/api/services/s3/buckets/no-policy-bucket-123")
        assert r_detail.status_code == 200
        assert r_detail.json()["bucketPolicy"] is None

        # Reject backslash in put_object_text key
        r_bs = client.post(
            "/api/services/s3/buckets/no-policy-bucket-123/objects",
            json={"key": "dir\\evil.txt", "content": "nope"},
        )
        assert r_bs.status_code == 400


def test_r1_s3_action_param_smuggling_blocked(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "r1-bkt-12345"}).status_code == 200
        assert client.post(
            "/api/services/s3/buckets/r1-bkt-12345/objects",
            json={"key": "secret.txt", "content": "keep-me"},
        ).status_code == 200

        # Read-only user allowed ONLY s3:GetObject
        assert client.post("/api/services/iam/users", json={"userName": "r1-ro-user"}).status_code == 200
        assert client.put(
            "/api/services/iam/users/r1-ro-user/inline-policies",
            json={
                "policyName": "OnlyGetObject",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::r1-bkt-12345/*",
                        }
                    ],
                },
            },
        ).status_code == 200
        ak = client.post("/api/services/iam/users/r1-ro-user/access-keys").json()["accessKeyId"]
        auth_hdr = {
            "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
        }

        # Sanity: legitimate GET works
        r_get = client.get("/r1-bkt-12345/secret.txt", headers=auth_hdr)
        assert r_get.status_code == 200
        assert r_get.text == "keep-me"

        # R-1 vector 1: DELETE /bucket/key?Action=GetObject MUST return 403 AccessDenied
        r_del = client.delete("/r1-bkt-12345/secret.txt?Action=GetObject", headers=auth_hdr)
        assert r_del.status_code == 403
        assert b"AccessDenied" in r_del.content
        assert b"s3:DeleteObject" in r_del.content

        # R-1 vector 2: PUT /bucket/obj with form body action=GetObject MUST return 403 AccessDenied
        r_put = client.put(
            "/r1-bkt-12345/obj",
            content=b"action=GetObject",
            headers={**auth_hdr, "Content-Type": "application/x-www-form-urlencoded"},
        )
        assert r_put.status_code == 403
        assert b"AccessDenied" in r_put.content
        assert b"s3:PutObject" in r_put.content

        # Confirm object was NOT deleted
        r_still = client.get("/r1-bkt-12345/secret.txt", headers=auth_hdr)
        assert r_still.status_code == 200
        assert r_still.text == "keep-me"


def test_security_low_fixes_cloudshell_kms_and_public_principal(sim_env):
    import pytest
    from starlette.websockets import WebSocketDisconnect
    from app.iam_engine import is_s3_statement_public

    # is_s3_statement_public catches wildcards in Federated, CanonicalUser, Service
    for pkey in ("AWS", "Federated", "CanonicalUser", "Service"):
        assert is_s3_statement_public({"Effect": "Allow", "Principal": {pkey: "*"}, "Action": "s3:GetObject"}) is True
        assert is_s3_statement_public({"Effect": "Allow", "Principal": {pkey: "arn:aws:*"}, "Action": "s3:GetObject"}) is True

    with TestClient(app) as client:
        # CloudShell rejects invalid principal ARN with close code 1008 instead of falling back to root
        with pytest.raises(WebSocketDisconnect) as exc_bad_arn:
            with client.websocket_connect(
                "/ws/cloudshell?principal=not-an-arn",
                headers={"Origin": "http://127.0.0.1:5173"},
            ):
                pass
        assert exc_bad_arn.value.code == 1008

        # KMS DisableKey honors explicit deny even for root
        key = client.post("/api/services/kms/keys", json={"description": "deny-disable"}).json()
        deny_pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowRoot",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "kms:*",
                    "Resource": "*",
                },
                {
                    "Sid": "DenyDisable",
                    "Effect": "Deny",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "kms:DisableKey",
                    "Resource": "*",
                },
            ],
        }
        assert client.put(f"/api/services/kms/keys/{key['keyId']}/policy", json={"policy": deny_pol}).status_code == 200
        r_dis = client.post(f"/api/services/kms/keys/{key['keyId']}/toggle")
        assert r_dis.status_code == 403
        assert r_dis.json()["detail"]["decision"] == "EXPLICIT_DENY"
