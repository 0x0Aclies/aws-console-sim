"""Wave 3 services integration tests: CloudWatch (Logs/Metrics/Alarms), Secrets Manager,
SSM Parameter Store, and CloudFormation.

Covers CRUD, CloudWatch alarm state transitions & log substring filtering, Secrets Manager
simulated rotation & redacted CloudTrail reveal logging, SSM SecureString masking & CMK
kms:Decrypt enforcement, CloudFormation safe YAML/JSON parsing, 256 KB template size guard,
IAM fail-closed enforcement + Decision Trace, wire-protocol proxy + cross-service routing
guards, and system health/dashboard/search integration.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _sigv4(service: str, access_key: str = "test", region: str = "us-east-1") -> str:
    return (
        f"AWS4-HMAC-SHA256 Credential={access_key}/20261223/{region}/{service}/aws4_request, "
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


def test_wave3_cloudwatch_logs_metrics_alarms_and_iam(sim_env):
    with TestClient(app) as client:
        # 1. Logs CRUD + substring filter
        lg_name = "/aws/sim/wave3-api"
        assert (
            client.post(
                "/api/services/cloudwatch/log-groups",
                json={"logGroupName": lg_name, "retentionInDays": 14},
            ).status_code
            == 200
        )
        groups = client.get("/api/services/cloudwatch/log-groups", params={"prefix": "/aws/sim"}).json()["logGroups"]
        assert len(groups) == 1
        assert groups[0]["logGroupName"] == lg_name

        assert (
            client.post(
                "/api/services/cloudwatch/log-groups/streams",
                json={"logGroupName": lg_name, "logStreamName": "stream-a"},
            ).status_code
            == 200
        )
        streams = client.get(
            "/api/services/cloudwatch/log-groups/streams",
            params={"logGroupName": lg_name},
        ).json()["logStreams"]
        assert [s["logStreamName"] for s in streams] == ["stream-a"]

        ts = int(time.time() * 1000)
        put_ev = client.post(
            "/api/services/cloudwatch/log-groups/events",
            json={
                "logGroupName": lg_name,
                "logStreamName": "stream-a",
                "events": [
                    {"timestamp": ts, "message": "INFO startup complete"},
                    {"timestamp": ts + 10, "message": "ERROR timeout connecting to db"},
                    {"timestamp": ts + 20, "message": "INFO request served"},
                ],
            },
        )
        assert put_ev.status_code == 200
        assert put_ev.json()["accepted"] == 3

        all_ev = client.get(
            "/api/services/cloudwatch/log-groups/events",
            params={"logGroupName": lg_name, "logStreamName": "stream-a"},
        ).json()["events"]
        assert len(all_ev) == 3

        filtered = client.get(
            "/api/services/cloudwatch/log-groups/filter",
            params={"logGroupName": lg_name, "filterPattern": "ERROR"},
        ).json()["events"]
        assert len(filtered) == 1
        assert "timeout connecting to db" in filtered[0]["message"]

        # 2. Metrics CRUD + statistics
        pub = client.post(
            "/api/services/cloudwatch/metrics",
            json={
                "namespace": "Sim/Wave3",
                "metricData": [
                    {
                        "metricName": "LatencyMs",
                        "value": 120.5,
                        "unit": "Milliseconds",
                        "dimensions": [{"name": "Service", "value": "orders"}],
                    },
                    {
                        "metricName": "LatencyMs",
                        "value": 79.5,
                        "unit": "Milliseconds",
                        "dimensions": [{"name": "Service", "value": "orders"}],
                    },
                ],
            },
        )
        assert pub.status_code == 200
        assert pub.json()["count"] == 2

        metrics = client.get("/api/services/cloudwatch/metrics", params={"namespace": "Sim/Wave3"}).json()["metrics"]
        assert any(m["metricName"] == "LatencyMs" for m in metrics)

        stats = client.get(
            "/api/services/cloudwatch/metrics/statistics",
            params={
                "namespace": "Sim/Wave3",
                "metricName": "LatencyMs",
                "statistics": "Average,Maximum,Minimum",
                "dimensions": json.dumps([{"name": "Service", "value": "orders"}]),
            },
        ).json()
        assert len(stats["datapoints"]) >= 1
        assert stats["datapoints"][0]["average"] == 100.0
        assert stats["datapoints"][0]["maximum"] == 120.5
        assert stats["datapoints"][0]["minimum"] == 79.5

        # 3. Alarms CRUD + set_alarm_state transition
        al = client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "orders-high-latency",
                "metricName": "LatencyMs",
                "namespace": "Sim/Wave3",
                "statistic": "Average",
                "period": 60,
                "evaluationPeriods": 1,
                "threshold": 150.0,
                "comparisonOperator": "GreaterThanThreshold",
                "alarmDescription": "Latency spike alarm",
            },
        )
        assert al.status_code == 200
        assert al.json()["alarmName"] == "orders-high-latency"

        st = client.post(
            "/api/services/cloudwatch/alarms/orders-high-latency/state",
            json={"stateValue": "ALARM", "stateReason": "Simulated latency spike"},
        )
        assert st.status_code == 200
        assert st.json()["stateValue"] == "ALARM"
        assert st.json()["stateReason"] == "Simulated latency spike"

        alarms_alarm = client.get("/api/services/cloudwatch/alarms", params={"stateValue": "ALARM"}).json()["alarms"]
        assert [a["alarmName"] for a in alarms_alarm] == ["orders-high-latency"]

        # 4. IAM AccessDenied enforcement
        reader_arn, _ = _create_user_with_policy(
            client,
            "cw-readonly",
            [
                {
                    "Effect": "Allow",
                    "Action": ["logs:DescribeLogGroups", "cloudwatch:DescribeAlarms"],
                    "Resource": "*",
                }
            ],
        )
        assert (
            client.get(
                "/api/services/cloudwatch/log-groups",
                headers={"X-Sim-Principal-Arn": reader_arn},
            ).status_code
            == 200
        )
        denied_del = client.delete(
            "/api/services/cloudwatch/log-groups",
            params={"logGroupName": lg_name},
            headers={"X-Sim-Principal-Arn": reader_arn},
        )
        assert denied_del.status_code == 403
        assert denied_del.json()["detail"]["decision"] == "IMPLICIT_DENY"

        denied_state = client.post(
            "/api/services/cloudwatch/alarms/orders-high-latency/state",
            json={"stateValue": "OK", "stateReason": "unauthorized reset"},
            headers={"X-Sim-Principal-Arn": reader_arn},
        )
        assert denied_state.status_code == 403

        # 5. Cleanup & CloudTrail audit check
        assert client.delete("/api/services/cloudwatch/alarms/orders-high-latency").status_code == 200
        assert len(client.get("/api/services/cloudwatch/alarms").json()["alarms"]) == 0
        assert client.delete("/api/services/cloudwatch/log-groups", params={"logGroupName": lg_name}).status_code == 200

        ct_logs = client.get("/api/services/cloudtrail/events", params={"eventName": "SetAlarmState"}).json()["events"]
        assert any(e["decision"] == "ALLOWED" for e in ct_logs)
        assert any(e["decision"] == "IMPLICIT_DENY" and e["principalArn"] == reader_arn for e in ct_logs)


def test_wave3_secrets_manager_crud_rotation_redacted_cloudtrail_and_iam(sim_env):
    with TestClient(app) as client:
        secret_name = "prod/orders/db"
        secret_pw = "SuperUltraSecretValue!999"

        # Create secret from key/value JSON
        created = client.post(
            "/api/services/secretsmanager/secrets",
            json={
                "name": secret_name,
                "description": "Orders database credentials",
                "secretKeyValues": {"username": "orders_app", "password": secret_pw},
            },
        )
        assert created.status_code == 200
        v1 = created.json()["versionId"]
        assert created.json()["name"] == secret_name

        # List & describe MUST NOT expose secret values
        lst = client.get("/api/services/secretsmanager/secrets").json()["secrets"]
        assert len(lst) == 1
        assert secret_pw not in json.dumps(lst)
        det = client.get("/api/services/secretsmanager/secrets/detail", params={"secretId": secret_name}).json()
        assert secret_pw not in json.dumps(det)

        # Explicit reveal logs GetSecretValue in CloudTrail WITHOUT leaking plaintext
        rev = client.get("/api/services/secretsmanager/secrets/value", params={"secretId": secret_name})
        assert rev.status_code == 200
        assert rev.json()["secretKeyValues"]["password"] == secret_pw

        # Update value (put_secret_value)
        new_pw = "RotatedPassword#2026"
        upd = client.put(
            "/api/services/secretsmanager/secrets/value",
            json={"secretId": secret_name, "secretKeyValues": {"username": "orders_app", "password": new_pw}},
        )
        assert upd.status_code == 200
        v2 = upd.json()["versionId"]
        assert v2 != v1
        assert upd.json()["versionIdsToStages"][v1] == ["AWSPREVIOUS"]
        assert upd.json()["versionIdsToStages"][v2] == ["AWSCURRENT"]

        # Simulate rotation cleanly (zero external calls, bumps version AWSCURRENT/AWSPREVIOUS)
        rot = client.post(
            "/api/services/secretsmanager/secrets/rotate",
            json={"secretId": secret_name, "automaticallyAfterDays": 30},
        )
        assert rot.status_code == 200
        assert rot.json()["rotated"] is True
        v3 = rot.json()["versionId"]
        assert v3 != v2
        assert rot.json()["versionIdsToStages"][v2] == ["AWSPREVIOUS"]
        assert rot.json()["versionIdsToStages"][v3] == ["AWSCURRENT"]

        # IAM AccessDenied check
        meta_user, _ = _create_user_with_policy(
            client,
            "sm-meta-only",
            [{"Effect": "Allow", "Action": ["secretsmanager:ListSecrets", "secretsmanager:DescribeSecret"], "Resource": "*"}],
        )
        assert client.get("/api/services/secretsmanager/secrets", headers={"X-Sim-Principal-Arn": meta_user}).status_code == 200
        denied = client.get(
            "/api/services/secretsmanager/secrets/value",
            params={"secretId": secret_name},
            headers={"X-Sim-Principal-Arn": meta_user},
        )
        assert denied.status_code == 403
        assert denied.json()["detail"]["decision"] == "IMPLICIT_DENY"

        # CloudTrail check: reveal logged, plaintext NEVER appears anywhere in event params
        ct_events = client.get(
            "/api/services/cloudtrail/events",
            params={"eventSource": "secretsmanager.amazonaws.com"},
        ).json()["events"]
        assert any(e["eventName"] == "GetSecretValue" and e["decision"] == "ALLOWED" for e in ct_events)
        assert any(e["eventName"] == "GetSecretValue" and e["decision"] == "IMPLICIT_DENY" for e in ct_events)
        assert any(e["eventName"] == "RotateSecret" and e["decision"] == "ALLOWED" for e in ct_events)
        ct_dump = json.dumps(ct_events)
        assert secret_pw not in ct_dump
        assert new_pw not in ct_dump

        # Soft delete vs force delete
        assert (
            client.delete(
                "/api/services/secretsmanager/secrets",
                params={"secretId": secret_name, "forceDelete": False, "recoveryWindowInDays": 7},
            ).status_code
            == 200
        )
        assert len(client.get("/api/services/secretsmanager/secrets").json()["secrets"]) == 0
        assert len(client.get("/api/services/secretsmanager/secrets", params={"includePlannedDeletion": True}).json()["secrets"]) == 1

        # Second secret force-deleted immediately
        assert (
            client.post(
                "/api/services/secretsmanager/secrets",
                json={"name": "temp/token", "secretString": "tok-123"},
            ).status_code
            == 200
        )
        assert (
            client.delete(
                "/api/services/secretsmanager/secrets",
                params={"secretId": "temp/token", "forceDelete": True},
            ).status_code
            == 200
        )
        planned_names = [
            s["name"]
            for s in client.get("/api/services/secretsmanager/secrets", params={"includePlannedDeletion": True}).json()["secrets"]
        ]
        assert "temp/token" not in planned_names


def test_wave3_ssm_parameters_masking_cmk_decrypt_and_history(sim_env):
    with TestClient(app) as client:
        # Create CMK for SecureString parameter
        key = client.post("/api/services/kms/keys", json={"description": "SSM CMK", "alias": "alias/ssm-test"}).json()
        key_id = key["keyId"]
        key_arn = key["arn"]

        # Put String, StringList, and CMK SecureString (+ overwrite for history)
        assert (
            client.put(
                "/api/services/ssm/parameters",
                json={"name": "/app/env", "value": "staging", "type": "String", "description": "env"},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/ssm/parameters",
                json={"name": "/app/features", "value": "a,b,c", "type": "StringList"},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/ssm/parameters",
                json={"name": "/app/db/password", "value": "sec-v1", "type": "SecureString", "keyId": key_id},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/ssm/parameters",
                json={
                    "name": "/app/db/password",
                    "value": "sec-v2-topsecret",
                    "type": "SecureString",
                    "keyId": key_id,
                    "overwrite": True,
                },
            ).status_code
            == 200
        )

        # Moto 5.2.7 embeds plaintext in 'kms:<key>:<val>' when WithDecryption=False -> REST MUST mask it!
        masked = client.get("/api/services/ssm/parameters/value", params={"name": "/app/db/password", "withDecryption": False})
        assert masked.status_code == 200
        assert masked.json()["value"] == "[encrypted]"
        assert "sec-v2-topsecret" not in json.dumps(masked.json())

        masked_path = client.get("/api/services/ssm/parameters", params={"path": "/app", "recursive": True, "withDecryption": False}).json()
        assert "sec-v2-topsecret" not in json.dumps(masked_path)

        masked_hist = client.get("/api/services/ssm/parameters/history", params={"name": "/app/db/password", "withDecryption": False}).json()
        assert len(masked_hist["history"]) == 2
        assert "sec-v1" not in json.dumps(masked_hist)
        assert "sec-v2-topsecret" not in json.dumps(masked_hist)

        # User with ssm:GetParameter ONLY (no kms:Decrypt): allowed without decryption, 403 WITH decryption!
        ssm_only_arn, _ = _create_user_with_policy(
            client,
            "ssm-no-kms",
            [{"Effect": "Allow", "Action": ["ssm:GetParameter", "ssm:GetParametersByPath", "ssm:GetParameterHistory"], "Resource": "*"}],
        )
        assert (
            client.get(
                "/api/services/ssm/parameters/value",
                params={"name": "/app/db/password", "withDecryption": False},
                headers={"X-Sim-Principal-Arn": ssm_only_arn},
            ).status_code
            == 200
        )
        dec_denied = client.get(
            "/api/services/ssm/parameters/value",
            params={"name": "/app/db/password", "withDecryption": True},
            headers={"X-Sim-Principal-Arn": ssm_only_arn},
        )
        assert dec_denied.status_code == 403
        assert "kms:Decrypt" in dec_denied.json()["detail"]["message"]

        # User with BOTH ssm:GetParameter AND kms:Decrypt (plus KMS key policy Allow) succeeds!
        client.put(
            f"/api/services/kms/keys/{key_id}/policy",
            json={
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                            "Action": "kms:*",
                            "Resource": "*",
                        }
                    ],
                }
            },
        )
        ssm_kms_arn, _ = _create_user_with_policy(
            client,
            "ssm-with-kms",
            [
                {"Effect": "Allow", "Action": ["ssm:GetParameter", "ssm:GetParameterHistory"], "Resource": "*"},
                {"Effect": "Allow", "Action": ["kms:Decrypt"], "Resource": key_arn},
            ],
        )
        dec_ok = client.get(
            "/api/services/ssm/parameters/value",
            params={"name": "/app/db/password", "withDecryption": True},
            headers={"X-Sim-Principal-Arn": ssm_kms_arn},
        )
        assert dec_ok.status_code == 200
        assert dec_ok.json()["value"] == "sec-v2-topsecret"
        assert dec_ok.json()["decrypted"] is True

        hist_ok = client.get(
            "/api/services/ssm/parameters/history",
            params={"name": "/app/db/password", "withDecryption": True},
            headers={"X-Sim-Principal-Arn": ssm_kms_arn},
        )
        assert hist_ok.status_code == 200
        assert [h["value"] for h in hist_ok.json()["history"]] == ["sec-v1", "sec-v2-topsecret"]

        # CloudTrail must not contain plaintext parameter values
        ct = client.get("/api/services/cloudtrail/events", params={"eventSource": "ssm.amazonaws.com"}).json()["events"]
        assert "sec-v2-topsecret" not in json.dumps(ct)
        assert "sec-v1" not in json.dumps(ct)

        # Delete parameter
        assert client.delete("/api/services/ssm/parameters", params={"name": "/app/env"}).status_code == 200
        remaining = [p["name"] for p in client.get("/api/services/ssm/parameters").json()["parameters"]]
        assert "/app/env" not in remaining


def test_wave3_cloudformation_safe_yaml_size_limit_crud_and_iam(sim_env):
    with TestClient(app) as client:
        yaml_tpl = """
AWSTemplateFormatVersion: '2010-09-09'
Description: Wave 3 YAML stack
Parameters:
  EnvName:
    Type: String
    Default: dev
Resources:
  AppBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub cfn-wave3-${EnvName}-bucket
Outputs:
  BucketOut:
    Value: !Ref AppBucket
"""
        # Validate YAML template with CFN intrinsic short tags
        val = client.post("/api/services/cloudformation/templates/validate", json={"templateBody": yaml_tpl})
        assert val.status_code == 200
        assert val.json()["valid"] is True
        assert val.json()["resourceTypes"] == ["AWS::S3::Bucket"]
        assert [p["parameterKey"] for p in val.json()["parameters"]] == ["EnvName"]

        # Reject unsafe YAML tags (must NEVER execute arbitrary Python!)
        evil_yaml = "!!python/object/apply:os.system ['echo PWNED']"
        val_evil = client.post("/api/services/cloudformation/templates/validate", json={"templateBody": evil_yaml})
        assert val_evil.status_code == 200
        assert val_evil.json()["valid"] is False

        # Enforce max template size <= 256 KB
        oversized = "x" * (256 * 1024 + 10)
        assert (
            client.post("/api/services/cloudformation/templates/validate", json={"templateBody": oversized}).status_code
            == 400
        )

        # Create stack
        created = client.post(
            "/api/services/cloudformation/stacks",
            json={
                "stackName": "wave3-demo",
                "templateBody": yaml_tpl,
                "parameters": [{"parameterKey": "EnvName", "parameterValue": "prod"}],
            },
        )
        assert created.status_code == 200
        stack_id = created.json()["stackId"]
        assert created.json()["stackStatus"] == "CREATE_COMPLETE"

        # List active & describe details (resources, outputs, events)
        active = client.get("/api/services/cloudformation/stacks", params={"status": "active"}).json()["stacks"]
        assert [s["stackName"] for s in active] == ["wave3-demo"]

        desc = client.get("/api/services/cloudformation/stacks/wave3-demo").json()
        assert desc["outputs"][0]["outputValue"] == "cfn-wave3-prod-bucket"
        assert desc["resources"][0]["logicalResourceId"] == "AppBucket"
        assert len(desc["events"]) >= 1

        # Update stack
        updated_tpl = yaml_tpl.replace("Wave 3 YAML stack", "Wave 3 YAML stack v2")
        upd = client.put(
            "/api/services/cloudformation/stacks/wave3-demo",
            json={
                "templateBody": updated_tpl,
                "parameters": [{"parameterKey": "EnvName", "parameterValue": "prod"}],
            },
        )
        assert upd.status_code == 200

        # IAM AccessDenied check
        reader_arn, _ = _create_user_with_policy(
            client,
            "cfn-viewer",
            [{"Effect": "Allow", "Action": ["cloudformation:ListStacks", "cloudformation:DescribeStacks"], "Resource": "*"}],
        )
        assert client.get("/api/services/cloudformation/stacks", headers={"X-Sim-Principal-Arn": reader_arn}).status_code == 200
        assert (
            client.delete("/api/services/cloudformation/stacks/wave3-demo", headers={"X-Sim-Principal-Arn": reader_arn}).status_code
            == 403
        )

        # Delete stack and verify active vs deleted filters
        assert client.delete("/api/services/cloudformation/stacks/wave3-demo").status_code == 200
        assert client.get("/api/services/cloudformation/stacks", params={"status": "active"}).json()["stacks"] == []
        deleted = client.get("/api/services/cloudformation/stacks", params={"status": "deleted"}).json()["stacks"]
        assert len(deleted) == 1
        assert deleted[0]["stackId"] == stack_id

        # Describe deleted stack via stackId query fallback (Moto quirk)
        desc_del = client.get("/api/services/cloudformation/stacks/wave3-demo", params={"stackId": stack_id})
        assert desc_del.status_code == 200
        assert desc_del.json()["stackStatus"] == "DELETE_COMPLETE"


def test_wave3_wire_proxy_and_cross_service_guards(sim_env):
    with TestClient(app) as client:
        # 1. Cross-service mismatch guards (must reject 400 InvalidRequest)
        for bad_svc, target in [
            ("s3", "Logs_20140328.DescribeLogGroups"),
            ("ec2", "GraniteServiceVersion20100801.DescribeAlarms"),
            ("s3", "secretsmanager.ListSecrets"),
            ("dynamodb", "AmazonSSM.GetParameter"),
        ]:
            r = client.post(
                "/",
                headers={
                    "Authorization": _sigv4(bad_svc),
                    "X-Amz-Target": target,
                    "Content-Type": "application/x-amz-json-1.1",
                },
                content="{}",
            )
            assert r.status_code == 400, f"Expected 400 for {bad_svc} + {target}, got {r.status_code}"

        # Query Version mismatch guards
        r_cw_q = client.post(
            "/",
            headers={"Authorization": _sigv4("ec2"), "Content-Type": "application/x-www-form-urlencoded"},
            content="Action=DescribeAlarms&Version=2010-08-01",
        )
        assert r_cw_q.status_code == 400
        r_cfn_q = client.post(
            "/",
            headers={"Authorization": _sigv4("ec2"), "Content-Type": "application/x-www-form-urlencoded"},
            content="Action=ListStacks&Version=2010-05-15",
        )
        assert r_cfn_q.status_code == 400

        # 2. Wire-proxy end-to-end IAM Allow / Deny for all 4 services
        # Seed one CMK-backed SSM param via console
        key = client.post("/api/services/kms/keys", json={"description": "proxy-ssm-key"}).json()
        client.put(
            "/api/services/ssm/parameters",
            json={"name": "/proxy/secret", "value": "wire-secret", "type": "SecureString", "keyId": key["keyId"]},
        )
        client.post(
            "/api/services/cloudwatch/log-groups",
            json={"logGroupName": "/proxy/logs"},
        )
        client.post(
            "/api/services/secretsmanager/secrets",
            json={"name": "proxy/sec", "secretString": "proxy-val"},
        )

        # Limited user allowed ONLY logs:DescribeLogGroups and ssm:GetParameter (no kms:Decrypt!)
        _, limited_ak = _create_user_with_policy(
            client,
            "wave3-proxy-user",
            [
                {"Effect": "Allow", "Action": ["logs:DescribeLogGroups"], "Resource": "*"},
                {"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": "*"},
            ],
        )

        # Allowed Logs call
        ok_logs = client.post(
            "/",
            headers={
                "Authorization": _sigv4("logs", limited_ak),
                "X-Amz-Target": "Logs_20140328.DescribeLogGroups",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content="{}",
        )
        assert ok_logs.status_code == 200
        assert ok_logs.headers.get("x-sim-decision") == "ALLOWED"

        # Denied Logs delete
        deny_logs = client.post(
            "/",
            headers={
                "Authorization": _sigv4("logs", limited_ak),
                "X-Amz-Target": "Logs_20140328.DeleteLogGroup",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"logGroupName": "/proxy/logs"}),
        )
        assert deny_logs.status_code == 400
        assert "AccessDeniedException" in deny_logs.text

        # Denied Secrets Manager GetSecretValue
        deny_sm = client.post(
            "/",
            headers={
                "Authorization": _sigv4("secretsmanager", limited_ak),
                "X-Amz-Target": "secretsmanager.GetSecretValue",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"SecretId": "proxy/sec"}),
        )
        assert deny_sm.status_code == 400
        assert "AccessDeniedException" in deny_sm.text

        # Allowed SSM GetParameter without decryption, DENIED with decryption (missing kms:Decrypt!)
        ok_ssm = client.post(
            "/",
            headers={
                "Authorization": _sigv4("ssm", limited_ak),
                "X-Amz-Target": "AmazonSSM.GetParameter",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"Name": "/proxy/secret", "WithDecryption": False}),
        )
        assert ok_ssm.status_code == 200

        deny_ssm_dec = client.post(
            "/",
            headers={
                "Authorization": _sigv4("ssm", limited_ak),
                "X-Amz-Target": "AmazonSSM.GetParameter",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"Name": "/proxy/secret", "WithDecryption": True}),
        )
        assert deny_ssm_dec.status_code == 400
        assert "kms:Decrypt" in deny_ssm_dec.text

        # CloudWatch JSON target (boto3 1.43 default) & Query protocol
        ok_cw_json = client.post(
            "/",
            headers={
                "Authorization": _sigv4("monitoring", "test"),
                "X-Amz-Target": "GraniteServiceVersion20100801.DescribeAlarms",
                "Content-Type": "application/x-amz-json-1.0",
                "x-amzn-query-mode": "true",
            },
            content="{}",
        )
        assert ok_cw_json.status_code == 200

        deny_cw_query = client.post(
            "/",
            headers={
                "Authorization": _sigv4("monitoring", limited_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=DescribeAlarms&Version=2010-08-01",
        )
        assert deny_cw_query.status_code == 403
        assert "cloudwatch:DescribeAlarms" in deny_cw_query.text

        # CloudFormation Query protocol
        ok_cfn = client.post(
            "/",
            headers={
                "Authorization": _sigv4("cloudformation", "test"),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=ListStacks&Version=2010-05-15",
        )
        assert ok_cfn.status_code == 200

        deny_cfn = client.post(
            "/",
            headers={
                "Authorization": _sigv4("cloudformation", limited_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=ListStacks&Version=2010-05-15",
        )
        assert deny_cfn.status_code == 403
        assert "cloudformation:ListStacks" in deny_cfn.text


def test_wave3_health_dashboard_and_search(sim_env):
    with TestClient(app) as client:
        health = client.get("/api/health").json()
        assert len(health["services"]) >= 17
        for svc in ("cloudwatch", "secretsmanager", "ssm", "cloudformation"):
            assert svc in health["services"]

        # Seed one resource per Wave 3 service
        client.post("/api/services/cloudwatch/log-groups", json={"logGroupName": "/sim/search-lg"})
        client.post(
            "/api/services/cloudwatch/alarms",
            json={
                "alarmName": "sim-search-alarm",
                "metricName": "Errors",
                "namespace": "Sim",
                "threshold": 1.0,
            },
        )
        client.post(
            "/api/services/secretsmanager/secrets",
            json={"name": "sim-search-secret", "secretString": "top-secret-xyz"},
        )
        client.put(
            "/api/services/ssm/parameters",
            json={"name": "/sim/search-param", "value": "param-secret-xyz", "type": "SecureString"},
        )
        client.post(
            "/api/services/cloudformation/stacks",
            json={
                "stackName": "sim-search-stack",
                "templateBody": json.dumps(
                    {
                        "AWSTemplateFormatVersion": "2010-09-09",
                        "Resources": {"B": {"Type": "AWS::S3::Bucket"}},
                    }
                ),
            },
        )

        dash = client.get("/api/dashboard").json()["counts"]
        assert dash["logGroups"] == 1
        assert dash["cwAlarms"] == 1
        assert dash["secrets"] == 1
        assert dash["ssmParameters"] == 1
        assert dash["cfnStacks"] == 1

        srch = client.get("/api/search", params={"q": "sim-search"}).json()["resources"]
        types = {r["type"] for r in srch}
        assert "CloudWatch Alarm" in types
        assert "Secret" in types
        assert "CloudFormation Stack" in types

        srch_slash = client.get("/api/search", params={"q": "search-"}).json()["resources"]
        types2 = {r["type"] for r in srch_slash}
        assert "Log Group" in types2
        assert "SSM Parameter" in types2
        # Never leak secret/parameter values in search
        dump = json.dumps(srch_slash)
        assert "top-secret-xyz" not in dump
        assert "param-secret-xyz" not in dump


def test_wave3_security_regressions(sim_env):
    """Regression coverage for Wave 3 security/IAM fixes."""
    with TestClient(app) as client:
        # 1. CloudFormation YAML anchors, aliases (billion-laughs), and merge keys rejected with 400
        bomb_yaml = """
AWSTemplateFormatVersion: '2010-09-09'
a: &a ["lol", "lol", "lol"]
b: &b [*a, *a, *a]
Resources:
  B:
    Type: AWS::S3::Bucket
"""
        merge_yaml = """
AWSTemplateFormatVersion: '2010-09-09'
Base:
  Type: AWS::S3::Bucket
Resources:
  B:
    <<: *missing
"""
        # Console API validate + create stack reject anchors/aliases with HTTP 400
        r_val_bomb = client.post(
            "/api/services/cloudformation/templates/validate",
            json={"templateBody": bomb_yaml},
        )
        assert r_val_bomb.status_code == 400
        assert "YAML anchors/aliases are not allowed" in r_val_bomb.text

        r_create_bomb = client.post(
            "/api/services/cloudformation/stacks",
            json={"stackName": "bomb-stack", "templateBody": bomb_yaml},
        )
        assert r_create_bomb.status_code == 400
        assert "YAML anchors/aliases are not allowed" in r_create_bomb.text

        r_val_merge = client.post(
            "/api/services/cloudformation/templates/validate",
            json={"templateBody": merge_yaml},
        )
        assert r_val_merge.status_code == 400

        # Wire proxy ValidateTemplate / CreateStack reject anchor/alias bomb with 400 XML ValidationError
        import urllib.parse

        for action in ("ValidateTemplate", "CreateStack"):
            form = urllib.parse.urlencode(
                {
                    "Action": action,
                    "Version": "2010-05-15",
                    "StackName": "wire-bomb",
                    "TemplateBody": bomb_yaml,
                }
            )
            r_wire = client.post(
                "/",
                headers={
                    "Authorization": _sigv4("cloudformation", "test"),
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                content=form,
            )
            assert r_wire.status_code == 400, f"Expected 400 for wire {action}, got {r_wire.status_code}"
            assert "ValidationError" in r_wire.text
            assert "YAML anchors/aliases are not allowed" in r_wire.text

        # Oversized templateBody on create/update stack rejected with 400 (max_length=256KB)
        oversized = "x" * (256 * 1024 + 10)
        assert (
            client.post(
                "/api/services/cloudformation/stacks",
                json={"stackName": "too-big", "templateBody": oversized},
            ).status_code
            == 400
        )

        # 2. SSM wire-proxy WithDecryption=False redacts SecureString to "[encrypted]"
        cmk = client.post("/api/services/kms/keys", json={"description": "wave3-reg-cmk"}).json()
        cmk_id = cmk["keyId"]
        cmk_arn = cmk["arn"]
        assert (
            client.put(
                "/api/services/ssm/parameters",
                json={
                    "name": "/reg/secret",
                    "value": "PLAIN_MUST_NOT_LEAK_987",
                    "type": "SecureString",
                    "keyId": cmk_id,
                },
            ).status_code
            == 200
        )

        for op, payload in [
            ("GetParameter", {"Name": "/reg/secret", "WithDecryption": False}),
            ("GetParameters", {"Names": ["/reg/secret"], "WithDecryption": False}),
            ("GetParametersByPath", {"Path": "/reg", "Recursive": True, "WithDecryption": False}),
            ("GetParameterHistory", {"Name": "/reg/secret", "WithDecryption": False}),
        ]:
            r_ssm = client.post(
                "/",
                headers={
                    "Authorization": _sigv4("ssm", "test"),
                    "X-Amz-Target": f"AmazonSSM.{op}",
                    "Content-Type": "application/x-amz-json-1.1",
                },
                content=json.dumps(payload),
            )
            assert r_ssm.status_code == 200, f"SSM {op} failed: {r_ssm.text}"
            assert "PLAIN_MUST_NOT_LEAK_987" not in r_ssm.text, f"Plaintext leaked in {op}!"
            assert "kms:" not in r_ssm.text, f"Moto kms:<key>:<val> leaked in {op}!"
            parsed = r_ssm.json()
            if op == "GetParameter":
                assert parsed["Parameter"]["Value"] == "[encrypted]"
            else:
                assert parsed["Parameters"][0]["Value"] == "[encrypted]"

        # Console list_parameters(path=..., withDecryption=True) enforces kms:Decrypt BEFORE decrypting
        ssm_no_kms_arn, ssm_no_kms_ak = _create_user_with_policy(
            client,
            "reg-ssm-no-kms",
            [
                {
                    "Effect": "Allow",
                    "Action": ["ssm:GetParametersByPath", "ssm:GetParameter"],
                    "Resource": "*",
                }
            ],
        )
        r_path_deny = client.get(
            "/api/services/ssm/parameters",
            params={"path": "/reg", "recursive": True, "withDecryption": True},
            headers={"X-Sim-Principal-Arn": ssm_no_kms_arn},
        )
        assert r_path_deny.status_code == 403
        assert "kms:Decrypt" in r_path_deny.json()["detail"]["message"]

        # 3. Secrets Manager CMK-backed GetSecretValue denied without kms:Decrypt (Console 403 + wire proxy)
        assert (
            client.post(
                "/api/services/secretsmanager/secrets",
                json={
                    "name": "reg/cmk-secret",
                    "secretString": "SM_CMK_SECRET_XYZ",
                    "kmsKeyId": cmk_id,
                },
            ).status_code
            == 200
        )
        sm_no_kms_arn, sm_no_kms_ak = _create_user_with_policy(
            client,
            "reg-sm-no-kms",
            [{"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"], "Resource": "*"}],
        )
        r_sm_console_deny = client.get(
            "/api/services/secretsmanager/secrets/value",
            params={"secretId": "reg/cmk-secret"},
            headers={"X-Sim-Principal-Arn": sm_no_kms_arn},
        )
        assert r_sm_console_deny.status_code == 403
        assert "kms:Decrypt" in r_sm_console_deny.json()["detail"]["message"]
        assert "SM_CMK_SECRET_XYZ" not in r_sm_console_deny.text

        r_sm_wire_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("secretsmanager", sm_no_kms_ak),
                "X-Amz-Target": "secretsmanager.GetSecretValue",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"SecretId": "reg/cmk-secret"}),
        )
        assert r_sm_wire_deny.status_code in (400, 403)
        assert "AccessDeniedException" in r_sm_wire_deny.text
        assert "kms:Decrypt" in r_sm_wire_deny.text
        assert "SM_CMK_SECRET_XYZ" not in r_sm_wire_deny.text

        # Grant kms:Decrypt + key policy -> succeeds on both Console API and wire proxy
        client.put(
            f"/api/services/kms/keys/{cmk_id}/policy",
            json={
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                            "Action": "kms:*",
                            "Resource": "*",
                        }
                    ],
                }
            },
        )
        sm_with_kms_arn, sm_with_kms_ak = _create_user_with_policy(
            client,
            "reg-sm-with-kms",
            [
                {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"], "Resource": "*"},
                {"Effect": "Allow", "Action": ["kms:Decrypt"], "Resource": cmk_arn},
            ],
        )
        r_sm_ok = client.get(
            "/api/services/secretsmanager/secrets/value",
            params={"secretId": "reg/cmk-secret"},
            headers={"X-Sim-Principal-Arn": sm_with_kms_arn},
        )
        assert r_sm_ok.status_code == 200
        assert r_sm_ok.json()["secretString"] == "SM_CMK_SECRET_XYZ"

        r_sm_wire_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("secretsmanager", sm_with_kms_ak),
                "X-Amz-Target": "secretsmanager.GetSecretValue",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"SecretId": "reg/cmk-secret"}),
        )
        assert r_sm_wire_ok.status_code == 200
        assert r_sm_wire_ok.json()["SecretString"] == "SM_CMK_SECRET_XYZ"

        # 4. S3 + '/' request with Action + recognized non-S3 Version rejected with 400 InvalidRequest
        r_s3_confusion = client.post(
            "/",
            headers={
                "Authorization": _sigv4("s3", "test"),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=ListStacks&Version=2010-05-15",
        )
        assert r_s3_confusion.status_code == 400
        assert "InvalidRequest" in r_s3_confusion.text

        # 5. monitoring query form collects all AlarmNames.member.* into IAM checks
        r_cw_multi = client.post(
            "/",
            headers={
                "Authorization": _sigv4("monitoring", sm_no_kms_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=DescribeAlarms&Version=2010-08-01&AlarmNames.member.1=a1&AlarmNames.member.2=a2",
        )
        assert r_cw_multi.status_code == 403
        assert "alarm:a1" in r_cw_multi.text
