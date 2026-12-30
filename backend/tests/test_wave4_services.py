"""Wave 4 services integration tests: Route 53, RDS, ECR, ECS, and Cognito User Pools.

Covers CRUD, global Route 53 behavior, RDS/Cognito secret redaction in CloudTrail & search,
ECR IAM policy JSON validation & synthetic images, ECS Fargate/container-memory Moto 5.2.7
workarounds & IAM role references, Cognito USER_PASSWORD_AUTH & ADMIN_USER_PASSWORD_AUTH
JWT claim decoding, fail-closed IAM enforcement + Decision Trace, wire-protocol proxy parity
& cross-service routing guards (especially S3 vs /2013-04-01/ Route 53), and system
health/dashboard/search integration (22 services).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _sigv4(service: str, access_key: str = "test", region: str = "us-east-1") -> str:
    return (
        f"AWS4-HMAC-SHA256 Credential={access_key}/20261224/{region}/{service}/aws4_request, "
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


def test_wave4_route53_global_records_and_iam(sim_env):
    with TestClient(app) as client:
        # Create public hosted zone while requesting eu-west-1 — must still be global (us-east-1)
        hz_resp = client.post(
            "/api/services/route53/hosted-zones",
            headers={"X-Sim-Region": "eu-west-1"},
            json={"name": "example.sim", "comment": "Public DNS", "privateZone": False},
        )
        assert hz_resp.status_code == 200, hz_resp.text
        hz_data = hz_resp.json()
        assert hz_data["global"] is True
        assert hz_data["region"] == "us-east-1"
        assert hz_data["requestedRegion"] == "eu-west-1"
        hz_id = hz_data["hostedZone"]["id"]
        hz_arn = hz_data["hostedZone"]["arn"]
        assert hz_arn == f"arn:aws:route53:::hostedzone/{hz_id}"

        # Visible from another region as well
        listed = client.get(
            "/api/services/route53/hosted-zones",
            headers={"X-Sim-Region": "ap-northeast-1"},
        )
        assert listed.status_code == 200
        assert listed.json()["region"] == "us-east-1"
        assert any(z["id"] == hz_id for z in listed.json()["hostedZones"])

        # Create private hosted zone
        priv = client.post(
            "/api/services/route53/hosted-zones",
            json={"name": "internal.sim", "comment": "Private DNS", "privateZone": True},
        )
        assert priv.status_code == 200
        assert priv.json()["hostedZone"]["privateZone"] is True
        priv_id = priv.json()["hostedZone"]["id"]

        # Record types: A, AAAA, CNAME, TXT, MX, ALIAS
        records_to_add = [
            {"action": "UPSERT", "name": "api.example.sim", "type": "A", "ttl": 60, "values": ["10.0.0.1"]},
            {"action": "UPSERT", "name": "v6.example.sim", "type": "AAAA", "ttl": 60, "values": ["2001:db8::1"]},
            {"action": "UPSERT", "name": "www.example.sim", "type": "CNAME", "ttl": 300, "values": ["api.example.sim"]},
            {"action": "UPSERT", "name": "example.sim", "type": "TXT", "ttl": 300, "values": ["v=spf1 -all"]},
            {"action": "UPSERT", "name": "example.sim", "type": "MX", "ttl": 300, "values": ["10 mail.example.sim"]},
            {
                "action": "UPSERT",
                "name": "app.example.sim",
                "type": "ALIAS",
                "aliasTarget": {
                    "hostedZoneId": hz_id,
                    "dnsName": "api.example.sim",
                    "evaluateTargetHealth": False,
                },
            },
            {
                "action": "UPSERT",
                "name": "app6.example.sim",
                "type": "AAAA",
                "aliasTarget": {
                    "hostedZoneId": hz_id,
                    "dnsName": "v6.example.sim",
                    "evaluateTargetHealth": False,
                },
            },
        ]
        for rec in records_to_add:
            r = client.post(f"/api/services/route53/hosted-zones/{hz_id}/records", json=rec)
            assert r.status_code == 200, f"{rec}: {r.text}"

        # Get hosted zone + record sets
        detail = client.get(f"/api/services/route53/hosted-zones/{hz_id}")
        assert detail.status_code == 200
        rrs = detail.json()["recordSets"]
        assert any(r["type"] == "A" and r["name"] == "api.example.sim." for r in rrs)
        assert any(r["type"] == "AAAA" and r["name"] == "v6.example.sim." for r in rrs)
        assert any(r["type"] == "CNAME" and r["name"] == "www.example.sim." for r in rrs)
        assert any(r["type"] == "TXT" and '"v=spf1 -all"' in r["values"] for r in rrs)
        assert any(r["type"] == "MX" and r["values"] == ["10 mail.example.sim"] for r in rrs)
        assert any(r["isAlias"] is True and r["type"] == "A" and r["name"] == "app.example.sim." for r in rrs)
        assert any(r["isAlias"] is True and r["type"] == "AAAA" and r["name"] == "app6.example.sim." for r in rrs)

        # Cannot delete non-empty hosted zone
        del_fail = client.delete(f"/api/services/route53/hosted-zones/{hz_id}")
        assert del_fail.status_code == 400

        # IAM scoped user: can manage hz_id, denied on priv_id
        user_arn, _ = _create_user_with_policy(
            client,
            "r53-scoped",
            [
                {
                    "Effect": "Allow",
                    "Action": ["route53:GetHostedZone", "route53:ListResourceRecordSets", "route53:ChangeResourceRecordSets"],
                    "Resource": hz_arn,
                }
            ],
        )
        assert (
            client.get(
                f"/api/services/route53/hosted-zones/{hz_id}",
                headers={"X-Sim-Principal-Arn": user_arn},
            ).status_code
            == 200
        )
        denied_list = client.get(
            "/api/services/route53/hosted-zones",
            headers={"X-Sim-Principal-Arn": user_arn},
        )
        assert denied_list.status_code == 403
        assert denied_list.json()["detail"]["decision"] == "IMPLICIT_DENY"
        assert "trace" in denied_list.json()["detail"]

        denied_priv = client.get(
            f"/api/services/route53/hosted-zones/{priv_id}",
            headers={"X-Sim-Principal-Arn": user_arn},
        )
        assert denied_priv.status_code == 403

        # Delete non-default records and then delete zone
        for rec in records_to_add:
            del_rec = dict(rec, action="DELETE")
            r = client.post(f"/api/services/route53/hosted-zones/{hz_id}/records", json=del_rec)
            assert r.status_code == 200, r.text
        assert client.delete(f"/api/services/route53/hosted-zones/{hz_id}").status_code == 200
        assert client.delete(f"/api/services/route53/hosted-zones/{priv_id}").status_code == 200


def test_wave4_rds_lifecycle_redaction_and_iam(sim_env):
    secret_pw = "UltraSecretRdsPw!9876"
    with TestClient(app) as client:
        created = client.post(
            "/api/services/rds/instances",
            json={
                "dbInstanceIdentifier": "orders-db",
                "dbInstanceClass": "db.t3.micro",
                "engine": "postgres",
                "masterUsername": "pgadmin",
                "masterUserPassword": secret_pw,
                "allocatedStorage": 20,
                "publiclyAccessible": False,
                "storageEncrypted": True,
            },
        )
        assert created.status_code == 200, created.text
        db_obj = created.json()
        assert db_obj["dbInstanceIdentifier"] == "orders-db"
        assert db_obj["storageEncrypted"] is True
        assert db_obj["publiclyAccessible"] is False
        assert db_obj["engineVersion"] == "16.4"
        assert secret_pw not in json.dumps(db_obj)

        # Describe & list must never contain password
        desc = client.get("/api/services/rds/instances/orders-db")
        assert desc.status_code == 200
        assert secret_pw not in desc.text
        listed = client.get("/api/services/rds/instances")
        assert listed.status_code == 200
        assert secret_pw not in listed.text
        assert len(listed.json()["instances"]) == 1

        # Stop -> Start -> Reboot
        stopped = client.post("/api/services/rds/instances/orders-db/stop")
        assert stopped.status_code == 200
        assert stopped.json()["status"] == "stopped"
        started = client.post("/api/services/rds/instances/orders-db/start")
        assert started.status_code == 200
        assert started.json()["status"] == "available"
        rebooted = client.post("/api/services/rds/instances/orders-db/reboot")
        assert rebooted.status_code == 200

        # Snapshots CRUD
        snap = client.post(
            "/api/services/rds/snapshots",
            json={"dbSnapshotIdentifier": "orders-snap-1", "dbInstanceIdentifier": "orders-db"},
        )
        assert snap.status_code == 200
        assert snap.json()["dbSnapshotIdentifier"] == "orders-snap-1"
        snaps = client.get("/api/services/rds/snapshots", params={"dbInstanceIdentifier": "orders-db"})
        assert snaps.status_code == 200
        assert any(s["dbSnapshotIdentifier"] == "orders-snap-1" for s in snaps.json()["snapshots"])
        assert client.delete("/api/services/rds/snapshots/orders-snap-1").status_code == 200

        # IAM deny check
        user_arn, _ = _create_user_with_policy(
            client,
            "rds-readonly",
            [{"Effect": "Allow", "Action": "rds:DescribeDBInstances", "Resource": "*"}],
        )
        assert (
            client.get(
                "/api/services/rds/instances",
                headers={"X-Sim-Principal-Arn": user_arn},
            ).status_code
            == 200
        )
        denied_del = client.delete(
            "/api/services/rds/instances/orders-db",
            headers={"X-Sim-Principal-Arn": user_arn},
        )
        assert denied_del.status_code == 403
        assert denied_del.json()["detail"]["code"] == "AccessDenied"

        # skipFinalSnapshot=false without finalDBSnapshotIdentifier -> 400
        bad_del = client.delete("/api/services/rds/instances/orders-db", params={"skipFinalSnapshot": "false"})
        assert bad_del.status_code == 400

        # Delete cleanly
        ok_del = client.delete("/api/services/rds/instances/orders-db", params={"skipFinalSnapshot": "true"})
        assert ok_del.status_code == 200

        # CloudTrail & search must NEVER contain masterUserPassword
        events = client.get("/api/services/cloudtrail/events", params={"eventSource": "rds.amazonaws.com"}).json()["events"]
        assert len(events) > 0
        assert secret_pw not in json.dumps(events)
        search = client.get("/api/search", params={"q": secret_pw}).json()["resources"]
        assert search == []


def test_wave4_ecr_policy_validation_images_and_iam(sim_env):
    with TestClient(app) as client:
        # Create repo with nested name
        repo = client.post(
            "/api/services/ecr/repositories",
            json={
                "repositoryName": "platform/web-api",
                "imageTagMutability": "IMMUTABLE",
                "scanOnPush": True,
            },
        )
        assert repo.status_code == 200, repo.text
        r_data = repo.json()
        assert r_data["imageTagMutability"] == "IMMUTABLE"
        assert r_data["scanOnPush"] is True

        # List repositories
        repos = client.get("/api/services/ecr/repositories").json()["repositories"]
        assert len(repos) == 1
        assert repos[0]["repositoryName"] == "platform/web-api"

        # Put synthetic image manifest & list images
        put_img = client.post(
            "/api/services/ecr/repositories/platform/web-api/images",
            json={"imageTag": "v1.2.3"},
        )
        assert put_img.status_code == 200, put_img.text
        assert put_img.json()["imageDigest"].startswith("sha256:")
        imgs = client.get("/api/services/ecr/repositories/platform/web-api/images").json()["images"]
        assert len(imgs) == 1
        assert "v1.2.3" in imgs[0]["imageTags"]

        # Missing policy -> 200 with hasPolicy: false
        missing_pol = client.get("/api/services/ecr/repositories/platform/web-api/policy")
        assert missing_pol.status_code == 200, missing_pol.text
        assert missing_pol.json() == {
            "hasPolicy": False,
            "repositoryName": "platform/web-api",
            "policyText": None,
            "policy": None,
        }

        # Path traversal rejected with 400
        assert (
            client.post(
                "/api/services/ecr/repositories",
                json={"repositoryName": "team/../evil"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/ecr/repositories",
                json={"repositoryName": "/leading-slash"},
            ).status_code
            == 400
        )
        assert client.get("/api/services/ecr/repositories/team%2F..%2Fevil/images").status_code == 400
        assert client.get("/api/services/ecr/repositories/team%2F%2e%2e%2Fevil/policy").status_code == 400

        # Invalid repository policy JSON / schema / >10 KB rejected with 400
        oversized_pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "A" * 10500,
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "ecr:BatchGetImage",
                }
            ],
        }
        for bad_pol in (
            "not-json{",
            {"Version": "1999-01-01", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "ecr:BatchGetImage"}]},
            {"Version": "2012-10-17", "Statement": []},
            {"Version": "2012-10-17", "Statement": [{"Effect": "Maybe", "Principal": "*", "Action": "ecr:BatchGetImage"}]},
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "ecr:BatchGetImage"}]},
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": []}]},
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": 123}, "Action": "ecr:BatchGetImage"}]},
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "ecr:BatchGetImage", "Condition": "bad"}]},
            oversized_pol,
            json.dumps(oversized_pol),
        ):
            r = client.put(
                "/api/services/ecr/repositories/platform/web-api/policy",
                json={"policyText": bad_pol},
            )
            assert r.status_code == 400, f"Expected 400 for bad policy, got {r.status_code}: {r.text}"

        # Oversized manifest (>256 KB) rejected
        big_manifest = "x" * (262144 + 1)
        assert (
            client.post(
                "/api/services/ecr/repositories/platform/web-api/images",
                json={"imageTag": "big", "imageManifest": big_manifest},
            ).status_code
            in (400, 422)
        )

        # Valid policy set/get/delete
        valid_pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowAccountPull",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": ["ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"],
                }
            ],
        }
        set_p = client.put(
            "/api/services/ecr/repositories/platform/web-api/policy",
            json={"policyText": valid_pol},
        )
        assert set_p.status_code == 200
        got_p = client.get("/api/services/ecr/repositories/platform/web-api/policy")
        assert got_p.status_code == 200
        assert got_p.json()["hasPolicy"] is True
        assert got_p.json()["policy"]["Statement"][0]["Sid"] == "AllowAccountPull"

        # ECR repository policy explicit Deny MUST override identity Allow!
        power_arn, _ = _create_user_with_policy(
            client,
            "ecr-power",
            [{"Effect": "Allow", "Action": "ecr:*", "Resource": "*"}],
        )
        assert (
            client.get(
                "/api/services/ecr/repositories/platform/web-api/images",
                headers={"X-Sim-Principal-Arn": power_arn},
            ).status_code
            == 200
        )
        deny_pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DenyPowerImages",
                    "Effect": "Deny",
                    "Principal": {"AWS": power_arn},
                    "Action": ["ecr:DescribeImages", "ecr:PutImage"],
                }
            ],
        }
        assert (
            client.put(
                "/api/services/ecr/repositories/platform/web-api/policy",
                json={"policyText": deny_pol},
            ).status_code
            == 200
        )
        denied_imgs = client.get(
            "/api/services/ecr/repositories/platform/web-api/images",
            headers={"X-Sim-Principal-Arn": power_arn},
        )
        assert denied_imgs.status_code == 403
        assert denied_imgs.json()["detail"]["decision"] == "EXPLICIT_DENY"
        denied_put = client.post(
            "/api/services/ecr/repositories/platform/web-api/images",
            headers={"X-Sim-Principal-Arn": power_arn},
            json={"imageTag": "blocked"},
        )
        assert denied_put.status_code == 403
        assert denied_put.json()["detail"]["decision"] == "EXPLICIT_DENY"

        # IAM deny check
        user_arn, _ = _create_user_with_policy(
            client,
            "ecr-viewer",
            [{"Effect": "Allow", "Action": ["ecr:DescribeRepositories", "ecr:DescribeImages"], "Resource": "*"}],
        )
        assert (
            client.get(
                "/api/services/ecr/repositories",
                headers={"X-Sim-Principal-Arn": user_arn},
            ).status_code
            == 200
        )
        assert (
            client.delete(
                "/api/services/ecr/repositories/platform/web-api/policy",
                headers={"X-Sim-Principal-Arn": user_arn},
            ).status_code
            == 403
        )

        # Delete policy & repository
        assert client.delete("/api/services/ecr/repositories/platform/web-api/policy").status_code == 200
        assert client.delete("/api/services/ecr/repositories/platform/web-api", params={"force": "true"}).status_code == 200


def test_wave4_ecs_roles_fargate_workaround_and_iam(sim_env):
    with TestClient(app) as client:
        # Create IAM roles referenced by task definition
        exec_role = client.post(
            "/api/services/iam/roles",
            json={
                "roleName": "ecsExecRole",
                "assumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}],
                },
            },
        ).json()["arn"]
        task_role = client.post(
            "/api/services/iam/roles",
            json={
                "roleName": "ecsTaskRole",
                "assumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}],
                },
            },
        ).json()["arn"]

        # Create cluster
        cl = client.post("/api/services/ecs/clusters", json={"clusterName": "app-cluster"})
        assert cl.status_code == 200
        assert cl.json()["clusterName"] == "app-cluster"

        # Register task definition WITHOUT container memory/cpu (tests Moto 5.2.7 workaround)
        td = client.post(
            "/api/services/ecs/task-definitions",
            json={
                "family": "worker",
                "cpu": "256",
                "memory": "512",
                "requiresCompatibilities": ["FARGATE"],
                "executionRoleArn": exec_role,
                "taskRoleArn": task_role,
                "containerDefinitions": [{"name": "worker", "image": "123456789012.dkr.ecr.us-east-1.amazonaws.com/worker:latest"}],
            },
        )
        assert td.status_code == 200, td.text
        td_data = td.json()
        td_arn = td_data["taskDefinitionArn"]
        assert td_data["executionRoleArn"] == exec_role
        assert td_data["taskRoleArn"] == task_role
        assert td_data["containerDefinitions"][0]["memory"] == 512

        # List & describe task definitions
        assert len(client.get("/api/services/ecs/task-definitions").json()["taskDefinitions"]) == 1
        assert client.get(f"/api/services/ecs/task-definitions/worker:1").status_code == 200

        # Create / list / update / delete service
        svc = client.post(
            "/api/services/ecs/clusters/app-cluster/services",
            json={"serviceName": "worker-svc", "taskDefinition": td_arn, "desiredCount": 2},
        )
        assert svc.status_code == 200, svc.text
        assert svc.json()["desiredCount"] == 2
        upd = client.put(
            "/api/services/ecs/clusters/app-cluster/services/worker-svc",
            json={"desiredCount": 4},
        )
        assert upd.status_code == 200
        assert upd.json()["desiredCount"] == 4
        assert len(client.get("/api/services/ecs/clusters/app-cluster/services").json()["services"]) == 1

        # Run task (auto-subnet + Fargate + container memory defaults) & stop task
        run_r = client.post(
            "/api/services/ecs/clusters/app-cluster/tasks/run",
            json={"taskDefinition": td_arn, "count": 1},
        )
        assert run_r.status_code == 200, run_r.text
        tasks = run_r.json()["tasks"]
        assert len(tasks) == 1
        task_arn = tasks[0]["taskArn"]
        assert tasks[0]["lastStatus"] == "RUNNING"

        listed_t = client.get("/api/services/ecs/clusters/app-cluster/tasks").json()["tasks"]
        assert any(t["taskArn"] == task_arn for t in listed_t)

        stopped_t = client.post(
            "/api/services/ecs/clusters/app-cluster/tasks/stop",
            json={"task": task_arn, "reason": "wave4 test"},
        )
        assert stopped_t.status_code == 200
        assert stopped_t.json()["task"]["lastStatus"] == "STOPPED"

        # IAM deny check
        user_arn, _ = _create_user_with_policy(
            client,
            "ecs-reader",
            [{"Effect": "Allow", "Action": ["ecs:ListClusters", "ecs:DescribeClusters"], "Resource": "*"}],
        )
        assert (
            client.get(
                "/api/services/ecs/clusters",
                headers={"X-Sim-Principal-Arn": user_arn},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/ecs/clusters/app-cluster/tasks/run",
                headers={"X-Sim-Principal-Arn": user_arn},
                json={"taskDefinition": td_arn, "count": 1},
            ).status_code
            == 403
        )

        # list_task_definitions returns ARN-only when caller lacks ecs:DescribeTaskDefinition
        td_list_only_arn, _ = _create_user_with_policy(
            client,
            "ecs-td-list-only",
            [{"Effect": "Allow", "Action": ["ecs:ListTaskDefinitions"], "Resource": "*"}],
        )
        td_limited = client.get(
            "/api/services/ecs/task-definitions",
            headers={"X-Sim-Principal-Arn": td_list_only_arn},
        )
        assert td_limited.status_code == 200
        assert td_limited.json()["taskDefinitions"] == []
        assert td_arn in td_limited.json()["taskDefinitionArns"]

        # Clean up
        assert client.delete("/api/services/ecs/clusters/app-cluster/services/worker-svc").status_code == 200
        assert client.delete(f"/api/services/ecs/task-definitions/worker:1").status_code == 200
        assert client.delete("/api/services/ecs/clusters/app-cluster").status_code == 200


def test_wave4_cognito_auth_claims_redaction_and_iam(sim_env):
    temp_pw = "TempCognitoPass!123"
    perm_pw = "PermCognitoPass!456"
    with TestClient(app) as client:
        pool = client.post("/api/services/cognito/pools", json={"poolName": "sim-users"})
        assert pool.status_code == 200, pool.text
        pool_id = pool.json()["id"]
        assert len(client.get("/api/services/cognito/pools").json()["userPools"]) == 1
        assert client.get(f"/api/services/cognito/pools/{pool_id}").status_code == 200

        # Confidential app client (with ClientSecret) & public app client
        conf_client = client.post(
            f"/api/services/cognito/pools/{pool_id}/clients",
            json={"clientName": "backend-confidential", "generateSecret": True},
        )
        assert conf_client.status_code == 200
        conf_data = conf_client.json()
        conf_id = conf_data["clientId"]
        conf_secret = conf_data["clientSecret"]
        assert conf_secret

        pub_client = client.post(
            f"/api/services/cognito/pools/{pool_id}/clients",
            json={"clientName": "spa-public", "generateSecret": False},
        )
        assert pub_client.status_code == 200
        pub_id = pub_client.json()["clientId"]

        # List clients must NEVER return clientSecret
        clients_list = client.get(f"/api/services/cognito/pools/{pool_id}/clients").json()
        assert len(clients_list["clients"]) == 2
        assert conf_secret not in json.dumps(clients_list)

        # Create user with temporary password & verify challenge
        usr = client.post(
            f"/api/services/cognito/pools/{pool_id}/users",
            json={"username": "alice", "email": "alice@example.sim", "temporaryPassword": temp_pw},
        )
        assert usr.status_code == 200
        assert temp_pw not in usr.text

        chal = client.post(
            f"/api/services/cognito/pools/{pool_id}/auth",
            json={
                "clientId": conf_id,
                "username": "alice",
                "password": temp_pw,
                "authFlow": "ADMIN_USER_PASSWORD_AUTH",
            },
        )
        assert chal.status_code == 200
        assert chal.json()["authenticated"] is False
        assert chal.json()["challengeName"] == "NEW_PASSWORD_REQUIRED"

        # Groups CRUD & membership
        grp = client.post(
            f"/api/services/cognito/pools/{pool_id}/groups",
            json={"groupName": "admins", "description": "Platform admins"},
        )
        assert grp.status_code == 200
        assert len(client.get(f"/api/services/cognito/pools/{pool_id}/groups").json()["groups"]) == 1
        assert (
            client.post(
                f"/api/services/cognito/pools/{pool_id}/groups/admins/users",
                json={"username": "alice"},
            ).status_code
            == 200
        )

        # Set permanent password and authenticate via BOTH ADMIN_USER_PASSWORD_AUTH (with secret) & USER_PASSWORD_AUTH
        assert (
            client.post(
                f"/api/services/cognito/pools/{pool_id}/users/alice/password",
                json={"password": perm_pw, "permanent": True},
            ).status_code
            == 200
        )
        auth_admin = client.post(
            f"/api/services/cognito/pools/{pool_id}/auth",
            json={
                "clientId": conf_id,
                "username": "alice",
                "password": perm_pw,
                "authFlow": "ADMIN_USER_PASSWORD_AUTH",
            },
        )
        assert auth_admin.status_code == 200, auth_admin.text
        aa_data = auth_admin.json()
        assert aa_data["authenticated"] is True
        assert aa_data["idTokenClaims"]["cognito:username"] == "alice"
        assert "admins" in aa_data["idTokenClaims"].get("cognito:groups", [])

        auth_user = client.post(
            f"/api/services/cognito/pools/{pool_id}/auth",
            json={
                "clientId": pub_id,
                "username": "alice",
                "password": perm_pw,
                "authFlow": "USER_PASSWORD_AUTH",
            },
        )
        assert auth_user.status_code == 200, auth_user.text
        assert auth_user.json()["authenticated"] is True
        assert auth_user.json()["idTokenClaims"]["cognito:username"] == "alice"

        # IAM deny check
        user_arn, _ = _create_user_with_policy(
            client,
            "cog-viewer",
            [{"Effect": "Allow", "Action": ["cognito-idp:ListUserPools"], "Resource": "*"}],
        )
        assert (
            client.get(
                "/api/services/cognito/pools",
                headers={"X-Sim-Principal-Arn": user_arn},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/services/cognito/pools/{pool_id}/users",
                headers={"X-Sim-Principal-Arn": user_arn},
                json={"username": "bob", "email": "bob@example.sim", "temporaryPassword": "BobTempPassword!1"},
            ).status_code
            == 403
        )

        # Permanent-password create MUST enforce cognito-idp:AdminSetUserPassword
        creator_arn, _ = _create_user_with_policy(
            client,
            "cog-creator-only",
            [{"Effect": "Allow", "Action": ["cognito-idp:AdminCreateUser"], "Resource": "*"}],
        )
        perm_denied = client.post(
            f"/api/services/cognito/pools/{pool_id}/users",
            headers={"X-Sim-Principal-Arn": creator_arn},
            json={
                "username": "carol",
                "email": "carol@example.sim",
                "temporaryPassword": "CarolTempPassword!1",
                "permanent": True,
            },
        )
        assert perm_denied.status_code == 403
        # Ensure carol was NOT created before the permission check failed
        pool_users = client.get(f"/api/services/cognito/pools/{pool_id}/users").json()["users"]
        assert not any(u["username"] == "carol" for u in pool_users)

        # USER_PASSWORD_AUTH enforces cognito-idp:InitiateAuth (not AdminInitiateAuth)
        admin_auth_only_arn, _ = _create_user_with_policy(
            client,
            "cog-admin-auth-only",
            [{"Effect": "Allow", "Action": ["cognito-idp:AdminInitiateAuth"], "Resource": "*"}],
        )
        assert (
            client.post(
                f"/api/services/cognito/pools/{pool_id}/auth",
                headers={"X-Sim-Principal-Arn": admin_auth_only_arn},
                json={
                    "clientId": pub_id,
                    "username": "alice",
                    "password": perm_pw,
                    "authFlow": "USER_PASSWORD_AUTH",
                },
            ).status_code
            == 403
        )
        user_auth_only_arn, _ = _create_user_with_policy(
            client,
            "cog-user-auth-only",
            [{"Effect": "Allow", "Action": ["cognito-idp:InitiateAuth"], "Resource": "*"}],
        )
        assert (
            client.post(
                f"/api/services/cognito/pools/{pool_id}/auth",
                headers={"X-Sim-Principal-Arn": user_auth_only_arn},
                json={
                    "clientId": pub_id,
                    "username": "alice",
                    "password": perm_pw,
                    "authFlow": "USER_PASSWORD_AUTH",
                },
            ).status_code
            == 200
        )

        # CloudTrail & search must NEVER leak temporaryPassword, password, or ClientSecret
        events = client.get(
            "/api/services/cloudtrail/events",
            params={"eventSource": "cognito-idp.amazonaws.com"},
        ).json()["events"]
        events_dump = json.dumps(events)
        assert len(events) > 0
        for secret_val in (temp_pw, perm_pw, conf_secret):
            assert secret_val not in events_dump
            assert client.get("/api/search", params={"q": secret_val}).json()["resources"] == []

        # Clean up
        assert client.delete(f"/api/services/cognito/pools/{pool_id}/groups/admins/users/alice").status_code == 200
        assert client.delete(f"/api/services/cognito/pools/{pool_id}/groups/admins").status_code == 200
        assert client.delete(f"/api/services/cognito/pools/{pool_id}/users/alice").status_code == 200
        assert client.delete(f"/api/services/cognito/pools/{pool_id}/clients/{conf_id}").status_code == 200
        assert client.delete(f"/api/services/cognito/pools/{pool_id}/clients/{pub_id}").status_code == 200
        assert client.delete(f"/api/services/cognito/pools/{pool_id}").status_code == 200


def test_wave4_wire_proxy_parity_and_routing_guards(sim_env):
    with TestClient(app) as client:
        # Prepare IAM users
        _, r53_ak = _create_user_with_policy(
            client,
            "proxy-r53",
            [{"Effect": "Allow", "Action": ["route53:ListHostedZones", "route53:CreateHostedZone"], "Resource": "*"}],
        )
        _, rds_ak = _create_user_with_policy(
            client,
            "proxy-rds",
            [{"Effect": "Allow", "Action": "rds:DescribeDBInstances", "Resource": "*"}],
        )
        _, ecr_ak = _create_user_with_policy(
            client,
            "proxy-ecr",
            [{"Effect": "Allow", "Action": "ecr:DescribeRepositories", "Resource": "*"}],
        )
        _, ecs_ak = _create_user_with_policy(
            client,
            "proxy-ecs",
            [{"Effect": "Allow", "Action": "ecs:ListClusters", "Resource": "*"}],
        )
        _, cog_ak = _create_user_with_policy(
            client,
            "proxy-cog",
            [{"Effect": "Allow", "Action": "cognito-idp:ListUserPools", "Resource": "*"}],
        )
        assert client.post("/api/services/iam/users", json={"userName": "proxy-deny-all"}).status_code == 200
        deny_ak = client.post("/api/services/iam/users/proxy-deny-all/access-keys").json()["accessKeyId"]

        # 1. Cross-service routing guards (must return 400 InvalidRequest)
        assert (
            client.get(
                "/2013-04-01/hostedzone",
                headers={"Authorization": _sigv4("s3", r53_ak)},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/",
                headers={
                    "Authorization": _sigv4("route53", r53_ak),
                    "X-Amz-Target": "AWSCognitoIdentityProviderService.ListUserPools",
                },
                content=json.dumps({"MaxResults": 10}),
            ).status_code
            == 400
        )
        assert (
            client.get(
                "/?Action=DescribeDBInstances&Version=2014-10-31",
                headers={"Authorization": _sigv4("s3", rds_ak)},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/",
                headers={
                    "Authorization": _sigv4("rds", rds_ak),
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                content="Action=DescribeDBInstances&Version=2010-05-08",
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/",
                headers={
                    "Authorization": _sigv4("ecr", ecr_ak),
                    "X-Amz-Target": "AmazonEC2ContainerServiceV20141113.ListClusters",
                },
                content="{}",
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/",
                headers={
                    "Authorization": _sigv4("ecs", ecs_ak),
                    "X-Amz-Target": "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories",
                },
                content="{}",
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/",
                headers={
                    "Authorization": _sigv4("cognito-idp", cog_ak),
                    "X-Amz-Target": "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories",
                },
                content="{}",
            ).status_code
            == 400
        )

        # 2. Route 53 REST XML (/2013-04-01/) never swallowed by S3; anonymous & unmapped fail closed
        assert client.get("/2013-04-01/hostedzone").status_code == 403
        assert (
            client.get(
                "/2013-04-01/hostedzone/Z123/unknown",
                headers={"Authorization": _sigv4("route53", r53_ak)},
            ).status_code
            == 403
        )
        r53_list = client.get(
            "/2013-04-01/hostedzone",
            headers={"Authorization": _sigv4("route53", r53_ak, region="eu-west-1")},
        )
        assert r53_list.status_code == 200, r53_list.text
        assert "ListHostedZonesResponse" in r53_list.text
        assert (
            client.get(
                "/2013-04-01/hostedzone",
                headers={"Authorization": _sigv4("route53", deny_ak)},
            ).status_code
            == 403
        )

        # 3. RDS Query Version=2014-10-31
        rds_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("rds", rds_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=DescribeDBInstances&Version=2014-10-31",
        )
        assert rds_ok.status_code == 200, rds_ok.text
        assert "DescribeDBInstancesResponse" in rds_ok.text
        rds_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("rds", deny_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=DescribeDBInstances&Version=2014-10-31",
        )
        assert rds_deny.status_code == 403

        # 4. ECR JSON Target
        ecr_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("ecr", ecr_ak),
                "X-Amz-Target": "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content="{}",
        )
        assert ecr_ok.status_code == 200, ecr_ok.text
        ecr_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("ecr", deny_ak),
                "X-Amz-Target": "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content="{}",
        )
        assert ecr_deny.status_code == 400
        assert "AccessDeniedException" in ecr_deny.text

        # 5. ECS JSON Target
        ecs_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("ecs", ecs_ak),
                "X-Amz-Target": "AmazonEC2ContainerServiceV20141113.ListClusters",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content="{}",
        )
        assert ecs_ok.status_code == 200, ecs_ok.text
        ecs_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("ecs", deny_ak),
                "X-Amz-Target": "AmazonEC2ContainerServiceV20141113.ListClusters",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content="{}",
        )
        assert ecs_deny.status_code == 400
        assert "AccessDeniedException" in ecs_deny.text

        # 6. Cognito IDP JSON Target
        cog_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("cognito-idp", cog_ak),
                "X-Amz-Target": "AWSCognitoIdentityProviderService.ListUserPools",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"MaxResults": 10}),
        )
        assert cog_ok.status_code == 200, cog_ok.text
        cog_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("cognito-idp", deny_ak),
                "X-Amz-Target": "AWSCognitoIdentityProviderService.ListUserPools",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"MaxResults": 10}),
        )
        assert cog_deny.status_code == 400
        assert "AccessDeniedException" in cog_deny.text

        # 7. Fail-closed malformed/non-dict JSON bodies for ecr, ecs, cognito-idp
        for svc, tgt in (
            ("ecr", "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories"),
            ("ecs", "AmazonEC2ContainerServiceV20141113.ListClusters"),
            ("cognito-idp", "AWSCognitoIdentityProviderService.ListUserPools"),
        ):
            for bad_body in ("{bad-json", "[]", '"string"'):
                r = client.post(
                    "/",
                    headers={
                        "Authorization": _sigv4(svc, "test"),
                        "X-Amz-Target": tgt,
                        "Content-Type": "application/x-amz-json-1.1",
                    },
                    content=bad_body,
                )
                assert r.status_code == 400, f"{svc} {bad_body}: {r.status_code}"
                assert "AccessDeniedException" in r.text

        # 8. Plural array enforcement on wire proxy (deny if any target is unauthorized)
        _, ecr_one_ak = _create_user_with_policy(
            client,
            "proxy-ecr-one",
            [
                {
                    "Effect": "Allow",
                    "Action": "ecr:DescribeRepositories",
                    "Resource": "arn:aws:ecr:us-east-1:123456789012:repository/allowed-repo",
                }
            ],
        )
        assert (
            client.post(
                "/",
                headers={
                    "Authorization": _sigv4("ecr", ecr_one_ak),
                    "X-Amz-Target": "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories",
                    "Content-Type": "application/x-amz-json-1.1",
                },
                content=json.dumps({"repositoryNames": ["allowed-repo", "secret-repo"]}),
            ).status_code
            == 400
        )

        # 9. ECS StopTask checks task ARN (matches ecs.py)
        _, ecs_stop_ak = _create_user_with_policy(
            client,
            "proxy-ecs-stop",
            [
                {
                    "Effect": "Allow",
                    "Action": "ecs:StopTask",
                    "Resource": "arn:aws:ecs:us-east-1:123456789012:task/my-cl/allowed-task",
                }
            ],
        )
        stop_denied = client.post(
            "/",
            headers={
                "Authorization": _sigv4("ecs", ecs_stop_ak),
                "X-Amz-Target": "AmazonEC2ContainerServiceV20141113.StopTask",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"cluster": "my-cl", "task": "other-task"}),
        )
        assert stop_denied.status_code == 400
        assert "AccessDeniedException" in stop_denied.text

        # 10. RDS DescribeDBSnapshots with DBInstanceIdentifier checks snapshot:* (matches rds.py)
        _, rds_snap_ak = _create_user_with_policy(
            client,
            "proxy-rds-snap",
            [
                {
                    "Effect": "Allow",
                    "Action": "rds:DescribeDBSnapshots",
                    "Resource": "arn:aws:rds:us-east-1:123456789012:snapshot:*",
                }
            ],
        )
        snap_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("rds", rds_snap_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=DescribeDBSnapshots&Version=2014-10-31&DBInstanceIdentifier=orders-db",
        )
        assert snap_ok.status_code == 200, snap_ok.text


def test_wave4_health_dashboard_and_search(sim_env):
    with TestClient(app) as client:
        assert tuple(int(x) for x in app.version.split(".")) >= (1, 3, 0)
        health = client.get("/api/health").json()
        assert len(health["services"]) >= 22
        for svc in ("route53", "rds", "ecr", "ecs", "cognito-idp"):
            assert svc in health["services"]

        # Seed one resource per Wave 4 service
        client.post("/api/services/route53/hosted-zones", json={"name": "wave4search.sim"})
        client.post(
            "/api/services/rds/instances",
            json={
                "dbInstanceIdentifier": "wave4search-db",
                "masterUsername": "admin",
                "masterUserPassword": "NeverIndexedPassword!1",
            },
        )
        client.post("/api/services/ecr/repositories", json={"repositoryName": "wave4search-repo"})
        client.post("/api/services/ecs/clusters", json={"clusterName": "wave4search-cluster"})
        client.post("/api/services/cognito/pools", json={"poolName": "wave4search-pool"})

        counts = client.get("/api/dashboard").json()["counts"]
        assert counts["hostedZones"] == 1
        assert counts["rdsInstances"] == 1
        assert counts["ecrRepos"] == 1
        assert counts["ecsClusters"] == 1
        assert counts["cognitoPools"] == 1

        results = client.get("/api/search", params={"q": "wave4search"}).json()["resources"]
        types = {r["type"] for r in results}
        assert "Route 53 Hosted Zone" in types
        assert "RDS DB Instance" in types
        assert "ECR Repository" in types
        assert "ECS Cluster" in types
        assert "Cognito User Pool" in types
        assert "NeverIndexedPassword!1" not in json.dumps(results)


def test_wave4_cloudtrail_recursive_redaction(sim_env):
    from app.cloudtrail import record_event

    with TestClient(app) as client:
        ev = record_event(
            event_source="cognito-idp.amazonaws.com",
            event_name="AdminInitiateAuth",
            request_params={
                "username": "alice",
                "nested": {
                    "Password": "secret-nested-pw",
                    "items": [
                        {"clientSecret": "super-secret"},
                        {"sessionToken": "tok-123"},
                        {"SECRET_HASH": "hash-xyz"},
                        {"safeKey": "keep-me"},
                    ],
                },
            },
        )
        dumped = json.dumps(ev)
        for leak in ("secret-nested-pw", "super-secret", "tok-123", "hash-xyz"):
            assert leak not in dumped
        assert "keep-me" in dumped
        assert ev["requestParameters"]["nested"]["Password"] == "[REDACTED]"

        stored = client.get(
            "/api/services/cloudtrail/events",
            params={"eventName": "AdminInitiateAuth"},
        ).json()["events"]
        assert stored
        stored_dump = json.dumps(stored)
        for leak in ("secret-nested-pw", "super-secret", "tok-123", "hash-xyz"):
            assert leak not in stored_dump
