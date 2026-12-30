from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import urllib.parse

from fastapi.testclient import TestClient

from app.cloudtrail import list_events
from app.config import settings
from app.main import app
from app.moto_client import boto_client

REGION = "us-east-1"
ACCT = settings.account_id
ROOT_HEADERS = {"X-Sim-Principal-Arn": settings.root_arn, "X-Sim-Region": REGION}
SYNTH_PW = "TestPass9876!"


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


def _signed_rds_query(
    client: TestClient,
    access_key: str,
    secret_key: str,
    params: dict[str, str] | list[tuple[str, str]],
    *,
    region: str = REGION,
) -> object:
    """Send a synthetic SigV4-signed AWS Query protocol POST for RDS to the wire proxy."""
    if isinstance(params, dict):
        pairs = [("Version", "2014-10-31"), *params.items()]
    else:
        pairs = [("Version", "2014-10-31"), *params]
    body = urllib.parse.urlencode(pairs)
    now = datetime.datetime(2026, 12, 30, 6, 0, 0, tzinfo=datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    cred_scope = f"{date_stamp}/{region}/rds/aws4_request"
    auth = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, "
        f"SignedHeaders=content-type;host;x-amz-date, Signature={'0' * 64}"
    )
    return client.post(
        "/",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "Host": "127.0.0.1:8000",
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_hash,
            "Authorization": auth,
        },
    )


def _create_vpc_and_subnets() -> tuple[str, str, str]:
    ec2 = boto_client("ec2", region=REGION)
    vpc_id = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
    sn1 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.10.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
    sn2 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.10.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
    return vpc_id, sn1, sn2


def test_wave14_version(sim_env):
    assert tuple(int(p) for p in app.version.split(".")) >= (1, 13, 0)


def test_wave14_overview_and_secondary_iam_gating(sim_env):
    _, sn1, sn2 = _create_vpc_and_subnets()
    iam = boto_client("iam")
    role_arn = iam.create_role(
        RoleName="rds-proxy-ov-role",
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}),
    )["Role"]["Arn"]

    with TestClient(app) as client:
        assert client.post(
            "/api/services/rds/subnet-groups",
            headers=ROOT_HEADERS,
            json={"dbSubnetGroupName": "ov-subgrp", "description": "ov", "subnetIds": [sn1, sn2]},
        ).status_code == 200
        assert client.post(
            "/api/services/rds/parameter-groups",
            headers=ROOT_HEADERS,
            json={"dbParameterGroupName": "ov-pg", "dbParameterGroupFamily": "postgres16", "description": "ov"},
        ).status_code == 200
        assert client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceIdentifier": "ov-db",
                "engine": "postgres",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
                "dbSubnetGroupName": "ov-subgrp",
                "dbParameterGroupName": "ov-pg",
            },
        ).status_code == 200
        assert client.post(
            "/api/services/rds/clusters",
            headers=ROOT_HEADERS,
            json={
                "dbClusterIdentifier": "ov-cl",
                "engine": "aurora-postgresql",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
                "dbSubnetGroupName": "ov-subgrp",
            },
        ).status_code == 200
        assert client.post(
            "/api/services/rds/snapshots",
            headers=ROOT_HEADERS,
            json={"dbSnapshotIdentifier": "ov-snap", "dbInstanceIdentifier": "ov-db"},
        ).status_code == 200
        assert client.post(
            "/api/services/rds/proxies",
            headers=ROOT_HEADERS,
            json={
                "dbProxyName": "ov-proxy",
                "engineFamily": "POSTGRESQL",
                "roleArn": role_arn,
                "vpcSubnetIds": [sn1, sn2],
            },
        ).status_code == 200

        ov = client.get("/api/services/rds/overview", headers=ROOT_HEADERS)
        assert ov.status_code == 200, ov.text
        data = ov.json()
        assert data["dbInstancesCount"] == 1
        assert data["dbClustersCount"] == 1
        assert data["snapshotsCount"] >= 1
        assert data["subnetGroupsCount"] == 1
        assert data["parameterGroupsCount"] == 1
        assert data["proxiesCount"] == 1
        assert data["recentEventsCount"] >= 1
        assert 1 <= len(data["recentEvents"]) <= 5

        # Restricted user: ONLY DescribeDBInstances allowed
        u_arn, _, _ = _create_user_with_policy(
            "rds-inst-only",
            "InstOnly",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["rds:DescribeDBInstances"],
                        "Resource": f"arn:aws:rds:{REGION}:{ACCT}:db:*",
                    }
                ],
            },
        )
        ov_restricted = client.get("/api/services/rds/overview", headers=_headers(u_arn))
        assert ov_restricted.status_code == 200, ov_restricted.text
        rd = ov_restricted.json()
        assert rd["dbInstancesCount"] == 1
        assert rd["dbClustersCount"] is None
        assert rd["snapshotsCount"] is None
        assert rd["subnetGroupsCount"] is None
        assert rd["parameterGroupsCount"] is None
        assert rd["proxiesCount"] is None
        assert rd["recentEventsCount"] is None
        assert rd["recentEvents"] == []

        # Dashboard counts & unified search hrefs
        dash = client.get("/api/dashboard", headers=ROOT_HEADERS).json()["counts"]
        assert dash["rdsInstances"] == 1
        assert dash["rdsClusters"] == 1
        assert dash["rdsSubnetGroups"] == 1

        dash_r = client.get("/api/dashboard", headers=_headers(u_arn)).json()["counts"]
        assert dash_r["rdsInstances"] == 1
        assert dash_r["rdsClusters"] == 0
        assert dash_r["rdsSubnetGroups"] == 0

        res_inst = client.get("/api/search?q=ov-db", headers=ROOT_HEADERS).json()["resources"]
        assert any(r["type"] == "RDS DB Instance" and r["href"] == "/rds/databases" for r in res_inst)
        res_cl = client.get("/api/search?q=ov-cl", headers=ROOT_HEADERS).json()["resources"]
        assert any(r["type"] == "RDS DB Cluster" and r["href"] == "/rds/databases?tab=clusters" for r in res_cl)
        res_sn = client.get("/api/search?q=ov-snap", headers=ROOT_HEADERS).json()["resources"]
        assert any(r["type"] == "RDS DB Snapshot" and r["href"] == "/rds/snapshots" for r in res_sn)
        res_sg = client.get("/api/search?q=ov-subgrp", headers=ROOT_HEADERS).json()["resources"]
        assert any(r["type"] == "RDS Subnet Group" and r["href"] == "/rds/subnet-groups" for r in res_sg)
        res_pg = client.get("/api/search?q=ov-pg", headers=ROOT_HEADERS).json()["resources"]
        assert any(r["type"] == "RDS Parameter Group" and r["href"] == "/rds/parameter-groups" for r in res_pg)


def test_wave14_db_instance_modify_tags_and_password_redaction(sim_env):
    _, sn1, sn2 = _create_vpc_and_subnets()
    with TestClient(app) as client:
        assert client.post(
            "/api/services/rds/subnet-groups",
            headers=ROOT_HEADERS,
            json={"dbSubnetGroupName": "app-subgrp", "description": "app", "subnetIds": [sn1, sn2]},
        ).status_code == 200
        assert client.post(
            "/api/services/rds/parameter-groups",
            headers=ROOT_HEADERS,
            json={"dbParameterGroupName": "app-pg", "dbParameterGroupFamily": "postgres16", "description": "app"},
        ).status_code == 200

        # Invalid tags on create -> 400
        bad_blank = client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceIdentifier": "bad-db-1",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
                "tags": [{"Key": "   ", "Value": "v"}],
            },
        )
        assert bad_blank.status_code == 400

        bad_dup = client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceIdentifier": "bad-db-2",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
                "tags": [{"Key": "env", "Value": "dev"}, {"Key": "env", "Value": "prod"}],
            },
        )
        assert bad_dup.status_code == 400

        # CreateDBInstance with tags denied when caller lacks rds:AddTagsToResource
        no_tag_user, _, _ = _create_user_with_policy(
            "rds-create-notag",
            "CreateNoTag",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["rds:CreateDBInstance"],
                        "Resource": f"arn:aws:rds:{REGION}:{ACCT}:db:*",
                    }
                ],
            },
        )
        denied = client.post(
            "/api/services/rds/instances",
            headers=_headers(no_tag_user),
            json={
                "dbInstanceIdentifier": "notag-db",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
                "tags": [{"Key": "env", "Value": "dev"}],
            },
        )
        assert denied.status_code == 403
        # Ensure no dangling DB instance created
        assert len(client.get("/api/services/rds/instances", headers=ROOT_HEADERS).json()["instances"]) == 0

        # Root creates instance with subnet group, param group, retention, deletion protection, tags
        created = client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceIdentifier": "app-db",
                "dbInstanceClass": "db.t3.micro",
                "engine": "postgres",
                "masterUsername": "pgadmin",
                "masterUserPassword": SYNTH_PW,
                "allocatedStorage": 20,
                "dbSubnetGroupName": "app-subgrp",
                "dbParameterGroupName": "app-pg",
                "backupRetentionPeriod": 7,
                "deletionProtection": True,
                "tags": [{"Key": "env", "Value": "dev"}, {"Key": "team", "Value": "core"}],
            },
        )
        assert created.status_code == 200, created.text
        inst = created.json()
        assert inst["dbSubnetGroupName"] == "app-subgrp"
        assert inst["dbParameterGroups"][0]["dbParameterGroupName"] == "app-pg"
        assert inst["backupRetentionPeriod"] == 7
        assert inst["deletionProtection"] is True
        assert {t["Key"]: t["Value"] for t in inst["tags"]} == {"env": "dev", "team": "core"}

        # Password never appears in CloudTrail
        events = list_events(limit=50)
        assert any(e["eventName"] == "CreateDBInstance" for e in events)
        assert SYNTH_PW not in json.dumps(events)

        # Modify DB instance
        mod = client.put(
            "/api/services/rds/instances/app-db",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceClass": "db.t3.small",
                "allocatedStorage": 40,
                "backupRetentionPeriod": 14,
                "deletionProtection": False,
                "publiclyAccessible": True,
                "multiAz": True,
                "applyImmediately": True,
            },
        )
        assert mod.status_code == 200, mod.text
        mod_data = mod.json()
        assert mod_data["dbInstanceClass"] == "db.t3.small"
        assert mod_data["allocatedStorage"] == 40
        assert mod_data["backupRetentionPeriod"] == 14
        assert mod_data["deletionProtection"] is False
        assert mod_data["publiclyAccessible"] is True
        assert mod_data["multiAz"] is True

        # GET tags
        gt = client.get("/api/services/rds/instances/app-db/tags", headers=ROOT_HEADERS)
        assert gt.status_code == 200
        assert {t["Key"]: t["Value"] for t in gt.json()["tags"]} == {"env": "dev", "team": "core"}

        # PUT tags validation (blank, dup, >50)
        assert client.put(
            "/api/services/rds/instances/app-db/tags",
            headers=ROOT_HEADERS,
            json={"tags": [{"Key": " ", "Value": "x"}]},
        ).status_code == 400
        assert client.put(
            "/api/services/rds/instances/app-db/tags",
            headers=ROOT_HEADERS,
            json={"tags": [{"Key": "a", "Value": "1"}, {"Key": "a", "Value": "2"}]},
        ).status_code == 400
        assert client.put(
            "/api/services/rds/instances/app-db/tags",
            headers=ROOT_HEADERS,
            json={"tags": [{"Key": f"k{i}", "Value": "v"} for i in range(51)]},
        ).status_code == 400

        # Pure tag removal works with ListTagsForResource + RemoveTagsFromResource ONLY (no AddTagsToResource)
        rm_only_user, _, _ = _create_user_with_policy(
            "rds-rm-tag-only",
            "RmTagOnly",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["rds:ListTagsForResource", "rds:RemoveTagsFromResource"],
                        "Resource": f"arn:aws:rds:{REGION}:{ACCT}:db:app-db",
                    }
                ],
            },
        )
        # Adding a tag must be denied
        deny_add = client.put(
            "/api/services/rds/instances/app-db/tags",
            headers=_headers(rm_only_user),
            json={"tags": [{"Key": "env", "Value": "dev"}, {"Key": "team", "Value": "core"}, {"Key": "new", "Value": "1"}]},
        )
        assert deny_add.status_code == 403
        # Pure removal succeeds
        ok_rm = client.put(
            "/api/services/rds/instances/app-db/tags",
            headers=_headers(rm_only_user),
            json={"tags": [{"Key": "team", "Value": "core"}]},
        )
        assert ok_rm.status_code == 200, ok_rm.text
        assert ok_rm.json()["tags"] == [{"Key": "team", "Value": "core"}]


def test_wave14_clusters_snapshots_subgrp_pg_proxies_events(sim_env):
    _, sn1, sn2 = _create_vpc_and_subnets()
    iam = boto_client("iam")
    role_arn = iam.create_role(
        RoleName="rds-proxy-role",
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}),
    )["Role"]["Arn"]
    sns = boto_client("sns", region=REGION)
    topic_arn = sns.create_topic(Name="rds-alerts")["TopicArn"]

    with TestClient(app) as client:
        # Subnet group validation + CRUD + IAM deny
        assert client.post(
            "/api/services/rds/subnet-groups",
            headers=ROOT_HEADERS,
            json={"dbSubnetGroupName": "sg-one", "description": "too few", "subnetIds": [sn1]},
        ).status_code == 422
        assert client.post(
            "/api/services/rds/subnet-groups",
            headers=ROOT_HEADERS,
            json={"dbSubnetGroupName": "sg-blank", "description": "blank", "subnetIds": [sn1, "   "]},
        ).status_code == 400
        sg_res = client.post(
            "/api/services/rds/subnet-groups",
            headers=ROOT_HEADERS,
            json={"dbSubnetGroupName": "sg-main", "description": "main", "subnetIds": [sn1, sn2]},
        )
        assert sg_res.status_code == 200, sg_res.text
        assert set(sg_res.json()["subnetIds"]) == {sn1, sn2}
        assert len(client.get("/api/services/rds/subnet-groups", headers=ROOT_HEADERS).json()["subnetGroups"]) == 1

        no_rds_user, _, _ = _create_user_with_policy(
            "rds-deny-all",
            "DenyAll",
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Deny", "Action": "rds:*", "Resource": "*"}],
            },
        )
        assert client.get("/api/services/rds/subnet-groups", headers=_headers(no_rds_user)).status_code == 403
        assert client.get("/api/services/rds/clusters", headers=_headers(no_rds_user)).status_code == 403
        assert client.post(
            "/api/services/rds/clusters",
            headers=_headers(no_rds_user),
            json={
                "dbClusterIdentifier": "denied-cl",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
            },
        ).status_code == 403

        # Parameter group CRUD + describe/modify parameters
        pg_res = client.post(
            "/api/services/rds/parameter-groups",
            headers=ROOT_HEADERS,
            json={"dbParameterGroupName": "pg-main", "dbParameterGroupFamily": "postgres16", "description": "main pg"},
        )
        assert pg_res.status_code == 200, pg_res.text
        assert client.put(
            "/api/services/rds/parameter-groups/pg-main/parameters",
            headers=ROOT_HEADERS,
            json={"parameters": [{"parameterName": "max_connections", "parameterValue": "200", "applyMethod": "bogus"}]},
        ).status_code == 400
        mod_pg = client.put(
            "/api/services/rds/parameter-groups/pg-main/parameters",
            headers=ROOT_HEADERS,
            json={"parameters": [{"parameterName": "max_connections", "parameterValue": "250", "applyMethod": "pending-reboot"}]},
        )
        assert mod_pg.status_code == 200, mod_pg.text
        params = client.get("/api/services/rds/parameter-groups/pg-main/parameters?source=user", headers=ROOT_HEADERS)
        assert params.status_code == 200
        assert any(p["parameterName"] == "max_connections" and p["parameterValue"] == "250" for p in params.json()["parameters"])

        # Aurora DB cluster CRUD + password redaction
        cl = client.post(
            "/api/services/rds/clusters",
            headers=ROOT_HEADERS,
            json={
                "dbClusterIdentifier": "aurora-main",
                "engine": "aurora-postgresql",
                "masterUsername": "auradmin",
                "masterUserPassword": SYNTH_PW,
                "databaseName": "orders",
                "dbSubnetGroupName": "sg-main",
                "storageEncrypted": True,
                "deletionProtection": False,
            },
        )
        assert cl.status_code == 200, cl.text
        assert cl.json()["dbClusterIdentifier"] == "aurora-main"
        assert cl.json()["databaseName"] == "orders"
        assert len(client.get("/api/services/rds/clusters", headers=ROOT_HEADERS).json()["clusters"]) == 1
        assert SYNTH_PW not in json.dumps(list_events(limit=50))
        assert client.delete(
            "/api/services/rds/clusters/aurora-main?skipFinalSnapshot=false",
            headers=ROOT_HEADERS,
        ).status_code == 400
        del_cl = client.delete("/api/services/rds/clusters/aurora-main", headers=ROOT_HEADERS)
        assert del_cl.status_code == 200 and del_cl.json()["deleted"] is True

        # Snapshot create w/ tags, copy, restore, delete
        assert client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceIdentifier": "src-db",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
                "dbSubnetGroupName": "sg-main",
            },
        ).status_code == 200
        sn = client.post(
            "/api/services/rds/snapshots",
            headers=ROOT_HEADERS,
            json={
                "dbSnapshotIdentifier": "src-snap",
                "dbInstanceIdentifier": "src-db",
                "tags": [{"Key": "tier", "Value": "gold"}],
            },
        )
        assert sn.status_code == 200, sn.text
        cp = client.post(
            "/api/services/rds/snapshots/src-snap/copy",
            headers=ROOT_HEADERS,
            json={
                "targetDBSnapshotIdentifier": "dst-snap",
                "copyTags": True,
                "tags": [{"Key": "copied", "Value": "true"}],
            },
        )
        assert cp.status_code == 200, cp.text
        assert cp.json()["dbSnapshotIdentifier"] == "dst-snap"
        rest = client.post(
            "/api/services/rds/snapshots/dst-snap/restore",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceIdentifier": "restored-db",
                "dbInstanceClass": "db.t3.small",
                "dbSubnetGroupName": "sg-main",
                "publiclyAccessible": False,
                "multiAz": False,
            },
        )
        assert rest.status_code == 200, rest.text
        assert rest.json()["dbInstanceIdentifier"] == "restored-db"
        assert client.delete("/api/services/rds/snapshots/dst-snap", headers=ROOT_HEADERS).status_code == 200
        assert client.delete("/api/services/rds/snapshots/src-snap", headers=ROOT_HEADERS).status_code == 200

        # DB proxy CRUD + iam:PassRole deny leaving zero dangling proxies
        assert client.post(
            "/api/services/rds/proxies",
            headers=ROOT_HEADERS,
            json={
                "dbProxyName": "bad-eng-px",
                "engineFamily": "ORACLE",
                "roleArn": role_arn,
                "vpcSubnetIds": [sn1, sn2],
            },
        ).status_code == 400
        px_no_pass, _, _ = _create_user_with_policy(
            "rds-proxy-nopass",
            "ProxyNoPass",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["rds:CreateDBProxy"],
                        "Resource": f"arn:aws:rds:{REGION}:{ACCT}:db-proxy:*",
                    }
                ],
            },
        )
        px_denied = client.post(
            "/api/services/rds/proxies",
            headers=_headers(px_no_pass),
            json={
                "dbProxyName": "blocked-proxy",
                "engineFamily": "POSTGRESQL",
                "roleArn": role_arn,
                "vpcSubnetIds": [sn1, sn2],
            },
        )
        assert px_denied.status_code == 403
        assert len(client.get("/api/services/rds/proxies", headers=ROOT_HEADERS).json()["proxies"]) == 0

        px_ok = client.post(
            "/api/services/rds/proxies",
            headers=ROOT_HEADERS,
            json={
                "dbProxyName": "main-proxy",
                "engineFamily": "POSTGRESQL",
                "roleArn": role_arn,
                "vpcSubnetIds": [sn1, sn2],
                "requireTLS": True,
                "idleClientTimeout": 900,
            },
        )
        assert px_ok.status_code == 200, px_ok.text
        assert px_ok.json()["dbProxyName"] == "main-proxy"
        assert len(client.get("/api/services/rds/proxies", headers=ROOT_HEADERS).json()["proxies"]) == 1
        assert client.delete("/api/services/rds/proxies/main-proxy", headers=ROOT_HEADERS).status_code == 200

        # Events & Event Subscriptions
        evs = client.get("/api/services/rds/events?duration=1440&sourceType=db-instance", headers=ROOT_HEADERS)
        assert evs.status_code == 200, evs.text
        assert len(evs.json()["events"]) >= 1

        assert client.post(
            "/api/services/rds/event-subscriptions",
            headers=ROOT_HEADERS,
            json={"subscriptionName": "bad-sub", "snsTopicArn": "not-an-sns-arn"},
        ).status_code == 400
        es = client.post(
            "/api/services/rds/event-subscriptions",
            headers=ROOT_HEADERS,
            json={
                "subscriptionName": "main-sub",
                "snsTopicArn": topic_arn,
                "sourceType": "db-instance",
                "eventCategories": ["availability", "deletion"],
                "enabled": True,
            },
        )
        assert es.status_code == 200, es.text
        assert es.json()["subscriptionName"] == "main-sub"
        assert len(client.get("/api/services/rds/event-subscriptions", headers=ROOT_HEADERS).json()["subscriptions"]) == 1
        assert client.delete("/api/services/rds/event-subscriptions/main-sub", headers=ROOT_HEADERS).status_code == 200

        # Clean up subnet group & parameter group
        assert client.delete("/api/services/rds/instances/restored-db", headers=ROOT_HEADERS).status_code == 200
        assert client.delete("/api/services/rds/instances/src-db", headers=ROOT_HEADERS).status_code == 200
        assert client.delete("/api/services/rds/subnet-groups/sg-main", headers=ROOT_HEADERS).status_code == 200
        assert client.delete("/api/services/rds/parameter-groups/pg-main", headers=ROOT_HEADERS).status_code == 200


def test_wave14_wire_proxy_decoy_and_resourcename_and_passrole(sim_env):
    _, sn1, sn2 = _create_vpc_and_subnets()
    iam = boto_client("iam")
    role_arn = iam.create_role(
        RoleName="wire-proxy-role",
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}),
    )["Role"]["Arn"]

    with TestClient(app) as client:
        # Seed protected cluster, db instance, and snapshot
        assert client.post(
            "/api/services/rds/clusters",
            headers=ROOT_HEADERS,
            json={
                "dbClusterIdentifier": "secret-cluster",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
            },
        ).status_code == 200
        assert client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={
                "dbInstanceIdentifier": "secret-db",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
            },
        ).status_code == 200
        assert client.post(
            "/api/services/rds/snapshots",
            headers=ROOT_HEADERS,
            json={"dbSnapshotIdentifier": "secret-snap", "dbInstanceIdentifier": "secret-db"},
        ).status_code == 200

        # User allowed on db:allowed-db / cluster:allowed-cluster / snapshot:allowed-snap
        # and explicitly denied on secret-*
        _, ak, sk = _create_user_with_policy(
            "wire-rds-user",
            "WireRdsPolicy",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "rds:DeleteDBCluster",
                            "rds:DeleteDBSnapshot",
                            "rds:ListTagsForResource",
                            "rds:AddTagsToResource",
                            "rds:CopyDBSnapshot",
                            "rds:CreateDBProxy",
                        ],
                        "Resource": "*",
                    },
                    {
                        "Effect": "Deny",
                        "Action": "rds:*",
                        "Resource": [
                            f"arn:aws:rds:{REGION}:{ACCT}:cluster:secret-cluster",
                            f"arn:aws:rds:{REGION}:{ACCT}:snapshot:secret-snap",
                            f"arn:aws:rds:{REGION}:{ACCT}:db:secret-db",
                        ],
                    },
                ],
            },
        )

        # Decoy DBInstanceIdentifier must NOT shadow DeleteDBCluster
        r1 = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "DeleteDBCluster",
                "DBInstanceIdentifier": "allowed-db",
                "DBClusterIdentifier": "secret-cluster",
                "SkipFinalSnapshot": "true",
            },
        )
        assert r1.status_code == 403, r1.text
        assert "AccessDenied" in r1.text

        # Decoy DBInstanceIdentifier must NOT shadow DeleteDBSnapshot
        r2 = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "DeleteDBSnapshot",
                "DBInstanceIdentifier": "allowed-db",
                "DBSnapshotIdentifier": "secret-snap",
            },
        )
        assert r2.status_code == 403, r2.text
        assert "AccessDenied" in r2.text

        # ResourceName scoping on tagging ops ignores decoy DBInstanceIdentifier
        r3 = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "ListTagsForResource",
                "DBInstanceIdentifier": "allowed-db",
                "ResourceName": f"arn:aws:rds:{REGION}:{ACCT}:db:secret-db",
            },
        )
        assert r3.status_code == 403, r3.text
        assert "AccessDenied" in r3.text

        # Missing ResourceName on tag op returns 400
        r4 = _signed_rds_query(
            client,
            ak,
            sk,
            {"Action": "ListTagsForResource"},
        )
        assert r4.status_code == 400, r4.text

        # Duplicate / blank RDS exact query params return 400
        r_dup = _signed_rds_query(
            client,
            ak,
            sk,
            [
                ("Action", "DeleteDBCluster"),
                ("DBClusterIdentifier", "a"),
                ("DBClusterIdentifier", "b"),
            ],
        )
        assert r_dup.status_code == 400, r_dup.text

        r_blank = _signed_rds_query(
            client,
            ak,
            sk,
            {"Action": "DeleteDBProxy", "DBProxyName": "   "},
        )
        assert r_blank.status_code == 400, r_blank.text

        # CopyDBSnapshot evaluates Deny on SourceDBSnapshotIdentifier even if Target is allowed
        r_copy = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CopyDBSnapshot",
                "SourceDBSnapshotIdentifier": "secret-snap",
                "TargetDBSnapshotIdentifier": "allowed-snap-copy",
            },
        )
        assert r_copy.status_code == 403, r_copy.text
        assert "AccessDenied" in r_copy.text

        # CreateDBProxy enforces iam:PassRole on RoleArn via wire proxy
        r_proxy = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CreateDBProxy",
                "DBProxyName": "wire-blocked-proxy",
                "EngineFamily": "POSTGRESQL",
                "RoleArn": role_arn,
                "VpcSubnetIds.member.1": sn1,
                "VpcSubnetIds.member.2": sn2,
            },
        )
        assert r_proxy.status_code == 403, r_proxy.text
        assert "PassRole" in r_proxy.text
        assert len(client.get("/api/services/rds/proxies", headers=ROOT_HEADERS).json()["proxies"]) == 0


def test_wave14_snapshot_arn_normalization_and_validation(sim_env):
    from app.aws_proxy import _extract_resource_from_query_form
    from app.routers.rds import _SNS_ARN_RE

    # Tighten _SNS_ARN_RE against SUPPORTED_REGIONS
    assert _SNS_ARN_RE.fullmatch(f"arn:aws:sns:{REGION}:{ACCT}:alerts")
    assert not _SNS_ARN_RE.fullmatch(f"arn:aws:sns:mars-west-1:{ACCT}:alerts")

    # Cluster snapshot ops must not map to cluster:*
    cl_snap_arn = _extract_resource_from_query_form(
        "rds",
        "DeleteDBClusterSnapshot",
        {"dbclusteridentifier": "prod-cluster"},
        REGION,
    )
    assert ":cluster:" not in cl_snap_arn

    with TestClient(app) as client:
        assert client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={"dbInstanceIdentifier": "norm-db", "masterUsername": "admin", "masterUserPassword": SYNTH_PW},
        ).status_code == 200
        assert client.post(
            "/api/services/rds/snapshots",
            headers=ROOT_HEADERS,
            json={"dbSnapshotIdentifier": "norm-snap", "dbInstanceIdentifier": "norm-db"},
        ).status_code == 200

        canon_snap_arn = f"arn:aws:rds:{REGION}:{ACCT}:snapshot:norm-snap"
        cross_region_snap_arn = f"arn:aws:rds:us-west-2:{ACCT}:snapshot:west-snap"
        cross_acct_arn = f"arn:aws:rds:{REGION}:999999999999:snapshot:norm-snap"
        bad_region_arn = f"arn:aws:rds:fake-region-9:{ACCT}:snapshot:norm-snap"

        # Invalid dbInstanceIdentifier query param on GET /snapshots -> 400
        assert client.get(
            "/api/services/rds/snapshots?dbInstanceIdentifier=bad/id*",
            headers=ROOT_HEADERS,
        ).status_code == 400

        u_arn, ak, sk = _create_user_with_policy(
            "rds-snap-arn-user",
            "SnapArnPolicy",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "rds:CopyDBSnapshot",
                            "rds:RestoreDBInstanceFromDBSnapshot",
                            "rds:DeleteDBSnapshot",
                        ],
                        "Resource": "*",
                    },
                    {
                        "Effect": "Deny",
                        "Action": [
                            "rds:CopyDBSnapshot",
                            "rds:RestoreDBInstanceFromDBSnapshot",
                            "rds:DeleteDBSnapshot",
                        ],
                        "Resource": [canon_snap_arn, cross_region_snap_arn],
                    },
                ],
            },
        )

        # REST copy/restore/delete with full canonical ARN blocked by explicit Deny
        enc_arn = urllib.parse.quote(canon_snap_arn, safe="")
        assert client.post(
            f"/api/services/rds/snapshots/{enc_arn}/copy",
            headers=_headers(u_arn),
            json={"targetDBSnapshotIdentifier": "norm-snap-copy"},
        ).status_code == 403
        assert client.post(
            f"/api/services/rds/snapshots/{enc_arn}/restore",
            headers=_headers(u_arn),
            json={"dbInstanceIdentifier": "restored-norm"},
        ).status_code == 403
        assert client.delete(
            f"/api/services/rds/snapshots/{enc_arn}",
            headers=_headers(u_arn),
        ).status_code == 403

        # REST malformed / cross-account / unsupported-region ARN -> 400
        for bad_arn in (cross_acct_arn, bad_region_arn, f"arn:aws:rds:{REGION}:{ACCT}:db:norm-db"):
            enc_bad = urllib.parse.quote(bad_arn, safe="")
            assert client.post(
                f"/api/services/rds/snapshots/{enc_bad}/copy",
                headers=ROOT_HEADERS,
                json={"targetDBSnapshotIdentifier": "norm-snap-bad"},
            ).status_code == 400
            assert client.post(
                f"/api/services/rds/snapshots/{enc_bad}/restore",
                headers=ROOT_HEADERS,
                json={"dbInstanceIdentifier": "restored-bad"},
            ).status_code == 400
            assert client.delete(
                f"/api/services/rds/snapshots/{enc_bad}",
                headers=ROOT_HEADERS,
            ).status_code == 400

        # Wire-proxy copy/restore with full canonical ARN blocked by explicit Deny
        r_copy = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CopyDBSnapshot",
                "SourceDBSnapshotIdentifier": canon_snap_arn,
                "TargetDBSnapshotIdentifier": "norm-snap-copy-wp",
            },
        )
        assert r_copy.status_code == 403 and "AccessDenied" in r_copy.text

        # Cross-region source snapshot ARN evaluated in src_reg
        r_copy_xreg = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CopyDBSnapshot",
                "SourceDBSnapshotIdentifier": cross_region_snap_arn,
                "TargetDBSnapshotIdentifier": "east-snap-copy",
            },
            region=REGION,
        )
        assert r_copy_xreg.status_code == 403 and "AccessDenied" in r_copy_xreg.text

        r_restore = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "RestoreDBInstanceFromDBSnapshot",
                "DBSnapshotIdentifier": canon_snap_arn,
                "DBInstanceIdentifier": "restored-norm-wp",
            },
        )
        assert r_restore.status_code == 403 and "AccessDenied" in r_restore.text

        # Wire-proxy malformed / cross-account snapshot ARN -> 400
        for bad_arn in (cross_acct_arn, bad_region_arn, f"arn:aws:rds:{REGION}:{ACCT}:db:norm-db"):
            rb = _signed_rds_query(
                client,
                ak,
                sk,
                {
                    "Action": "CopyDBSnapshot",
                    "SourceDBSnapshotIdentifier": bad_arn,
                    "TargetDBSnapshotIdentifier": "bad-copy",
                },
            )
            assert rb.status_code == 400, f"{bad_arn}: {rb.status_code} {rb.text}"
            rb2 = _signed_rds_query(
                client,
                ak,
                sk,
                {
                    "Action": "DeleteDBSnapshot",
                    "DBSnapshotIdentifier": bad_arn,
                },
            )
            assert rb2.status_code == 400, f"{bad_arn}: {rb2.status_code} {rb2.text}"


def test_wave14_wire_proxy_tag_permission_parity(sim_env):
    with TestClient(app) as client:
        _, ak, sk = _create_user_with_policy(
            "rds-wp-notag",
            "WpNoTag",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "rds:CreateDBInstance",
                            "rds:CreateDBSnapshot",
                        ],
                        "Resource": "*",
                    },
                    {
                        "Effect": "Deny",
                        "Action": "rds:AddTagsToResource",
                        "Resource": "*",
                    },
                ],
            },
        )

        r_inst = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CreateDBInstance",
                "DBInstanceIdentifier": "wp-notag-db",
                "DBInstanceClass": "db.t3.micro",
                "Engine": "postgres",
                "MasterUsername": "admin",
                "MasterUserPassword": SYNTH_PW,
                "AllocatedStorage": "20",
                "Tags.Tag.1.Key": "env",
                "Tags.Tag.1.Value": "dev",
            },
        )
        assert r_inst.status_code == 403 and "AddTagsToResource" in r_inst.text
        assert len(client.get("/api/services/rds/instances", headers=ROOT_HEADERS).json()["instances"]) == 0

        r_snap = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CreateDBSnapshot",
                "DBSnapshotIdentifier": "wp-notag-snap",
                "DBInstanceIdentifier": "wp-notag-db",
                "Tags.Tag.1.Key": "tier",
                "Tags.Tag.1.Value": "gold",
            },
        )
        assert r_snap.status_code == 403 and "AddTagsToResource" in r_snap.text

        # Also check Tags.member.1.Key variant
        r_snap_mem = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CreateDBSnapshot",
                "DBSnapshotIdentifier": "wp-notag-snap-mem",
                "DBInstanceIdentifier": "wp-notag-db",
                "Tags.member.1.Key": "tier",
                "Tags.member.1.Value": "gold",
            },
        )
        assert r_snap_mem.status_code == 403 and "AddTagsToResource" in r_snap_mem.text


def test_wave14_dual_db_and_snapshot_arn_enforcement(sim_env):
    with TestClient(app) as client:
        assert client.post(
            "/api/services/rds/instances",
            headers=ROOT_HEADERS,
            json={"dbInstanceIdentifier": "prod-db", "masterUsername": "admin", "masterUserPassword": SYNTH_PW},
        ).status_code == 200
        assert client.post(
            "/api/services/rds/snapshots",
            headers=ROOT_HEADERS,
            json={"dbSnapshotIdentifier": "ok-snap", "dbInstanceIdentifier": "prod-db"},
        ).status_code == 200

        u_arn, ak, sk = _create_user_with_policy(
            "rds-dual-arn-user",
            "DualArnPolicy",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "rds:CreateDBSnapshot",
                            "rds:RestoreDBInstanceFromDBSnapshot",
                        ],
                        "Resource": "*",
                    },
                    {
                        "Effect": "Deny",
                        "Action": [
                            "rds:CreateDBSnapshot",
                            "rds:RestoreDBInstanceFromDBSnapshot",
                        ],
                        "Resource": f"arn:aws:rds:{REGION}:{ACCT}:db:prod-*",
                    },
                ],
            },
        )

        # REST CreateDBSnapshot denied by explicit Deny on db:prod-* even if snapshot id is allowed
        rest_create = client.post(
            "/api/services/rds/snapshots",
            headers=_headers(u_arn),
            json={"dbSnapshotIdentifier": "allowed-snap-1", "dbInstanceIdentifier": "prod-db"},
        )
        assert rest_create.status_code == 403, rest_create.text

        # REST RestoreDBInstanceFromDBSnapshot denied by explicit Deny on target db:prod-*
        rest_restore = client.post(
            "/api/services/rds/snapshots/ok-snap/restore",
            headers=_headers(u_arn),
            json={"dbInstanceIdentifier": "prod-restored"},
        )
        assert rest_restore.status_code == 403, rest_restore.text

        # Wire-proxy CreateDBSnapshot denied by explicit Deny on db:prod-*
        wp_create = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CreateDBSnapshot",
                "DBSnapshotIdentifier": "allowed-snap-wp",
                "DBInstanceIdentifier": "prod-db",
            },
        )
        assert wp_create.status_code == 403 and "AccessDenied" in wp_create.text

        # Wire-proxy RestoreDBInstanceFromDBSnapshot denied by explicit Deny on target db:prod-*
        wp_restore = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "RestoreDBInstanceFromDBSnapshot",
                "DBSnapshotIdentifier": "ok-snap",
                "DBInstanceIdentifier": "prod-restored-wp",
            },
        )
        assert wp_restore.status_code == 403 and "AccessDenied" in wp_restore.text


def test_wave14_wire_proxy_low_hardening(sim_env):
    _, sn1, sn2 = _create_vpc_and_subnets()
    with TestClient(app) as client:
        _, ak, sk = _create_user_with_policy(
            "rds-low-hardening",
            "LowHardening",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "rds:CreateDBProxy",
                            "rds:ListTagsForResource",
                            "rds:AddTagsToResource",
                        ],
                        "Resource": "*",
                    }
                ],
            },
        )

        # Missing RoleArn on CreateDBProxy -> 400 InvalidParameterValue
        r_missing_role = _signed_rds_query(
            client,
            ak,
            sk,
            {
                "Action": "CreateDBProxy",
                "DBProxyName": "no-role-proxy",
                "EngineFamily": "POSTGRESQL",
                "VpcSubnetIds.member.1": sn1,
                "VpcSubnetIds.member.2": sn2,
            },
        )
        assert r_missing_role.status_code == 400 and "InvalidParameterValue" in r_missing_role.text

        # Invalid / wildcard ResourceName on RDS tag ops -> 400
        for bad_res in (
            f"arn:aws:rds:{REGION}:{ACCT}:db:*",
            f"arn:aws:rds:{REGION}:{ACCT}:db:prod-?",
            f"arn:aws:rds:{REGION}:999999999999:db:other",
            f"arn:aws:rds:us-west-2:{ACCT}:db:wrong-region",
            f"arn:aws:rds:{REGION}:{ACCT}:db:bad..id",
            "not-an-arn",
        ):
            r_tag = _signed_rds_query(
                client,
                ak,
                sk,
                {"Action": "ListTagsForResource", "ResourceName": bad_res},
            )
            assert r_tag.status_code == 400, f"{bad_res}: {r_tag.status_code} {r_tag.text}"


def test_wave14_search_cluster_href_tab_param(sim_env):
    with TestClient(app) as client:
        assert client.post(
            "/api/services/rds/clusters",
            headers=ROOT_HEADERS,
            json={
                "dbClusterIdentifier": "search-aurora-cl",
                "engine": "aurora-postgresql",
                "masterUsername": "admin",
                "masterUserPassword": SYNTH_PW,
            },
        ).status_code == 200
        res = client.get("/api/search?q=search-aurora-cl", headers=ROOT_HEADERS)
        assert res.status_code == 200
        items = res.json()["resources"]
        assert any(
            r["type"] == "RDS DB Cluster"
            and r["name"] == "search-aurora-cl"
            and r["href"] == "/rds/databases?tab=clusters"
            for r in items
        )
