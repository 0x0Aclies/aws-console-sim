from __future__ import annotations

import datetime
import hashlib
import json

from fastapi.testclient import TestClient

from app.config import settings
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
) -> tuple[str, str]:
    iam = boto_client("iam")
    u = iam.create_user(UserName=username)["User"]
    user_arn = u["Arn"]
    iam.put_user_policy(
        UserName=username,
        PolicyName=policy_name,
        PolicyDocument=json.dumps(policy_doc),
    )
    key = iam.create_access_key(UserName=username)["AccessKey"]
    return user_arn, key["AccessKeyId"]


def _signed_ddb(
    client: TestClient,
    access_key: str,
    op: str,
    raw_body: str,
    *,
    region: str = REGION,
):
    now = datetime.datetime(2026, 12, 30, 7, 30, 0, tzinfo=datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    cred_scope = f"{date_stamp}/{region}/dynamodb/aws4_request"
    auth = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, "
        f"SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature={'0' * 64}"
    )
    return client.post(
        "/",
        content=raw_body,
        headers={
            "Content-Type": "application/x-amz-json-1.0",
            "Host": "127.0.0.1:8000",
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_hash,
            "X-Amz-Target": f"DynamoDB_20120810.{op}",
            "Authorization": auth,
        },
    )


def _create_table(client: TestClient, name: str, billing_mode: str = "PAY_PER_REQUEST") -> dict:
    payload: dict = {
        "tableName": name,
        "partitionKey": {"name": "pk", "type": "S"},
        "billingMode": billing_mode,
    }
    if billing_mode == "PROVISIONED":
        payload["readCapacityUnits"] = 5
        payload["writeCapacityUnits"] = 5
    r = client.post("/api/services/dynamodb/tables", headers=ROOT_HEADERS, json=payload)
    assert r.status_code == 200, r.text
    return r.json()


def test_wave16_version(sim_env):
    assert tuple(int(p) for p in app.version.split(".")) >= (1, 15, 0)


def test_wave16_overview_fail_closed(sim_env):
    list_only_arn, _ = _create_user_with_policy(
        "w16-list-only",
        "ListTablesOnly",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:ListTables"], "Resource": "*"}],
        },
    )
    no_access_arn, _ = _create_user_with_policy(
        "w16-no-access",
        "DenyAll",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": ["dynamodb:*"], "Resource": "*"}],
        },
    )

    with TestClient(app) as client:
        _create_table(client, "w16-ov-table")
        bk = client.post(
            "/api/services/dynamodb/backups",
            headers=ROOT_HEADERS,
            json={"tableName": "w16-ov-table", "backupName": "w16-ov-bk"},
        )
        assert bk.status_code == 200, bk.text

        ov_root = client.get("/api/services/dynamodb/overview", headers=ROOT_HEADERS)
        assert ov_root.status_code == 200
        assert ov_root.json()["tablesCount"] == 1
        assert ov_root.json()["backupsCount"] == 1

        ov_limited = client.get("/api/services/dynamodb/overview", headers=_headers(list_only_arn))
        assert ov_limited.status_code == 200
        assert ov_limited.json()["tablesCount"] == 1
        assert ov_limited.json()["backupsCount"] is None

        ov_denied = client.get("/api/services/dynamodb/overview", headers=_headers(no_access_arn))
        assert ov_denied.status_code == 403


def test_wave16_capacity_streams_ttl_pitr_and_validation(sim_env):
    with TestClient(app) as client:
        _create_table(client, "w16-cfg-table")

        # Capacity switch: PAY_PER_REQUEST -> PROVISIONED -> PAY_PER_REQUEST
        r_prov = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/capacity",
            headers=ROOT_HEADERS,
            json={"billingMode": "PROVISIONED", "readCapacityUnits": 7, "writeCapacityUnits": 9},
        )
        assert r_prov.status_code == 200, r_prov.text
        assert r_prov.json()["billingMode"] == "PROVISIONED"
        assert r_prov.json()["provisionedThroughput"]["ReadCapacityUnits"] == 7
        assert r_prov.json()["provisionedThroughput"]["WriteCapacityUnits"] == 9

        r_ond = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/capacity",
            headers=ROOT_HEADERS,
            json={"billingMode": "PAY_PER_REQUEST"},
        )
        assert r_ond.status_code == 200, r_ond.text
        assert r_ond.json()["billingMode"] == "PAY_PER_REQUEST"

        assert (
            client.put(
                "/api/services/dynamodb/tables/w16-cfg-table/capacity",
                headers=ROOT_HEADERS,
                json={"billingMode": "INVALID_MODE"},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/services/dynamodb/tables/w16-cfg-table/capacity",
                headers=ROOT_HEADERS,
                json={"billingMode": "PROVISIONED", "readCapacityUnits": 0, "writeCapacityUnits": 5},
            ).status_code
            == 400
        )

        # Streams toggle
        r_st_on = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/streams",
            headers=ROOT_HEADERS,
            json={"enabled": True, "streamViewType": "NEW_AND_OLD_IMAGES"},
        )
        assert r_st_on.status_code == 200, r_st_on.text
        assert r_st_on.json()["streamSpecification"]["StreamEnabled"] is True
        assert r_st_on.json()["streamSpecification"]["StreamViewType"] == "NEW_AND_OLD_IMAGES"
        assert r_st_on.json()["latestStreamArn"]

        assert (
            client.put(
                "/api/services/dynamodb/tables/w16-cfg-table/streams",
                headers=ROOT_HEADERS,
                json={"enabled": True, "streamViewType": "BOGUS"},
            ).status_code
            == 400
        )

        r_st_off = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/streams",
            headers=ROOT_HEADERS,
            json={"enabled": False},
        )
        assert r_st_off.status_code == 200, r_st_off.text

        # TTL get/put
        r_ttl_init = client.get("/api/services/dynamodb/tables/w16-cfg-table/ttl", headers=ROOT_HEADERS)
        assert r_ttl_init.status_code == 200
        assert r_ttl_init.json()["timeToLiveStatus"] == "DISABLED"

        r_ttl_on = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/ttl",
            headers=ROOT_HEADERS,
            json={"enabled": True, "attributeName": "expiresAt"},
        )
        assert r_ttl_on.status_code == 200, r_ttl_on.text
        assert r_ttl_on.json()["timeToLiveStatus"] == "ENABLED"
        assert r_ttl_on.json()["attributeName"] == "expiresAt"

        r_ttl_get = client.get("/api/services/dynamodb/tables/w16-cfg-table/ttl", headers=ROOT_HEADERS)
        assert r_ttl_get.status_code == 200
        assert r_ttl_get.json()["timeToLiveStatus"] == "ENABLED"
        assert r_ttl_get.json()["attributeName"] == "expiresAt"

        r_ttl_off = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/ttl",
            headers=ROOT_HEADERS,
            json={"enabled": False, "attributeName": "expiresAt"},
        )
        assert r_ttl_off.status_code == 200
        assert r_ttl_off.json()["timeToLiveStatus"] == "DISABLED"

        assert (
            client.put(
                "/api/services/dynamodb/tables/w16-cfg-table/ttl",
                headers=ROOT_HEADERS,
                json={"enabled": True, "attributeName": "   "},
            ).status_code
            == 400
        )

        # PITR get/put
        r_bc_init = client.get(
            "/api/services/dynamodb/tables/w16-cfg-table/backups-config",
            headers=ROOT_HEADERS,
        )
        assert r_bc_init.status_code == 200
        assert r_bc_init.json()["pointInTimeRecoveryStatus"] == "DISABLED"

        r_pitr_on = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/pitr",
            headers=ROOT_HEADERS,
            json={"enabled": True},
        )
        assert r_pitr_on.status_code == 200, r_pitr_on.text
        assert r_pitr_on.json()["pointInTimeRecoveryStatus"] == "ENABLED"

        r_bc_on = client.get(
            "/api/services/dynamodb/tables/w16-cfg-table/backups-config",
            headers=ROOT_HEADERS,
        )
        assert r_bc_on.status_code == 200
        assert r_bc_on.json()["pointInTimeRecoveryStatus"] == "ENABLED"

        r_pitr_off = client.put(
            "/api/services/dynamodb/tables/w16-cfg-table/pitr",
            headers=ROOT_HEADERS,
            json={"enabled": False},
        )
        assert r_pitr_off.status_code == 200
        assert r_pitr_off.json()["pointInTimeRecoveryStatus"] == "DISABLED"

        # Path validation errors
        assert client.get("/api/services/dynamodb/tables/ab", headers=ROOT_HEADERS).status_code == 400
        assert (
            client.get("/api/services/dynamodb/tables/bad*name", headers=ROOT_HEADERS).status_code
            == 400
        )
        assert (
            client.get("/api/services/dynamodb/tables/bad..name", headers=ROOT_HEADERS).status_code
            == 400
        )
        assert (
            client.get("/api/services/dynamodb/tables/no-such-table/ttl", headers=ROOT_HEADERS).status_code
            == 404
        )


def test_wave16_gsi_create_delete_and_attribute_preservation(sim_env):
    with TestClient(app) as client:
        _create_table(client, "w16-gsi-table", billing_mode="PROVISIONED")

        # Invalid GSI params
        assert (
            client.post(
                "/api/services/dynamodb/tables/w16-gsi-table/indexes",
                headers=ROOT_HEADERS,
                json={"indexName": "ab", "partitionKey": {"name": "email", "type": "S"}},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/dynamodb/tables/w16-gsi-table/indexes",
                headers=ROOT_HEADERS,
                json={
                    "indexName": "bad-proj",
                    "partitionKey": {"name": "email", "type": "S"},
                    "projectionType": "INCLUDE",
                },
            ).status_code
            == 400
        )

        # Create GSI with sort key on provisioned table
        r_add = client.post(
            "/api/services/dynamodb/tables/w16-gsi-table/indexes",
            headers=ROOT_HEADERS,
            json={
                "indexName": "email-ts-idx",
                "partitionKey": {"name": "email", "type": "S"},
                "sortKey": {"name": "createdAt", "type": "N"},
                "projectionType": "ALL",
                "readCapacityUnits": 6,
                "writeCapacityUnits": 4,
            },
        )
        assert r_add.status_code == 200, r_add.text
        gsis = r_add.json()["globalSecondaryIndexes"]
        assert [g["indexName"] for g in gsis] == ["email-ts-idx"]
        # Existing pk attribute definition must be preserved (Moto 5.2.7 merge workaround)
        attr_names = {a["AttributeName"] for a in r_add.json()["attributeDefinitions"]}
        assert {"pk", "email", "createdAt"}.issubset(attr_names)

        # Delete GSI
        r_del = client.delete(
            "/api/services/dynamodb/tables/w16-gsi-table/indexes/email-ts-idx",
            headers=ROOT_HEADERS,
        )
        assert r_del.status_code == 200, r_del.text
        assert r_del.json()["globalSecondaryIndexes"] == []

        # Backup + restore MUST succeed after GSI create/delete
        bk = client.post(
            "/api/services/dynamodb/backups",
            headers=ROOT_HEADERS,
            json={"tableName": "w16-gsi-table", "backupName": "post-gsi-bk"},
        )
        assert bk.status_code == 200, bk.text
        res = client.post(
            "/api/services/dynamodb/backups/restore",
            headers=ROOT_HEADERS,
            json={"backupArn": bk.json()["backupArn"], "targetTableName": "w16-gsi-restored"},
        )
        assert res.status_code == 200, res.text
        assert res.json()["tableName"] == "w16-gsi-restored"


def test_wave16_backups_restore_delete_and_iam_gating(sim_env):
    src_table = "w16-bk-src"
    other_table = "w16-bk-other"
    src_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{src_table}"
    allowed_target_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/w16-restored-ok"

    bk_user_arn, _ = _create_user_with_policy(
        "w16-bk-user",
        "ScopedBackup",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["dynamodb:CreateBackup"], "Resource": src_arn},
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:RestoreTableFromBackup"],
                    "Resource": [f"{src_arn}/backup/*", allowed_target_arn],
                },
            ],
        },
    )

    with TestClient(app) as client:
        _create_table(client, src_table)
        _create_table(client, other_table)
        client.post(
            f"/api/services/dynamodb/tables/{src_table}/items",
            headers=ROOT_HEADERS,
            json={"item": {"pk": "row-1", "val": 42}},
        )

        # Backup name < 3 chars rejected
        assert (
            client.post(
                "/api/services/dynamodb/backups",
                headers=ROOT_HEADERS,
                json={"tableName": src_table, "backupName": "ab"},
            ).status_code
            == 400
        )

        # CreateBackup denied on other_table
        assert (
            client.post(
                "/api/services/dynamodb/backups",
                headers=_headers(bk_user_arn),
                json={"tableName": other_table, "backupName": "denied-bk"},
            ).status_code
            == 403
        )

        # CreateBackup allowed on src_table
        bk = client.post(
            "/api/services/dynamodb/backups",
            headers=_headers(bk_user_arn),
            json={"tableName": src_table, "backupName": "w16-bk-one"},
        )
        assert bk.status_code == 200, bk.text
        bk_arn = bk.json()["backupArn"]

        # ListBackups with and without tableName filter
        lst_all = client.get("/api/services/dynamodb/backups", headers=ROOT_HEADERS)
        assert lst_all.status_code == 200
        assert any(b["backupArn"] == bk_arn for b in lst_all.json()["backups"])

        lst_filtered = client.get(
            "/api/services/dynamodb/backups",
            params={"tableName": other_table},
            headers=ROOT_HEADERS,
        )
        assert lst_filtered.status_code == 200
        assert lst_filtered.json()["backups"] == []

        # Restore validation: cross-account, cross-region, wildcard, traversal
        for bad_arn in (
            f"arn:aws:dynamodb:{REGION}:999999999999:table/{src_table}/backup/123",
            f"arn:aws:dynamodb:eu-west-1:{ACCT}:table/{src_table}/backup/123",
            f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{src_table}/backup/*",
            f"arn:aws:dynamodb:{REGION}:{ACCT}:table/a..b/backup/123",
        ):
            assert (
                client.post(
                    "/api/services/dynamodb/backups/restore",
                    headers=ROOT_HEADERS,
                    json={"backupArn": bad_arn, "targetTableName": "w16-bad-target"},
                ).status_code
                == 400
            )
            assert (
                client.delete(
                    "/api/services/dynamodb/backups",
                    params={"backupArn": bad_arn},
                    headers=ROOT_HEADERS,
                ).status_code
                == 400
            )

        # Restore denied when user lacks permission on target table ARN
        assert (
            client.post(
                "/api/services/dynamodb/backups/restore",
                headers=_headers(bk_user_arn),
                json={"backupArn": bk_arn, "targetTableName": "w16-restored-denied"},
            ).status_code
            == 403
        )

        # Restore allowed when user has permission on BOTH backup ARN and target table ARN
        restored = client.post(
            "/api/services/dynamodb/backups/restore",
            headers=_headers(bk_user_arn),
            json={"backupArn": bk_arn, "targetTableName": "w16-restored-ok"},
        )
        assert restored.status_code == 200, restored.text
        assert restored.json()["tableName"] == "w16-restored-ok"

        sc = client.post(
            "/api/services/dynamodb/tables/w16-restored-ok/scan",
            headers=ROOT_HEADERS,
            json={},
        )
        assert sc.status_code == 200
        assert sc.json()["items"] == [{"pk": "row-1", "val": 42}]

        # Delete backup
        r_del = client.delete(
            "/api/services/dynamodb/backups",
            params={"backupArn": bk_arn},
            headers=ROOT_HEADERS,
        )
        assert r_del.status_code == 200
        assert r_del.json()["deleted"] is True


def test_wave16_resource_policy_crud(sim_env):
    tbl = "w16-pol-table"
    tbl_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{tbl}"
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"},
                "Action": "dynamodb:GetItem",
                "Resource": tbl_arn,
            }
        ],
    }

    with TestClient(app) as client:
        _create_table(client, tbl)

        assert (
            client.get(f"/api/services/dynamodb/tables/{tbl}/policy", headers=ROOT_HEADERS).status_code
            == 404
        )

        # Validation errors
        assert (
            client.put(
                f"/api/services/dynamodb/tables/{tbl}/policy",
                headers=ROOT_HEADERS,
                json={"policy": "not-json"},
            ).status_code
            == 400
        )
        assert (
            client.put(
                f"/api/services/dynamodb/tables/{tbl}/policy",
                headers=ROOT_HEADERS,
                json={"policy": "[]"},
            ).status_code
            == 400
        )
        assert (
            client.put(
                f"/api/services/dynamodb/tables/{tbl}/policy",
                headers=ROOT_HEADERS,
                json={"policy": json.dumps({"pad": "x" * (256 * 1024 + 16)})},
            ).status_code
            == 400
        )

        # Put, Get, Delete
        r_put = client.put(
            f"/api/services/dynamodb/tables/{tbl}/policy",
            headers=ROOT_HEADERS,
            json={"policy": policy_doc},
        )
        assert r_put.status_code == 200, r_put.text
        assert r_put.json()["revisionId"]

        r_get = client.get(f"/api/services/dynamodb/tables/{tbl}/policy", headers=ROOT_HEADERS)
        assert r_get.status_code == 200, r_get.text
        assert json.loads(r_get.json()["policy"]) == policy_doc

        r_del = client.delete(f"/api/services/dynamodb/tables/{tbl}/policy", headers=ROOT_HEADERS)
        assert r_del.status_code == 200
        assert r_del.json()["deleted"] is True

        assert (
            client.get(f"/api/services/dynamodb/tables/{tbl}/policy", headers=ROOT_HEADERS).status_code
            == 404
        )


def test_wave16_partiql_editor_and_iam_enforcement(sim_env):
    tbl = "w16-pql-table"
    tbl_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{tbl}"
    reader_arn, _ = _create_user_with_policy(
        "w16-pql-reader",
        "PartiqlSelectOnly",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["dynamodb:PartiQLSelect"], "Resource": tbl_arn}
            ],
        },
    )

    with TestClient(app) as client:
        _create_table(client, tbl)

        # INSERT via PartiQL (root)
        r_ins = client.post(
            "/api/services/dynamodb/partiql",
            headers=ROOT_HEADERS,
            json={"statement": f'INSERT INTO "{tbl}" VALUE {{\'pk\': \'u1\', \'name\': \'Alice\', \'age\': 30}}'},
        )
        assert r_ins.status_code == 200, r_ins.text
        assert r_ins.json()["action"] == "dynamodb:PartiQLInsert"

        # SELECT via PartiQL (reader allowed)
        r_sel = client.post(
            "/api/services/dynamodb/partiql",
            headers=_headers(reader_arn),
            json={"statement": f'SELECT * FROM "{tbl}" WHERE pk = \'u1\''},
        )
        assert r_sel.status_code == 200, r_sel.text
        assert r_sel.json()["action"] == "dynamodb:PartiQLSelect"
        assert r_sel.json()["count"] == 1
        assert r_sel.json()["unmarshalledItems"] == [{"pk": "u1", "name": "Alice", "age": 30}]

        # INSERT / UPDATE / DELETE denied for reader
        for stmt in (
            f'INSERT INTO "{tbl}" VALUE {{\'pk\': \'u2\'}}',
            f'UPDATE "{tbl}" SET name = \'Mallory\' WHERE pk = \'u1\'',
            f'DELETE FROM "{tbl}" WHERE pk = \'u1\'',
        ):
            r_deny = client.post(
                "/api/services/dynamodb/partiql",
                headers=_headers(reader_arn),
                json={"statement": stmt},
            )
            assert r_deny.status_code == 403, f"Expected 403 for {stmt}: {r_deny.text}"

        # UPDATE & DELETE allowed for root
        r_upd = client.post(
            "/api/services/dynamodb/partiql",
            headers=ROOT_HEADERS,
            json={"statement": f'UPDATE "{tbl}" SET name = \'Bob\' WHERE pk = \'u1\''},
        )
        assert r_upd.status_code == 200
        assert r_upd.json()["action"] == "dynamodb:PartiQLUpdate"

        r_del = client.post(
            "/api/services/dynamodb/partiql",
            headers=ROOT_HEADERS,
            json={"statement": f'DELETE FROM "{tbl}" WHERE pk = \'u1\''},
        )
        assert r_del.status_code == 200
        assert r_del.json()["action"] == "dynamodb:PartiQLDelete"

        # Multi-statement ';', comment, unparseable, and oversized -> 400
        for bad_stmt in (
            "",
            "   ",
            f'SELECT * FROM "{tbl}"; DELETE FROM "{tbl}"',
            f'SELECT * FROM "{tbl}";',
            f'SELECT * FROM "{tbl}" -- trailing comment',
            f'DROP TABLE "{tbl}"',
            "x" * 8193,
            'SELECT * FROM "bad..tbl"',
        ):
            r_bad = client.post(
                "/api/services/dynamodb/partiql",
                headers=ROOT_HEADERS,
                json={"statement": bad_stmt},
            )
            assert r_bad.status_code == 400, f"Expected 400 for {bad_stmt!r}, got {r_bad.status_code}"

        # Decoy string literal cannot fool table extraction
        _create_table(client, "w16-pql-secret")
        r_decoy = client.post(
            "/api/services/dynamodb/partiql",
            headers=_headers(reader_arn),
            json={"statement": f'SELECT \'FROM "{tbl}"\' FROM "w16-pql-secret"'},
        )
        assert r_decoy.status_code == 403


def test_wave16_wire_proxy_hardening_and_decoy_checks(sim_env):
    allowed_tbl = "w16-wire-allow"
    denied_tbl = "w16-wire-deny"
    allowed_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{allowed_tbl}"
    denied_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{denied_tbl}"

    _, limited_ak = _create_user_with_policy(
        "w16-wire-limited",
        "WireLimited",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "dynamodb:DescribeTable",
                        "dynamodb:GetResourcePolicy",
                        "dynamodb:PutResourcePolicy",
                        "dynamodb:DeleteResourcePolicy",
                        "dynamodb:DescribeBackup",
                        "dynamodb:DeleteBackup",
                        "dynamodb:RestoreTableFromBackup",
                        "dynamodb:PartiQLSelect",
                        "dynamodb:TagResource",
                    ],
                    "Resource": [allowed_arn, f"{allowed_arn}/backup/*"],
                },
            ],
        },
    )
    _, full_ak = _create_user_with_policy(
        "w16-wire-full",
        "WireFull",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["dynamodb:*"], "Resource": "*"}],
        },
    )

    with TestClient(app) as client:
        _create_table(client, allowed_tbl)
        _create_table(client, denied_tbl)
        bk_allowed = client.post(
            "/api/services/dynamodb/backups",
            headers=ROOT_HEADERS,
            json={"tableName": allowed_tbl, "backupName": "w16-bk-allow"},
        ).json()["backupArn"]
        bk_denied = client.post(
            "/api/services/dynamodb/backups",
            headers=ROOT_HEADERS,
            json={"tableName": denied_tbl, "backupName": "w16-bk-deny"},
        ).json()["backupArn"]

        # 1. Malformed & non-dict JSON MUST return 400 (never fall back to *)
        for bad_json in ("{not-valid-json", "[]", '"hello"', "42", "null"):
            r_bad = _signed_ddb(client, full_ak, "DescribeTable", bad_json)
            assert r_bad.status_code == 400, f"Expected 400 for {bad_json}: {r_bad.text}"

        # 2. BackupArn ops ignore decoy TableName
        for bk_op in ("DescribeBackup", "DeleteBackup"):
            r_decoy_bk = _signed_ddb(
                client,
                limited_ak,
                bk_op,
                json.dumps({"BackupArn": bk_denied, "TableName": allowed_tbl}),
            )
            assert r_decoy_bk.status_code == 400
            assert "AccessDeniedException" in r_decoy_bk.text
            assert denied_tbl in r_decoy_bk.text

        # Cross-account / wildcard / traversal BackupArn -> 400
        for bad_bk_arn in (
            f"arn:aws:dynamodb:{REGION}:999999999999:table/{allowed_tbl}/backup/123",
            f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{allowed_tbl}/backup/*",
            f"arn:aws:dynamodb:{REGION}:{ACCT}:table/a..b/backup/123",
        ):
            r_bad_bk = _signed_ddb(
                client, full_ak, "DescribeBackup", json.dumps({"BackupArn": bad_bk_arn})
            )
            assert r_bad_bk.status_code == 400

        # RestoreTableFromBackup checks BOTH BackupArn and TargetTableName
        r_res_deny_target = _signed_ddb(
            client,
            limited_ak,
            "RestoreTableFromBackup",
            json.dumps({"BackupArn": bk_allowed, "TargetTableName": denied_tbl}),
        )
        assert r_res_deny_target.status_code == 400
        assert "AccessDeniedException" in r_res_deny_target.text
        assert denied_tbl in r_res_deny_target.text

        r_res_bad_target = _signed_ddb(
            client,
            full_ak,
            "RestoreTableFromBackup",
            json.dumps({"BackupArn": bk_allowed, "TargetTableName": "bad..name"}),
        )
        assert r_res_bad_target.status_code == 400

        r_res_ok = _signed_ddb(
            client,
            full_ak,
            "RestoreTableFromBackup",
            json.dumps({"BackupArn": bk_allowed, "TargetTableName": "w16-wire-restored"}),
        )
        assert r_res_ok.status_code == 200, r_res_ok.text

        # 3. ResourceArn ops ignore decoy TableName
        for res_op in ("PutResourcePolicy", "GetResourcePolicy", "DeleteResourcePolicy", "TagResource"):
            payload = {"ResourceArn": denied_arn, "TableName": allowed_tbl}
            if res_op == "PutResourcePolicy":
                payload["Policy"] = json.dumps({"Version": "2012-10-17", "Statement": []})
            if res_op == "TagResource":
                payload["Tags"] = [{"Key": "k", "Value": "v"}]
            r_decoy_res = _signed_ddb(client, limited_ak, res_op, json.dumps(payload))
            assert r_decoy_res.status_code == 400
            assert "AccessDeniedException" in r_decoy_res.text
            assert denied_tbl in r_decoy_res.text

        # Cross-account ResourceArn -> 400
        r_bad_res = _signed_ddb(
            client,
            full_ak,
            "GetResourcePolicy",
            json.dumps({"ResourceArn": f"arn:aws:dynamodb:{REGION}:999999999999:table/{allowed_tbl}"}),
        )
        assert r_bad_res.status_code == 400

        # 4. TableName ops ignore decoy ResourceArn and reject missing/wildcard/traversal
        r_decoy_tbl = _signed_ddb(
            client,
            limited_ak,
            "DescribeTable",
            json.dumps({"TableName": denied_tbl, "ResourceArn": allowed_arn}),
        )
        assert r_decoy_tbl.status_code == 400
        assert "AccessDeniedException" in r_decoy_tbl.text
        assert denied_tbl in r_decoy_tbl.text

        for bad_tname in ("", "*", "../evil", "ab"):
            r_bad_t = _signed_ddb(
                client, full_ak, "DescribeTable", json.dumps({"TableName": bad_tname})
            )
            assert r_bad_t.status_code == 400

        # 5. Wire ExecuteStatement (PartiQL)
        r_pql_ok = _signed_ddb(
            client,
            limited_ak,
            "ExecuteStatement",
            json.dumps({"Statement": f'SELECT * FROM "{allowed_tbl}"'}),
        )
        assert r_pql_ok.status_code == 200, r_pql_ok.text

        r_pql_deny_op = _signed_ddb(
            client,
            limited_ak,
            "ExecuteStatement",
            json.dumps({"Statement": f'INSERT INTO "{allowed_tbl}" VALUE {{\'pk\': \'1\'}}'}),
        )
        assert r_pql_deny_op.status_code == 400
        assert "AccessDeniedException" in r_pql_deny_op.text
        assert "PartiQLInsert" in r_pql_deny_op.text

        r_pql_multi = _signed_ddb(
            client,
            full_ak,
            "ExecuteStatement",
            json.dumps({"Statement": f'SELECT * FROM "{allowed_tbl}"; DELETE FROM "{denied_tbl}"'}),
        )
        assert r_pql_multi.status_code == 400

        # 6. Multi-table ops reject invalid table names
        r_batch_bad = _signed_ddb(
            client,
            full_ak,
            "BatchGetItem",
            json.dumps({"RequestItems": {"../evil": {"Keys": [{"pk": {"S": "1"}}]}}}),
        )
        assert r_batch_bad.status_code == 400

        # 7. Allowed DescribeBackup succeeds
        r_bk_ok = _signed_ddb(
            client,
            limited_ak,
            "DescribeBackup",
            json.dumps({"BackupArn": bk_allowed}),
        )
        assert r_bk_ok.status_code == 200, r_bk_ok.text


def test_wave16_partiql_single_pass_lexer_security(sim_env):
    allowed_tbl = "w16_lex_allow"
    secret_tbl = "w16_lex_secret"
    allowed_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{allowed_tbl}"
    secret_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{secret_tbl}"

    user_arn, user_ak = _create_user_with_policy(
        "w16-lex-user",
        "AllowSelectExceptSecret",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["dynamodb:PartiQLSelect"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["dynamodb:PartiQL*"], "Resource": secret_arn},
            ],
        },
    )

    with TestClient(app) as client:
        _create_table(client, allowed_tbl)
        _create_table(client, secret_tbl)

        # Quoted identifier containing "FROM allowed_tbl " must still extract secret_tbl (REST & wire)
        tricky = f'SELECT "FROM {allowed_tbl} " FROM {secret_tbl}'
        r_rest = client.post(
            "/api/services/dynamodb/partiql",
            headers=_headers(user_arn),
            json={"statement": tricky},
        )
        assert r_rest.status_code == 403, r_rest.text
        assert secret_arn in r_rest.text

        r_wire = _signed_ddb(client, user_ak, "ExecuteStatement", json.dumps({"Statement": tricky}))
        assert r_wire.status_code == 400
        assert "AccessDeniedException" in r_wire.text
        assert secret_tbl in r_wire.text

        # Single quote inside double-quoted identifier must not break lexer masking
        tricky_sq = f'SELECT "a\'FROM {allowed_tbl}" FROM {secret_tbl}'
        r_rest_sq = client.post(
            "/api/services/dynamodb/partiql",
            headers=_headers(user_arn),
            json={"statement": tricky_sq},
        )
        assert r_rest_sq.status_code == 403, r_rest_sq.text
        assert secret_arn in r_rest_sq.text

        r_wire_sq = _signed_ddb(
            client, user_ak, "ExecuteStatement", json.dumps({"Statement": tricky_sq})
        )
        assert r_wire_sq.status_code == 400
        assert "AccessDeniedException" in r_wire_sq.text
        assert secret_tbl in r_wire_sq.text

        # Valid SELECT against allowed table succeeds
        r_ok = client.post(
            "/api/services/dynamodb/partiql",
            headers=_headers(user_arn),
            json={"statement": f'SELECT * FROM "{allowed_tbl}" WHERE pk = \'FROM {secret_tbl}\''},
        )
        assert r_ok.status_code == 200, r_ok.text
        assert r_ok.json()["action"] == "dynamodb:PartiQLSelect"

        # Unclosed quotes, comments, trailing JOIN/UNION/INTERSECT/EXCEPT, extra FROM, subqueries, comma-join -> 400
        bad_stmts = [
            f'SELECT * FROM "{allowed_tbl}',
            f"SELECT * FROM \"{allowed_tbl}\" WHERE pk = 'oops",
            f'SELECT * FROM "{allowed_tbl}" /* comment */',
            f'SELECT * FROM "{allowed_tbl}" */',
            f'SELECT * FROM "{allowed_tbl}" -- comment',
            f'SELECT * FROM "{allowed_tbl}" JOIN "{secret_tbl}" ON a = b',
            f'SELECT * FROM "{allowed_tbl}" UNION SELECT * FROM "{secret_tbl}"',
            f'SELECT * FROM "{allowed_tbl}" INTERSECT SELECT * FROM "{secret_tbl}"',
            f'SELECT * FROM "{allowed_tbl}" EXCEPT SELECT * FROM "{secret_tbl}"',
            f'SELECT * FROM "{allowed_tbl}" FROM "{secret_tbl}"',
            f'SELECT (SELECT * FROM "{secret_tbl}") FROM "{allowed_tbl}"',
            f'SELECT * FROM "{allowed_tbl}", "{secret_tbl}"',
            f'SELECT * FROM {secret_tbl}-extra',
            f'INSERT INTO "{allowed_tbl}" VALUE {{\'pk\': \'1\'}} SELECT * FROM "{secret_tbl}"',
            f'UPDATE "{allowed_tbl}" SET a = 1 FROM "{secret_tbl}"',
            f'DELETE FROM "{allowed_tbl}" WHERE pk IN (SELECT pk FROM "{secret_tbl}")',
        ]
        for bad in bad_stmts:
            r_bad_rest = client.post(
                "/api/services/dynamodb/partiql",
                headers=ROOT_HEADERS,
                json={"statement": bad},
            )
            assert r_bad_rest.status_code == 400, f"REST expected 400 for {bad!r}: {r_bad_rest.text}"
            r_bad_wire = _signed_ddb(
                client, user_ak, "ExecuteStatement", json.dumps({"Statement": bad})
            )
            assert r_bad_wire.status_code == 400, f"Wire expected 400 for {bad!r}: {r_bad_wire.text}"
            assert "AccessDeniedException" in r_bad_wire.text
            assert "Invalid PartiQL statement" in r_bad_wire.text


def test_wave16_batch_execute_and_execute_transaction(sim_env):
    allow_tbl = "w16-bpql-allow"
    deny_tbl = "w16-bpql-deny"
    allow_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{allow_tbl}"
    deny_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{deny_tbl}"

    _, limited_ak = _create_user_with_policy(
        "w16-bpql-user",
        "BatchPartiqlPolicy",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:PartiQLSelect", "dynamodb:PartiQLInsert"],
                    "Resource": allow_arn,
                },
                {
                    "Effect": "Deny",
                    "Action": ["dynamodb:PartiQLInsert"],
                    "Resource": deny_arn,
                },
            ],
        },
    )

    with TestClient(app) as client:
        _create_table(client, allow_tbl)
        _create_table(client, deny_tbl)

        # Malformed / empty lists rejected 400
        for op, key in (
            ("BatchExecuteStatement", "Statements"),
            ("ExecuteTransaction", "TransactStatements"),
        ):
            for bad_payload in (
                {},
                {key: []},
                {key: "not-a-list"},
                {key: ["not-a-dict"]},
                {key: [{"Statement": 123}]},
                {key: [{"Statement": ""}]},
                {key: [{"Statement": f'SELECT * FROM "{allow_tbl}"; DELETE FROM "{deny_tbl}"'}]},
            ):
                r_bad = _signed_ddb(client, limited_ak, op, json.dumps(bad_payload))
                assert r_bad.status_code == 400, f"{op} expected 400 for {bad_payload}: {r_bad.text}"
                assert (
                    "Invalid" in r_bad.text
                    or "requires" in r_bad.text
                    or "must be an object" in r_bad.text
                )

        # Second statement hits denied table -> blocked despite decoy TableName
        r_batch_deny_tbl = _signed_ddb(
            client,
            limited_ak,
            "BatchExecuteStatement",
            json.dumps(
                {
                    "TableName": allow_tbl,
                    "Statements": [
                        {"Statement": f'SELECT * FROM "{allow_tbl}" WHERE pk = \'1\''},
                        {"Statement": f'SELECT * FROM "{deny_tbl}" WHERE pk = \'1\''},
                    ],
                }
            ),
        )
        assert r_batch_deny_tbl.status_code == 400
        assert "AccessDeniedException" in r_batch_deny_tbl.text
        assert deny_tbl in r_batch_deny_tbl.text
        assert "PartiQLSelect" in r_batch_deny_tbl.text

        # ExecuteTransaction with disallowed action (PartiQLDelete) on allowed table + decoy TableName
        r_tx_deny_act = _signed_ddb(
            client,
            limited_ak,
            "ExecuteTransaction",
            json.dumps(
                {
                    "TableName": allow_tbl,
                    "TransactStatements": [
                        {"Statement": f'INSERT INTO "{allow_tbl}" VALUE {{\'pk\': \'1\'}}'},
                        {"Statement": f'DELETE FROM "{allow_tbl}" WHERE pk = \'1\''},
                    ],
                }
            ),
        )
        assert r_tx_deny_act.status_code == 400
        assert "AccessDeniedException" in r_tx_deny_act.text
        assert "PartiQLDelete" in r_tx_deny_act.text

        # ExecuteTransaction hitting explicit Deny on deny_tbl
        r_tx_deny_tbl = _signed_ddb(
            client,
            limited_ak,
            "ExecuteTransaction",
            json.dumps(
                {
                    "TableName": allow_tbl,
                    "TransactStatements": [
                        {"Statement": f'INSERT INTO "{deny_tbl}" VALUE {{\'pk\': \'1\'}}'},
                    ],
                }
            ),
        )
        assert r_tx_deny_tbl.status_code == 400
        assert "AccessDeniedException" in r_tx_deny_tbl.text
        assert deny_tbl in r_tx_deny_tbl.text

        # Allowed BatchExecuteStatement passes IAM gate
        r_batch_ok = _signed_ddb(
            client,
            limited_ak,
            "BatchExecuteStatement",
            json.dumps(
                {
                    "Statements": [
                        {"Statement": f'SELECT * FROM "{allow_tbl}" WHERE pk = \'1\''},
                    ],
                }
            ),
        )
        assert r_batch_ok.status_code == 200, r_batch_ok.text


def test_wave16_restore_table_to_pitr_iam_and_validation(sim_env):
    src_tbl = "w16-pitr-src"
    deny_src_tbl = "w16-pitr-deny-src"
    ok_tgt_tbl = "w16-pitr-tgt-ok"
    deny_tgt_tbl = "w16-pitr-tgt-deny"
    src_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{src_tbl}"
    deny_src_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{deny_src_tbl}"
    ok_tgt_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{ok_tgt_tbl}"

    _, user_ak = _create_user_with_policy(
        "w16-pitr-user",
        "PitrScoped",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:RestoreTableToPointInTime"],
                    "Resource": [src_arn, ok_tgt_arn],
                }
            ],
        },
    )

    with TestClient(app) as client:
        _create_table(client, src_tbl)
        _create_table(client, deny_src_tbl)
        client.put(
            f"/api/services/dynamodb/tables/{src_tbl}/pitr",
            headers=ROOT_HEADERS,
            json={"enabled": True},
        )

        # Missing / conflicting / invalid inputs -> 400
        bad_bodies = [
            {"TargetTableName": ok_tgt_tbl},
            {"SourceTableName": src_tbl},
            {"SourceTableName": src_tbl, "SourceTableArn": src_arn, "TargetTableName": ok_tgt_tbl},
            {"SourceTableName": "ab", "TargetTableName": ok_tgt_tbl},
            {"SourceTableName": src_tbl, "TargetTableName": "bad..tgt"},
            {
                "SourceTableArn": f"arn:aws:dynamodb:{REGION}:999999999999:table/{src_tbl}",
                "TargetTableName": ok_tgt_tbl,
            },
            {
                "SourceTableArn": f"arn:aws:dynamodb:eu-west-1:{ACCT}:table/{src_tbl}",
                "TargetTableName": ok_tgt_tbl,
            },
            {
                "SourceTableArn": f"{src_arn}/backup/12345",
                "TargetTableName": ok_tgt_tbl,
            },
        ]
        for body in bad_bodies:
            r_bad = _signed_ddb(client, user_ak, "RestoreTableToPointInTime", json.dumps(body))
            assert r_bad.status_code == 400, f"Expected 400 for {body}: {r_bad.text}"

        # Denied source (SourceTableName) ignoring decoy TableName
        r_deny_src_name = _signed_ddb(
            client,
            user_ak,
            "RestoreTableToPointInTime",
            json.dumps(
                {
                    "TableName": src_tbl,
                    "SourceTableName": deny_src_tbl,
                    "TargetTableName": ok_tgt_tbl,
                    "UseLatestRestorableTime": True,
                }
            ),
        )
        assert r_deny_src_name.status_code == 400
        assert "AccessDeniedException" in r_deny_src_name.text
        assert deny_src_tbl in r_deny_src_name.text

        # Denied source (SourceTableArn) ignoring decoy TableName
        r_deny_src_arn = _signed_ddb(
            client,
            user_ak,
            "RestoreTableToPointInTime",
            json.dumps(
                {
                    "TableName": src_tbl,
                    "SourceTableArn": deny_src_arn,
                    "TargetTableName": ok_tgt_tbl,
                    "UseLatestRestorableTime": True,
                }
            ),
        )
        assert r_deny_src_arn.status_code == 400
        assert "AccessDeniedException" in r_deny_src_arn.text
        assert deny_src_tbl in r_deny_src_arn.text

        # Denied target ignoring decoy TableName
        r_deny_tgt = _signed_ddb(
            client,
            user_ak,
            "RestoreTableToPointInTime",
            json.dumps(
                {
                    "TableName": src_tbl,
                    "SourceTableName": src_tbl,
                    "TargetTableName": deny_tgt_tbl,
                    "UseLatestRestorableTime": True,
                }
            ),
        )
        assert r_deny_tgt.status_code == 400
        assert "AccessDeniedException" in r_deny_tgt.text
        assert deny_tgt_tbl in r_deny_tgt.text

        # Allowed when BOTH source and target are allowed (SourceTableName end-to-end via Moto)
        r_ok = _signed_ddb(
            client,
            user_ak,
            "RestoreTableToPointInTime",
            json.dumps(
                {
                    "SourceTableName": src_tbl,
                    "TargetTableName": ok_tgt_tbl,
                    "UseLatestRestorableTime": True,
                }
            ),
        )
        assert r_ok.status_code == 200, r_ok.text

        # Allowed SourceTableArn also passes IAM gate (Moto 5.2.7 may return SourceTableNotFoundException)
        r_ok_arn = _signed_ddb(
            client,
            user_ak,
            "RestoreTableToPointInTime",
            json.dumps(
                {
                    "SourceTableArn": src_arn,
                    "TargetTableName": ok_tgt_tbl,
                    "UseLatestRestorableTime": True,
                }
            ),
        )
        assert "AccessDeniedException" not in r_ok_arn.text


def test_wave16_create_table_with_tags_requires_tag_resource(sim_env):
    tbl = "w16-tagged-tbl"
    tbl_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{tbl}"
    _, user_ak = _create_user_with_policy(
        "w16-no-tag-user",
        "CreateWithoutTag",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["dynamodb:CreateTable"], "Resource": tbl_arn},
                {"Effect": "Deny", "Action": ["dynamodb:TagResource"], "Resource": tbl_arn},
            ],
        },
    )

    with TestClient(app) as client:
        base_payload = {
            "TableName": tbl,
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
        }
        r_denied = _signed_ddb(
            client,
            user_ak,
            "CreateTable",
            json.dumps({**base_payload, "Tags": [{"Key": "env", "Value": "prod"}]}),
        )
        assert r_denied.status_code == 400
        assert "AccessDeniedException" in r_denied.text
        assert "TagResource" in r_denied.text

        # Without Tags, CreateTable succeeds
        r_ok = _signed_ddb(client, user_ak, "CreateTable", json.dumps(base_payload))
        assert r_ok.status_code == 200, r_ok.text


def test_wave16_policy_whitespace_size_and_non_standard_constants(sim_env):
    tbl = "w16-pol-hard"
    with TestClient(app) as client:
        _create_table(client, tbl)

        padded = (" " * (256 * 1024 + 10)) + '{"Version":"2012-10-17","Statement":[]}'
        r_big = client.put(
            f"/api/services/dynamodb/tables/{tbl}/policy",
            headers=ROOT_HEADERS,
            json={"policy": padded},
        )
        assert r_big.status_code == 400, r_big.text

        for bad_const in (
            '{"Version": "2012-10-17", "X": NaN}',
            '{"Version": "2012-10-17", "X": Infinity}',
            '{"Version": "2012-10-17", "X": -Infinity}',
        ):
            r_nan = client.put(
                f"/api/services/dynamodb/tables/{tbl}/policy",
                headers=ROOT_HEADERS,
                json={"policy": bad_const},
            )
            assert r_nan.status_code == 400, f"Expected 400 for {bad_const}: {r_nan.text}"


def test_wave16_list_tables_gates_describe_table(sim_env):
    allowed_tbl = "w16-lt-allow"
    denied_tbl = "w16-lt-deny"
    allowed_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{allowed_tbl}"
    denied_arn = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{denied_tbl}"

    user_arn, _ = _create_user_with_policy(
        "w16-lt-user",
        "ListAllDescribeOne",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["dynamodb:ListTables"], "Resource": "*"},
                {"Effect": "Allow", "Action": ["dynamodb:DescribeTable"], "Resource": allowed_arn},
                {"Effect": "Deny", "Action": ["dynamodb:DescribeTable"], "Resource": denied_arn},
            ],
        },
    )

    with TestClient(app) as client:
        _create_table(client, allowed_tbl)
        _create_table(client, denied_tbl)

        r = client.get("/api/services/dynamodb/tables", headers=_headers(user_arn))
        assert r.status_code == 200, r.text
        by_name = {t["tableName"]: t for t in r.json()["tables"]}
        assert set(by_name.keys()) == {allowed_tbl, denied_tbl}
        # Allowed table has full metadata
        assert by_name[allowed_tbl]["tableArn"] == allowed_arn
        assert "keySchema" in by_name[allowed_tbl]
        # Denied table returns minimal entry without secondary metadata
        assert by_name[denied_tbl] == {"tableName": denied_tbl}
