"""Focused persistence & IAM tests for CloudWatch, DynamoDB, and S3 action gaps."""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app
from app.moto_client import boto_client


def _create_user_with_policy(
    client: TestClient, username: str, statements: list[dict]
) -> str:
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
    return f"arn:aws:iam::123456789012:user/{username}"


def test_cloudwatch_log_group_kms_and_tags_persistence_and_iam(sim_env):
    kms_arn = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
    lg_name = "/aws/sim/persist-kms-tags"

    with TestClient(app) as client:
        # Validation: invalid kmsKeyId, blank tag key, duplicate tag key, >50 tags
        assert (
            client.post(
                "/api/services/cloudwatch/log-groups",
                json={"logGroupName": "/aws/sim/bad-kms", "kmsKeyId": "not-a-kms-id"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/cloudwatch/log-groups",
                json={
                    "logGroupName": "/aws/sim/bad-kms-dot",
                    "kmsKeyId": "alias/foo..bar",
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/cloudwatch/log-groups",
                json={
                    "logGroupName": "/aws/sim/bad-tag-blank",
                    "tags": [{"Key": "   ", "Value": "v"}],
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/cloudwatch/log-groups",
                json={
                    "logGroupName": "/aws/sim/bad-tag-dup",
                    "tags": [
                        {"Key": "env", "Value": "dev"},
                        {"Key": "env", "Value": "prod"},
                    ],
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/cloudwatch/log-groups",
                json={
                    "logGroupName": "/aws/sim/too-many-tags",
                    "tags": [{"Key": f"k{i}", "Value": "v"} for i in range(51)],
                },
            ).status_code
            == 422
        )

        # Create with KMS key ARN + tags + retention
        r_create = client.post(
            "/api/services/cloudwatch/log-groups",
            json={
                "logGroupName": lg_name,
                "retentionInDays": 14,
                "kmsKeyId": kms_arn,
                "tags": [
                    {"Key": "env", "Value": "prod"},
                    {"Key": "team", "Value": "platform"},
                ],
            },
        )
        assert r_create.status_code == 200, r_create.text
        body = r_create.json()
        assert body["kmsKeyId"] == kms_arn
        assert body["retentionInDays"] == 14
        assert body["tags"] == [
            {"Key": "env", "Value": "prod"},
            {"Key": "team", "Value": "platform"},
        ]

        # Surfaced in GET /log-groups and GET /log-groups/tags
        groups = client.get(
            "/api/services/cloudwatch/log-groups", params={"prefix": lg_name}
        ).json()["logGroups"]
        assert len(groups) == 1
        assert groups[0]["kmsKeyId"] == kms_arn
        assert groups[0]["retentionInDays"] == 14

        tags_resp = client.get(
            "/api/services/cloudwatch/log-groups/tags", params={"logGroupName": lg_name}
        )
        assert tags_resp.status_code == 200
        assert tags_resp.json()["tags"] == [
            {"Key": "env", "Value": "prod"},
            {"Key": "team", "Value": "platform"},
        ]

        # Verify directly in Moto
        logs = boto_client("logs", region="us-east-1")
        raw_groups = logs.describe_log_groups(logGroupNamePrefix=lg_name)["logGroups"]
        assert len(raw_groups) == 1
        assert raw_groups[0]["kmsKeyId"] == kms_arn
        raw_tags = logs.list_tags_log_group(logGroupName=lg_name)["tags"]
        assert raw_tags == {"env": "prod", "team": "platform"}

        # Blank kmsKeyId is ignored and omitted from GET /log-groups when unset
        plain_lg = "/aws/sim/plain-lg"
        assert (
            client.post(
                "/api/services/cloudwatch/log-groups",
                json={"logGroupName": plain_lg, "kmsKeyId": "   "},
            ).status_code
            == 200
        )
        plain_groups = client.get(
            "/api/services/cloudwatch/log-groups", params={"prefix": plain_lg}
        ).json()["logGroups"]
        assert len(plain_groups) == 1
        assert "kmsKeyId" not in plain_groups[0]

        # Denied logs:TagLogGroup leaves zero dangling log group
        denied_arn = _create_user_with_policy(
            client,
            "cw-no-tag-user",
            [
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogGroup"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["logs:TagLogGroup"],
                    "Resource": "*",
                },
            ],
        )
        dangling_lg = "/aws/sim/should-not-exist"
        r_deny = client.post(
            "/api/services/cloudwatch/log-groups",
            json={
                "logGroupName": dangling_lg,
                "tags": [{"Key": "env", "Value": "dev"}],
            },
            headers={"X-Sim-Principal-Arn": denied_arn},
        )
        assert r_deny.status_code == 403
        assert logs.describe_log_groups(logGroupNamePrefix=dangling_lg)["logGroups"] == []


def test_dynamodb_table_tags_on_create_and_sync_and_iam(sim_env):
    tbl_name = "persist-tags-tbl"

    with TestClient(app) as client:
        # Validation on create
        assert (
            client.post(
                "/api/services/dynamodb/tables",
                json={
                    "tableName": "bad-blank-tbl",
                    "partitionKey": {"name": "pk", "type": "S"},
                    "tags": [{"Key": "   ", "Value": "x"}],
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/dynamodb/tables",
                json={
                    "tableName": "bad-dup-tbl",
                    "partitionKey": {"name": "pk", "type": "S"},
                    "tags": [
                        {"Key": "env", "Value": "a"},
                        {"Key": "env", "Value": "b"},
                    ],
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/dynamodb/tables",
                json={
                    "tableName": "too-many-tbl",
                    "partitionKey": {"name": "pk", "type": "S"},
                    "tags": [{"Key": f"k{i}", "Value": "v"} for i in range(51)],
                },
            ).status_code
            == 422
        )

        # Denied dynamodb:TagResource on create leaves zero dangling table
        no_tag_arn = _create_user_with_policy(
            client,
            "ddb-no-tag-user",
            [
                {"Effect": "Allow", "Action": ["dynamodb:CreateTable"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["dynamodb:TagResource"], "Resource": "*"},
            ],
        )
        r_deny = client.post(
            "/api/services/dynamodb/tables",
            json={
                "tableName": "dangling-tbl",
                "partitionKey": {"name": "pk", "type": "S"},
                "tags": [{"Key": "env", "Value": "prod"}],
            },
            headers={"X-Sim-Principal-Arn": no_tag_arn},
        )
        assert r_deny.status_code == 403
        ddb = boto_client("dynamodb", region="us-east-1")
        assert "dangling-tbl" not in ddb.list_tables()["TableNames"]

        # Create with tags
        r_create = client.post(
            "/api/services/dynamodb/tables",
            json={
                "tableName": tbl_name,
                "partitionKey": {"name": "pk", "type": "S"},
                "tags": [
                    {"Key": "env", "Value": "prod"},
                    {"Key": "owner", "Value": "alice"},
                ],
            },
        )
        assert r_create.status_code == 200, r_create.text
        table_arn = r_create.json()["tableArn"]

        # GET /tables/{name}/tags & Moto verification
        r_get = client.get(f"/api/services/dynamodb/tables/{tbl_name}/tags")
        assert r_get.status_code == 200
        assert r_get.json() == {
            "tableName": tbl_name,
            "tags": [
                {"Key": "env", "Value": "prod"},
                {"Key": "owner", "Value": "alice"},
            ],
        }
        raw_tags = ddb.list_tags_of_resource(ResourceArn=table_arn)["Tags"]
        assert sorted(raw_tags, key=lambda x: x["Key"]) == [
            {"Key": "env", "Value": "prod"},
            {"Key": "owner", "Value": "alice"},
        ]

        # PUT validation & missing table
        assert (
            client.put(
                f"/api/services/dynamodb/tables/{tbl_name}/tags",
                json={"tags": [{"Key": "  ", "Value": "v"}]},
            ).status_code
            == 400
        )
        assert (
            client.put(
                f"/api/services/dynamodb/tables/{tbl_name}/tags",
                json={
                    "tags": [
                        {"Key": "env", "Value": "dev"},
                        {"Key": "env", "Value": "prod"},
                    ]
                },
            ).status_code
            == 400
        )
        assert (
            client.get("/api/services/dynamodb/tables/no-such-table/tags").status_code
            == 404
        )
        assert (
            client.put(
                "/api/services/dynamodb/tables/no-such-table/tags",
                json={"tags": [{"Key": "a", "Value": "1"}]},
            ).status_code
            == 404
        )

        # PUT sync: update existing key + add new key + remove old key
        # Also verifies Moto 5.2.7 duplicate-key bug is avoided!
        r_put = client.put(
            f"/api/services/dynamodb/tables/{tbl_name}/tags",
            json={
                "tags": [
                    {"Key": "env", "Value": "stage"},
                    {"Key": "cost-center", "Value": "eng"},
                ]
            },
        )
        assert r_put.status_code == 200, r_put.text
        expected = [
            {"Key": "cost-center", "Value": "eng"},
            {"Key": "env", "Value": "stage"},
        ]
        assert r_put.json()["tags"] == expected
        raw_after = ddb.list_tags_of_resource(ResourceArn=table_arn)["Tags"]
        assert sorted(raw_after, key=lambda x: x["Key"]) == expected

        # IAM: TagResource-only user can overwrite existing key value (no UntagResource needed)
        # and add a key, but removing a key is denied with zero mutation.
        tag_only_arn = _create_user_with_policy(
            client,
            "ddb-tag-only",
            [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:ListTagsOfResource", "dynamodb:TagResource"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["dynamodb:UntagResource"],
                    "Resource": "*",
                },
            ],
        )
        r_overwrite = client.put(
            f"/api/services/dynamodb/tables/{tbl_name}/tags",
            json={
                "tags": [
                    {"Key": "cost-center", "Value": "eng"},
                    {"Key": "env", "Value": "qa"},
                    {"Key": "tier", "Value": "backend"},
                ]
            },
            headers={"X-Sim-Principal-Arn": tag_only_arn},
        )
        assert r_overwrite.status_code == 200, r_overwrite.text
        assert sorted(
            ddb.list_tags_of_resource(ResourceArn=table_arn)["Tags"],
            key=lambda x: x["Key"],
        ) == [
            {"Key": "cost-center", "Value": "eng"},
            {"Key": "env", "Value": "qa"},
            {"Key": "tier", "Value": "backend"},
        ]

        r_rm_denied = client.put(
            f"/api/services/dynamodb/tables/{tbl_name}/tags",
            json={"tags": [{"Key": "env", "Value": "qa"}]},
            headers={"X-Sim-Principal-Arn": tag_only_arn},
        )
        assert r_rm_denied.status_code == 403
        assert len(ddb.list_tags_of_resource(ResourceArn=table_arn)["Tags"]) == 3

        # IAM: UntagResource-only user trying both remove + add is denied BEFORE mutating
        untag_only_arn = _create_user_with_policy(
            client,
            "ddb-untag-only",
            [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:ListTagsOfResource", "dynamodb:UntagResource"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["dynamodb:TagResource"],
                    "Resource": "*",
                },
            ],
        )
        r_mixed_denied = client.put(
            f"/api/services/dynamodb/tables/{tbl_name}/tags",
            json={
                "tags": [
                    {"Key": "env", "Value": "qa"},
                    {"Key": "new-key", "Value": "1"},
                ]
            },
            headers={"X-Sim-Principal-Arn": untag_only_arn},
        )
        assert r_mixed_denied.status_code == 403
        # Neither removal nor addition happened
        assert sorted(
            ddb.list_tags_of_resource(ResourceArn=table_arn)["Tags"],
            key=lambda x: x["Key"],
        ) == [
            {"Key": "cost-center", "Value": "eng"},
            {"Key": "env", "Value": "qa"},
            {"Key": "tier", "Value": "backend"},
        ]

        # Clear all tags
        r_clear = client.put(
            f"/api/services/dynamodb/tables/{tbl_name}/tags",
            json={"tags": []},
        )
        assert r_clear.status_code == 200
        assert r_clear.json()["tags"] == []
        assert ddb.list_tags_of_resource(ResourceArn=table_arn)["Tags"] == []


def test_s3_access_point_public_access_block_persistence_and_iam(sim_env):
    bucket = "ap-bpa-persist-bkt"
    full_bpa = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": False,
    }

    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": bucket}).status_code == 200

        # Invalid unknown key in publicAccessBlock -> 400
        assert (
            client.post(
                "/api/services/s3/access-points",
                json={
                    "name": "bad-bpa-ap",
                    "bucket": bucket,
                    "publicAccessBlock": {"UnknownFlag": True},
                },
            ).status_code
            == 400
        )

        # Create access point with explicit full BPA
        r_full = client.post(
            "/api/services/s3/access-points",
            json={
                "name": "bpa-full-ap",
                "bucket": bucket,
                "publicAccessBlock": full_bpa,
            },
        )
        assert r_full.status_code == 200, r_full.text
        assert r_full.json()["publicAccessBlock"] == full_bpa

        # Create access point with partial BPA (Moto defaults omitted keys to True)
        r_partial = client.post(
            "/api/services/s3/access-points",
            json={
                "name": "bpa-partial-ap",
                "bucket": bucket,
                "publicAccessBlock": {"BlockPublicPolicy": False},
            },
        )
        assert r_partial.status_code == 200, r_partial.text
        expected_partial = {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        }
        assert r_partial.json()["publicAccessBlock"] == expected_partial

        # Verify directly in Moto
        s3c = boto_client("s3control", region="us-east-1")
        raw_full = s3c.get_access_point(
            AccountId="123456789012", Name="bpa-full-ap"
        )["PublicAccessBlockConfiguration"]
        assert raw_full == full_bpa

        # Surfaced in GET /access-points
        listed = client.get("/api/services/s3/access-points")
        assert listed.status_code == 200
        by_name = {ap["name"]: ap for ap in listed.json()["accessPoints"]}
        assert by_name["bpa-full-ap"]["publicAccessBlock"] == full_bpa
        assert by_name["bpa-partial-ap"]["publicAccessBlock"] == expected_partial

        # IAM: ListAccessPoints allowed without GetAccessPoint still succeeds
        list_only_arn = _create_user_with_policy(
            client,
            "s3-ap-list-only",
            [
                {"Effect": "Allow", "Action": ["s3:ListAccessPoints"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["s3:GetAccessPoint"], "Resource": "*"},
            ],
        )
        r_list_only = client.get(
            "/api/services/s3/access-points",
            headers={"X-Sim-Principal-Arn": list_only_arn},
        )
        assert r_list_only.status_code == 200
        by_name_limited = {ap["name"]: ap for ap in r_list_only.json()["accessPoints"]}
        assert "bpa-full-ap" in by_name_limited
        assert "publicAccessBlock" not in by_name_limited["bpa-full-ap"]
