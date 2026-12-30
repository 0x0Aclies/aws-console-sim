"""Wave 9 (v1.8.0) integration tests: Deep S3 Console Parity.

Covers:
- Bucket properties: website, encryption, tags, logging (with target LogDelivery ACL), accelerate, request-payment
- Bucket permissions: CORS, ownership controls
- Object deep operations: versions with delete marker, multipart uploads, copy (incl. path traversal 400), object tags
- S3Control Access Points (Internet & VPC), policy CRUD (incl. 200 hasPolicy: false when absent), delete
- S3Control Multi-Region Access Points (create, list, delete)
- S3Control Storage Lens (list, get, put, delete, validation)
- IAM explicit-deny enforcement (403 + CloudTrail) across new S3 & S3Control routes
  (including copy denied on source OR dest, logging denied s3:PutBucketAcl on target bucket)
- /api/dashboard & /api/search IAM gating for s3AccessPoints & s3StorageLens (incl. >=3 char threshold)
- Wire-protocol proxy parity for s3control (list-access-points, list-storage-lens-configurations, mrap, IAM deny, account-id mismatch)
"""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app
from app.moto_client import boto_client


def _sigv4(service: str = "s3", access_key: str = "test", region: str = "us-east-1") -> str:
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
    events = client.get("/api/services/cloudtrail/events?limit=200").json()["events"]
    return any(
        e.get("eventName") == event_name
        and e.get("principalArn") == principal_arn
        and e.get("decision") in ("EXPLICIT_DENY", "IMPLICIT_DENY")
        for e in events
    )


def test_wave9_version_and_dashboard_baseline(sim_env):
    assert tuple(int(x) for x in app.version.split(".")) >= (1, 8, 0)
    with TestClient(app) as client:
        counts = client.get("/api/dashboard").json()["counts"]
        assert "s3AccessPoints" in counts
        assert "s3StorageLens" in counts
        assert counts["s3AccessPoints"] == 0
        assert counts["s3StorageLens"] == 0


def test_wave9_bucket_properties_crud_and_validation(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-props"}).status_code == 200
        assert client.post("/api/services/s3/buckets", json={"name": "w9-logs"}).status_code == 200

        # Website
        r = client.get("/api/services/s3/buckets/w9-props/website")
        assert r.status_code == 200
        assert r.json() == {
            "bucket": "w9-props",
            "enabled": False,
            "indexDocument": "",
            "errorDocument": "",
            "endpoint": "",
        }
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/website",
                json={"indexDocument": "../evil.html"},
            ).status_code
            == 400
        )
        r = client.put(
            "/api/services/s3/buckets/w9-props/website",
            json={"indexDocument": "index.html", "errorDocument": "error.html"},
        )
        assert r.status_code == 200
        assert r.json()["enabled"] is True
        assert "w9-props.s3-website-us-east-1.amazonaws.com" in r.json()["endpoint"]

        r = client.get("/api/services/s3/buckets/w9-props/website")
        assert r.status_code == 200
        assert r.json()["enabled"] is True
        assert r.json()["indexDocument"] == "index.html"
        assert r.json()["errorDocument"] == "error.html"

        assert client.delete("/api/services/s3/buckets/w9-props/website").status_code == 200
        assert client.get("/api/services/s3/buckets/w9-props/website").json()["enabled"] is False
        assert client.get("/api/services/s3/buckets/no-such-bkt-w9/website").status_code == 404

        # Encryption
        r = client.get("/api/services/s3/buckets/w9-props/encryption")
        assert r.status_code == 200
        assert r.json() == {"bucket": "w9-props", "sseAlgorithm": "AES256", "kmsMasterKeyId": ""}
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/encryption",
                json={"sseAlgorithm": "invalid"},
            ).status_code
            == 422
        )
        r = client.put(
            "/api/services/s3/buckets/w9-props/encryption",
            json={"sseAlgorithm": "aws:kms", "kmsMasterKeyId": "alias/my-key"},
        )
        assert r.status_code == 200
        r = client.get("/api/services/s3/buckets/w9-props/encryption")
        assert r.status_code == 200
        assert r.json()["sseAlgorithm"] == "aws:kms"
        assert r.json()["kmsMasterKeyId"] == "alias/my-key"
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/encryption",
                json={"sseAlgorithm": "AES256"},
            ).status_code
            == 200
        )
        assert client.get("/api/services/s3/buckets/w9-props/encryption").json()["sseAlgorithm"] == "AES256"

        # Tags
        assert client.get("/api/services/s3/buckets/w9-props/tags").json() == {
            "bucket": "w9-props",
            "tags": [],
        }
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/tags",
                json={"tags": [{"Key": f"k{i}", "Value": "v"} for i in range(51)]},
            ).status_code
            == 422
        )
        tags = [{"Key": "env", "Value": "prod"}, {"Key": "team", "Value": "sec"}]
        assert (
            client.put("/api/services/s3/buckets/w9-props/tags", json={"tags": tags}).status_code
            == 200
        )
        assert client.get("/api/services/s3/buckets/w9-props/tags").json()["tags"] == tags
        assert client.delete("/api/services/s3/buckets/w9-props/tags").status_code == 200
        assert client.get("/api/services/s3/buckets/w9-props/tags").json()["tags"] == []

        # Logging (with automatic target LogDelivery ACL grant)
        r = client.get("/api/services/s3/buckets/w9-props/logging")
        assert r.status_code == 200
        assert r.json() == {
            "bucket": "w9-props",
            "enabled": False,
            "targetBucket": "",
            "targetPrefix": "",
        }
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/logging",
                json={"enabled": True, "targetBucket": "BAD_BUCKET"},
            ).status_code
            == 400
        )
        r = client.put(
            "/api/services/s3/buckets/w9-props/logging",
            json={
                "enabled": True,
                "targetBucket": "w9-logs",
                "targetPrefix": "access-logs/",
                "grantLogDeliveryAcl": True,
            },
        )
        assert r.status_code == 200
        r = client.get("/api/services/s3/buckets/w9-props/logging")
        assert r.status_code == 200
        assert r.json() == {
            "bucket": "w9-props",
            "enabled": True,
            "targetBucket": "w9-logs",
            "targetPrefix": "access-logs/",
        }
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/logging",
                json={"enabled": False},
            ).status_code
            == 200
        )
        assert client.get("/api/services/s3/buckets/w9-props/logging").json()["enabled"] is False

        # Accelerate
        assert client.get("/api/services/s3/buckets/w9-props/accelerate").json() == {
            "bucket": "w9-props",
            "status": "Suspended",
        }
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/accelerate", json={"enabled": True}
            ).status_code
            == 200
        )
        assert client.get("/api/services/s3/buckets/w9-props/accelerate").json()["status"] == "Enabled"
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/accelerate", json={"enabled": False}
            ).status_code
            == 200
        )
        assert client.get("/api/services/s3/buckets/w9-props/accelerate").json()["status"] == "Suspended"

        # Request Payment (SQLite-mirrored when Moto omits Payer XML)
        assert client.get("/api/services/s3/buckets/w9-props/request-payment").json() == {
            "bucket": "w9-props",
            "payer": "BucketOwner",
        }
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/request-payment", json={"payer": "Invalid"}
            ).status_code
            == 422
        )
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/request-payment", json={"payer": "Requester"}
            ).status_code
            == 200
        )
        assert (
            client.get("/api/services/s3/buckets/w9-props/request-payment").json()["payer"]
            == "Requester"
        )
        assert (
            client.put(
                "/api/services/s3/buckets/w9-props/request-payment", json={"payer": "BucketOwner"}
            ).status_code
            == 200
        )
        assert (
            client.get("/api/services/s3/buckets/w9-props/request-payment").json()["payer"]
            == "BucketOwner"
        )
        assert client.get("/api/services/s3/buckets/no-such-bkt-w9/request-payment").status_code == 404
        assert (
            client.put(
                "/api/services/s3/buckets/no-such-bkt-w9/request-payment",
                json={"payer": "Requester"},
            ).status_code
            == 404
        )


def test_wave9_bucket_permissions_cors_and_ownership(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-perm"}).status_code == 200

        # CORS
        assert client.get("/api/services/s3/buckets/w9-perm/cors").json() == {
            "bucket": "w9-perm",
            "rules": [],
        }
        assert (
            client.put("/api/services/s3/buckets/w9-perm/cors", json={"rules": []}).status_code
            == 422
        )
        assert (
            client.put(
                "/api/services/s3/buckets/w9-perm/cors",
                json={"rules": [{"AllowedMethods": ["TRACE"], "AllowedOrigins": ["*"]}]},
            ).status_code
            == 400
        )
        cors_rules = [
            {
                "AllowedMethods": ["GET", "PUT"],
                "AllowedOrigins": ["https://example.local"],
                "AllowedHeaders": ["*"],
                "MaxAgeSeconds": 300,
            }
        ]
        assert (
            client.put("/api/services/s3/buckets/w9-perm/cors", json={"rules": cors_rules}).status_code
            == 200
        )
        fetched = client.get("/api/services/s3/buckets/w9-perm/cors").json()
        assert fetched["bucket"] == "w9-perm"
        assert len(fetched["rules"]) == 1
        assert fetched["rules"][0]["AllowedMethods"] == ["GET", "PUT"]
        assert client.delete("/api/services/s3/buckets/w9-perm/cors").status_code == 200
        assert client.get("/api/services/s3/buckets/w9-perm/cors").json()["rules"] == []

        # Ownership Controls
        assert client.get("/api/services/s3/buckets/w9-perm/ownership").json() == {
            "bucket": "w9-perm",
            "objectOwnership": "BucketOwnerEnforced",
        }
        assert (
            client.put(
                "/api/services/s3/buckets/w9-perm/ownership",
                json={"objectOwnership": "BadMode"},
            ).status_code
            == 422
        )
        for mode in ("ObjectWriter", "BucketOwnerPreferred", "BucketOwnerEnforced"):
            assert (
                client.put(
                    "/api/services/s3/buckets/w9-perm/ownership",
                    json={"objectOwnership": mode},
                ).status_code
                == 200
            )
            assert (
                client.get("/api/services/s3/buckets/w9-perm/ownership").json()["objectOwnership"]
                == mode
            )


def test_wave9_objects_versions_multipart_copy_and_tags(sim_env):
    with TestClient(app) as client:
        assert (
            client.post(
                "/api/services/s3/buckets", json={"name": "w9-src", "versioning": True}
            ).status_code
            == 200
        )
        assert client.post("/api/services/s3/buckets", json={"name": "w9-dst"}).status_code == 200

        # Versions + delete marker
        assert (
            client.post(
                "/api/services/s3/buckets/w9-src/objects",
                json={"key": "docs/a.txt", "content": "v1"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/s3/buckets/w9-src/objects",
                json={"key": "docs/a.txt", "content": "v2"},
            ).status_code
            == 200
        )
        assert (
            client.delete("/api/services/s3/buckets/w9-src/object?key=docs/a.txt").status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/s3/buckets/w9-src/objects",
                json={"key": "other/b.txt", "content": "hello"},
            ).status_code
            == 200
        )

        r = client.get("/api/services/s3/buckets/w9-src/versions?prefix=docs/")
        assert r.status_code == 200
        versions = r.json()["versions"]
        assert len(versions) == 3
        assert sum(1 for v in versions if v["isDeleteMarker"]) == 1
        assert sum(1 for v in versions if not v["isDeleteMarker"]) == 2
        assert all(v["key"] == "docs/a.txt" for v in versions)

        # Multipart uploads
        s3 = boto_client("s3", region="us-east-1")
        mp = s3.create_multipart_upload(Bucket="w9-src", Key="big/archive.tar")
        r = client.get("/api/services/s3/buckets/w9-src/multipart-uploads")
        assert r.status_code == 200
        uploads = r.json()["uploads"]
        assert len(uploads) == 1
        assert uploads[0]["key"] == "big/archive.tar"
        assert uploads[0]["uploadId"] == mp["UploadId"]

        # Copy cross-bucket + traversal rejection
        for bad_src, bad_dst in (
            ("../secret.txt", "copy.txt"),
            ("other/b.txt", "../escape.txt"),
            ("other\\b.txt", "copy.txt"),
            ("other/b.txt", "sub\\bad.txt"),
        ):
            bad = client.post(
                "/api/services/s3/buckets/w9-dst/copy",
                json={
                    "sourceBucket": "w9-src",
                    "sourceKey": bad_src,
                    "destinationKey": bad_dst,
                },
            )
            assert bad.status_code == 400

        cp = client.post(
            "/api/services/s3/buckets/w9-dst/copy",
            json={
                "sourceBucket": "w9-src",
                "sourceKey": "other/b.txt",
                "destinationKey": "copied/b.txt",
            },
        )
        assert cp.status_code == 200
        assert cp.json()["copied"] is True
        prev = client.get("/api/services/s3/buckets/w9-dst/object?key=copied/b.txt")
        assert prev.status_code == 200
        assert prev.json()["textPreview"] == "hello"

        # Object tags
        assert (
            client.get("/api/services/s3/buckets/w9-dst/object/tags?key=copied/b.txt").json()
            == {"bucket": "w9-dst", "key": "copied/b.txt", "tags": []}
        )
        assert (
            client.put(
                "/api/services/s3/buckets/w9-dst/object/tags",
                json={
                    "key": "copied/b.txt",
                    "tags": [{"Key": f"k{i}", "Value": "v"} for i in range(11)],
                },
            ).status_code
            == 422
        )
        obj_tags = [{"Key": "class", "Value": "internal"}]
        assert (
            client.put(
                "/api/services/s3/buckets/w9-dst/object/tags",
                json={"key": "copied/b.txt", "tags": obj_tags},
            ).status_code
            == 200
        )
        assert (
            client.get("/api/services/s3/buckets/w9-dst/object/tags?key=copied/b.txt").json()["tags"]
            == obj_tags
        )
        assert (
            client.put(
                "/api/services/s3/buckets/w9-dst/object/tags",
                json={"key": "copied/b.txt", "tags": []},
            ).status_code
            == 200
        )
        assert (
            client.get("/api/services/s3/buckets/w9-dst/object/tags?key=copied/b.txt").json()["tags"]
            == []
        )


def test_wave9_access_points_mrap_and_storage_lens(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-ap-bkt"}).status_code == 200
        assert (
            client.post(
                "/api/services/s3/buckets",
                json={"name": "w9-ap-west", "region": "us-west-2"},
            ).status_code
            == 200
        )

        # Validation
        assert (
            client.post(
                "/api/services/s3/access-points",
                json={"name": "BAD_NAME", "bucket": "w9-ap-bkt"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/s3/access-points",
                json={"name": "vpc-ap-missing", "bucket": "w9-ap-bkt", "networkOrigin": "VPC"},
            ).status_code
            == 400
        )

        # Internet Access Point + policy lifecycle
        ap_net = client.post(
            "/api/services/s3/access-points",
            json={"name": "w9-inet-ap", "bucket": "w9-ap-bkt", "networkOrigin": "Internet"},
        )
        assert ap_net.status_code == 200
        ap_arn = ap_net.json()["accessPointArn"]
        assert ap_net.json()["networkOrigin"] == "Internet"

        # VPC Access Point
        ap_vpc = client.post(
            "/api/services/s3/access-points",
            json={
                "name": "w9-vpc-ap",
                "bucket": "w9-ap-bkt",
                "networkOrigin": "VPC",
                "vpcId": "vpc-12345678",
            },
        )
        assert ap_vpc.status_code == 200
        assert ap_vpc.json()["networkOrigin"] == "VPC"
        assert ap_vpc.json()["vpcId"] == "vpc-12345678"

        listed = client.get("/api/services/s3/access-points").json()["accessPoints"]
        assert {a["name"] for a in listed} == {"w9-inet-ap", "w9-vpc-ap"}

        # Policy absent -> 200 hasPolicy: false
        p_empty = client.get("/api/services/s3/access-points/w9-inet-ap/policy")
        assert p_empty.status_code == 200
        assert p_empty.json() == {"name": "w9-inet-ap", "policy": None, "hasPolicy": False}

        pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "s3:GetObject",
                    "Resource": f"{ap_arn}/object/*",
                }
            ],
        }
        assert (
            client.put(
                "/api/services/s3/access-points/w9-inet-ap/policy", json={"policy": pol}
            ).status_code
            == 200
        )
        p_set = client.get("/api/services/s3/access-points/w9-inet-ap/policy")
        assert p_set.status_code == 200
        assert p_set.json()["hasPolicy"] is True
        assert p_set.json()["policy"]["Version"] == "2012-10-17"

        assert client.delete("/api/services/s3/access-points/w9-inet-ap/policy").status_code == 200
        assert (
            client.get("/api/services/s3/access-points/w9-inet-ap/policy").json()["hasPolicy"]
            is False
        )
        assert client.get("/api/services/s3/access-points/no-such-ap/policy").status_code == 404

        # Multi-Region Access Points
        mrap = client.post(
            "/api/services/s3/multi-region-access-points",
            json={"name": "w9-mrap-one", "buckets": ["w9-ap-bkt", "w9-ap-west"]},
        )
        assert mrap.status_code == 200
        assert mrap.json()["requestTokenArn"]
        mraps = client.get("/api/services/s3/multi-region-access-points").json()[
            "multiRegionAccessPoints"
        ]
        assert len(mraps) == 1
        assert mraps[0]["name"] == "w9-mrap-one"
        assert mraps[0]["arn"].startswith("arn:aws:s3::123456789012:accesspoint/")
        assert len(mraps[0]["regions"]) == 2
        assert (
            client.delete("/api/services/s3/multi-region-access-points/w9-mrap-one").status_code
            == 200
        )
        assert (
            client.get("/api/services/s3/multi-region-access-points").json()[
                "multiRegionAccessPoints"
            ]
            == []
        )

        # Storage Lens
        assert (
            client.put(
                "/api/services/s3/storage-lens/lens-1",
                json={"id": "other-id", "isEnabled": True},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/services/s3/storage-lens/lens-1",
                json={"isEnabled": True, "includeRegions": ["mars-west-1"]},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/services/s3/storage-lens/lens-1",
                json={"id": "lens-1", "isEnabled": True, "includeRegions": ["us-east-1", "us-west-2"]},
            ).status_code
            == 200
        )
        lens_list = client.get("/api/services/s3/storage-lens").json()["configurations"]
        assert len(lens_list) == 1
        assert lens_list[0]["id"] == "lens-1"
        assert lens_list[0]["isEnabled"] is True
        assert lens_list[0]["homeRegion"] == "us-east-1"

        lens_get = client.get("/api/services/s3/storage-lens/lens-1")
        assert lens_get.status_code == 200
        assert lens_get.json()["configuration"]["Include"]["Regions"] == ["us-east-1", "us-west-2"]
        assert client.get("/api/services/s3/storage-lens/no-such-lens").status_code == 404
        assert client.delete("/api/services/s3/storage-lens/lens-1").status_code == 200
        assert client.get("/api/services/s3/storage-lens").json()["configurations"] == []

        # Cleanup APs
        assert client.delete("/api/services/s3/access-points/w9-inet-ap").status_code == 200
        assert client.delete("/api/services/s3/access-points/w9-vpc-ap").status_code == 200
        assert client.get("/api/services/s3/access-points").json()["accessPoints"] == []


def test_wave9_iam_explicit_deny_and_cloudtrail(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-iam-src"}).status_code == 200
        assert client.post("/api/services/s3/buckets", json={"name": "w9-iam-dst"}).status_code == 200
        assert (
            client.post(
                "/api/services/s3/buckets/w9-iam-src/objects",
                json={"key": "secret.txt", "content": "top-secret"},
            ).status_code
            == 200
        )

        # User allowed s3:* EXCEPT explicit denies on copy src, copy dst, target PutBucketAcl, and S3Control
        src_deny_arn, _ = _create_user_with_policy(
            client,
            "w9-deny-src",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::w9-iam-src/secret.txt",
                },
            ],
        )
        r = client.post(
            "/api/services/s3/buckets/w9-iam-dst/copy",
            json={
                "sourceBucket": "w9-iam-src",
                "sourceKey": "secret.txt",
                "destinationKey": "leak.txt",
            },
            headers={"X-Sim-Principal-Arn": src_deny_arn},
        )
        assert r.status_code == 403
        assert _has_denied_ct(client, "GetObject", src_deny_arn)

        dst_deny_arn, _ = _create_user_with_policy(
            client,
            "w9-deny-dst",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::w9-iam-dst/*",
                },
            ],
        )
        r = client.post(
            "/api/services/s3/buckets/w9-iam-dst/copy",
            json={
                "sourceBucket": "w9-iam-src",
                "sourceKey": "secret.txt",
                "destinationKey": "leak.txt",
            },
            headers={"X-Sim-Principal-Arn": dst_deny_arn},
        )
        assert r.status_code == 403
        assert _has_denied_ct(client, "PutObject", dst_deny_arn)

        # Logging denied when s3:PutBucketAcl on target bucket is explicitly denied
        acl_deny_arn, _ = _create_user_with_policy(
            client,
            "w9-deny-acl",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "s3:PutBucketAcl",
                    "Resource": "arn:aws:s3:::w9-iam-dst",
                },
            ],
        )
        r = client.put(
            "/api/services/s3/buckets/w9-iam-src/logging",
            json={"enabled": True, "targetBucket": "w9-iam-dst", "grantLogDeliveryAcl": True},
            headers={"X-Sim-Principal-Arn": acl_deny_arn},
        )
        assert r.status_code == 403
        assert _has_denied_ct(client, "PutBucketAcl", acl_deny_arn)

        # Explicit deny on new properties/permissions/object/s3control actions
        denied_arn, _ = _create_user_with_policy(
            client,
            "w9-deny-all",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "s3:PutBucketWebsite",
                        "s3:PutEncryptionConfiguration",
                        "s3:PutBucketTagging",
                        "s3:PutBucketCORS",
                        "s3:PutBucketOwnershipControls",
                        "s3:ListBucketVersions",
                        "s3:ListBucketMultipartUploads",
                        "s3:GetObjectTagging",
                        "s3:PutObjectTagging",
                        "s3:CreateAccessPoint",
                        "s3:GetAccessPointPolicy",
                        "s3:ListMultiRegionAccessPoints",
                        "s3:CreateMultiRegionAccessPoint",
                        "s3:ListStorageLensConfigurations",
                        "s3:PutStorageLensConfiguration",
                    ],
                    "Resource": "*",
                },
            ],
        )
        h = {"X-Sim-Principal-Arn": denied_arn}
        checks = [
            ("PUT", "/api/services/s3/buckets/w9-iam-src/website", {"indexDocument": "index.html"}, "PutBucketWebsite"),
            ("PUT", "/api/services/s3/buckets/w9-iam-src/encryption", {"sseAlgorithm": "AES256"}, "PutEncryptionConfiguration"),
            ("PUT", "/api/services/s3/buckets/w9-iam-src/tags", {"tags": [{"Key": "a", "Value": "b"}]}, "PutBucketTagging"),
            ("PUT", "/api/services/s3/buckets/w9-iam-src/cors", {"rules": [{"AllowedMethods": ["GET"], "AllowedOrigins": ["*"]}]}, "PutBucketCORS"),
            ("PUT", "/api/services/s3/buckets/w9-iam-src/ownership", {"objectOwnership": "ObjectWriter"}, "PutBucketOwnershipControls"),
            ("GET", "/api/services/s3/buckets/w9-iam-src/versions", None, "ListBucketVersions"),
            ("GET", "/api/services/s3/buckets/w9-iam-src/multipart-uploads", None, "ListBucketMultipartUploads"),
            ("GET", "/api/services/s3/buckets/w9-iam-src/object/tags?key=secret.txt", None, "GetObjectTagging"),
            ("PUT", "/api/services/s3/buckets/w9-iam-src/object/tags", {"key": "secret.txt", "tags": [{"Key": "a", "Value": "b"}]}, "PutObjectTagging"),
            ("POST", "/api/services/s3/access-points", {"name": "deny-ap", "bucket": "w9-iam-src"}, "CreateAccessPoint"),
            ("GET", "/api/services/s3/access-points/deny-ap/policy", None, "GetAccessPointPolicy"),
            ("GET", "/api/services/s3/multi-region-access-points", None, "ListMultiRegionAccessPoints"),
            ("POST", "/api/services/s3/multi-region-access-points", {"name": "deny-mrap", "buckets": ["w9-iam-src"]}, "CreateMultiRegionAccessPoint"),
            ("GET", "/api/services/s3/storage-lens", None, "ListStorageLensConfigurations"),
            ("PUT", "/api/services/s3/storage-lens/deny-lens", {"isEnabled": True}, "PutStorageLensConfiguration"),
        ]
        for method, path, body, ev_name in checks:
            resp = client.request(method, path, json=body, headers=h)
            assert resp.status_code == 403, f"Expected 403 for {method} {path}, got {resp.status_code}"
            assert _has_denied_ct(client, ev_name, denied_arn), f"Missing denied CloudTrail event {ev_name}"


def test_wave9_dashboard_and_search_iam_gating(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-srch-bkt"}).status_code == 200
        assert (
            client.post(
                "/api/services/s3/access-points",
                json={"name": "alpha-data-ap", "bucket": "w9-srch-bkt"},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/storage-lens/w9-dash-lens",
                json={"isEnabled": True},
            ).status_code
            == 200
        )

        # Root sees counts and search results
        counts = client.get("/api/dashboard").json()["counts"]
        assert counts["s3AccessPoints"] == 1
        assert counts["s3StorageLens"] == 1

        res_name = client.get("/api/search?q=alpha-data").json()["resources"]
        assert any(r["type"] == "S3 Access Point" and r["name"] == "alpha-data-ap" and r["href"] == "/s3/access-points" for r in res_name)

        # Keyword threshold >= 3 chars (use "s3", not in name "alpha-data-ap" or bucket "w9-srch-bkt")
        res_short = client.get("/api/search?q=s3").json()["resources"]
        assert not any(r["type"] == "S3 Access Point" and r["name"] == "alpha-data-ap" for r in res_short)
        res_kw = client.get("/api/search?q=access%20point").json()["resources"]
        assert any(r["type"] == "S3 Access Point" and r["name"] == "alpha-data-ap" for r in res_kw)

        # Restricted user sees 0 counts and no AP search results
        no_s3c_arn, _ = _create_user_with_policy(
            client,
            "w9-no-s3c",
            [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
        )
        h = {"X-Sim-Principal-Arn": no_s3c_arn}
        r_counts = client.get("/api/dashboard", headers=h).json()["counts"]
        assert r_counts["s3AccessPoints"] == 0
        assert r_counts["s3StorageLens"] == 0
        r_search = client.get("/api/search?q=alpha-data", headers=h).json()["resources"]
        assert not any(r["type"] == "S3 Access Point" for r in r_search)


def test_wave9_wire_proxy_s3control_parity(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-wire-bkt"}).status_code == 200
        assert (
            client.post(
                "/api/services/s3/access-points",
                json={"name": "w9-wire-ap", "bucket": "w9-wire-bkt"},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/storage-lens/wire-lens",
                json={"isEnabled": True},
            ).status_code
            == 200
        )

        # Root wire-proxy calls succeed
        root_hdrs = {
            "Authorization": _sigv4("s3", access_key="test", region="us-east-1"),
            "x-amz-account-id": "123456789012",
        }
        r_ap = client.get("/v20180820/accesspoint", headers=root_hdrs)
        assert r_ap.status_code == 200
        assert "w9-wire-ap" in r_ap.text

        r_lens = client.get("/v20180820/storagelens", headers=root_hdrs)
        assert r_lens.status_code == 200
        assert "wire-lens" in r_lens.text

        r_mrap = client.get("/v20180820/mrap/instances", headers=root_hdrs)
        assert r_mrap.status_code == 200

        # Mismatched x-amz-account-id is rejected 403
        bad_acct = {**root_hdrs, "x-amz-account-id": "999999999999"}
        assert client.get("/v20180820/accesspoint", headers=bad_acct).status_code == 403

        # Denied IAM user fails closed on wire proxy with 403 + CloudTrail
        deny_arn, deny_ak = _create_user_with_policy(
            client,
            "w9-wire-deny",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "s3:ListAccessPoints",
                        "s3:ListStorageLensConfigurations",
                    ],
                    "Resource": "*",
                },
            ],
        )
        deny_hdrs = {
            "Authorization": _sigv4("s3", access_key=deny_ak, region="us-east-1"),
            "x-amz-account-id": "123456789012",
        }
        assert client.get("/v20180820/accesspoint", headers=deny_hdrs).status_code == 403
        assert _has_denied_ct(client, "ListAccessPoints", deny_arn)
        assert client.get("/v20180820/storagelens", headers=deny_hdrs).status_code == 403
        assert _has_denied_ct(client, "ListStorageLensConfigurations", deny_arn)

        # Allowed IAM user succeeds on wire proxy
        allow_arn, allow_ak = _create_user_with_policy(
            client,
            "w9-wire-allow",
            [
                {
                    "Effect": "Allow",
                    "Action": [
                        "s3:ListAccessPoints",
                        "s3:ListStorageLensConfigurations",
                    ],
                    "Resource": "*",
                }
            ],
        )
        allow_hdrs = {
            "Authorization": _sigv4("s3", access_key=allow_ak, region="us-east-1"),
            "x-amz-account-id": "123456789012",
        }
        assert client.get("/v20180820/accesspoint", headers=allow_hdrs).status_code == 200
        assert client.get("/v20180820/storagelens", headers=allow_hdrs).status_code == 200


def _raw_asgi_request(
    method: str,
    raw_path: str,
    headers: list[tuple[bytes, bytes]],
    query_string: bytes = b"",
    body: bytes = b"",
) -> tuple[int, bytes]:
    import asyncio

    async def _run() -> tuple[int, bytes]:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": raw_path,
            "raw_path": raw_path.encode("latin-1"),
            "query_string": query_string,
            "headers": headers,
            "server": ("127.0.0.1", 8000),
            "client": ("127.0.0.1", 12345),
        }
        status_holder = 0
        body_chunks: list[bytes] = []
        sent_body = False

        async def _receive() -> dict:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def _send(msg: dict) -> None:
            nonlocal status_holder
            if msg["type"] == "http.response.start":
                status_holder = msg["status"]
            elif msg["type"] == "http.response.body":
                body_chunks.append(msg.get("body", b""))

        await app(scope, _receive, _send)
        return status_holder, b"".join(body_chunks)

    return asyncio.run(_run())


def _has_allowed_ct(client: TestClient, event_name: str, principal_arn: str, resource_substr: str = "") -> bool:
    events = client.get("/api/services/cloudtrail/events?limit=200").json()["events"]
    return any(
        e.get("eventName") == event_name
        and e.get("principalArn") == principal_arn
        and e.get("decision") == "ALLOWED"
        and (not resource_substr or resource_substr in (e.get("resourceArn") or ""))
        for e in events
    )


def test_wave9_wire_proxy_copy_object_source_iam_and_validation(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-cp-src"}).status_code == 200
        assert client.post("/api/services/s3/buckets", json={"name": "w9-cp-dst"}).status_code == 200
        assert (
            client.post(
                "/api/services/s3/buckets/w9-cp-src/objects",
                json={"key": "secret.txt", "content": "classified"},
            ).status_code
            == 200
        )

        # Denied on source s3:GetObject -> 403 + denied GetObject CT event
        deny_arn, deny_ak = _create_user_with_policy(
            client,
            "w9-wire-cp-deny",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::w9-cp-src/secret.txt",
                },
            ],
        )
        r_deny = client.put(
            "/w9-cp-dst/leak.txt",
            headers={
                "Authorization": _sigv4("s3", access_key=deny_ak),
                "x-amz-copy-source": "/w9-cp-src/secret.txt?versionId=null",
            },
        )
        assert r_deny.status_code == 403
        assert "AccessDenied" in r_deny.text
        assert _has_denied_ct(client, "GetObject", deny_arn)

        # Malformed / ambiguous copy source headers -> 400
        root_auth = _sigv4("s3", access_key="test")
        for bad_src in (
            "w9-cp-src%2fsecret.txt",
            "w9-cp-src/sub%2f..%2fsecret.txt",
            "w9-cp-src\\secret.txt",
            "w9-cp-src/../secret.txt",
            "no-slash-here",
            "w9-cp-src//secret.txt",
        ):
            r_bad = client.put(
                "/w9-cp-dst/bad.txt",
                headers={"Authorization": root_auth, "x-amz-copy-source": bad_src},
            )
            assert r_bad.status_code == 400, f"Expected 400 for copy source {bad_src}, got {r_bad.status_code}"

        # Duplicate x-amz-copy-source -> 400
        st_dup, _ = _raw_asgi_request(
            "PUT",
            "/w9-cp-dst/dup.txt",
            [
                (b"authorization", root_auth.encode()),
                (b"x-amz-copy-source", b"/w9-cp-src/secret.txt"),
                (b"x-amz-copy-source", b"/w9-cp-src/other.txt"),
            ],
        )
        assert st_dup == 400

        # Allowed user copy -> 200 + allowed GetObject CT on source
        allow_arn, allow_ak = _create_user_with_policy(
            client,
            "w9-wire-cp-allow",
            [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"}],
        )
        r_ok = client.put(
            "/w9-cp-dst/copied.txt",
            headers={
                "Authorization": _sigv4("s3", access_key=allow_ak),
                "x-amz-copy-source": "/w9-cp-src/secret.txt",
            },
        )
        assert r_ok.status_code == 200
        assert _has_allowed_ct(client, "GetObject", allow_arn, "arn:aws:s3:::w9-cp-src/secret.txt")

        # Console copy_object emits allowed GetObject audit log on source object too
        r_con = client.post(
            "/api/services/s3/buckets/w9-cp-dst/copy",
            json={
                "sourceBucket": "w9-cp-src",
                "sourceKey": "secret.txt",
                "destinationKey": "con-copied.txt",
            },
            headers={"X-Sim-Principal-Arn": allow_arn},
        )
        assert r_con.status_code == 200
        assert _has_allowed_ct(client, "GetObject", allow_arn, "arn:aws:s3:::w9-cp-src/secret.txt")


def test_wave9_access_point_and_mrap_bpa_enforcement(sim_env):
    import json

    with TestClient(app) as client:
        assert (
            client.post(
                "/api/services/s3/buckets",
                json={"name": "w9-bpa-bkt", "blockPublicAccess": True},
            ).status_code
            == 200
        )
        ap = client.post(
            "/api/services/s3/access-points",
            json={"name": "w9-bpa-ap", "bucket": "w9-bpa-bkt"},
        )
        assert ap.status_code == 200
        ap_arn = ap.json()["accessPointArn"]

        pub_pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"{ap_arn}/object/*",
                }
            ],
        }
        # Console blocked by underlying bucket BlockPublicPolicy=True
        r_bkt_blk = client.put(
            "/api/services/s3/access-points/w9-bpa-ap/policy", json={"policy": pub_pol}
        )
        assert r_bkt_blk.status_code == 403
        assert "BlockPublicPolicy" in r_bkt_blk.json()["detail"]["message"]

        # Wire proxy AP policy blocked by bucket BlockPublicPolicy=True
        xml_ap_pol = (
            '<PutAccessPointPolicyRequest xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/">'
            f"<Policy>{json.dumps(pub_pol)}</Policy>"
            "</PutAccessPointPolicyRequest>"
        )
        root_s3c_hdrs = {
            "Authorization": _sigv4("s3-control", access_key="test"),
            "x-amz-account-id": "123456789012",
            "Content-Type": "application/xml",
        }
        r_wire_ap_blk = client.put(
            "/v20180820/accesspoint/w9-bpa-ap/policy",
            headers=root_s3c_hdrs,
            content=xml_ap_pol,
        )
        assert r_wire_ap_blk.status_code == 403
        assert "AccessDenied" in r_wire_ap_blk.text

        # Non-existent AP lookup fails closed with 403 AccessDenied
        r_missing_ap = client.put(
            "/api/services/s3/access-points/w9-missing-ap/policy", json={"policy": pub_pol}
        )
        assert r_missing_ap.status_code == 403

        # Turn off bucket BPA, turn ON account BPA -> still blocked on console AP, wire AP, and wire MRAP
        assert (
            client.put(
                "/api/services/s3/buckets/w9-bpa-bkt/public-access-block",
                json={
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                },
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/account-bpa",
                json={
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": False,
                },
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/access-points/w9-bpa-ap/policy", json={"policy": pub_pol}
            ).status_code
            == 403
        )
        assert (
            client.put(
                "/v20180820/accesspoint/w9-bpa-ap/policy",
                headers=root_s3c_hdrs,
                content=xml_ap_pol,
            ).status_code
            == 403
        )

        # Wire MRAP put-policy blocked by account BlockPublicPolicy=True
        mrap_pub_xml = (
            '<PutMultiRegionAccessPointPolicyRequest xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/">'
            "<ClientToken>tok-1</ClientToken>"
            "<Details><Name>w9-bpa-mrap</Name>"
            f"<Policy>{json.dumps(pub_pol)}</Policy>"
            "</Details></PutMultiRegionAccessPointPolicyRequest>"
        )
        r_mrap_blk = client.post(
            "/v20180820/async-requests/mrap/put-policy",
            headers=root_s3c_hdrs,
            content=mrap_pub_xml,
        )
        assert r_mrap_blk.status_code == 403
        assert "AccessDenied" in r_mrap_blk.text

        # Invalid/missing Policy XML fails closed 403
        assert (
            client.post(
                "/v20180820/async-requests/mrap/put-policy",
                headers=root_s3c_hdrs,
                content="<PutMultiRegionAccessPointPolicyRequest><Details><Name>w9-bpa-mrap</Name></Details></PutMultiRegionAccessPointPolicyRequest>",
            ).status_code
            == 403
        )


def test_wave9_wire_proxy_path_confusion_account_id_and_mrap_xml(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-path-bkt"}).status_code == 200
        assert (
            client.post(
                "/api/services/s3/buckets/w9-path-bkt/objects",
                json={"key": "flag.txt", "content": "secret-flag"},
            ).status_code
            == 200
        )

        deny_arn, deny_ak = _create_user_with_policy(
            client,
            "w9-path-deny",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::w9-path-bkt/flag.txt",
                },
            ],
        )
        auth_b = _sigv4("s3", access_key=deny_ak).encode()

        # Ambiguous encoded slashes, backslashes, '..' rejected with 400
        for bad_raw in (
            "/w9-path-bkt%2fflag.txt",
            "/w9-path-bkt%2Fflag.txt",
            "/w9-path-bkt%5cflag.txt",
            "/w9-path-bkt/../w9-path-bkt/flag.txt",
            "/w9-path-bkt/sub\\flag.txt",
        ):
            st, _ = _raw_asgi_request("GET", bad_raw, [(b"authorization", auth_b)])
            assert st == 400, f"Expected 400 for {bad_raw}, got {st}"

        # Double slash collapsed -> still hits explicit Deny 403!
        st_dbl, body_dbl = _raw_asgi_request("GET", "/w9-path-bkt//flag.txt", [(b"authorization", auth_b)])
        assert st_dbl == 403
        assert b"AccessDenied" in body_dbl

        # Duplicate x-amz-account-id headers rejected 403 (both identical and mixed)
        s3c_auth_b = _sigv4("s3-control", access_key="test").encode()
        st_dup1, _ = _raw_asgi_request(
            "GET",
            "/v20180820/accesspoint",
            [
                (b"authorization", s3c_auth_b),
                (b"x-amz-account-id", b"123456789012"),
                (b"x-amz-account-id", b"123456789012"),
            ],
        )
        assert st_dup1 == 403
        st_dup2, _ = _raw_asgi_request(
            "GET",
            "/v20180820/accesspoint",
            [
                (b"authorization", s3c_auth_b),
                (b"x-amz-account-id", b"123456789012"),
                (b"x-amz-account-id", b"999999999999"),
            ],
        )
        assert st_dup2 == 403

        # Missing x-amz-account-id on s3-control rejected 403
        st_miss, _ = _raw_asgi_request(
            "GET", "/v20180820/accesspoint", [(b"authorization", s3c_auth_b)]
        )
        assert st_miss == 403

        # MRAP <Name> XML parsing exact-ARN deny + XXE rejection + GET describe path shape
        mrap_arn, mrap_ak = _create_user_with_policy(
            client,
            "w9-mrap-exact",
            [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "s3:CreateMultiRegionAccessPoint",
                        "s3:DeleteMultiRegionAccessPoint",
                        "s3:PutMultiRegionAccessPointPolicy",
                    ],
                    "Resource": "arn:aws:s3::123456789012:accesspoint/locked-mrap",
                },
            ],
        )
        mrap_hdrs = {
            "Authorization": _sigv4("s3-control", access_key=mrap_ak),
            "x-amz-account-id": "123456789012",
            "Content-Type": "application/xml",
        }
        r_mrap_create_deny = client.post(
            "/v20180820/async-requests/mrap/create",
            headers=mrap_hdrs,
            content=(
                '<CreateMultiRegionAccessPointRequest xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/">'
                "<ClientToken>t1</ClientToken>"
                "<Details><Name>locked-mrap</Name><Regions><Region><Bucket>w9-path-bkt</Bucket></Region></Regions></Details>"
                "</CreateMultiRegionAccessPointRequest>"
            ),
        )
        assert r_mrap_create_deny.status_code == 403
        assert _has_denied_ct(client, "CreateMultiRegionAccessPoint", mrap_arn)

        r_mrap_del_deny = client.post(
            "/v20180820/async-requests/mrap/delete",
            headers=mrap_hdrs,
            content=(
                '<DeleteMultiRegionAccessPointRequest xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/">'
                "<ClientToken>t2</ClientToken>"
                "<Details><Name>locked-mrap</Name></Details>"
                "</DeleteMultiRegionAccessPointRequest>"
            ),
        )
        assert r_mrap_del_deny.status_code == 403
        assert _has_denied_ct(client, "DeleteMultiRegionAccessPoint", mrap_arn)

        r_mrap_pol_deny = client.post(
            "/v20180820/async-requests/mrap/put-policy",
            headers=mrap_hdrs,
            content=(
                '<PutMultiRegionAccessPointPolicyRequest xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/">'
                "<ClientToken>t3</ClientToken>"
                '<Details><Name>locked-mrap</Name><Policy>{"Version":"2012-10-17","Statement":[]}</Policy></Details>'
                "</PutMultiRegionAccessPointPolicyRequest>"
            ),
        )
        assert r_mrap_pol_deny.status_code == 403
        assert _has_denied_ct(client, "PutMultiRegionAccessPointPolicy", mrap_arn)

        # XXE rejected 400
        r_xxe = client.post(
            "/v20180820/async-requests/mrap/create",
            headers=mrap_hdrs,
            content='<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Details><Name>&xxe;</Name></Details>',
        )
        assert r_xxe.status_code == 400

        # GET /v20180820/async-requests/mrap/create is NOT a describe-operation path -> 403 unmapped
        r_bad_get = client.get("/v20180820/async-requests/mrap/create", headers=mrap_hdrs)
        assert r_bad_get.status_code == 403


def test_wave9_request_payment_wire_proxy_and_delete_cleanup(sim_env):
    from app.db import get_s3_request_payment

    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-rp-wire"}).status_code == 200
        hdrs = {"Authorization": _sigv4("s3", access_key="test")}

        # Default GET returns BucketOwner XML
        r_def = client.get("/w9-rp-wire?requestPayment", headers=hdrs)
        assert r_def.status_code == 200
        assert "<Payer>BucketOwner</Payer>" in r_def.text
        assert "http://s3.amazonaws.com/doc/2006-03-01/" in r_def.text

        # Invalid Payer & XXE rejected 400
        assert (
            client.put(
                "/w9-rp-wire?requestPayment",
                headers=hdrs,
                content="<RequestPaymentConfiguration><Payer>Evil</Payer></RequestPaymentConfiguration>",
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/w9-rp-wire?requestPayment",
                headers=hdrs,
                content='<!DOCTYPE x [<!ENTITY e "Requester">]><RequestPaymentConfiguration><Payer>&e;</Payer></RequestPaymentConfiguration>',
            ).status_code
            == 400
        )

        # PUT Requester -> GET mirrors Requester
        r_put = client.put(
            "/w9-rp-wire?requestPayment",
            headers=hdrs,
            content='<RequestPaymentConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Payer>Requester</Payer></RequestPaymentConfiguration>',
        )
        assert r_put.status_code == 200
        r_get = client.get("/w9-rp-wire?requestPayment", headers=hdrs)
        assert r_get.status_code == 200
        assert "<Payer>Requester</Payer>" in r_get.text
        assert get_s3_request_payment("w9-rp-wire") == "Requester"

        # DELETE bucket cleans up SQLite request payment mirror
        r_del = client.delete("/w9-rp-wire", headers=hdrs)
        assert 200 <= r_del.status_code < 300
        assert get_s3_request_payment("w9-rp-wire") == "BucketOwner"


def test_wave9_bucket_detail_gating_and_low_fixes(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "w9-detail-bkt"}).status_code == 200
        assert client.post("/api/services/s3/buckets", json={"name": "w9-log-tgt"}).status_code == 200

        # Populate encryption, tags, policy, and BPA
        assert (
            client.put(
                "/api/services/s3/buckets/w9-detail-bkt/encryption",
                json={"sseAlgorithm": "aws:kms", "kmsMasterKeyId": "alias/detail-key"},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/buckets/w9-detail-bkt/tags",
                json={"tags": [{"Key": "env", "Value": "secret"}]},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/buckets/w9-detail-bkt/policy",
                json={
                    "policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::w9-detail-bkt/*",
                            }
                        ],
                    }
                },
            ).status_code
            == 200
        )

        # Root sees all sub-fields
        root_detail = client.get("/api/services/s3/buckets/w9-detail-bkt").json()
        assert root_detail["encryption"]["SSEAlgorithm"] == "aws:kms"
        assert root_detail["tags"] == [{"Key": "env", "Value": "secret"}]
        assert root_detail["bucketPolicy"] is not None
        assert root_detail["publicAccessBlock"]["BlockPublicPolicy"] is True

        # Denied user does NOT see encryption, tags, bucketPolicy, or publicAccessBlock
        deny_arn, _ = _create_user_with_policy(
            client,
            "w9-detail-deny",
            [
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"},
            ],
        )
        d = client.get(
            "/api/services/s3/buckets/w9-detail-bkt",
            headers={"X-Sim-Principal-Arn": deny_arn},
        ).json()
        assert d["encryption"] is None
        assert d["tags"] == []
        assert d["bucketPolicy"] is None
        assert d["hasPublicPolicy"] is False
        assert d["publicAccessBlock"] == {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        }

        # put_bucket_logging with missing source bucket does NOT mutate target bucket ACL
        s3 = boto_client("s3", region="us-east-1")
        acl_before = s3.get_bucket_acl(Bucket="w9-log-tgt")["Grants"]
        r_missing_src = client.put(
            "/api/services/s3/buckets/no-such-src-w9/logging",
            json={"enabled": True, "targetBucket": "w9-log-tgt", "grantLogDeliveryAcl": True},
        )
        assert r_missing_src.status_code == 404
        acl_after = s3.get_bucket_acl(Bucket="w9-log-tgt")["Grants"]
        assert acl_after == acl_before

        # delete_bucket_tags is idempotent (NoSuchTagSet -> 200)
        assert client.delete("/api/services/s3/buckets/w9-log-tgt/tags").status_code == 200
        assert client.delete("/api/services/s3/buckets/w9-log-tgt/tags").status_code == 200

        # _clean_object_key rejects leading '/' with 400
        assert (
            client.post(
                "/api/services/s3/buckets/w9-log-tgt/copy",
                json={
                    "sourceBucket": "w9-detail-bkt",
                    "sourceKey": "/leading.txt",
                    "destinationKey": "ok.txt",
                },
            ).status_code
            == 400
        )
        assert (
            client.get("/api/services/s3/buckets/w9-log-tgt/object/tags?key=/leading.txt").status_code
            == 400
        )

        # kmsMasterKeyId validation
        for bad_kms in ("../../evil", "not-a-valid-key", "alias/../../x", "arn:aws:s3:::bad"):
            assert (
                client.put(
                    "/api/services/s3/buckets/w9-detail-bkt/encryption",
                    json={"sseAlgorithm": "aws:kms", "kmsMasterKeyId": bad_kms},
                ).status_code
                == 400
            )
        for good_kms in (
            "12345678-1234-1234-1234-1234567890ab",
            "alias/my-valid-key",
            "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-1234567890ab",
            "arn:aws:kms:us-east-1:123456789012:alias/my-valid-key",
        ):
            assert (
                client.put(
                    "/api/services/s3/buckets/w9-detail-bkt/encryption",
                    json={"sseAlgorithm": "aws:kms", "kmsMasterKeyId": good_kms},
                ).status_code
                == 200
            )
