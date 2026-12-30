"""Wave 5 (v1.4.0) integration tests: Deep Core Console Parity.

Covers:
- IAM User Groups CRUD, membership, attached policies, inline group inheritance & explicit deny,
  dashboard iamGroups count, and IAM AccessDenied checks.
- S3 Account-Level Block Public Access (native Moto 5.2.7 s3control) & Bucket Lifecycle CRUD.
- EC2 EBS Snapshots (with Moto 5.2.7 AWS AMI snapshot filtering) & Elastic IPs lifecycle.
- VPC NAT Gateways (public & private) & VPC Peering Connections lifecycle.
- CloudTrail Trails Management (create, list, start/stop logging, delete).
- Wire-protocol proxy mappings for S3 lifecycle, s3control BPA, IAM GroupName, and CloudTrail Name.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app
from app.moto_client import boto_client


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


def test_wave5_version_and_dashboard_baseline(sim_env):
    assert tuple(int(x) for x in app.version.split(".")) >= (1, 4, 0)
    with TestClient(app) as client:
        dash = client.get("/api/dashboard")
        assert dash.status_code == 200
        counts = dash.json()["counts"]
        assert "iamGroups" in counts
        assert counts["iamGroups"] == 0
        assert "iamUsers" in counts


def test_wave5_iam_groups_crud_inheritance_and_iam(sim_env):
    with TestClient(app) as client:
        # Create IAM user with NO direct policies and a test S3 bucket
        assert client.post("/api/services/iam/users", json={"userName": "grp-member"}).status_code == 200
        member_arn = "arn:aws:iam::123456789012:user/grp-member"
        assert client.post("/api/services/s3/buckets", json={"name": "grp-test-bucket"}).status_code == 200
        assert (
            client.post(
                "/api/services/s3/buckets/grp-test-bucket/objects",
                json={"key": "secret.txt", "content": "hello group"},
            ).status_code
            == 200
        )

        # User has NO policies -> denied reading bucket object
        assert (
            client.get(
                "/api/services/s3/buckets/grp-test-bucket/object",
                params={"key": "secret.txt"},
                headers={"X-Sim-Principal-Arn": member_arn},
            ).status_code
            == 403
        )

        # Create customer-managed policy granting s3:GetObject on grp-test-bucket/*
        pol = client.post(
            "/api/services/iam/policies",
            json={
                "policyName": "GrpBucketReader",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject", "s3:ListBucket"],
                            "Resource": [
                                "arn:aws:s3:::grp-test-bucket",
                                "arn:aws:s3:::grp-test-bucket/*",
                            ],
                        }
                    ],
                },
            },
        )
        assert pol.status_code == 200
        pol_arn = pol.json()["arn"]

        # Create IAM group
        grp = client.post("/api/services/iam/groups", json={"groupName": "developers", "path": "/eng/"})
        assert grp.status_code == 200, grp.text
        assert grp.json()["arn"] == "arn:aws:iam::123456789012:group/eng/developers"

        # Duplicate group -> 409
        dup = client.post("/api/services/iam/groups", json={"groupName": "developers"})
        assert dup.status_code == 409

        # Invalid group name rejected by Pydantic
        assert client.post("/api/services/iam/groups", json={"groupName": "bad group!"}).status_code == 422

        # Add user and attach policy to group
        assert (
            client.post(
                "/api/services/iam/groups/developers/users",
                json={"userName": "grp-member"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/groups/developers/policies",
                json={"policyArn": pol_arn},
            ).status_code
            == 200
        )

        # Put an inline group policy too (verify genuine inheritance + explicit deny override)
        boto_client("iam").put_group_policy(
            GroupName="developers",
            PolicyName="InlineAllowListBuckets",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "ec2:DescribeSnapshots",
                            "Resource": "*",
                        }
                    ],
                }
            ),
        )

        # List groups & verify dashboard count
        listed = client.get("/api/services/iam/groups")
        assert listed.status_code == 200
        groups = listed.json()["groups"]
        assert len(groups) == 1
        assert groups[0]["groupName"] == "developers"
        assert groups[0]["userCount"] == 1
        assert groups[0]["attachedPolicyCount"] == 1
        assert client.get("/api/dashboard").json()["counts"]["iamGroups"] == 1

        # Detail view includes users, attachedPolicies, inlinePolicies
        detail = client.get("/api/services/iam/groups/developers")
        assert detail.status_code == 200
        d = detail.json()
        assert [u["userName"] for u in d["users"]] == ["grp-member"]
        assert [p["PolicyArn"] for p in d["attachedPolicies"]] == [pol_arn]
        assert [p["policyName"] for p in d["inlinePolicies"]] == ["InlineAllowListBuckets"]

        # Verify REAL permission inheritance from attached group policy
        read_obj = client.get(
            "/api/services/s3/buckets/grp-test-bucket/object",
            params={"key": "secret.txt"},
            headers={"X-Sim-Principal-Arn": member_arn},
        )
        assert read_obj.status_code == 200, read_obj.text
        assert read_obj.json()["textPreview"] == "hello group"

        # Verify REAL permission inheritance from inline group policy
        assert (
            client.get(
                "/api/services/ec2/snapshots",
                headers={"X-Sim-Principal-Arn": member_arn},
            ).status_code
            == 200
        )

        # Group inline explicit Deny MUST override attached group Allow
        boto_client("iam").put_group_policy(
            GroupName="developers",
            PolicyName="InlineDenySecret",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::grp-test-bucket/secret.txt",
                        }
                    ],
                }
            ),
        )
        denied_obj = client.get(
            "/api/services/s3/buckets/grp-test-bucket/object",
            params={"key": "secret.txt"},
            headers={"X-Sim-Principal-Arn": member_arn},
        )
        assert denied_obj.status_code == 403
        assert denied_obj.json()["detail"]["decision"] == "EXPLICIT_DENY"

        # IAM AccessDenied checks on group routes
        assert (
            client.get(
                "/api/services/iam/groups",
                headers={"X-Sim-Principal-Arn": member_arn},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/services/iam/groups",
                headers={"X-Sim-Principal-Arn": member_arn},
                json={"groupName": "unauth-grp"},
            ).status_code
            == 403
        )
        # User with iam:GetGroup only sees users, NOT attachedPolicies/inlinePolicies
        get_only_arn, _ = _create_user_with_policy(
            client,
            "grp-get-only",
            [{"Effect": "Allow", "Action": "iam:GetGroup", "Resource": "*"}],
        )
        limited = client.get(
            "/api/services/iam/groups/developers",
            headers={"X-Sim-Principal-Arn": get_only_arn},
        )
        assert limited.status_code == 200
        assert len(limited.json()["users"]) == 1
        assert limited.json()["attachedPolicies"] == []
        assert limited.json()["inlinePolicies"] == []

        # Detach policy & remove user explicitly, then recreate + test clean cascading DELETE
        assert (
            client.delete(
                "/api/services/iam/groups/developers/policies",
                params={"policyArn": pol_arn},
            ).status_code
            == 200
        )
        assert (
            client.delete("/api/services/iam/groups/developers/users/grp-member").status_code == 200
        )
        # Re-add both to confirm DELETE cleanly detaches policies & removes members
        assert (
            client.post(
                "/api/services/iam/groups/developers/policies",
                json={"policyArn": pol_arn},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/groups/developers/users",
                json={"userName": "grp-member"},
            ).status_code
            == 200
        )
        assert client.delete("/api/services/iam/groups/developers").status_code == 200
        assert client.get("/api/services/iam/groups/developers").status_code == 404
        assert client.get("/api/dashboard").json()["counts"]["iamGroups"] == 0


def test_wave5_s3_account_bpa_and_lifecycle(sim_env):
    with TestClient(app) as client:
        # Initially unconfigured
        initial = client.get("/api/services/s3/account-bpa")
        assert initial.status_code == 200, initial.text
        init_data = initial.json()
        assert init_data["configured"] is False
        assert init_data["backend"] == "moto-s3control"
        assert init_data["publicAccessBlock"]["BlockPublicPolicy"] is False

        # Enable account-level BPA via native Moto s3control
        bpa_cfg = {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": False,
        }
        put_bpa = client.put("/api/services/s3/account-bpa", json=bpa_cfg)
        assert put_bpa.status_code == 200, put_bpa.text
        assert put_bpa.json()["configured"] is True
        assert put_bpa.json()["publicAccessBlock"] == bpa_cfg

        got_bpa = client.get("/api/services/s3/account-bpa")
        assert got_bpa.status_code == 200
        assert got_bpa.json()["configured"] is True
        assert got_bpa.json()["publicAccessBlock"] == bpa_cfg

        # Bucket Lifecycle CRUD
        assert client.post("/api/services/s3/buckets", json={"name": "lifecycle-demo"}).status_code == 200
        empty_lc = client.get("/api/services/s3/buckets/lifecycle-demo/lifecycle")
        assert empty_lc.status_code == 200
        assert empty_lc.json()["rules"] == []

        # Validation: empty rules -> 422, invalid status -> 400
        assert (
            client.put("/api/services/s3/buckets/lifecycle-demo/lifecycle", json={"rules": []}).status_code
            == 422
        )
        assert (
            client.put(
                "/api/services/s3/buckets/lifecycle-demo/lifecycle",
                json={"rules": [{"ID": "bad", "Status": "Active", "Expiration": {"Days": 7}}]},
            ).status_code
            == 400
        )

        # Put valid lifecycle rule
        rules = [
            {
                "ID": "expire-logs-30d",
                "Status": "Enabled",
                "Filter": {"Prefix": "logs/"},
                "Expiration": {"Days": 30},
            }
        ]
        put_lc = client.put("/api/services/s3/buckets/lifecycle-demo/lifecycle", json={"rules": rules})
        assert put_lc.status_code == 200, put_lc.text
        got_lc = client.get("/api/services/s3/buckets/lifecycle-demo/lifecycle")
        assert got_lc.status_code == 200
        assert len(got_lc.json()["rules"]) == 1
        assert got_lc.json()["rules"][0]["ID"] == "expire-logs-30d"
        assert got_lc.json()["rules"][0]["Expiration"]["Days"] == 30

        # Delete lifecycle
        assert client.delete("/api/services/s3/buckets/lifecycle-demo/lifecycle").status_code == 200
        assert client.get("/api/services/s3/buckets/lifecycle-demo/lifecycle").json()["rules"] == []

        # IAM AccessDenied checks
        reader_arn, _ = _create_user_with_policy(
            client,
            "s3-bpa-reader",
            [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetAccountPublicAccessBlock", "s3:GetLifecycleConfiguration"],
                    "Resource": "*",
                }
            ],
        )
        assert (
            client.get("/api/services/s3/account-bpa", headers={"X-Sim-Principal-Arn": reader_arn}).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/account-bpa",
                headers={"X-Sim-Principal-Arn": reader_arn},
                json=bpa_cfg,
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/api/services/s3/buckets/lifecycle-demo/lifecycle",
                headers={"X-Sim-Principal-Arn": reader_arn},
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/s3/buckets/lifecycle-demo/lifecycle",
                headers={"X-Sim-Principal-Arn": reader_arn},
                json={"rules": rules},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                "/api/services/s3/buckets/lifecycle-demo/lifecycle",
                headers={"X-Sim-Principal-Arn": reader_arn},
            ).status_code
            == 403
        )


def test_wave5_ec2_snapshots_and_elastic_ips(sim_env):
    with TestClient(app) as client:
        # Initially NO account-owned snapshots (Moto's 1,365 AMI snapshots filtered out!)
        init_snaps = client.get("/api/services/ec2/snapshots")
        assert init_snaps.status_code == 200
        assert init_snaps.json()["snapshots"] == []

        # Create EBS volume, VPC, subnet, instance
        ec2_raw = boto_client("ec2", region="us-east-1")
        vol_id = ec2_raw.create_volume(AvailabilityZone="us-east-1a", Size=20)["VolumeId"]
        vpc_id = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.20.0.0/16", "name": "ec2-w5"}).json()["vpcId"]
        sub_id = client.post("/api/services/vpc/subnets", json={"vpcId": vpc_id, "cidrBlock": "10.20.1.0/24"}).json()["subnetId"]
        inst_id = client.post("/api/services/ec2/instances", json={"name": "eip-target", "subnetId": sub_id}).json()["instanceIds"][0]

        # Snapshot CRUD
        snap = client.post(
            "/api/services/ec2/snapshots",
            json={"volumeId": vol_id, "description": "Wave 5 backup"},
        )
        assert snap.status_code == 200, snap.text
        snap_id = snap.json()["snapshotId"]
        assert snap.json()["ownerId"] == "123456789012"
        assert snap.json()["volumeSize"] == 20

        snaps = client.get("/api/services/ec2/snapshots").json()["snapshots"]
        assert len(snaps) == 1
        assert snaps[0]["snapshotId"] == snap_id
        assert snaps[0]["description"] == "Wave 5 backup"

        # Elastic IP full lifecycle
        eip = client.post("/api/services/ec2/elastic-ips", json={"domain": "vpc"})
        assert eip.status_code == 200, eip.text
        alloc_id = eip.json()["allocationId"]
        assert alloc_id.startswith("eipalloc-")

        # Disassociate before association -> 400
        assert client.post(f"/api/services/ec2/elastic-ips/{alloc_id}/disassociate").status_code == 400

        # Associate -> verify -> disassociate -> release
        assoc = client.post(
            f"/api/services/ec2/elastic-ips/{alloc_id}/associate",
            json={"instanceId": inst_id},
        )
        assert assoc.status_code == 200, assoc.text
        assert assoc.json()["associationId"].startswith("eipassoc-")

        eips = client.get("/api/services/ec2/elastic-ips").json()["elasticIps"]
        assert len(eips) == 1
        assert eips[0]["instanceId"] == inst_id

        assert client.post(f"/api/services/ec2/elastic-ips/{alloc_id}/disassociate").status_code == 200
        assert client.delete(f"/api/services/ec2/elastic-ips/{alloc_id}").status_code == 200
        assert client.get("/api/services/ec2/elastic-ips").json()["elasticIps"] == []

        # Delete snapshot
        assert client.delete(f"/api/services/ec2/snapshots/{snap_id}").status_code == 200
        assert client.get("/api/services/ec2/snapshots").json()["snapshots"] == []

        # IAM AccessDenied checks
        ro_arn, _ = _create_user_with_policy(
            client,
            "ec2-w5-ro",
            [
                {
                    "Effect": "Allow",
                    "Action": ["ec2:DescribeSnapshots", "ec2:DescribeAddresses"],
                    "Resource": "*",
                }
            ],
        )
        assert client.get("/api/services/ec2/snapshots", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 200
        assert (
            client.post(
                "/api/services/ec2/snapshots",
                headers={"X-Sim-Principal-Arn": ro_arn},
                json={"volumeId": vol_id},
            ).status_code
            == 403
        )
        assert client.get("/api/services/ec2/elastic-ips", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 200
        assert (
            client.post("/api/services/ec2/elastic-ips", headers={"X-Sim-Principal-Arn": ro_arn}).status_code
            == 403
        )


def test_wave5_vpc_nat_gateways_and_peering(sim_env):
    with TestClient(app) as client:
        vpc1 = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.30.0.0/16", "name": "vpc-a"}).json()["vpcId"]
        vpc2 = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.31.0.0/16", "name": "vpc-b"}).json()["vpcId"]
        sub1 = client.post("/api/services/vpc/subnets", json={"vpcId": vpc1, "cidrBlock": "10.30.1.0/24"}).json()["subnetId"]
        alloc_id = client.post("/api/services/ec2/elastic-ips").json()["allocationId"]

        # Public NAT Gateway with Elastic IP
        ngw_pub = client.post(
            "/api/services/vpc/nat-gateways",
            json={"subnetId": sub1, "allocationId": alloc_id},
        )
        assert ngw_pub.status_code == 200, ngw_pub.text
        ngw_pub_id = ngw_pub.json()["natGatewayId"]
        assert ngw_pub.json()["connectivityType"] == "public"

        # Private NAT Gateway without AllocationId
        ngw_priv = client.post("/api/services/vpc/nat-gateways", json={"subnetId": sub1})
        assert ngw_priv.status_code == 200, ngw_priv.text
        ngw_priv_id = ngw_priv.json()["natGatewayId"]
        assert ngw_priv.json()["connectivityType"] == "private"

        listed_ngw = client.get("/api/services/vpc/nat-gateways").json()["natGateways"]
        assert {g["natGatewayId"] for g in listed_ngw} == {ngw_pub_id, ngw_priv_id}

        assert client.delete(f"/api/services/vpc/nat-gateways/{ngw_pub_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/nat-gateways/{ngw_priv_id}").status_code == 200

        # VPC Peering lifecycle
        pcx = client.post(
            "/api/services/vpc/peering",
            json={"vpcId": vpc1, "peerVpcId": vpc2},
        )
        assert pcx.status_code == 200, pcx.text
        pcx_id = pcx.json()["vpcPeeringConnectionId"]
        assert pcx.json()["requesterVpcId"] == vpc1
        assert pcx.json()["accepterVpcId"] == vpc2

        accepted = client.post(f"/api/services/vpc/peering/{pcx_id}/accept")
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["statusCode"] == "active"

        listed_pcx = client.get("/api/services/vpc/peering").json()["peeringConnections"]
        assert any(p["vpcPeeringConnectionId"] == pcx_id and p["statusCode"] == "active" for p in listed_pcx)

        assert client.delete(f"/api/services/vpc/peering/{pcx_id}").status_code == 200

        # IAM AccessDenied checks
        viewer_arn, _ = _create_user_with_policy(
            client,
            "vpc-w5-viewer",
            [
                {
                    "Effect": "Allow",
                    "Action": ["ec2:DescribeNatGateways", "ec2:DescribeVpcPeeringConnections"],
                    "Resource": "*",
                }
            ],
        )
        assert client.get("/api/services/vpc/nat-gateways", headers={"X-Sim-Principal-Arn": viewer_arn}).status_code == 200
        assert (
            client.post(
                "/api/services/vpc/nat-gateways",
                headers={"X-Sim-Principal-Arn": viewer_arn},
                json={"subnetId": sub1},
            ).status_code
            == 403
        )
        assert client.get("/api/services/vpc/peering", headers={"X-Sim-Principal-Arn": viewer_arn}).status_code == 200
        assert (
            client.post(
                "/api/services/vpc/peering",
                headers={"X-Sim-Principal-Arn": viewer_arn},
                json={"vpcId": vpc1, "peerVpcId": vpc2},
            ).status_code
            == 403
        )


def test_wave5_cloudtrail_trails_lifecycle_and_iam(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "ct-audit-bucket"}).status_code == 200

        created = client.post(
            "/api/services/cloudtrail/trails",
            json={
                "name": "org-audit-trail",
                "s3BucketName": "ct-audit-bucket",
                "isMultiRegionTrail": True,
                "includeGlobalServiceEvents": True,
            },
        )
        assert created.status_code == 200, created.text
        t = created.json()
        assert t["name"] == "org-audit-trail"
        assert t["isMultiRegionTrail"] is True
        assert t["includeGlobalServiceEvents"] is True
        assert t["isLogging"] is False

        # Start logging
        started = client.post(
            "/api/services/cloudtrail/trails/org-audit-trail/logging",
            json={"logging": True},
        )
        assert started.status_code == 200
        assert started.json()["isLogging"] is True

        trails = client.get("/api/services/cloudtrail/trails").json()["trails"]
        assert len(trails) == 1
        assert trails[0]["isLogging"] is True

        # Stop logging
        stopped = client.post(
            "/api/services/cloudtrail/trails/org-audit-trail/logging",
            json={"logging": False},
        )
        assert stopped.status_code == 200
        assert stopped.json()["isLogging"] is False

        # IAM AccessDenied checks
        ro_arn, _ = _create_user_with_policy(
            client,
            "ct-reader",
            [{"Effect": "Allow", "Action": "cloudtrail:DescribeTrails", "Resource": "*"}],
        )
        assert client.get("/api/services/cloudtrail/trails", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 200
        assert (
            client.post(
                "/api/services/cloudtrail/trails/org-audit-trail/logging",
                headers={"X-Sim-Principal-Arn": ro_arn},
                json={"logging": True},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                "/api/services/cloudtrail/trails/org-audit-trail",
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )

        # Delete trail
        assert client.delete("/api/services/cloudtrail/trails/org-audit-trail").status_code == 200
        assert client.get("/api/services/cloudtrail/trails").json()["trails"] == []


def test_wave5_wire_proxy_mappings(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/s3/buckets", json={"name": "proxy-lc-bucket"}).status_code == 200
        assert client.post("/api/services/iam/groups", json={"groupName": "allowed-grp"}).status_code == 200
        assert client.post("/api/services/iam/groups", json={"groupName": "denied-grp"}).status_code == 200
        assert client.post("/api/services/s3/buckets", json={"name": "proxy-ct-bucket"}).status_code == 200
        assert (
            client.post(
                "/api/services/cloudtrail/trails",
                json={"name": "allowed-trail", "s3BucketName": "proxy-ct-bucket"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/cloudtrail/trails",
                json={"name": "denied-trail", "s3BucketName": "proxy-ct-bucket"},
            ).status_code
            == 200
        )

        _, scoped_ak = _create_user_with_policy(
            client,
            "proxy-w5-scoped",
            [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetLifecycleConfiguration",
                    "Resource": "arn:aws:s3:::proxy-lc-bucket",
                },
                {
                    "Effect": "Allow",
                    "Action": "s3:GetAccountPublicAccessBlock",
                    "Resource": "*",
                },
                {
                    "Effect": "Allow",
                    "Action": "iam:GetGroup",
                    "Resource": "arn:aws:iam::123456789012:group/allowed-grp",
                },
                {
                    "Effect": "Allow",
                    "Action": "cloudtrail:StartLogging",
                    "Resource": "arn:aws:cloudtrail:us-east-1:123456789012:trail/allowed-trail",
                },
            ],
        )

        # S3 lifecycle proxy: GET allowed, PUT denied
        lc_get = client.get(
            "/proxy-lc-bucket?lifecycle",
            headers={"Authorization": _sigv4("s3", access_key=scoped_ak)},
        )
        assert lc_get.headers.get("X-Sim-Decision") == "ALLOWED"
        lc_put_denied = client.put(
            "/proxy-lc-bucket?lifecycle",
            headers={"Authorization": _sigv4("s3", access_key=scoped_ak)},
            content="<LifecycleConfiguration/>",
        )
        assert lc_put_denied.status_code == 403
        assert lc_put_denied.headers.get("X-Sim-Decision") in (None, "") or "AccessDenied" in lc_put_denied.text

        # s3control account BPA proxy: GET allowed (404 NoSuch is fine), PUT denied
        bpa_get = client.get(
            "/v20180820/configuration/publicAccessBlock",
            headers={
                "Authorization": _sigv4("s3", access_key=scoped_ak),
                "x-amz-account-id": "123456789012",
            },
        )
        assert bpa_get.headers.get("X-Sim-Decision") == "ALLOWED"
        bpa_put_denied = client.put(
            "/v20180820/configuration/publicAccessBlock",
            headers={
                "Authorization": _sigv4("s3", access_key=scoped_ak),
                "x-amz-account-id": "123456789012",
            },
            content="<PublicAccessBlockConfiguration/>",
        )
        assert bpa_put_denied.status_code == 403
        assert "AccessDenied" in bpa_put_denied.text

        # IAM GroupName scoped proxy check
        grp_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("iam", access_key=scoped_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=GetGroup&Version=2010-05-08&GroupName=allowed-grp",
        )
        assert grp_ok.status_code == 200
        grp_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("iam", access_key=scoped_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=GetGroup&Version=2010-05-08&GroupName=denied-grp",
        )
        assert grp_deny.status_code == 403

        # CloudTrail Name scoped proxy check
        ct_ok = client.post(
            "/",
            headers={
                "Authorization": _sigv4("cloudtrail", access_key=scoped_ak),
                "X-Amz-Target": "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.StartLogging",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"Name": "allowed-trail"}),
        )
        assert ct_ok.status_code == 200
        ct_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("cloudtrail", access_key=scoped_ak),
                "X-Amz-Target": "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.StartLogging",
                "Content-Type": "application/x-amz-json-1.1",
            },
            content=json.dumps({"Name": "denied-trail"}),
        )
        assert ct_deny.status_code == 400
        assert "AccessDenied" in ct_deny.text


def test_wave5_iam_policies_pagination_and_sort(sim_env):
    with TestClient(app) as client:
        # Seed baseline so SimDeveloperReadOnly exists alongside Moto's AWS-managed policies
        assert client.post("/api/reset", json={"seed": True, "keepSnapshots": False}).status_code == 200
        resp = client.get("/api/services/iam/policies", params={"scope": "All"})
        assert resp.status_code == 200, resp.text
        data = resp.json()
        policies = data["policies"]
        assert data["total"] == len(policies)
        assert data["total"] > 200

        names = [p["policyName"] for p in policies]
        assert "SimDeveloperReadOnly" in names
        assert "AdministratorAccess" in names
        assert "ReadOnlyAccess" in names

        # All Local (customer-managed) policies must appear FIRST, then AWS-managed; alphabetical within each group
        seen_aws = False
        local_names: list[str] = []
        aws_names: list[str] = []
        for p in policies:
            if p["isAwsManaged"]:
                seen_aws = True
                aws_names.append(p["policyName"].lower())
            else:
                assert not seen_aws, f"Local policy {p['policyName']} appeared after AWS-managed policy"
                local_names.append(p["policyName"].lower())
        assert local_names == sorted(local_names)
        assert aws_names == sorted(aws_names)
        assert len(local_names) >= 1


def test_wave5_s3control_proxy_normalization_and_account_id(sim_env):
    import asyncio
    from starlette.requests import Request as StarletteRequest
    from app.aws_proxy import proxy_aws_request

    with TestClient(app) as client:
        # Encoded and double-slash variants sent over HTTP must be rejected with 400 (no S3 bucket fallback!)
        for bad_path in (
            "/v20180820/configuration/%70ublicAccessBlock",
            "/%7620180820/configuration/publicAccessBlock",
            "/v20180820//configuration/publicAccessBlock",
        ):
            res = client.get(
                bad_path,
                headers={
                    "Authorization": _sigv4("s3"),
                    "x-amz-account-id": "123456789012",
                },
            )
            assert res.status_code == 400, f"Expected 400 for {bad_path}, got {res.status_code}: {res.text}"

        # Dot-segment variants (use raw Starlette Request so httpx client-side RFC3986 normalization doesn't strip them)
        async def _send_raw(raw_p: str) -> int:
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": "/v20180820/configuration/publicAccessBlock",
                "raw_path": raw_p.encode("latin-1"),
                "query_string": b"",
                "headers": [
                    (b"authorization", _sigv4("s3").encode("latin-1")),
                    (b"x-amz-account-id", b"123456789012"),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8000),
            }

            async def _recv():
                return {"type": "http.request", "body": b"", "more_body": False}

            req = StarletteRequest(scope, _recv)
            resp = await proxy_aws_request(req, raw_p.lstrip("/"))
            return resp.status_code

        for raw_bad in (
            "/v20180820/./configuration/publicAccessBlock",
            "/v20180820/a/../configuration/publicAccessBlock",
            "/v20180820\\configuration\\publicAccessBlock",
        ):
            assert asyncio.run(_send_raw(raw_bad)) == 400, f"Expected 400 for raw {raw_bad}"

        # Wrong x-amz-account-id header must be rejected with 403
        bad_acct = client.get(
            "/v20180820/configuration/publicAccessBlock",
            headers={
                "Authorization": _sigv4("s3-control"),
                "x-amz-account-id": "999999999999",
            },
        )
        assert bad_acct.status_code == 403
        assert "AccessDenied" in bad_acct.text

        # SigV4 s3-control with X-Amz-Target conflicts -> 400
        target_conflict = client.post(
            "/",
            headers={
                "Authorization": _sigv4("s3-control"),
                "X-Amz-Target": "TrentService.ListKeys",
            },
            content="{}",
        )
        assert target_conflict.status_code == 400

        # Unknown /v20180820 subpath must fail closed with 403 (never S3 bucket fallback)
        unknown_s3c = client.get(
            "/v20180820/other",
            headers={
                "Authorization": _sigv4("s3"),
                "x-amz-account-id": "123456789012",
            },
        )
        assert unknown_s3c.status_code == 403
        assert "AccessDenied" in unknown_s3c.text

        # Conflicting SigV4 service with /v20180820 path -> 400
        svc_conflict = client.get(
            "/v20180820/configuration/publicAccessBlock",
            headers={
                "Authorization": _sigv4("ec2"),
                "x-amz-account-id": "123456789012",
            },
        )
        assert svc_conflict.status_code == 400


def test_wave5_iam_group_custom_path_and_delete_cascade_fail_closed(sim_env):
    with TestClient(app) as client:
        # Create custom-path group /admins/sec-team, a user, and a managed policy
        grp = client.post(
            "/api/services/iam/groups",
            json={"groupName": "sec-team", "path": "/admins/"},
        )
        assert grp.status_code == 200, grp.text
        assert grp.json()["arn"] == "arn:aws:iam::123456789012:group/admins/sec-team"

        assert client.post("/api/services/iam/users", json={"userName": "alice"}).status_code == 200
        pol_arn = client.post(
            "/api/services/iam/policies",
            json={
                "policyName": "SecTeamBase",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
                },
            },
        ).json()["arn"]
        assert client.post("/api/services/iam/groups/sec-team/users", json={"userName": "alice"}).status_code == 200
        assert client.post("/api/services/iam/groups/sec-team/policies", json={"policyArn": pol_arn}).status_code == 200
        boto_client("iam").put_group_policy(
            GroupName="sec-team",
            PolicyName="InlineSec",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}],
                }
            ),
        )

        # Principal with explicit Deny on group/admins/* MUST be blocked across console AND wire proxy
        denied_arn, denied_ak = _create_user_with_policy(
            client,
            "deny-admins-grp",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "iam:*",
                    "Resource": "arn:aws:iam::123456789012:group/admins/*",
                },
            ],
        )
        hdr = {"X-Sim-Principal-Arn": denied_arn}
        assert client.get("/api/services/iam/groups/sec-team", headers=hdr).status_code == 403
        assert client.delete("/api/services/iam/groups/sec-team", headers=hdr).status_code == 403
        assert (
            client.post("/api/services/iam/groups/sec-team/users", headers=hdr, json={"userName": "alice"}).status_code
            == 403
        )
        assert client.delete("/api/services/iam/groups/sec-team/users/alice", headers=hdr).status_code == 403
        assert (
            client.post("/api/services/iam/groups/sec-team/policies", headers=hdr, json={"policyArn": pol_arn}).status_code
            == 403
        )
        assert (
            client.delete(
                "/api/services/iam/groups/sec-team/policies",
                headers=hdr,
                params={"policyArn": pol_arn},
            ).status_code
            == 403
        )

        proxy_deny = client.post(
            "/",
            headers={
                "Authorization": _sigv4("iam", access_key=denied_ak),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content="Action=GetGroup&Version=2010-05-08&GroupName=sec-team",
        )
        assert proxy_deny.status_code == 403

        # Non-existent group -> 404
        assert client.get("/api/services/iam/groups/no-such-group").status_code == 404
        assert client.delete("/api/services/iam/groups/no-such-group").status_code == 404

        # Partial denial flags on get_group_detail when GetGroupPolicy / ListAttachedGroupPolicies denied
        partial_arn, _ = _create_user_with_policy(
            client,
            "grp-partial-reader",
            [
                {
                    "Effect": "Allow",
                    "Action": ["iam:GetGroup", "iam:ListGroupPolicies"],
                    "Resource": "*",
                }
            ],
        )
        partial = client.get("/api/services/iam/groups/sec-team", headers={"X-Sim-Principal-Arn": partial_arn})
        assert partial.status_code == 200
        pd = partial.json()
        assert pd["attachedPolicies"] == []
        assert pd["attachedPoliciesDenied"] is True
        assert pd["inlinePolicies"] == []
        assert pd["inlinePoliciesDenied"] is True

        # delete_group must fail closed (403) WITHOUT mutating if DetachGroupPolicy is denied
        del_no_detach_arn, _ = _create_user_with_policy(
            client,
            "grp-del-no-detach",
            [
                {
                    "Effect": "Allow",
                    "Action": ["iam:DeleteGroup", "iam:DeleteGroupPolicy", "iam:RemoveUserFromGroup"],
                    "Resource": "*",
                }
            ],
        )
        assert (
            client.delete(
                "/api/services/iam/groups/sec-team",
                headers={"X-Sim-Principal-Arn": del_no_detach_arn},
            ).status_code
            == 403
        )
        # Confirm group, attached policy, inline policy, and member are ALL untouched!
        still_there = client.get("/api/services/iam/groups/sec-team").json()
        assert [p["PolicyArn"] for p in still_there["attachedPolicies"]] == [pol_arn]
        assert [p["policyName"] for p in still_there["inlinePolicies"]] == ["InlineSec"]
        assert [u["userName"] for u in still_there["users"]] == ["alice"]

        # Search endpoint includes IAM groups with /iam/groups/{name}
        search_res = client.get("/api/search", params={"q": "sec-team"})
        assert search_res.status_code == 200
        assert any(
            r["type"] == "IAM Group" and r["name"] == "sec-team" and r["href"] == "/iam/groups/sec-team"
            for r in search_res.json()["resources"]
        )


def test_wave5_s3_account_bpa_real_enforcement(sim_env):
    with TestClient(app) as client:
        bucket = "acct-bpa-enforce-test"
        assert (
            client.post(
                "/api/services/s3/buckets",
                json={"name": bucket, "blockPublicAccess": False},
            ).status_code
            == 200
        )
        assert (
            client.put(
                f"/api/services/s3/buckets/{bucket}/public-access-block",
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
            client.post(
                f"/api/services/s3/buckets/{bucket}/objects",
                json={"key": "hello.txt", "content": "public-check"},
            ).status_code
            == 200
        )
        public_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/*",
                }
            ],
        }

        # Enable account-level BlockPublicPolicy=True (bucket-level remains False)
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
            client.put(f"/api/services/s3/buckets/{bucket}/policy", json={"policy": public_policy}).status_code
            == 403
        )
        proxy_put_pol = client.put(
            f"/{bucket}?policy",
            headers={"Authorization": _sigv4("s3")},
            content=json.dumps(public_policy),
        )
        assert proxy_put_pol.status_code == 403

        # Turn off BlockPublicPolicy -> public policy succeeds and anonymous GET works
        assert (
            client.put(
                "/api/services/s3/account-bpa",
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
            client.put(f"/api/services/s3/buckets/{bucket}/policy", json={"policy": public_policy}).status_code
            == 200
        )
        assert client.get(f"/{bucket}/hello.txt").status_code == 200

        # Enable account-level RestrictPublicBuckets=True (bucket-level remains False) -> anonymous GET blocked!
        assert (
            client.put(
                "/api/services/s3/account-bpa",
                json={
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": True,
                },
            ).status_code
            == 200
        )
        assert client.get(f"/{bucket}/hello.txt").status_code == 403


def test_wave5_vpc_sibling_list_iam_enforcement(sim_env):
    with TestClient(app) as client:
        denied_arn, _ = _create_user_with_policy(
            client,
            "vpc-deny-describes",
            [
                {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "ec2:DescribeVpcs",
                        "ec2:DescribeSubnets",
                        "ec2:DescribeRouteTables",
                        "ec2:DescribeInternetGateways",
                        "ec2:DescribeSecurityGroups",
                        "ec2:DescribeNetworkAcls",
                    ],
                    "Resource": "*",
                },
            ],
        )
        hdr = {"X-Sim-Principal-Arn": denied_arn}
        for route in (
            "/api/services/vpc/vpcs",
            "/api/services/vpc/subnets",
            "/api/services/vpc/route-tables",
            "/api/services/vpc/internet-gateways",
            "/api/services/vpc/security-groups",
            "/api/services/vpc/network-acls",
        ):
            r = client.get(route, headers=hdr)
            assert r.status_code == 403, f"Expected 403 for {route}, got {r.status_code}"


def test_wave5_input_bounds_kms_alias_and_group_fail_closed(sim_env, monkeypatch):
    from unittest.mock import patch
    from botocore.exceptions import ClientError
    from app.iam_collector import collect_policies_for_evaluation
    from app.moto_client import _strip_s3control_account_prefix
    from app.config import settings

    with TestClient(app) as client:
        # IAM path validation rejects '..' and '//'
        assert client.post("/api/services/iam/groups", json={"groupName": "bad-p1", "path": "/a/../b/"}).status_code == 422
        assert client.post("/api/services/iam/groups", json={"groupName": "bad-p2", "path": "/a//b/"}).status_code == 422
        assert client.post("/api/services/iam/users", json={"userName": "bad-u1", "path": "/a/../b/"}).status_code == 422
        assert client.post("/api/services/iam/users", json={"userName": "bad-u2", "path": "/a//b/"}).status_code == 422

        # Creating a user with permissionsBoundaryArn requires iam:PutUserPermissionsBoundary
        creator_arn, _ = _create_user_with_policy(
            client,
            "user-creator-no-boundary",
            [{"Effect": "Allow", "Action": "iam:CreateUser", "Resource": "*"}],
        )
        assert (
            client.post(
                "/api/services/iam/users",
                headers={"X-Sim-Principal-Arn": creator_arn},
                json={
                    "userName": "bounded-target",
                    "permissionsBoundaryArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                },
            ).status_code
            == 403
        )
        # Ensure no orphan user was created
        assert client.get("/api/services/iam/users/bounded-target").status_code == 404

        # KMS alias validation + duplicate check runs BEFORE kms.create_key (no orphan key!)
        assert client.post("/api/services/kms/keys", json={"alias": "bad alias!"}).status_code == 400
        assert client.post("/api/services/kms/keys", json={"alias": "alias/aws/custom"}).status_code == 400
        assert client.get("/api/services/kms/keys").json()["keys"] == []

        assert client.post("/api/services/kms/keys", json={"alias": "dup-key"}).status_code == 200
        assert client.post("/api/services/kms/keys", json={"alias": "alias/dup-key"}).status_code == 409
        assert len(client.get("/api/services/kms/keys").json()["keys"]) == 1

        # CloudTrail s3BucketName regex check
        assert (
            client.post(
                "/api/services/cloudtrail/trails",
                json={"name": "bad-trail", "s3BucketName": "INVALID_BUCKET!"},
            ).status_code
            == 422
        )

        # S3 lifecycle bounds (ID, Prefix, Expiration.Days >= 1)
        assert client.post("/api/services/s3/buckets", json={"name": "lc-bounds-bucket"}).status_code == 200
        for bad_rule in (
            {"ID": "", "Status": "Enabled", "Expiration": {"Days": 1}},
            {"ID": "x" * 256, "Status": "Enabled", "Expiration": {"Days": 1}},
            {"ID": "neg-days", "Status": "Enabled", "Expiration": {"Days": 0}},
            {"ID": "bool-days", "Status": "Enabled", "Expiration": {"Days": True}},
            {"ID": "long-prefix", "Status": "Enabled", "Filter": {"Prefix": "p" * 1025}},
        ):
            assert (
                client.put(
                    "/api/services/s3/buckets/lc-bounds-bucket/lifecycle",
                    json={"rules": [bad_rule]},
                ).status_code
                == 400
            )

        # Fail-closed group policy collector on unexpected ClientError
        assert client.post("/api/services/iam/users", json={"userName": "grp-err-user"}).status_code == 200

        class _BoomIam:
            def get_user(self, **kw):
                return {"User": {"UserName": "grp-err-user"}}

            def list_attached_user_policies(self, **kw):
                return {"AttachedPolicies": []}

            def list_user_policies(self, **kw):
                return {"PolicyNames": []}

            def list_groups_for_user(self, **kw):
                raise ClientError({"Error": {"Code": "ServiceFailure", "Message": "boom"}}, "ListGroupsForUser")

        with patch("app.iam_collector.boto_client", return_value=_BoomIam()):
            pols, _ = collect_policies_for_evaluation(
                "arn:aws:iam::123456789012:user/grp-err-user", "*"
            )
        assert any(
            p.policy_type == "group"
            and any(s.get("Effect") == "Deny" and s.get("Action") == "*" for s in p.document.get("Statement", []))
            for p in pols
        )

        # s3control host rewrite must refuse non-allowlisted hosts
        class _FakeReq:
            def __init__(self, url: str):
                self.url = url
                self.headers = {}

        evil_req = _FakeReq(f"http://{settings.account_id}.evil.example.com:9000/v20180820/configuration/publicAccessBlock")
        _strip_s3control_account_prefix(evil_req)
        assert evil_req.url.startswith(f"http://{settings.account_id}.evil.example.com:9000/")
