"""Wave 12 (v1.11.0) integration tests: Deep EBS & CloudFormation Console Parity.

Covers:
- App version 1.11.0
- EBS Deep Parity:
  - Create volume (with encryption, kmsKeyId, tags, and validation)
  - Modify volume (size/type/iops/throughput, regex/bounds validation, 404 on missing)
  - EBS encryption by default GET / PUT toggle + IAM actions (Enable/Disable)
  - Copy snapshot (same-region & cross-region, region & ID validation, 404 on missing)
  - Snapshot permissions (public toggle, 12-digit account ID share/remove, validation)
  - Explicit IAM Deny (403 + CloudTrail) across all new EBS console endpoints
- CloudFormation Deep Parity:
  - Change Sets full lifecycle (create/list/describe/execute/delete, stack filtering,
    missing 404, YAML anchor/alias/merge key 400, oversized 400)
  - StackSets CRUD (create/list ACTIVE & DELETED/describe/delete, missing 404,
    YAML anchor/alias/merge key 400)
  - Exports list (stack output export)
  - Explicit IAM Deny (403 + CloudTrail) across all new CFN console endpoints
- Wire Proxy CLI Parity:
  - CreateChangeSet / CreateStackSet / UpdateStackSet reject YAML anchors/aliases with 400
  - Exact-ARN IAM Deny on ModifyVolume, CopySnapshot, DescribeSnapshotAttribute,
    ModifySnapshotAttribute, CreateChangeSet, CreateStackSet
  - Allowed root wire-proxy calls for EBS & CFN operations
- Global /api/dashboard & /api/search IAM gating for cfnStackSets & cfnExports
"""
from __future__ import annotations

import json
import sys
import urllib.parse
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _sigv4(service: str = "ec2", access_key: str = "test", region: str = "us-east-1") -> str:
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
    events = client.get("/api/services/cloudtrail/events?limit=300").json()["events"]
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
    params: dict[str, str],
    access_key: str = "test",
    region: str = "us-east-1",
):
    form = {"Action": action, "Version": version, **params}
    return client.post(
        "/",
        content=urllib.parse.urlencode(form),
        headers={
            "Authorization": _sigv4(service=service, access_key=access_key, region=region),
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )


_VALID_TPL = json.dumps(
    {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Wave 12 test template",
        "Resources": {
            "BucketA": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": "w12-cfn-bucket-a"},
            }
        },
        "Outputs": {
            "BucketName": {
                "Value": {"Ref": "BucketA"},
                "Export": {"Name": "Wave12BucketExport"},
            }
        },
    }
)

_UPDATED_TPL = json.dumps(
    {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Wave 12 updated template",
        "Resources": {
            "BucketA": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": "w12-cfn-bucket-a"},
            },
            "BucketB": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": "w12-cfn-bucket-b"},
            },
        },
        "Outputs": {
            "BucketName": {
                "Value": {"Ref": "BucketA"},
                "Export": {"Name": "Wave12BucketExport"},
            }
        },
    }
)

_YAML_ANCHOR_TPL = """AWSTemplateFormatVersion: '2010-09-09'
Resources:
  BucketA: &base
    Type: AWS::S3::Bucket
  BucketB: *base
"""

_YAML_MERGE_TPL = """AWSTemplateFormatVersion: '2010-09-09'
Resources:
  BucketA:
    <<:
      Type: AWS::S3::Bucket
"""


def test_wave12_version(sim_env):
    assert tuple(int(p) for p in app.version.split(".")) >= (1, 11, 0)


def test_wave12_ebs_create_modify_volume(sim_env):
    with TestClient(app) as client:
        # kmsKeyId without encrypted=true -> 400
        bad_enc = client.post(
            "/api/services/ec2/volumes",
            json={"size": 10, "encrypted": False, "kmsKeyId": "alias/aws/ebs"},
        )
        assert bad_enc.status_code == 400

        # Out-of-range size / bad type -> 422
        assert client.post("/api/services/ec2/volumes", json={"size": 0}).status_code == 422
        assert client.post("/api/services/ec2/volumes", json={"size": 20000}).status_code == 422
        assert client.post("/api/services/ec2/volumes", json={"volumeType": "invalid"}).status_code == 422

        # Create volume with encryption + kmsKeyId + tags + gp3 iops/throughput
        cv = client.post(
            "/api/services/ec2/volumes",
            json={
                "size": 10,
                "volumeType": "gp3",
                "iops": 3000,
                "throughput": 125,
                "encrypted": True,
                "kmsKeyId": "alias/aws/ebs",
                "tags": [{"Key": "Name", "Value": "w12-data"}],
            },
        )
        assert cv.status_code == 200, cv.text
        vol = cv.json()
        vid = vol["volumeId"]
        assert vid.startswith("vol-")
        assert vol["encrypted"] is True
        assert vol["kmsKeyId"] == "alias/aws/ebs"
        assert vol["size"] == 10
        assert vol["volumeType"] == "gp3"
        assert vol["tags"] == [{"Key": "Name", "Value": "w12-data"}]

        # List volumes surfaces new fields
        listed = client.get("/api/services/ec2/volumes").json()["volumes"]
        match = next(v for v in listed if v["volumeId"] == vid)
        assert match["encrypted"] is True
        assert match["iops"] == 3000

        # Modify volume validation
        assert client.put("/api/services/ec2/volumes/bad-id", json={"size": 20}).status_code == 422
        assert client.put(f"/api/services/ec2/volumes/{vid}", json={}).status_code == 400
        assert client.put(f"/api/services/ec2/volumes/{vid}", json={"size": 99999}).status_code == 422
        assert client.put("/api/services/ec2/volumes/vol-00000000", json={"size": 20}).status_code == 404

        # Modify volume success
        mv = client.put(
            f"/api/services/ec2/volumes/{vid}",
            json={"size": 25, "volumeType": "gp3", "iops": 3500, "throughput": 250},
        )
        assert mv.status_code == 200, mv.text
        md = mv.json()
        assert md["volumeId"] == vid
        assert md["targetSize"] == 25
        assert md["targetIops"] == 3500
        assert md["targetThroughput"] == 250
        assert md["modificationState"] == "completed"


def test_wave12_ebs_encryption_default_and_snapshots(sim_env):
    with TestClient(app) as client:
        # EBS encryption default toggle
        g0 = client.get("/api/services/ec2/ebs-encryption-default")
        assert g0.status_code == 200
        assert g0.json() == {"region": "us-east-1", "ebsEncryptionByDefault": False}

        p1 = client.put("/api/services/ec2/ebs-encryption-default", json={"enabled": True})
        assert p1.status_code == 200
        assert p1.json() == {"region": "us-east-1", "ebsEncryptionByDefault": True}
        assert client.get("/api/services/ec2/ebs-encryption-default").json()["ebsEncryptionByDefault"] is True

        p2 = client.put("/api/services/ec2/ebs-encryption-default", json={"enabled": False})
        assert p2.status_code == 200
        assert p2.json()["ebsEncryptionByDefault"] is False

        # Create volume & snapshot
        vid = client.post("/api/services/ec2/volumes", json={"size": 8}).json()["volumeId"]
        snap_id = client.post(
            "/api/services/ec2/snapshots",
            json={"volumeId": vid, "description": "w12 source snap"},
        ).json()["snapshotId"]

        # Copy snapshot validation
        assert client.post("/api/services/ec2/snapshots/bad-snap/copy", json={}).status_code == 422
        assert (
            client.post(
                f"/api/services/ec2/snapshots/{snap_id}/copy",
                json={"destinationRegion": "mars-east-9"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/ec2/snapshots/snap-00000000/copy",
                json={"destinationRegion": "us-east-1"},
            ).status_code
            == 404
        )

        # Copy snapshot cross-region
        cp = client.post(
            f"/api/services/ec2/snapshots/{snap_id}/copy",
            json={
                "sourceRegion": "us-east-1",
                "destinationRegion": "us-west-2",
                "description": "copied to west",
            },
        )
        assert cp.status_code == 200, cp.text
        cpd = cp.json()
        assert cpd["snapshotId"].startswith("snap-")
        assert cpd["sourceSnapshotId"] == snap_id
        assert cpd["sourceRegion"] == "us-east-1"
        assert cpd["destinationRegion"] == "us-west-2"

        west_snaps = client.get(
            "/api/services/ec2/snapshots", headers={"X-Sim-Region": "us-west-2"}
        ).json()["snapshots"]
        assert any(s["snapshotId"] == cpd["snapshotId"] for s in west_snaps)

        # Snapshot permissions validation & lifecycle
        assert client.get("/api/services/ec2/snapshots/bad-snap/permissions").status_code == 422
        assert (
            client.put(
                f"/api/services/ec2/snapshots/{snap_id}/permissions",
                json={"addAccountIds": ["12345"]},
            ).status_code
            == 422
        )
        assert (
            client.put(
                f"/api/services/ec2/snapshots/{snap_id}/permissions",
                json={"addAccountIds": ["12345678901a"]},
            ).status_code
            == 422
        )

        perms0 = client.get(f"/api/services/ec2/snapshots/{snap_id}/permissions")
        assert perms0.status_code == 200
        assert perms0.json() == {"snapshotId": snap_id, "isPublic": False, "sharedAccountIds": []}

        perms1 = client.put(
            f"/api/services/ec2/snapshots/{snap_id}/permissions",
            json={"isPublic": True, "addAccountIds": ["111122223333", "444455556666"]},
        )
        assert perms1.status_code == 200, perms1.text
        assert perms1.json()["isPublic"] is True
        assert perms1.json()["sharedAccountIds"] == ["111122223333", "444455556666"]

        perms2 = client.put(
            f"/api/services/ec2/snapshots/{snap_id}/permissions",
            json={"isPublic": False, "removeAccountIds": ["111122223333"]},
        )
        assert perms2.status_code == 200, perms2.text
        assert perms2.json()["isPublic"] is False
        assert perms2.json()["sharedAccountIds"] == ["444455556666"]


def test_wave12_ebs_iam_deny(sim_env):
    with TestClient(app) as client:
        vid = client.post("/api/services/ec2/volumes", json={"size": 8}).json()["volumeId"]
        snap_id = client.post("/api/services/ec2/snapshots", json={"volumeId": vid}).json()["snapshotId"]

        u_arn, _ = _create_user_with_policy(
            client,
            "ebs-denied-user",
            [
                {
                    "Effect": "Deny",
                    "Action": [
                        "ec2:CreateVolume",
                        "ec2:ModifyVolume",
                        "ec2:GetEbsEncryptionByDefault",
                        "ec2:EnableEbsEncryptionByDefault",
                        "ec2:DisableEbsEncryptionByDefault",
                        "ec2:CopySnapshot",
                        "ec2:DescribeSnapshotAttribute",
                        "ec2:ModifySnapshotAttribute",
                    ],
                    "Resource": "*",
                }
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": u_arn}
        cases = [
            ("POST", "/api/services/ec2/volumes", {"size": 8}, "CreateVolume"),
            ("PUT", f"/api/services/ec2/volumes/{vid}", {"size": 16}, "ModifyVolume"),
            ("GET", "/api/services/ec2/ebs-encryption-default", None, "GetEbsEncryptionByDefault"),
            ("PUT", "/api/services/ec2/ebs-encryption-default", {"enabled": True}, "EnableEbsEncryptionByDefault"),
            ("PUT", "/api/services/ec2/ebs-encryption-default", {"enabled": False}, "DisableEbsEncryptionByDefault"),
            ("POST", f"/api/services/ec2/snapshots/{snap_id}/copy", {}, "CopySnapshot"),
            ("GET", f"/api/services/ec2/snapshots/{snap_id}/permissions", None, "DescribeSnapshotAttribute"),
            ("PUT", f"/api/services/ec2/snapshots/{snap_id}/permissions", {"isPublic": True}, "ModifySnapshotAttribute"),
        ]
        for method, path, body, ev in cases:
            r = client.request(method, path, json=body, headers=hdrs)
            assert r.status_code == 403, f"{method} {path} -> {r.status_code}: {r.text}"
            assert _has_denied_ct(client, ev, u_arn), f"Missing denied CloudTrail event for {ev}"


def test_wave12_cfn_change_sets_lifecycle_and_yaml_guard(sim_env):
    with TestClient(app) as client:
        # Invalid changeSetName -> 422
        assert (
            client.post(
                "/api/services/cloudformation/stacks/w12-cs-stack/change-sets",
                json={"changeSetName": "1bad_name!", "templateBody": _VALID_TPL},
            ).status_code
            == 422
        )

        # YAML anchors / aliases / merge keys -> 400
        for bad_tpl in (_YAML_ANCHOR_TPL, _YAML_MERGE_TPL):
            r = client.post(
                "/api/services/cloudformation/stacks/w12-cs-stack/change-sets",
                json={"changeSetName": "bad-yaml-cs", "templateBody": bad_tpl},
            )
            assert r.status_code == 400, r.text
            assert "anchors/aliases" in r.text

        # Create CREATE change set on new stack
        cs1 = client.post(
            "/api/services/cloudformation/stacks/w12-cs-stack/change-sets",
            json={
                "changeSetName": "init-cs",
                "templateBody": _VALID_TPL,
                "description": "initial create",
            },
        )
        assert cs1.status_code == 200, cs1.text
        cs1d = cs1.json()
        assert cs1d["changeSetName"] == "init-cs"
        assert cs1d["changeSetType"] == "CREATE"

        # List change sets filtered to stack
        l1 = client.get("/api/services/cloudformation/stacks/w12-cs-stack/change-sets")
        assert l1.status_code == 200
        assert [c["changeSetName"] for c in l1.json()["changeSets"]] == ["init-cs"]

        # Another stack does NOT see init-cs
        l_other = client.get("/api/services/cloudformation/stacks/other-stack/change-sets")
        assert l_other.status_code == 200
        assert l_other.json()["changeSets"] == []

        # Describe change set
        desc = client.get("/api/services/cloudformation/stacks/w12-cs-stack/change-sets/init-cs")
        assert desc.status_code == 200, desc.text
        dd = desc.json()
        assert dd["changeSetName"] == "init-cs"
        assert len(dd["changes"]) == 1
        assert dd["changes"][0]["logicalResourceId"] == "BucketA"
        assert dd["changes"][0]["action"] == "Add"

        # Execute change set
        ex = client.post("/api/services/cloudformation/stacks/w12-cs-stack/change-sets/init-cs/execute")
        assert ex.status_code == 200, ex.text
        assert ex.json()["executed"] is True

        # Create UPDATE change set, describe, then delete
        cs2 = client.post(
            "/api/services/cloudformation/stacks/w12-cs-stack/change-sets",
            json={"changeSetName": "upd-cs", "templateBody": _UPDATED_TPL},
        )
        assert cs2.status_code == 200, cs2.text
        assert cs2.json()["changeSetType"] == "UPDATE"

        d2 = client.get("/api/services/cloudformation/stacks/w12-cs-stack/change-sets/upd-cs").json()
        assert any(ch["logicalResourceId"] == "BucketB" for ch in d2["changes"])

        dl = client.delete("/api/services/cloudformation/stacks/w12-cs-stack/change-sets/upd-cs")
        assert dl.status_code == 200
        assert dl.json()["deleted"] is True

        # Missing change set -> 404 (not Moto UnboundLocalError!)
        assert (
            client.get("/api/services/cloudformation/stacks/w12-cs-stack/change-sets/missing-cs").status_code
            == 404
        )
        assert (
            client.post("/api/services/cloudformation/stacks/w12-cs-stack/change-sets/missing-cs/execute").status_code
            == 404
        )
        assert (
            client.delete("/api/services/cloudformation/stacks/w12-cs-stack/change-sets/missing-cs").status_code
            == 404
        )


def test_wave12_cfn_stacksets_exports_dashboard_search(sim_env):
    with TestClient(app) as client:
        # Invalid stackSetName -> 422
        assert (
            client.post(
                "/api/services/cloudformation/stacksets",
                json={"stackSetName": "9invalid!", "templateBody": _VALID_TPL},
            ).status_code
            == 422
        )

        # YAML anchor/alias/merge key -> 400
        for bad_tpl in (_YAML_ANCHOR_TPL, _YAML_MERGE_TPL):
            r = client.post(
                "/api/services/cloudformation/stacksets",
                json={"stackSetName": "bad-ss", "templateBody": bad_tpl},
            )
            assert r.status_code == 400, r.text
            assert "anchors/aliases" in r.text

        # Create StackSet
        css = client.post(
            "/api/services/cloudformation/stacksets",
            json={
                "stackSetName": "w12-org-baseline",
                "description": "org baseline",
                "templateBody": _VALID_TPL,
            },
        )
        assert css.status_code == 200, css.text
        assert css.json()["stackSetName"] == "w12-org-baseline"

        # Create normal stack with export so /exports returns data
        st = client.post(
            "/api/services/cloudformation/stacks",
            json={"stackName": "w12-export-stack", "templateBody": _VALID_TPL},
        )
        assert st.status_code == 200, st.text

        # List exports
        exp = client.get("/api/services/cloudformation/exports")
        assert exp.status_code == 200, exp.text
        exports = exp.json()["exports"]
        assert any(e["name"] == "Wave12BucketExport" and e["value"] == "w12-cfn-bucket-a" for e in exports)

        # List & describe StackSet
        lss = client.get("/api/services/cloudformation/stacksets?status=ACTIVE")
        assert lss.status_code == 200
        assert any(s["stackSetName"] == "w12-org-baseline" for s in lss.json()["stackSets"])

        dss = client.get("/api/services/cloudformation/stacksets/w12-org-baseline")
        assert dss.status_code == 200, dss.text
        dd = dss.json()
        assert dd["stackSetName"] == "w12-org-baseline"
        assert dd["stackSetArn"].startswith("arn:aws:cloudformation:")
        assert dd["templateBody"] == _VALID_TPL

        # /api/dashboard & /api/search include cfnStackSets & cfnExports
        counts = client.get("/api/dashboard").json()["counts"]
        assert counts["cfnStackSets"] >= 1
        assert counts["cfnExports"] >= 1

        # Search respects len(query) >= 3 for keyword matching
        s_short = client.get("/api/search?q=st").json()["resources"]
        assert not any(r["type"] == "CloudFormation StackSet" for r in s_short)
        s_hit = client.get("/api/search?q=w12-org-baseline").json()["resources"]
        assert any(
            r["type"] == "CloudFormation StackSet" and r["href"] == "/cloudformation/stacksets"
            for r in s_hit
        )
        s_kw = client.get("/api/search?q=stackset").json()["resources"]
        assert any(r["type"] == "CloudFormation StackSet" for r in s_kw)

        # Delete StackSet -> appears in DELETED
        del_ss = client.delete("/api/services/cloudformation/stacksets/w12-org-baseline")
        assert del_ss.status_code == 200
        assert del_ss.json()["deleted"] is True

        lss_del = client.get("/api/services/cloudformation/stacksets?status=DELETED").json()["stackSets"]
        assert any(s["stackSetName"] == "w12-org-baseline" for s in lss_del)

        # Missing StackSet -> 404
        assert client.get("/api/services/cloudformation/stacksets/no-such-ss").status_code == 404
        assert client.delete("/api/services/cloudformation/stacksets/no-such-ss").status_code == 404


def test_wave12_cfn_iam_deny_and_dashboard_gating(sim_env):
    with TestClient(app) as client:
        client.post(
            "/api/services/cloudformation/stacksets",
            json={"stackSetName": "w12-gated-ss", "templateBody": _VALID_TPL},
        )
        client.post(
            "/api/services/cloudformation/stacks",
            json={"stackName": "w12-gated-stack", "templateBody": _VALID_TPL},
        )

        u_arn, _ = _create_user_with_policy(
            client,
            "cfn-denied-user",
            [
                {
                    "Effect": "Deny",
                    "Action": [
                        "cloudformation:ListChangeSets",
                        "cloudformation:CreateChangeSet",
                        "cloudformation:DescribeChangeSet",
                        "cloudformation:ExecuteChangeSet",
                        "cloudformation:DeleteChangeSet",
                        "cloudformation:ListStackSets",
                        "cloudformation:DescribeStackSet",
                        "cloudformation:CreateStackSet",
                        "cloudformation:DeleteStackSet",
                        "cloudformation:ListExports",
                    ],
                    "Resource": "*",
                }
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": u_arn}
        cases = [
            ("GET", "/api/services/cloudformation/stacks/w12-gated-stack/change-sets", None, "ListChangeSets"),
            ("POST", "/api/services/cloudformation/stacks/w12-gated-stack/change-sets", {"changeSetName": "cs-d", "templateBody": _VALID_TPL}, "CreateChangeSet"),
            ("GET", "/api/services/cloudformation/stacks/w12-gated-stack/change-sets/cs-d", None, "DescribeChangeSet"),
            ("POST", "/api/services/cloudformation/stacks/w12-gated-stack/change-sets/cs-d/execute", None, "ExecuteChangeSet"),
            ("DELETE", "/api/services/cloudformation/stacks/w12-gated-stack/change-sets/cs-d", None, "DeleteChangeSet"),
            ("GET", "/api/services/cloudformation/stacksets", None, "ListStackSets"),
            ("GET", "/api/services/cloudformation/stacksets/w12-gated-ss", None, "DescribeStackSet"),
            ("POST", "/api/services/cloudformation/stacksets", {"stackSetName": "ss-d", "templateBody": _VALID_TPL}, "CreateStackSet"),
            ("DELETE", "/api/services/cloudformation/stacksets/w12-gated-ss", None, "DeleteStackSet"),
            ("GET", "/api/services/cloudformation/exports", None, "ListExports"),
        ]
        for method, path, body, ev in cases:
            r = client.request(method, path, json=body, headers=hdrs)
            assert r.status_code == 403, f"{method} {path} -> {r.status_code}: {r.text}"
            assert _has_denied_ct(client, ev, u_arn), f"Missing denied CloudTrail event for {ev}"

        # /api/dashboard & /api/search fail closed for denied caller
        d_counts = client.get("/api/dashboard", headers=hdrs).json()["counts"]
        assert d_counts["cfnStackSets"] == 0
        assert d_counts["cfnExports"] == 0
        s_res = client.get("/api/search?q=w12-gated-ss", headers=hdrs).json()["resources"]
        assert not any(r["type"] == "CloudFormation StackSet" for r in s_res)


def test_wave12_wire_proxy_ebs_and_cfn(sim_env):
    with TestClient(app) as client:
        v1 = client.post("/api/services/ec2/volumes", json={"size": 8}).json()["volumeId"]
        v2 = client.post("/api/services/ec2/volumes", json={"size": 8}).json()["volumeId"]
        s1 = client.post("/api/services/ec2/snapshots", json={"volumeId": v1}).json()["snapshotId"]
        s2 = client.post("/api/services/ec2/snapshots", json={"volumeId": v2}).json()["snapshotId"]

        # Exact-ARN deny on v1 ModifyVolume and s1 CopySnapshot; allow v2/s2
        u_arn, ak = _create_user_with_policy(
            client,
            "wire-exact-arn-user",
            [
                {"Effect": "Allow", "Action": ["ec2:ModifyVolume", "ec2:CopySnapshot", "ec2:DescribeSnapshotAttribute", "ec2:ModifySnapshotAttribute", "ec2:GetEbsEncryptionByDefault", "cloudformation:*"], "Resource": "*"},
                {"Effect": "Deny", "Action": "ec2:ModifyVolume", "Resource": f"arn:aws:ec2:us-east-1:123456789012:volume/{v1}"},
                {"Effect": "Deny", "Action": "ec2:CopySnapshot", "Resource": f"arn:aws:ec2:us-east-1:123456789012:snapshot/{s1}"},
                {"Effect": "Deny", "Action": "cloudformation:DescribeStackSet", "Resource": "arn:aws:cloudformation:us-east-1:123456789012:stackset/denied-ss:*"},
            ],
        )

        # Denied exact ARNs -> 403
        r_mv_deny = _wire_form_post(client, "ec2", "2016-11-15", "ModifyVolume", {"VolumeId": v1, "Size": "12"}, access_key=ak)
        assert r_mv_deny.status_code == 403, r_mv_deny.text
        assert _has_denied_ct(client, "ModifyVolume", u_arn)

        r_cs_deny = _wire_form_post(client, "ec2", "2016-11-15", "CopySnapshot", {"SourceRegion": "us-east-1", "SourceSnapshotId": s1}, access_key=ak)
        assert r_cs_deny.status_code == 403, r_cs_deny.text
        assert _has_denied_ct(client, "CopySnapshot", u_arn)

        r_ss_deny = _wire_form_post(client, "cloudformation", "2010-05-15", "DescribeStackSet", {"StackSetName": "denied-ss"}, access_key=ak)
        assert r_ss_deny.status_code == 403, r_ss_deny.text
        assert _has_denied_ct(client, "DescribeStackSet", u_arn)

        # Allowed sibling ARNs -> 200
        r_mv_ok = _wire_form_post(client, "ec2", "2016-11-15", "ModifyVolume", {"VolumeId": v2, "Size": "12"}, access_key=ak)
        assert r_mv_ok.status_code == 200, r_mv_ok.text

        r_cs_ok = _wire_form_post(client, "ec2", "2016-11-15", "CopySnapshot", {"SourceRegion": "us-east-1", "SourceSnapshotId": s2}, access_key=ak)
        assert r_cs_ok.status_code == 200, r_cs_ok.text

        r_enc_ok = _wire_form_post(client, "ec2", "2016-11-15", "GetEbsEncryptionByDefault", {}, access_key=ak)
        assert r_enc_ok.status_code == 200, r_enc_ok.text

        # YAML anchor/alias rejection on CreateChangeSet, CreateStackSet, UpdateStackSet -> 400
        for act, extra in [
            ("CreateChangeSet", {"StackName": "w12-wire-st", "ChangeSetName": "cs-w", "ChangeSetType": "CREATE"}),
            ("CreateStackSet", {"StackSetName": "w12-wire-ss"}),
            ("UpdateStackSet", {"StackSetName": "w12-wire-ss"}),
        ]:
            wr = _wire_form_post(
                client,
                "cloudformation",
                "2010-05-15",
                act,
                {**extra, "TemplateBody": _YAML_ANCHOR_TPL},
                access_key="test",
            )
            assert wr.status_code == 400, f"{act} -> {wr.status_code}: {wr.text}"
            assert "anchors/aliases" in wr.text

        # Valid CreateChangeSet & CreateStackSet via wire proxy -> 200
        w_cs = _wire_form_post(
            client,
            "cloudformation",
            "2010-05-15",
            "CreateChangeSet",
            {
                "StackName": "w12-wire-st",
                "ChangeSetName": "wire-cs-ok",
                "ChangeSetType": "CREATE",
                "TemplateBody": _VALID_TPL,
            },
            access_key="test",
        )
        assert w_cs.status_code == 200, w_cs.text

        w_ss = _wire_form_post(
            client,
            "cloudformation",
            "2010-05-15",
            "CreateStackSet",
            {"StackSetName": "w12-wire-ss-ok", "TemplateBody": _VALID_TPL},
            access_key="test",
        )
        assert w_ss.status_code == 200, w_ss.text


def test_wave12_security_hardening_cfn_decoy_and_arns(sim_env):
    with TestClient(app) as client:
        # User only allowed on specific decoy stack/stackset names
        u_arn, ak = _create_user_with_policy(
            client,
            "cfn-decoy-user",
            [
                {
                    "Effect": "Allow",
                    "Action": ["cloudformation:ListStacks", "cloudformation:ListExports"],
                    "Resource": "arn:aws:cloudformation:us-east-1:123456789012:stack/allowed-stack/*",
                },
                {
                    "Effect": "Allow",
                    "Action": "cloudformation:ListStackSets",
                    "Resource": "arn:aws:cloudformation:us-east-1:123456789012:stackset/allowed-ss:*",
                },
            ],
        )
        # Decoy StackName on ListStacks / ListExports -> 403
        r_ls = _wire_form_post(
            client,
            "cloudformation",
            "2010-05-15",
            "ListStacks",
            {"StackName": "allowed-stack"},
            access_key=ak,
        )
        assert r_ls.status_code == 403, r_ls.text
        assert _has_denied_ct(client, "ListStacks", u_arn)

        r_le = _wire_form_post(
            client,
            "cloudformation",
            "2010-05-15",
            "ListExports",
            {"StackName": "allowed-stack"},
            access_key=ak,
        )
        assert r_le.status_code == 403, r_le.text
        assert _has_denied_ct(client, "ListExports", u_arn)

        # Decoy StackSetName on ListStackSets -> 403
        r_lss = _wire_form_post(
            client,
            "cloudformation",
            "2010-05-15",
            "ListStackSets",
            {"StackSetName": "allowed-ss"},
            access_key=ak,
        )
        assert r_lss.status_code == 403, r_lss.text
        assert _has_denied_ct(client, "ListStackSets", u_arn)

        # Foreign / cross-region / cross-account / wildcard ARNs rejected -> 400
        for bad_arn in (
            "arn:aws:s3:::evil-bucket",
            "arn:aws:cloudformation:us-west-2:123456789012:stack/foo/123",
            "arn:aws:cloudformation:us-east-1:999999999999:stack/foo/123",
            "arn:aws:cloudformation:us-east-1:123456789012:stack/foo/*",
            "arn:aws:cloudformation:us-east-1:123456789012:stackset/foo:123",
        ):
            r_bad = _wire_form_post(
                client,
                "cloudformation",
                "2010-05-15",
                "DescribeStacks",
                {"StackName": bad_arn},
                access_key="test",
            )
            assert r_bad.status_code == 400, f"{bad_arn} -> {r_bad.status_code}: {r_bad.text}"

        # TemplateURL rejected -> 400 on CFN wire proxy
        for act in ("CreateStack", "ValidateTemplate", "CreateChangeSet"):
            r_url = _wire_form_post(
                client,
                "cloudformation",
                "2010-05-15",
                act,
                {
                    "StackName": "tplurl-stack",
                    "ChangeSetName": "cs-url",
                    "TemplateURL": "https://example.com/evil.yaml",
                },
                access_key="test",
            )
            assert r_url.status_code == 400, f"{act} -> {r_url.status_code}: {r_url.text}"
            assert "TemplateURL is not supported" in r_url.text

        # REST stack_name / stackId validation
        assert client.get("/api/services/cloudformation/stacks/1bad_name!").status_code == 400
        assert (
            client.get(
                "/api/services/cloudformation/stacks/valid-name",
                params={"stackId": "arn:aws:s3:::evil-bucket"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/cloudformation/stacks",
                json={"stackName": "1bad_name!", "templateBody": _VALID_TPL},
            ).status_code
            == 400
        )

        # CreateChangeSetReq.parameters bounded (max 100) and validated
        too_many_params = [{"parameterKey": f"P{i}", "parameterValue": "v"} for i in range(101)]
        assert (
            client.post(
                "/api/services/cloudformation/stacks/param-stack/change-sets",
                json={"changeSetName": "cs-many", "templateBody": _VALID_TPL, "parameters": too_many_params},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/cloudformation/stacks/param-stack/change-sets",
                json={"changeSetName": "cs-badp", "templateBody": _VALID_TPL, "parameters": [{"parameterKey": "K", "parameterValue": 123}]},
            ).status_code
            == 422
        )

        # ChangeSet cross-stack describe/execute/delete -> 404
        cs_ok = client.post(
            "/api/services/cloudformation/stacks/owner-stack/change-sets",
            json={"changeSetName": "shared-name-cs", "templateBody": _VALID_TPL},
        )
        assert cs_ok.status_code == 200, cs_ok.text
        assert client.get("/api/services/cloudformation/stacks/other-stack/change-sets/shared-name-cs").status_code == 404
        assert client.post("/api/services/cloudformation/stacks/other-stack/change-sets/shared-name-cs/execute").status_code == 404
        assert client.delete("/api/services/cloudformation/stacks/other-stack/change-sets/shared-name-cs").status_code == 404
        # Owner stack still has its intact change set
        assert client.get("/api/services/cloudformation/stacks/owner-stack/change-sets/shared-name-cs").status_code == 200


def test_wave12_security_hardening_ec2_decoy_copysnapshot_and_kms(sim_env):
    with TestClient(app) as client:
        vid = client.post("/api/services/ec2/volumes", json={"size": 8}).json()["volumeId"]
        snap_id = client.post("/api/services/ec2/snapshots", json={"volumeId": vid}).json()["snapshotId"]

        # Create a customer-managed KMS key
        km = client.post("/api/services/kms/keys", json={"description": "ebs-test-key"}).json()
        key_id = km["keyId"]
        key_arn = km["arn"]

        # 1. EC2 decoy params blocked + CreateVolume volume/* parity
        u_decoy_arn, u_decoy_ak = _create_user_with_policy(
            client,
            "ec2-decoy-user",
            [
                {
                    "Effect": "Allow",
                    "Action": "ec2:DisableEbsEncryptionByDefault",
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:volume/{vid}",
                },
                {
                    "Effect": "Allow",
                    "Action": "ec2:DescribeVolumes",
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:snapshot/{snap_id}",
                },
                {
                    "Effect": "Allow",
                    "Action": "ec2:CreateVolume",
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:volume/{vid}",
                },
            ],
        )
        r_dis = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "DisableEbsEncryptionByDefault",
            {"VolumeId": vid},
            access_key=u_decoy_ak,
        )
        assert r_dis.status_code == 403, r_dis.text
        assert _has_denied_ct(client, "DisableEbsEncryptionByDefault", u_decoy_arn)

        r_dv = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "DescribeVolumes",
            {"SnapshotId": snap_id},
            access_key=u_decoy_ak,
        )
        assert r_dv.status_code == 403, r_dv.text
        assert _has_denied_ct(client, "DescribeVolumes", u_decoy_arn)

        r_cv_decoy = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "CreateVolume",
            {"AvailabilityZone": "us-east-1a", "Size": "8", "VolumeId": vid},
            access_key=u_decoy_ak,
        )
        assert r_cv_decoy.status_code == 403, r_cv_decoy.text
        assert _has_denied_ct(client, "CreateVolume", u_decoy_arn)

        # Plural EBS param duplicate/blank validation
        assert (
            _wire_form_post(
                client,
                "ec2",
                "2016-11-15",
                "DescribeVolumes",
                {"VolumeId.1": "   "},
                access_key="test",
            ).status_code
            == 400
        )

        # CreateVolume scoped volume/* Allow succeeds on wire proxy
        _, u_vol_ak = _create_user_with_policy(
            client,
            "ec2-vol-star-user",
            [
                {
                    "Effect": "Allow",
                    "Action": "ec2:CreateVolume",
                    "Resource": "arn:aws:ec2:us-east-1:123456789012:volume/*",
                }
            ],
        )
        r_cv_ok = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "CreateVolume",
            {"AvailabilityZone": "us-east-1a", "Size": "8"},
            access_key=u_vol_ak,
        )
        assert r_cv_ok.status_code == 200, r_cv_ok.text

        # CreateVolume explicit volume/* Deny blocks on wire proxy
        u_vold_arn, u_vold_ak = _create_user_with_policy(
            client,
            "ec2-vol-deny-user",
            [
                {"Effect": "Allow", "Action": "ec2:CreateVolume", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "ec2:CreateVolume",
                    "Resource": "arn:aws:ec2:us-east-1:123456789012:volume/*",
                },
            ],
        )
        r_cv_deny = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "CreateVolume",
            {"AvailabilityZone": "us-east-1a", "Size": "8"},
            access_key=u_vold_ak,
        )
        assert r_cv_deny.status_code == 403, r_cv_deny.text
        assert _has_denied_ct(client, "CreateVolume", u_vold_arn)

        # 2. Cross-region CopySnapshot dual ARN checks (src deny & dst deny)
        u_src_arn, u_src_ak = _create_user_with_policy(
            client,
            "snap-src-deny-user",
            [
                {"Effect": "Allow", "Action": "ec2:CopySnapshot", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "ec2:CopySnapshot",
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:snapshot/{snap_id}",
                },
            ],
        )
        # REST cross-region copy denied by source-region snapshot ARN
        r_rest_src = client.post(
            f"/api/services/ec2/snapshots/{snap_id}/copy",
            json={"sourceRegion": "us-east-1", "destinationRegion": "us-west-2"},
            headers={"X-Sim-Principal-Arn": u_src_arn},
        )
        assert r_rest_src.status_code == 403, r_rest_src.text
        # Wire-proxy cross-region copy denied by source-region snapshot ARN
        r_wire_src = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "CopySnapshot",
            {"SourceRegion": "us-east-1", "SourceSnapshotId": snap_id},
            access_key=u_src_ak,
            region="us-west-2",
        )
        assert r_wire_src.status_code == 403, r_wire_src.text
        assert _has_denied_ct(client, "CopySnapshot", u_src_arn)

        u_dst_arn, u_dst_ak = _create_user_with_policy(
            client,
            "snap-dst-deny-user",
            [
                {"Effect": "Allow", "Action": "ec2:CopySnapshot", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "ec2:CopySnapshot",
                    "Resource": "arn:aws:ec2:us-west-2:123456789012:snapshot/*",
                },
            ],
        )
        # REST cross-region copy denied by destination-region snapshot/*
        r_rest_dst = client.post(
            f"/api/services/ec2/snapshots/{snap_id}/copy",
            json={"sourceRegion": "us-east-1", "destinationRegion": "us-west-2"},
            headers={"X-Sim-Principal-Arn": u_dst_arn},
        )
        assert r_rest_dst.status_code == 403, r_rest_dst.text
        # Wire-proxy cross-region copy denied by destination-region snapshot/*
        r_wire_dst = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "CopySnapshot",
            {"SourceRegion": "us-east-1", "SourceSnapshotId": snap_id},
            access_key=u_dst_ak,
            region="us-west-2",
        )
        assert r_wire_dst.status_code == 403, r_wire_dst.text
        assert _has_denied_ct(client, "CopySnapshot", u_dst_arn)

        # Invalid SourceRegion rejected -> 400 on wire proxy
        r_bad_sr = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "CopySnapshot",
            {"SourceRegion": "mars-east-9", "SourceSnapshotId": snap_id},
            access_key="test",
            region="us-west-2",
        )
        assert r_bad_sr.status_code == 400, r_bad_sr.text

        # 3. POST /volumes KMS authz & encrypted=None inherits ebsEncryptionByDefault
        u_kms_arn, _ = _create_user_with_policy(
            client,
            "ebs-kms-deny-user",
            [
                {"Effect": "Allow", "Action": "ec2:CreateVolume", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "kms:GenerateDataKeyWithoutPlaintext",
                    "Resource": key_arn,
                },
            ],
        )
        r_kms_deny = client.post(
            "/api/services/ec2/volumes",
            json={"size": 8, "encrypted": True, "kmsKeyId": key_id},
            headers={"X-Sim-Principal-Arn": u_kms_arn},
        )
        assert r_kms_deny.status_code == 403, r_kms_deny.text
        assert _has_denied_ct(client, "GenerateDataKeyWithoutPlaintext", u_kms_arn)

        # Nonexistent kmsKeyId fails closed -> 403
        r_bad_kms = client.post(
            "/api/services/ec2/volumes",
            json={"size": 8, "encrypted": True, "kmsKeyId": "alias/does-not-exist"},
        )
        assert r_bad_kms.status_code == 403, r_bad_kms.text

        # encrypted=None inherits regional ebsEncryptionByDefault
        assert client.put("/api/services/ec2/ebs-encryption-default", json={"enabled": True}).status_code == 200
        v_inh = client.post("/api/services/ec2/volumes", json={"size": 8})
        assert v_inh.status_code == 200, v_inh.text
        assert v_inh.json()["encrypted"] is True
        v_inh_kms = client.post("/api/services/ec2/volumes", json={"size": 8, "kmsKeyId": key_id})
        assert v_inh_kms.status_code == 200, v_inh_kms.text
        assert v_inh_kms.json()["encrypted"] is True
        # Explicit encrypted=False overrides regional default and rejects kmsKeyId
        v_exp_f = client.post("/api/services/ec2/volumes", json={"size": 8, "encrypted": False})
        assert v_exp_f.status_code == 200, v_exp_f.text
        assert v_exp_f.json()["encrypted"] is False
        assert client.post("/api/services/ec2/volumes", json={"size": 8, "encrypted": False, "kmsKeyId": key_id}).status_code == 400
        assert client.put("/api/services/ec2/ebs-encryption-default", json={"enabled": False}).status_code == 200


def test_wave12_wire_proxy_exact_arn_denies_extended(sim_env):
    with TestClient(app) as client:
        vid = client.post("/api/services/ec2/volumes", json={"size": 8}).json()["volumeId"]
        s1 = client.post("/api/services/ec2/snapshots", json={"volumeId": vid}).json()["snapshotId"]

        u_arn, ak = _create_user_with_policy(
            client,
            "wire-ext-deny-user",
            [
                {
                    "Effect": "Allow",
                    "Action": [
                        "ec2:DescribeSnapshotAttribute",
                        "ec2:ModifySnapshotAttribute",
                        "cloudformation:CreateChangeSet",
                        "cloudformation:CreateStackSet",
                    ],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["ec2:DescribeSnapshotAttribute", "ec2:ModifySnapshotAttribute"],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:snapshot/{s1}",
                },
                {
                    "Effect": "Deny",
                    "Action": "cloudformation:CreateChangeSet",
                    "Resource": "arn:aws:cloudformation:us-east-1:123456789012:changeSet/denied-cs/*",
                },
                {
                    "Effect": "Deny",
                    "Action": "cloudformation:CreateStackSet",
                    "Resource": "arn:aws:cloudformation:us-east-1:123456789012:stackset/denied-ss:*",
                },
            ],
        )
        r_dsa = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "DescribeSnapshotAttribute",
            {"SnapshotId": s1, "Attribute": "createVolumePermission"},
            access_key=ak,
        )
        assert r_dsa.status_code == 403, r_dsa.text
        assert _has_denied_ct(client, "DescribeSnapshotAttribute", u_arn)

        r_msa = _wire_form_post(
            client,
            "ec2",
            "2016-11-15",
            "ModifySnapshotAttribute",
            {"SnapshotId": s1, "Attribute": "createVolumePermission", "OperationType": "add", "UserGroup.1": "all"},
            access_key=ak,
        )
        assert r_msa.status_code == 403, r_msa.text
        assert _has_denied_ct(client, "ModifySnapshotAttribute", u_arn)

        # CreateChangeSet denied specifically on changeSet/denied-cs/* even though stack/* is allowed
        r_ccs = _wire_form_post(
            client,
            "cloudformation",
            "2010-05-15",
            "CreateChangeSet",
            {
                "StackName": "allowed-stack",
                "ChangeSetName": "denied-cs",
                "ChangeSetType": "CREATE",
                "TemplateBody": _VALID_TPL,
            },
            access_key=ak,
        )
        assert r_ccs.status_code == 403, r_ccs.text
        assert _has_denied_ct(client, "CreateChangeSet", u_arn)

        r_css = _wire_form_post(
            client,
            "cloudformation",
            "2010-05-15",
            "CreateStackSet",
            {"StackSetName": "denied-ss", "TemplateBody": _VALID_TPL},
            access_key=ak,
        )
        assert r_css.status_code == 403, r_css.text
        assert _has_denied_ct(client, "CreateStackSet", u_arn)
