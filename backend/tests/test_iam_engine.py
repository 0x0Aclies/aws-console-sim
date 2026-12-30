"""Comprehensive IAM Policy Evaluation Engine unit tests."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.iam_engine import (
    PolicyAttachment,
    evaluate_policy_set,
    evaluate_trust_policy,
    is_bucket_policy_public,
)

ACCT = "123456789012"
USER = f"arn:aws:iam::{ACCT}:user/alice"
ROLE = f"arn:aws:iam::{ACCT}:role/AppRole"
ROOT = f"arn:aws:iam::{ACCT}:root"
BUCKET = "arn:aws:s3:::prod-data"
OBJ = "arn:aws:s3:::prod-data/secret.txt"


def test_default_implicit_deny():
    res = evaluate_policy_set(
        principal_arn=USER,
        action="s3:GetObject",
        resource_arn=OBJ,
        policies=[],
    )
    assert res.decision == "IMPLICIT_DENY"
    assert res.missing_requirements


def test_explicit_deny_overrides_allow_identity():
    allow = PolicyAttachment(
        name="AllowAll",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Sid": "A", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}]},
    )
    deny = PolicyAttachment(
        name="DenyDelete",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Sid": "D", "Effect": "Deny", "Action": "s3:DeleteObject", "Resource": f"{BUCKET}/*"}]},
    )
    r_get = evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn=OBJ, policies=[allow, deny])
    assert r_get.decision == "ALLOWED"
    r_del = evaluate_policy_set(principal_arn=USER, action="s3:DeleteObject", resource_arn=OBJ, policies=[allow, deny])
    assert r_del.decision == "EXPLICIT_DENY"
    assert any(s["statementSid"] == "D" and s["effect"] == "Deny" for s in r_del.matched_statements)


def test_explicit_deny_in_resource_policy_overrides_root():
    bpol = PolicyAttachment(
        name="BucketPolicy",
        policy_type="resource",
        document={
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "DenyEveryoneDelete", "Effect": "Deny", "Principal": "*", "Action": "s3:DeleteObject", "Resource": f"{BUCKET}/*"}
            ],
        },
    )
    r = evaluate_policy_set(principal_arn=ROOT, action="s3:DeleteObject", resource_arn=OBJ, policies=[bpol])
    assert r.decision == "EXPLICIT_DENY"


def test_bucket_vs_bucket_wildcard_arn_mismatch():
    pol = PolicyAttachment(
        name="ObjectsOnly",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject"], "Resource": f"{BUCKET}/*"}]},
    )
    r_obj = evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn=OBJ, policies=[pol])
    r_list = evaluate_policy_set(principal_arn=USER, action="s3:ListBucket", resource_arn=BUCKET, policies=[pol])
    assert r_obj.decision == "ALLOWED"
    assert r_list.decision == "IMPLICIT_DENY"


def test_not_action_and_not_resource():
    deny_non_s3 = PolicyAttachment(
        name="OnlyS3",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"}]},
    )
    allow_all = PolicyAttachment(
        name="All",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    )
    assert evaluate_policy_set(principal_arn=USER, action="s3:ListAllMyBuckets", resource_arn="*", policies=[allow_all, deny_non_s3]).decision == "ALLOWED"
    assert evaluate_policy_set(principal_arn=USER, action="ec2:RunInstances", resource_arn="*", policies=[allow_all, deny_non_s3]).decision == "EXPLICIT_DENY"

    not_res = PolicyAttachment(
        name="ProtectSecret",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::prod-data/public/*"}]},
    )
    assert evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn="arn:aws:s3:::prod-data/public/info.txt", policies=[allow_all, not_res]).decision == "ALLOWED"
    assert evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn=OBJ, policies=[allow_all, not_res]).decision == "EXPLICIT_DENY"


def test_permissions_boundary_intersection():
    identity = PolicyAttachment(
        name="FullS3",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]},
    )
    boundary = PolicyAttachment(
        name="ReadOnlyBoundary",
        policy_type="boundary",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"}]},
    )
    assert evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn=OBJ, policies=[identity, boundary]).decision == "ALLOWED"
    r_put = evaluate_policy_set(principal_arn=USER, action="s3:PutObject", resource_arn=OBJ, policies=[identity, boundary])
    assert r_put.decision == "IMPLICIT_DENY"
    assert any("boundary" in m.lower() for m in r_put.missing_requirements)


def test_session_policy_intersection():
    identity = PolicyAttachment(
        name="FullS3",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]},
    )
    session = PolicyAttachment(
        name="SessionRO",
        policy_type="session",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{BUCKET}/reports/*"}]},
    )
    assert evaluate_policy_set(principal_arn=ROLE, action="s3:GetObject", resource_arn=f"{BUCKET}/reports/a.csv", policies=[identity, session]).decision == "ALLOWED"
    assert evaluate_policy_set(principal_arn=ROLE, action="s3:GetObject", resource_arn=OBJ, policies=[identity, session]).decision == "IMPLICIT_DENY"
    assert evaluate_policy_set(principal_arn=ROLE, action="s3:PutObject", resource_arn=f"{BUCKET}/reports/a.csv", policies=[identity, session]).decision == "IMPLICIT_DENY"


def test_conditions_comprehensive():
    pol = PolicyAttachment(
        name="CondPol",
        policy_type="identity",
        document={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "IpAndPrefix",
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": f"{BUCKET}/*",
                    "Condition": {
                        "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},
                        "StringLike": {"s3:prefix": "team-*"},
                        "Bool": {"aws:SecureTransport": "true"},
                        "NumericLessThan": {"s3:max-keys": 50},
                    },
                }
            ],
        },
    )
    ok = evaluate_policy_set(
        principal_arn=USER,
        action="s3:GetObject",
        resource_arn=OBJ,
        policies=[pol],
        context={"aws:SourceIp": "10.12.3.4", "s3:prefix": "team-alpha/doc", "aws:SecureTransport": True, "s3:max-keys": 10},
    )
    assert ok.decision == "ALLOWED"

    bad_ip = evaluate_policy_set(
        principal_arn=USER,
        action="s3:GetObject",
        resource_arn=OBJ,
        policies=[pol],
        context={"aws:SourceIp": "192.168.1.5", "s3:prefix": "team-alpha/doc", "aws:SecureTransport": True, "s3:max-keys": 10},
    )
    assert bad_ip.decision == "IMPLICIT_DENY"

    bad_num = evaluate_policy_set(
        principal_arn=USER,
        action="s3:GetObject",
        resource_arn=OBJ,
        policies=[pol],
        context={"aws:SourceIp": "10.12.3.4", "s3:prefix": "team-alpha/doc", "aws:SecureTransport": True, "s3:max-keys": 100},
    )
    assert bad_num.decision == "IMPLICIT_DENY"


def test_condition_null_and_quantifiers():
    pol = PolicyAttachment(
        name="NullMfa",
        policy_type="identity",
        document={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "iam:*",
                    "Resource": "*",
                    "Condition": {
                        "Null": {"aws:MultiFactorAuthAge": "false"},
                        "ForAnyValue:StringEquals": {"aws:TagKeys": ["env", "team"]},
                        "ArnLikeIfExists": {"aws:SourceArn": f"arn:aws:s3:::prod-*"},
                    },
                }
            ],
        },
    )
    assert evaluate_policy_set(
        principal_arn=USER,
        action="iam:ListUsers",
        resource_arn="*",
        policies=[pol],
        context={"aws:MultiFactorAuthAge": "120", "aws:TagKeys": ["owner", "env"]},
    ).decision == "ALLOWED"
    assert evaluate_policy_set(
        principal_arn=USER,
        action="iam:ListUsers",
        resource_arn="*",
        policies=[pol],
        context={"aws:TagKeys": ["env"]},
    ).decision == "IMPLICIT_DENY"
    assert evaluate_policy_set(
        principal_arn=USER,
        action="iam:ListUsers",
        resource_arn="*",
        policies=[pol],
        context={"aws:MultiFactorAuthAge": "120", "aws:TagKeys": ["owner"]},
    ).decision == "IMPLICIT_DENY"


def test_trust_policy_with_external_id():
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": USER},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": "secret-ext-42"}},
            }
        ],
    }
    assert evaluate_trust_policy(caller_arn=USER, role_arn=ROLE, trust_document=trust, context={"sts:ExternalId": "secret-ext-42"}).decision == "ALLOWED"
    assert evaluate_trust_policy(caller_arn=USER, role_arn=ROLE, trust_document=trust, context={"sts:ExternalId": "wrong"}).decision == "IMPLICIT_DENY"
    assert evaluate_trust_policy(caller_arn=ROOT, role_arn=ROLE, trust_document=trust, context={"sts:ExternalId": "secret-ext-42"}).decision == "IMPLICIT_DENY"


def test_s3_block_public_access_overrides_public_policy():
    public_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Pub", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"{BUCKET}/*"}],
    }
    assert is_bucket_policy_public(public_doc) is True
    bpol = PolicyAttachment(name="PubPol", policy_type="resource", document=public_doc)

    # BPA off -> anonymous allowed
    r_open = evaluate_policy_set(
        principal_arn="anonymous",
        action="s3:GetObject",
        resource_arn=OBJ,
        policies=[bpol],
        s3_public_access_block={"RestrictPublicBuckets": False},
        is_anonymous_or_external=True,
        allow_root_implicit=False,
    )
    assert r_open.decision == "ALLOWED"

    # BPA on -> anonymous blocked
    r_blocked = evaluate_policy_set(
        principal_arn="anonymous",
        action="s3:GetObject",
        resource_arn=OBJ,
        policies=[bpol],
        s3_public_access_block={"RestrictPublicBuckets": True},
        is_anonymous_or_external=True,
        allow_root_implicit=False,
    )
    assert r_blocked.decision == "IMPLICIT_DENY"
    assert any("Block Public Access" in s["reason"] for s in r_blocked.matched_statements)


def test_trace_contract_fields():
    pol = PolicyAttachment(
        name="TestPol",
        policy_type="identity",
        document={"Version": "2012-10-17", "Statement": [{"Sid": "AllowGet", "Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}]},
    )
    d = evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn=OBJ, policies=[pol]).to_dict()
    for key in ("traceId", "timestamp", "principalArn", "action", "resourceArn", "decision", "matchedStatements", "missingRequirements", "notes"):
        assert key in d
    assert d["decision"] == "ALLOWED"
    assert d["matchedStatements"][0]["policyName"] == "TestPol"
    assert d["matchedStatements"][0]["statementSid"] == "AllowGet"
    assert d["matchedStatements"][0]["matched"] is True


def test_engine_security_invariants():
    from app.iam_engine import is_direct_principal, is_s3_statement_public, match_resource

    # match_resource: omitted Resource only allowed on resource/trust policies
    stmt_no_res = {"Effect": "Allow", "Action": "s3:GetObject"}
    assert match_resource(stmt_no_res, OBJ, policy_type="identity") is False
    assert match_resource(stmt_no_res, OBJ, policy_type="boundary") is False
    assert match_resource(stmt_no_res, OBJ, policy_type="resource") is True
    assert match_resource(stmt_no_res, OBJ, policy_type="trust") is True

    # is_s3_statement_public: NotPrincipal, wildcard ARN, and wildcard condition value
    assert is_s3_statement_public({"Effect": "Allow", "NotPrincipal": {"AWS": USER}, "Action": "s3:GetObject", "Resource": f"{BUCKET}/*"}) is True
    assert is_s3_statement_public({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::*:root"}, "Action": "s3:GetObject", "Resource": f"{BUCKET}/*"}) is True
    assert is_s3_statement_public({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"{BUCKET}/*", "Condition": {"StringLike": {"aws:SourceAccount": "1234*"}}}) is True
    assert is_s3_statement_public({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"{BUCKET}/*", "Condition": {"StringEquals": {"aws:SourceAccount": ACCT}}}) is False

    # is_direct_principal: exact ARN only, no NotPrincipal, no wildcards
    assert is_direct_principal({"Principal": {"AWS": USER}}, USER) is True
    assert is_direct_principal({"Principal": {"AWS": "arn:aws:iam::123456789012:user/*"}}, USER) is False
    assert is_direct_principal({"NotPrincipal": {"AWS": ROLE}}, USER) is False

    # NotIpAddress fails closed on invalid IP
    pol_ip = PolicyAttachment(
        name="IpDeny",
        policy_type="identity",
        document={
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": OBJ, "Condition": {"NotIpAddress": {"aws:SourceIp": "not-a-cidr"}}}
            ],
        },
    )
    assert evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn=OBJ, policies=[pol_ip]).decision == "IMPLICIT_DENY"

    # Near-miss statement sets matched=False while real match sets matched=True
    pol_miss = PolicyAttachment(
        name="MissPol",
        policy_type="identity",
        document={
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "WrongRes", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::other-bucket/*"},
                {"Sid": "RightRes", "Effect": "Allow", "Action": "s3:GetObject", "Resource": OBJ},
            ],
        },
    )
    res_mix = evaluate_policy_set(principal_arn=USER, action="s3:GetObject", resource_arn=OBJ, policies=[pol_miss])
    assert res_mix.decision == "ALLOWED"
    by_sid = {s["statementSid"]: s for s in res_mix.matched_statements}
    assert by_sid["WrongRes"]["matched"] is False
    assert by_sid["RightRes"]["matched"] is True

    # Role path preservation in assumed-role matching
    trust_pathed = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:role/team-a/DeployRole"}, "Action": "sts:AssumeRole"}
        ],
    }
    assert evaluate_trust_policy(
        caller_arn=f"arn:aws:sts::{ACCT}:assumed-role/DeployRole/sess1",
        role_arn=ROLE,
        trust_document=trust_pathed,
    ).decision == "IMPLICIT_DENY"
    assert evaluate_trust_policy(
        caller_arn=f"arn:aws:sts::{ACCT}:assumed-role/team-a/DeployRole/sess1",
        role_arn=ROLE,
        trust_document=trust_pathed,
    ).decision == "ALLOWED"
