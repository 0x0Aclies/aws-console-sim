"""Collect live IAM, resource, boundary, and session policies from Moto + SQLite."""
from __future__ import annotations

import json
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import ClientError

from .config import settings
from .db import get_boundary_arn, get_conn, save_trace
from .iam_engine import (
    EvaluationResult,
    PolicyAttachment,
    evaluate_policy_set,
    evaluate_trust_policy,
    is_bucket_policy_public,
)
from .moto_client import boto_client


def _parse_doc(doc: Any) -> dict[str, Any] | None:
    if not doc:
        return None
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        try:
            return json.loads(urllib.parse.unquote(doc))
        except json.JSONDecodeError:
            try:
                return json.loads(doc)
            except json.JSONDecodeError:
                return None
    return None


_EMPTY_S3_BPA: dict[str, bool] = {
    "BlockPublicAcls": False,
    "IgnorePublicAcls": False,
    "BlockPublicPolicy": False,
    "RestrictPublicBuckets": False,
}


def get_account_s3_bpa() -> dict[str, bool]:
    """Fetch account-level S3 Block Public Access via Moto s3control.

    Only NoSuchPublicAccessBlockConfiguration is treated as all-False.
    Unexpected ClientError or other exceptions propagate so callers fail closed.
    """
    s3c = boto_client("s3control", region="us-east-1")
    try:
        cfg = s3c.get_public_access_block(AccountId=settings.account_id).get(
            "PublicAccessBlockConfiguration", {}
        )
    except ClientError as exc:
        err_code = exc.response.get("Error", {}).get("Code", "")
        if err_code == "NoSuchPublicAccessBlockConfiguration":
            return dict(_EMPTY_S3_BPA)
        raise
    return {k: bool(cfg.get(k, False)) for k in _EMPTY_S3_BPA}


def get_effective_s3_bpa(bucket: str, region: str) -> dict[str, bool]:
    """OR account-level and bucket-level S3 Block Public Access flags.

    Only NoSuchPublicAccessBlockConfiguration is treated as unset.
    Unexpected ClientError or other exceptions propagate so callers fail closed.
    """
    acct_bpa = get_account_s3_bpa()
    s3 = boto_client("s3", region=region)
    try:
        raw_bucket = s3.get_public_access_block(Bucket=bucket).get(
            "PublicAccessBlockConfiguration", {}
        )
        bucket_bpa = {k: bool(raw_bucket.get(k, False)) for k in _EMPTY_S3_BPA}
    except ClientError as exc:
        err_code = exc.response.get("Error", {}).get("Code", "")
        if err_code == "NoSuchPublicAccessBlockConfiguration":
            bucket_bpa = dict(_EMPTY_S3_BPA)
        else:
            raise
    return {k: bool(acct_bpa[k] or bucket_bpa[k]) for k in _EMPTY_S3_BPA}


def check_s3_public_policy_blocked(
    policy_doc: dict[str, Any],
    *,
    bucket: str | None = None,
    region: str = "us-east-1",
    access_point_name: str | None = None,
    is_mrap: bool = False,
) -> tuple[bool, str]:
    """Check whether applying a policy document is blocked by S3 BlockPublicPolicy.

    Evaluates account-level BlockPublicPolicy and (for bucket policies or regional
    Access Points resolved via s3control.get_access_point) the underlying bucket's
    BlockPublicPolicy. Fails closed on any lookup or validation error.

    Returns (is_blocked, reason_message).
    """
    if not isinstance(policy_doc, dict):
        return True, "Invalid policy document. Failing closed."
    if not is_bucket_policy_public(policy_doc):
        return False, ""
    try:
        if access_point_name and not is_mrap:
            s3c = boto_client("s3control", region=region)
            ap_meta = s3c.get_access_point(
                AccountId=settings.account_id, Name=access_point_name
            )
            resolved_bucket = str(ap_meta.get("Bucket") or "").strip()
            if not resolved_bucket:
                return (
                    True,
                    "Cannot resolve underlying bucket for access point. Failing closed.",
                )
            eff_bpa = get_effective_s3_bpa(resolved_bucket, region)
            if eff_bpa.get("BlockPublicPolicy"):
                return (
                    True,
                    "Cannot apply a public access point policy while BlockPublicPolicy is enabled (account or bucket level).",
                )
            return False, ""
        if bucket:
            eff_bpa = get_effective_s3_bpa(bucket, region)
            if eff_bpa.get("BlockPublicPolicy"):
                return (
                    True,
                    "Cannot apply a public bucket policy while BlockPublicPolicy is enabled (account or bucket level).",
                )
            return False, ""
        acct_bpa = get_account_s3_bpa()
        if acct_bpa.get("BlockPublicPolicy"):
            return (
                True,
                "Cannot apply a public multi-region access point policy while account-level BlockPublicPolicy is enabled.",
            )
        return False, ""
    except ClientError as exc:
        err_code = exc.response.get("Error", {}).get("Code", "")
        return (
            True,
            f"Cannot verify Public Access Block configuration ({err_code}). Failing closed.",
        )
    except Exception:
        return (
            True,
            "Cannot verify Public Access Block configuration. Failing closed.",
        )


def _get_managed_policy_doc(iam: Any, policy_arn: str) -> dict[str, Any] | None:
    try:
        meta = iam.get_policy(PolicyArn=policy_arn)["Policy"]
        ver_id = meta["DefaultVersionId"]
        ver = iam.get_policy_version(PolicyArn=policy_arn, VersionId=ver_id)["PolicyVersion"]
        return _parse_doc(ver.get("Document"))
    except ClientError:
        return None


def parse_principal(principal_arn: str) -> tuple[str, str]:
    """Return (principal_type, principal_name) from an ARN."""
    if not principal_arn or principal_arn == settings.root_arn:
        return "Root", "AccountRoot"
    if principal_arn == "anonymous" or principal_arn == "*":
        return "Anonymous", "anonymous"
    if ":user/" in principal_arn:
        return "IAMUser", principal_arn.split(":user/", 1)[1].split("/")[-1]
    if ":role/" in principal_arn:
        return "IAMRole", principal_arn.split(":role/", 1)[1].split("/")[-1]
    if ":assumed-role/" in principal_arn:
        parts = principal_arn.split(":assumed-role/", 1)[1].split("/")
        return "AssumedRole", f"{parts[0]}/{parts[1]}" if len(parts) > 1 else parts[0]
    if principal_arn.endswith(".amazonaws.com"):
        return "Service", principal_arn
    return "Unknown", principal_arn


def lookup_sts_session(session_token: str) -> dict[str, Any] | None:
    if not session_token:
        return None
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM sts_sessions WHERE session_token = ?", (session_token,)
        ).fetchone()
    if not row:
        return None
    return dict(row)


def is_session_expired(expiration: str | None) -> bool:
    if not expiration:
        return True
    try:
        raw = expiration.replace("Z", "+00:00")
        exp_dt = datetime.fromisoformat(raw)
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        return exp_dt <= datetime.now(timezone.utc)
    except ValueError:
        return True


def resolve_principal_from_access_key(
    access_key_id: str | None,
    session_token: str | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """Resolve calling principal ARN + optional STS session record (fail-closed)."""
    if session_token:
        sess = lookup_sts_session(session_token)
        if not sess or is_session_expired(sess.get("expiration")):
            return "anonymous", None
        return sess["assumed_role_arn"], sess

    if not access_key_id:
        return "anonymous", None

    if access_key_id == settings.access_key:
        return settings.root_arn, None

    if access_key_id == "anonymous":
        return "anonymous", None

    # Check STS session by access_key_id too (in case header omits token in tests)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM sts_sessions WHERE access_key_id = ?", (access_key_id,)
        ).fetchone()
    if row:
        sess = dict(row)
        if is_session_expired(sess.get("expiration")):
            return "anonymous", None
        return sess["assumed_role_arn"], sess

    # Search Moto IAM users for this active AccessKeyId
    iam = boto_client("iam")
    try:
        users = iam.list_users().get("Users", [])
        for u in users:
            keys = iam.list_access_keys(UserName=u["UserName"]).get("AccessKeyMetadata", [])
            for k in keys:
                if k["AccessKeyId"] == access_key_id and k.get("Status") == "Active":
                    return u["Arn"], None
    except ClientError:
        pass

    # Fail-closed: unrecognized/inactive non-root access keys MUST NOT escalate to root!
    return "anonymous", None


def collect_policies_for_evaluation(
    principal_arn: str,
    resource_arn: str,
    region: str | None = None,
    session_record: dict[str, Any] | None = None,
    extra_policies: list[PolicyAttachment] | None = None,
) -> tuple[list[PolicyAttachment], dict[str, bool] | None]:
    """Gather all applicable policies for (principal_arn, resource_arn)."""
    policies: list[PolicyAttachment] = []
    s3_bpa: dict[str, bool] | None = None
    iam = boto_client("iam")
    reg = region or settings.default_region

    p_type, p_name = parse_principal(principal_arn)

    # 1. Identity policies
    if p_type == "IAMUser":
        try:
            u = iam.get_user(UserName=p_name)["User"]
            b_arn = get_boundary_arn(principal_arn) or (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
            if b_arn:
                doc = _get_managed_policy_doc(iam, b_arn)
                if doc:
                    policies.append(
                        PolicyAttachment(
                            name=b_arn.split("/")[-1],
                            policy_type="boundary",
                            document=doc,
                            arn=b_arn,
                        )
                    )
        except ClientError:
            pass

        try:
            for ap in iam.list_attached_user_policies(UserName=p_name).get("AttachedPolicies", []):
                doc = _get_managed_policy_doc(iam, ap["PolicyArn"])
                if doc:
                    policies.append(
                        PolicyAttachment(
                            name=ap["PolicyName"],
                            policy_type="identity",
                            document=doc,
                            arn=ap["PolicyArn"],
                        )
                    )
        except ClientError:
            pass

        try:
            for pn in iam.list_user_policies(UserName=p_name).get("PolicyNames", []):
                doc = _parse_doc(iam.get_user_policy(UserName=p_name, PolicyName=pn).get("PolicyDocument"))
                if doc:
                    policies.append(
                        PolicyAttachment(name=f"{p_name}:{pn}", policy_type="identity", document=doc)
                    )
        except ClientError:
            pass

        # Group policies (fail closed on unexpected ClientError or malformed document)
        group_fail_closed_policy = PolicyAttachment(
            name=f"GroupPolicyError:{p_name}",
            policy_type="group",
            document={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Action": "*",
                        "Resource": "*",
                    }
                ],
            },
        )
        try:
            for g in iam.list_groups_for_user(UserName=p_name).get("Groups", []):
                gname = g["GroupName"]
                for ap in iam.list_attached_group_policies(GroupName=gname).get("AttachedPolicies", []):
                    try:
                        meta = iam.get_policy(PolicyArn=ap["PolicyArn"])["Policy"]
                        ver_id = meta["DefaultVersionId"]
                        ver = iam.get_policy_version(PolicyArn=ap["PolicyArn"], VersionId=ver_id)["PolicyVersion"]
                        raw_doc = ver.get("Document")
                        doc = _parse_doc(raw_doc)
                        if raw_doc and doc is None:
                            policies.append(group_fail_closed_policy)
                        elif doc:
                            policies.append(
                                PolicyAttachment(
                                    name=f"{gname}/{ap['PolicyName']}",
                                    policy_type="group",
                                    document=doc,
                                    arn=ap["PolicyArn"],
                                )
                            )
                    except ClientError as exc:
                        err_code = exc.response.get("Error", {}).get("Code", "")
                        if err_code != "NoSuchEntity":
                            policies.append(group_fail_closed_policy)
                for pn in iam.list_group_policies(GroupName=gname).get("PolicyNames", []):
                    raw_doc = iam.get_group_policy(GroupName=gname, PolicyName=pn).get("PolicyDocument")
                    doc = _parse_doc(raw_doc)
                    if raw_doc and doc is None:
                        policies.append(group_fail_closed_policy)
                    elif doc:
                        policies.append(
                            PolicyAttachment(name=f"{gname}:{pn}", policy_type="group", document=doc)
                        )
        except ClientError as exc:
            err_code = exc.response.get("Error", {}).get("Code", "")
            if err_code != "NoSuchEntity":
                policies.append(group_fail_closed_policy)
        except Exception:
            policies.append(group_fail_closed_policy)

    elif p_type in ("IAMRole", "AssumedRole"):
        role_name = p_name.split("/", 1)[0] if p_type == "AssumedRole" else p_name
        try:
            r = iam.get_role(RoleName=role_name)["Role"]
            role_arn_key = f"arn:aws:iam::{settings.account_id}:role/{role_name}"
            b_arn = get_boundary_arn(role_arn_key) or (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
            if b_arn:
                doc = _get_managed_policy_doc(iam, b_arn)
                if doc:
                    policies.append(
                        PolicyAttachment(
                            name=b_arn.split("/")[-1],
                            policy_type="boundary",
                            document=doc,
                            arn=b_arn,
                        )
                    )
        except ClientError:
            pass

        try:
            for ap in iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", []):
                doc = _get_managed_policy_doc(iam, ap["PolicyArn"])
                if doc:
                    policies.append(
                        PolicyAttachment(
                            name=ap["PolicyName"],
                            policy_type="identity",
                            document=doc,
                            arn=ap["PolicyArn"],
                        )
                    )
        except ClientError:
            pass

        try:
            for pn in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                doc = _parse_doc(iam.get_role_policy(RoleName=role_name, PolicyName=pn).get("PolicyDocument"))
                if doc:
                    policies.append(
                        PolicyAttachment(name=f"{role_name}:{pn}", policy_type="identity", document=doc)
                    )
        except ClientError:
            pass

    # 2. STS session policy (if attached)
    if session_record and session_record.get("session_policy_json"):
        sdoc = _parse_doc(session_record["session_policy_json"])
        if sdoc:
            policies.append(
                PolicyAttachment(name="SessionPolicy", policy_type="session", document=sdoc)
            )

    # 3. Resource-based policies (S3 Bucket Policy + BPA, KMS Key Policy)
    if resource_arn.startswith("arn:aws:s3:::"):
        bucket_part = resource_arn[len("arn:aws:s3:::") :]
        bucket_name = bucket_part.split("/", 1)[0]
        if bucket_name and bucket_name != "*":
            s3 = boto_client("s3", region=reg)
            try:
                p_raw = s3.get_bucket_policy(Bucket=bucket_name).get("Policy")
                bdoc = _parse_doc(p_raw)
                if bdoc:
                    policies.append(
                        PolicyAttachment(
                            name=f"BucketPolicy:{bucket_name}",
                            policy_type="resource",
                            document=bdoc,
                            arn=f"arn:aws:s3:::{bucket_name}",
                        )
                    )
            except ClientError:
                pass
            try:
                s3_bpa = get_effective_s3_bpa(bucket_name, reg)
            except Exception:
                # Fail closed on unexpected BPA lookup errors: treat all BPA flags as enabled.
                s3_bpa = {k: True for k in _EMPTY_S3_BPA}

    elif resource_arn.startswith("arn:aws:kms:") and ":key/" in resource_arn:
        parts = resource_arn.split(":")
        kms_region = parts[3] if len(parts) > 3 and parts[3] else reg
        key_id = resource_arn.split(":key/", 1)[1]
        if key_id and key_id != "*":
            kms = boto_client("kms", region=kms_region)
            try:
                kpol_raw = kms.get_key_policy(KeyId=key_id, PolicyName="default").get("Policy")
                kdoc = _parse_doc(kpol_raw)
                if kdoc:
                    policies.append(
                        PolicyAttachment(
                            name=f"KeyPolicy:{key_id[:8]}",
                            policy_type="resource",
                            document=kdoc,
                            arn=resource_arn,
                        )
                    )
            except ClientError:
                pass

    elif resource_arn.startswith("arn:aws:ecr:") and ":repository/" in resource_arn:
        parts = resource_arn.split(":")
        ecr_region = parts[3] if len(parts) > 3 and parts[3] else reg
        repo_name = resource_arn.split(":repository/", 1)[1]
        if repo_name and repo_name != "*":
            ecr = boto_client("ecr", region=ecr_region)
            fail_closed_policy = PolicyAttachment(
                name=f"RepositoryPolicyError:{repo_name}",
                policy_type="resource",
                document={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "ecr:*",
                            "Resource": resource_arn,
                        }
                    ],
                },
                arn=resource_arn,
            )
            try:
                pol_raw = ecr.get_repository_policy(repositoryName=repo_name).get("policyText")
                edoc = _parse_doc(pol_raw)
                if pol_raw and edoc is None:
                    policies.append(fail_closed_policy)
                elif edoc:
                    policies.append(
                        PolicyAttachment(
                            name=f"RepositoryPolicy:{repo_name}",
                            policy_type="resource",
                            document=edoc,
                            arn=resource_arn,
                        )
                    )
            except ClientError as exc:
                err_code = exc.response.get("Error", {}).get("Code", "")
                if err_code not in (
                    "RepositoryPolicyNotFoundException",
                    "RepositoryNotFoundException",
                ):
                    policies.append(fail_closed_policy)
            except Exception:
                policies.append(fail_closed_policy)

    if extra_policies:
        policies.extend(extra_policies)

    return policies, s3_bpa


def evaluate_live_access(
    *,
    principal_arn: str,
    action: str,
    resource_arn: str,
    region: str | None = None,
    context: dict[str, Any] | None = None,
    source: str = "console",
    session_record: dict[str, Any] | None = None,
    record_trace: bool = True,
    allow_root_implicit: bool = True,
    extra_policies: list[PolicyAttachment] | None = None,
    is_anonymous_or_external: bool = False,
) -> EvaluationResult:
    """Evaluate IAM access against live Moto policies and optionally persist trace."""
    policies, s3_bpa = collect_policies_for_evaluation(
        principal_arn=principal_arn,
        resource_arn=resource_arn,
        region=region,
        session_record=session_record,
        extra_policies=extra_policies,
    )
    ctx = dict(context or {})
    if region:
        ctx.setdefault("aws:RequestedRegion", region)
    if session_record and session_record.get("external_id"):
        ctx.setdefault("sts:ExternalId", session_record["external_id"])

    # For anonymous callers against S3, disable root implicit
    anon = is_anonymous_or_external or principal_arn in ("anonymous", "*")
    result = evaluate_policy_set(
        principal_arn=principal_arn,
        action=action,
        resource_arn=resource_arn,
        policies=policies,
        context=ctx,
        account_id=settings.account_id,
        s3_public_access_block=s3_bpa,
        is_anonymous_or_external=anon,
        allow_root_implicit=allow_root_implicit and not anon,
    )
    if record_trace:
        save_trace(result.to_dict(), source=source, context=ctx)
    return result


def evaluate_live_assume_role(
    *,
    caller_arn: str,
    role_name_or_arn: str,
    external_id: str | None = None,
    context: dict[str, Any] | None = None,
    source: str = "console",
    record_trace: bool = True,
) -> EvaluationResult:
    iam = boto_client("iam")
    role_name = role_name_or_arn.split("/")[-1]
    role = iam.get_role(RoleName=role_name)["Role"]
    role_arn = role["Arn"]
    trust_doc = _parse_doc(role.get("AssumeRolePolicyDocument"))
    ctx = dict(context or {})
    if external_id:
        ctx["sts:ExternalId"] = external_id
    res = evaluate_trust_policy(
        caller_arn=caller_arn,
        role_arn=role_arn,
        trust_document=trust_doc,
        context=ctx,
        account_id=settings.account_id,
    )
    if record_trace:
        save_trace(res.to_dict(), source=source, context=ctx)
    return res
