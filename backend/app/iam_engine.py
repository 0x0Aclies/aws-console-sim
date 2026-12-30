"""Pure AWS IAM policy evaluation engine with full decision trace support.

Implements single-account AWS evaluation precedence:
  1. Default Implicit Deny
  2. Explicit Deny across ALL applicable policies (identity, group, resource, boundary, session)
  3. Permissions Boundary intersection (if attached)
  4. STS Session Policy intersection (if assumed role with session policy)
  5. Identity-based OR same-account Resource-based Allow
  6. Implicit Deny fallback
"""
from __future__ import annotations

import fnmatch
import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _normalize_statements(doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not doc or not isinstance(doc, dict):
        return []
    stmts = doc.get("Statement")
    if isinstance(stmts, dict):
        return [stmts]
    if isinstance(stmts, list):
        return [s for s in stmts if isinstance(s, dict)]
    return []


def _glob_match(pattern: str, value: str, case_sensitive: bool = True) -> bool:
    if pattern == "*":
        return True
    if not case_sensitive:
        return fnmatch.fnmatchcase(value.lower(), pattern.lower())
    return fnmatch.fnmatchcase(value, pattern)


def match_action(stmt: dict[str, Any], action: str) -> bool:
    """Match Action or NotAction (case-insensitive wildcard globbing)."""
    if "Action" in stmt:
        patterns = [str(p) for p in _as_list(stmt.get("Action"))]
        return any(_glob_match(p, action, case_sensitive=False) for p in patterns)
    if "NotAction" in stmt:
        patterns = [str(p) for p in _as_list(stmt.get("NotAction"))]
        return not any(_glob_match(p, action, case_sensitive=False) for p in patterns)
    return False


def match_resource(stmt: dict[str, Any], resource_arn: str, policy_type: str = "identity") -> bool:
    """Match Resource or NotResource (case-sensitive wildcard globbing).

    Crucially, arn:aws:s3:::my-bucket/* does NOT match arn:aws:s3:::my-bucket.
    Only resource-based and trust policies may omit Resource (implicitly targeting the resource).
    """
    if "Resource" in stmt:
        patterns = [str(p) for p in _as_list(stmt.get("Resource"))]
        return any(_glob_match(p, resource_arn, case_sensitive=True) for p in patterns)
    if "NotResource" in stmt:
        patterns = [str(p) for p in _as_list(stmt.get("NotResource"))]
        return not any(_glob_match(p, resource_arn, case_sensitive=True) for p in patterns)
    # Only resource-based policies or trust policies may omit Resource
    return policy_type in ("resource", "trust")


def _extract_account_id(principal_arn: str) -> str | None:
    parts = principal_arn.split(":")
    if len(parts) >= 5 and parts[0] == "arn" and parts[4].isdigit():
        return parts[4]
    return None


def _principal_matches_entry(
    entry: Any,
    principal_arn: str,
    is_service: bool = False,
    allow_account_delegation: bool = False,
) -> bool:
    if entry == "*":
        return True
    if not isinstance(entry, dict):
        return False

    if is_service:
        svcs = [str(s).lower() for s in _as_list(entry.get("Service"))]
        return any(_glob_match(s, principal_arn.lower(), case_sensitive=False) for s in svcs)

    aws_entries = [str(a) for a in _as_list(entry.get("AWS"))]
    caller_acct = _extract_account_id(principal_arn)
    for ae in aws_entries:
        if ae == "*":
            return True
        if ae == principal_arn:
            return True
        # Same-account root principal / bare account ID trusts principals in that account
        # ONLY for trust policies (delegates AssumeRole to IAM policies) or when caller IS root.
        # On resource policies (KMS key policy / S3 bucket policy), listing :root does NOT
        # independently grant access to IAM users/roles without an identity-based Allow!
        if caller_acct and ae in (caller_acct, f"arn:aws:iam::{caller_acct}:root"):
            if allow_account_delegation or principal_arn == f"arn:aws:iam::{caller_acct}:root":
                return True
        # Match assumed-role principal against base role ARN (preserve full role path!)
        if ":assumed-role/" in principal_arn and ":role/" in ae:
            assumed_after = principal_arn.split(":assumed-role/", 1)[1]
            assumed_parts = assumed_after.split("/")
            assumed_role_ref = "/".join(assumed_parts[:-1]) if len(assumed_parts) >= 2 else assumed_parts[0]
            expected_acct = _extract_account_id(ae)
            ae_full_role = ae.split(":role/", 1)[1]
            if expected_acct == caller_acct and ae_full_role == assumed_role_ref:
                return True
        if "*" in ae or "?" in ae:
            if _glob_match(ae, principal_arn, case_sensitive=True):
                return True

    # Federated or Service fallback when caller looks like a service domain
    if principal_arn.endswith(".amazonaws.com"):
        svcs = [str(s).lower() for s in _as_list(entry.get("Service"))]
        if any(_glob_match(s, principal_arn.lower(), case_sensitive=False) for s in svcs):
            return True

    return False


def is_direct_principal(stmt: dict[str, Any], principal_arn: str) -> bool:
    """Return True only for an exact direct Principal ARN match (no NotPrincipal, no wildcards)."""
    if "NotPrincipal" in stmt or "Principal" not in stmt:
        return False
    p = stmt["Principal"]
    if p == "*" or not isinstance(p, dict):
        return False
    aws_entries = [str(a) for a in _as_list(p.get("AWS"))]
    return any(
        ae == principal_arn and "*" not in ae and "?" not in ae
        for ae in aws_entries
    )


def match_principal(
    stmt: dict[str, Any],
    principal_arn: str,
    allow_account_delegation: bool = False,
) -> tuple[bool, bool]:
    """Return (matched, is_wildcard_public)."""
    is_service = principal_arn.endswith(".amazonaws.com")
    if "Principal" in stmt:
        p = stmt["Principal"]
        is_wild = p == "*" or (isinstance(p, dict) and ("*" in _as_list(p.get("AWS"))))
        return (
            _principal_matches_entry(
                p,
                principal_arn,
                is_service=is_service,
                allow_account_delegation=allow_account_delegation,
            ),
            is_wild,
        )
    if "NotPrincipal" in stmt:
        p = stmt["NotPrincipal"]
        return (
            not _principal_matches_entry(
                p,
                principal_arn,
                is_service=is_service,
                allow_account_delegation=allow_account_delegation,
            ),
            False,
        )
    # Identity policies omit Principal
    return True, False


def _compare_single(op: str, actual: Any, expected: Any) -> bool:
    if op == "StringEquals":
        return str(actual) == str(expected)
    if op == "StringNotEquals":
        return str(actual) != str(expected)
    if op == "StringEqualsIgnoreCase":
        return str(actual).lower() == str(expected).lower()
    if op == "StringNotEqualsIgnoreCase":
        return str(actual).lower() != str(expected).lower()
    if op == "StringLike":
        return _glob_match(str(expected), str(actual), case_sensitive=True)
    if op == "StringNotLike":
        return not _glob_match(str(expected), str(actual), case_sensitive=True)
    if op == "ArnEquals":
        return str(actual) == str(expected)
    if op == "ArnNotEquals":
        return str(actual) != str(expected)
    if op == "ArnLike":
        return _glob_match(str(expected), str(actual), case_sensitive=True)
    if op == "ArnNotLike":
        return not _glob_match(str(expected), str(actual), case_sensitive=True)
    if op == "Bool":
        act_b = str(actual).lower() == "true" if not isinstance(actual, bool) else actual
        exp_b = str(expected).lower() == "true" if not isinstance(expected, bool) else expected
        return act_b is exp_b
    if op.startswith("Numeric"):
        try:
            a = float(actual)
            e = float(expected)
        except (TypeError, ValueError):
            return False
        if op == "NumericEquals":
            return a == e
        if op == "NumericNotEquals":
            return a != e
        if op == "NumericLessThan":
            return a < e
        if op == "NumericLessThanEquals":
            return a <= e
        if op == "NumericGreaterThan":
            return a > e
        if op == "NumericGreaterThanEquals":
            return a >= e
    if op in ("IpAddress", "NotIpAddress"):
        try:
            addr = ipaddress.ip_address(str(actual))
            net = ipaddress.ip_network(str(expected), strict=False)
            in_net = addr in net
            return in_net if op == "IpAddress" else not in_net
        except ValueError:
            return False
    return False


def _lookup_context(context: dict[str, Any], key: str) -> tuple[bool, Any]:
    if key in context:
        return True, context[key]
    key_l = key.lower()
    for k, v in context.items():
        if k.lower() == key_l:
            return True, v
    return False, None


def evaluate_condition(stmt: dict[str, Any], context: dict[str, Any]) -> tuple[bool, list[str]]:
    """Evaluate all Condition blocks in a statement. Returns (matched, failure_reasons)."""
    condition = stmt.get("Condition")
    if not condition or not isinstance(condition, dict):
        return True, []

    failures: list[str] = []
    for raw_op, key_map in condition.items():
        if not isinstance(key_map, dict):
            failures.append(f"Invalid condition body for {raw_op}")
            continue

        op = raw_op
        quantifier: str | None = None
        if op.startswith("ForAnyValue:"):
            quantifier = "any"
            op = op[len("ForAnyValue:") :]
        elif op.startswith("ForAllValues:"):
            quantifier = "all"
            op = op[len("ForAllValues:") :]

        if_exists = False
        if op.endswith("IfExists"):
            if_exists = True
            op = op[: -len("IfExists")]

        for ctx_key, expected_raw in key_map.items():
            exists, actual_raw = _lookup_context(context, ctx_key)
            if op == "Null":
                want_null = str(expected_raw).lower() == "true" if not isinstance(expected_raw, bool) else expected_raw
                is_null = (not exists) or actual_raw is None or actual_raw == "" or actual_raw == []
                if is_null != want_null:
                    failures.append(f"Condition Null({ctx_key}={expected_raw}) failed (present={not is_null})")
                continue

            if not exists or actual_raw is None:
                if if_exists:
                    continue
                if quantifier == "all":
                    continue  # AWS semantics: ForAllValues over empty set is vacuously true
                failures.append(f"Condition {raw_op} failed: context key '{ctx_key}' missing")
                continue

            actuals = _as_list(actual_raw)
            expecteds = _as_list(expected_raw)
            is_negated = op in (
                "StringNotEquals",
                "StringNotEqualsIgnoreCase",
                "StringNotLike",
                "ArnNotEquals",
                "ArnNotLike",
                "NumericNotEquals",
                "NotIpAddress",
            )

            def _single_matches(a: Any) -> bool:
                if is_negated:
                    return all(_compare_single(op, a, e) for e in expecteds)
                return any(_compare_single(op, a, e) for e in expecteds)

            if quantifier == "all":
                ok = all(_single_matches(a) for a in actuals) if actuals else True
            elif quantifier == "any":
                ok = any(_single_matches(a) for a in actuals)
            else:
                ok = _single_matches(actuals[0]) if actuals else False

            if not ok:
                failures.append(
                    f"Condition {raw_op}({ctx_key}={expected_raw}) failed (actual={actual_raw})"
                )

    return len(failures) == 0, failures


@dataclass
class PolicyAttachment:
    name: str
    policy_type: str  # identity | group | resource | boundary | session | trust
    document: dict[str, Any]
    arn: str | None = None


@dataclass
class EvaluationResult:
    decision: str  # ALLOWED | IMPLICIT_DENY | EXPLICIT_DENY
    principal_arn: str
    action: str
    resource_arn: str
    matched_statements: list[dict[str, Any]] = field(default_factory=list)
    missing_requirements: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    trace_id: str = field(default_factory=lambda: f"tr-{uuid.uuid4().hex[:12]}")
    timestamp: str = field(default_factory=_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "traceId": self.trace_id,
            "timestamp": self.timestamp,
            "principalArn": self.principal_arn,
            "action": self.action,
            "resourceArn": self.resource_arn,
            "decision": self.decision,
            "matchedStatements": self.matched_statements,
            "missingRequirements": self.missing_requirements,
            "notes": self.notes,
        }


def is_s3_statement_public(stmt: dict[str, Any]) -> bool:
    """Return True if an S3 bucket policy Allow statement grants unrestricted public access."""
    if stmt.get("Effect") != "Allow":
        return False
    if "NotPrincipal" in stmt:
        is_wild = True
    else:
        p = stmt.get("Principal")
        if p == "*":
            is_wild = True
        elif isinstance(p, dict):
            entries = [
                str(a)
                for key in ("AWS", "Federated", "CanonicalUser", "Service")
                for a in _as_list(p.get(key))
            ]
            is_wild = any(ae == "*" or "*" in ae or "?" in ae for ae in entries)
        else:
            is_wild = False
    if not is_wild:
        return False
    cond = stmt.get("Condition")
    if not cond or not isinstance(cond, dict):
        return True
    # Only positive exact equality conditions on restrictive keys with concrete non-wildcard values
    # are considered non-public.
    restrictive_keys = {
        "aws:sourceaccount",
        "aws:principalorgid",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:sourcearn",
    }
    positive_exact_ops = {"StringEquals", "ArnEquals"}
    for op, key_map in cond.items():
        if op not in positive_exact_ops or not isinstance(key_map, dict):
            continue
        for k, v in key_map.items():
            if k.lower() in restrictive_keys:
                vals = _as_list(v)
                if vals and all(
                    isinstance(val, str) and bool(val.strip()) and "*" not in val and "?" not in val
                    for val in vals
                ):
                    return False
    return True


def is_bucket_policy_public(doc: dict[str, Any] | None) -> bool:
    return any(is_s3_statement_public(s) for s in _normalize_statements(doc))


def evaluate_policy_set(
    *,
    principal_arn: str,
    action: str,
    resource_arn: str,
    policies: list[PolicyAttachment],
    context: dict[str, Any] | None = None,
    account_id: str = "123456789012",
    s3_public_access_block: dict[str, bool] | None = None,
    is_anonymous_or_external: bool = False,
    allow_root_implicit: bool = True,
) -> EvaluationResult:
    """Evaluate a complete set of policies for (principal, action, resource, context)."""
    ctx = dict(context or {})
    ctx.setdefault("aws:PrincipalArn", principal_arn)
    ctx.setdefault("aws:RequestedRegion", resource_arn.split(":")[3] if len(resource_arn.split(":")) > 3 and resource_arn.split(":")[3] else "us-east-1")
    ctx.setdefault("aws:SecureTransport", "true")
    ctx.setdefault("aws:SourceIp", "127.0.0.1")

    res = EvaluationResult(
        decision="IMPLICIT_DENY",
        principal_arn=principal_arn,
        action=action,
        resource_arn=resource_arn,
    )

    is_root = principal_arn == f"arn:aws:iam::{account_id}:root"

    has_boundary = any(p.policy_type == "boundary" for p in policies)
    has_session = any(p.policy_type == "session" for p in policies)

    explicit_deny = False
    identity_allow = False
    resource_allow = False
    resource_direct_principal_allow = False
    boundary_allow = False
    session_allow = False

    bpa_restrict = bool(
        s3_public_access_block and s3_public_access_block.get("RestrictPublicBuckets", False)
    )

    for pol in policies:
        for idx, stmt in enumerate(_normalize_statements(pol.document)):
            effect = stmt.get("Effect", "")
            sid = stmt.get("Sid") or f"Stmt{idx + 1}"
            act_match = match_action(stmt, action)
            res_match = match_resource(stmt, resource_arn, policy_type=pol.policy_type)

            # Resource policies check Principal; identity/group/boundary/session omit Principal.
            # Trust policies allow same-account root delegation; resource policies do NOT directly
            # grant access to IAM users/roles solely via Principal: arn:aws:iam::<acct>:root.
            if pol.policy_type in ("resource", "trust"):
                prin_match, _is_wild_prin = match_principal(
                    stmt,
                    principal_arn,
                    allow_account_delegation=(pol.policy_type == "trust"),
                )
            else:
                prin_match = True

            cond_match, cond_failures = evaluate_condition(stmt, ctx)

            # S3 Block Public Access: RestrictPublicBuckets ignores public Allow statements
            # for anonymous/external callers
            bpa_blocked = False
            if (
                pol.policy_type == "resource"
                and effect == "Allow"
                and bpa_restrict
                and is_anonymous_or_external
                and is_s3_statement_public(stmt)
            ):
                bpa_blocked = True

            fully_matched = act_match and res_match and prin_match and cond_match and not bpa_blocked

            # Record matched statements (and near-misses for educational trace clarity!)
            if fully_matched:
                reason = f"Matched {effect} on {action} for {resource_arn}"
                res.matched_statements.append(
                    {
                        "policyName": pol.name,
                        "policyType": pol.policy_type,
                        "statementSid": sid,
                        "effect": effect,
                        "matched": True,
                        "matchedAction": act_match,
                        "matchedResource": res_match,
                        "matchedPrincipal": prin_match,
                        "matchedConditions": cond_match,
                        "reason": reason,
                    }
                )
                if effect == "Deny":
                    explicit_deny = True
                elif effect == "Allow":
                    if pol.policy_type in ("identity", "group"):
                        identity_allow = True
                    elif pol.policy_type in ("resource", "trust"):
                        resource_allow = True
                        if is_direct_principal(stmt, principal_arn):
                            resource_direct_principal_allow = True
                    elif pol.policy_type == "boundary":
                        boundary_allow = True
                    elif pol.policy_type == "session":
                        session_allow = True
            elif act_match and prin_match and (not res_match or not cond_match or bpa_blocked):
                why_parts: list[str] = []
                if not res_match:
                    why_parts.append(
                        f"Resource {stmt.get('Resource') or stmt.get('NotResource')} did not match {resource_arn}"
                    )
                if not cond_match:
                    why_parts.extend(cond_failures)
                if bpa_blocked:
                    why_parts.append("Ignored by S3 Block Public Access (RestrictPublicBuckets=true)")
                res.matched_statements.append(
                    {
                        "policyName": pol.name,
                        "policyType": pol.policy_type,
                        "statementSid": sid,
                        "effect": effect,
                        "matched": False,
                        "matchedAction": act_match,
                        "matchedResource": res_match,
                        "matchedPrincipal": prin_match,
                        "matchedConditions": cond_match,
                        "reason": "; ".join(why_parts),
                    }
                )

    # 1. Explicit Deny ALWAYS wins
    if explicit_deny:
        res.decision = "EXPLICIT_DENY"
        res.notes.append("Explicit Deny overrides all Allow statements across every policy type.")
        return res

    # 2. Root account implicit allow (when not explicitly denied by a resource policy)
    if is_root and allow_root_implicit:
        res.decision = "ALLOWED"
        res.notes.append(
            "Allowed as account root principal (no explicit Deny matched in any resource policy)."
        )
        return res

    # 3. Same-account direct resource Allow nuance vs identity Allow
    effective_identity_allow = identity_allow
    if has_boundary and not boundary_allow:
        if effective_identity_allow:
            res.missing_requirements.append(
                f"Permissions boundary does not allow {action} on {resource_arn}"
            )
        effective_identity_allow = False
        if not resource_direct_principal_allow:
            res.notes.append(
                "Permissions boundary is attached and did not grant Allow; identity policies cannot exceed the boundary."
            )

    if has_session and not session_allow:
        if effective_identity_allow:
            res.missing_requirements.append(
                f"STS session policy does not allow {action} on {resource_arn}"
            )
        effective_identity_allow = False
        if not resource_direct_principal_allow:
            res.notes.append(
                "STS session policy is attached and did not grant Allow; effective permissions are the intersection."
            )

    # If session policy is present, AWS requires session policy allow even for resource policy allow
    # unless explicitly documented. Enforce strict session intersection.
    if has_session and not session_allow:
        res.decision = "IMPLICIT_DENY"
        if not res.missing_requirements:
            res.missing_requirements.append(
                f"STS session policy did not allow {action} on {resource_arn}"
            )
        return res

    # Same-account boundary check: if boundary exists, only direct resource policy Allow for the exact
    # IAM principal bypasses boundary; otherwise both identity AND boundary must allow.
    if effective_identity_allow or (
        resource_allow and (not has_boundary or resource_direct_principal_allow)
    ):
        res.decision = "ALLOWED"
        if resource_direct_principal_allow and has_boundary and not boundary_allow:
            res.notes.append(
                "Allowed by direct same-account resource-based policy naming this principal (AWS rule exception to permissions boundary)."
            )
        return res

    # 4. Implicit Deny
    res.decision = "IMPLICIT_DENY"
    if not res.missing_requirements:
        res.missing_requirements.append(
            f"No identity-based or resource-based policy explicitly allowed {action} on {resource_arn}"
        )
    return res


def evaluate_trust_policy(
    *,
    caller_arn: str,
    role_arn: str,
    trust_document: dict[str, Any] | None,
    context: dict[str, Any] | None = None,
    account_id: str = "123456789012",
) -> EvaluationResult:
    """Evaluate sts:AssumeRole against a role's AssumeRolePolicyDocument."""
    pols: list[PolicyAttachment] = []
    if trust_document:
        pols.append(PolicyAttachment(name="TrustPolicy", policy_type="trust", document=trust_document))
    # Trust policies are strict: root is NOT automatically allowed unless trusted by the role's trust policy
    # (in real AWS, trusting arn:aws:iam::acct:root delegates trust to caller's account IAM policies).
    return evaluate_policy_set(
        principal_arn=caller_arn,
        action="sts:AssumeRole",
        resource_arn=role_arn,
        policies=pols,
        context=context,
        account_id=account_id,
        allow_root_implicit=False,
    )
