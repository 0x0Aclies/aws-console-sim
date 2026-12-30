from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

import defusedxml.ElementTree as DefusedET
from botocore.exceptions import ClientError, ParamValidationError
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator

from ..cloudtrail import record_event
from ..config import settings
from ..db import get_boundary_arn, save_trace, set_boundary_arn
from ..iam_collector import evaluate_live_access, evaluate_live_assume_role, parse_principal
from ..iam_engine import PolicyAttachment, evaluate_policy_set
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/iam", tags=["iam"])


def _doc_obj(doc: Any) -> dict[str, Any]:
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        try:
            return json.loads(urllib.parse.unquote(doc))
        except Exception:
            try:
                return json.loads(doc)
            except Exception:
                return {}
    return {}


def _enforce(request: Request, action: str, resource_arn: str) -> str:
    principal = get_req_principal(request)
    region = get_req_region(request)
    if principal == settings.root_arn:
        res = evaluate_live_access(
            principal_arn=principal,
            action=action,
            resource_arn=resource_arn,
            region=region,
            source="console",
            allow_root_implicit=True,
        )
        return res.trace_id
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=resource_arn,
        region=region,
        source="console",
        allow_root_implicit=False,
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source="iam.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region="us-east-1",
            principal_arn=principal,
            resource_arn=resource_arn,
            decision=res.decision,
            error_code="AccessDenied",
            error_message=f"Denied {action} on {resource_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDenied",
                "message": f"User: {principal} is not authorized to perform: {action} on resource: {resource_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


def _log(request: Request, event_name: str, resource_arn: str | None = None, trace_id: str | None = None, params: dict | None = None) -> None:
    record_event(
        event_source="iam.amazonaws.com",
        event_name=event_name,
        aws_region="us-east-1",
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


@router.get("/principals")
async def list_all_principals() -> dict[str, Any]:
    """List AccountRoot plus all IAM Users and Roles for Switch Role & Policy Simulator."""
    iam = boto_client("iam")
    principals = [
        {
            "arn": settings.root_arn,
            "type": "Root",
            "name": "AccountRoot",
            "description": "Full account administrator (synthetic root)",
        }
    ]
    try:
        for u in iam.list_users().get("Users", []):
            principals.append({"arn": u["Arn"], "type": "IAMUser", "name": u["UserName"], "description": "IAM User"})
        for r in iam.list_roles().get("Roles", []):
            principals.append({"arn": r["Arn"], "type": "IAMRole", "name": r["RoleName"], "description": r.get("Description", "IAM Role")})
    except ClientError:
        pass
    return {"principals": principals}


@router.get("/users")
async def list_users() -> dict[str, Any]:
    iam = boto_client("iam")
    out = []
    for u in iam.list_users().get("Users", []):
        uname = u["UserName"]
        attached = iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])
        inline = iam.list_user_policies(UserName=uname).get("PolicyNames", [])
        groups = [g["GroupName"] for g in iam.list_groups_for_user(UserName=uname).get("Groups", [])]
        keys = [
            {
                "accessKeyId": k["AccessKeyId"],
                "status": k["Status"],
                "createDate": k["CreateDate"].isoformat(),
            }
            for k in iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
        ]
        out.append(
            {
                "userName": uname,
                "userId": u["UserId"],
                "arn": u["Arn"],
                "path": u.get("Path", "/"),
                "createDate": u["CreateDate"].isoformat(),
                "attachedPolicies": attached,
                "inlinePolicyNames": inline,
                "groups": groups,
                "accessKeys": keys,
                "permissionsBoundary": get_boundary_arn(u["Arn"]) or (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
            }
        )
    return {"users": out}


@router.get("/users/{username}")
async def get_user_detail(username: str) -> dict[str, Any]:
    iam = boto_client("iam")
    try:
        u = iam.get_user(UserName=username)["User"]
    except ClientError as e:
        raise HTTPException(status_code=404, detail=str(e))
    attached = iam.list_attached_user_policies(UserName=username).get("AttachedPolicies", [])
    inline_policies = []
    for pn in iam.list_user_policies(UserName=username).get("PolicyNames", []):
        doc = iam.get_user_policy(UserName=username, PolicyName=pn).get("PolicyDocument")
        inline_policies.append({"policyName": pn, "document": _doc_obj(doc)})
    keys = [
        {"accessKeyId": k["AccessKeyId"], "status": k["Status"], "createDate": k["CreateDate"].isoformat()}
        for k in iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
    ]
    groups = [g["GroupName"] for g in iam.list_groups_for_user(UserName=username).get("Groups", [])]
    return {
        "userName": username,
        "userId": u["UserId"],
        "arn": u["Arn"],
        "path": u.get("Path", "/"),
        "createDate": u["CreateDate"].isoformat(),
        "attachedPolicies": attached,
        "inlinePolicies": inline_policies,
        "groups": groups,
        "accessKeys": keys,
        "permissionsBoundary": get_boundary_arn(u["Arn"]) or (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
    }


def _validate_iam_path(v: str) -> str:
    if (
        not v
        or not v.startswith("/")
        or "//" in v
        or ".." in v
        or "\\" in v
        or "*" in v
        or "?" in v
        or not all(33 <= ord(c) <= 126 for c in v)
    ):
        raise ValueError(
            "IAM path must start with '/', contain only printable non-space ASCII, "
            "and must not contain '..', '//', '\\', '*', or '?'."
        )
    return v


class CreateUserReq(BaseModel):
    userName: str = Field(..., min_length=1, max_length=64, pattern=r"^[\w+=,.@-]+$")
    path: str = Field("/", min_length=1, max_length=512, pattern=r"^/.*$")
    permissionsBoundaryArn: str | None = Field(default=None, max_length=2048)

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        return _validate_iam_path(v)


@router.post("/users")
async def create_user(body: CreateUserReq, request: Request) -> dict[str, Any]:
    path = body.path if body.path.endswith("/") else f"{body.path}/"
    user_arn = f"arn:aws:iam::{settings.account_id}:user{path}{body.userName}"
    tid = _enforce(request, "iam:CreateUser", user_arn)
    if body.permissionsBoundaryArn:
        _enforce(request, "iam:PutUserPermissionsBoundary", user_arn)
    iam = boto_client("iam")
    try:
        u = iam.create_user(UserName=body.userName, Path=path)["User"]
        if body.permissionsBoundaryArn:
            set_boundary_arn(u["Arn"], body.permissionsBoundaryArn)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    _log(request, "CreateUser", u["Arn"], tid, {"userName": body.userName})
    return {"userName": u["UserName"], "arn": u["Arn"], "userId": u["UserId"]}


@router.delete("/users/{username}")
async def delete_user(username: str, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:DeleteUser", f"arn:aws:iam::{settings.account_id}:user/{username}")
    iam = boto_client("iam")
    try:
        for p in iam.list_attached_user_policies(UserName=username).get("AttachedPolicies", []):
            iam.detach_user_policy(UserName=username, PolicyArn=p["PolicyArn"])
        for pn in iam.list_user_policies(UserName=username).get("PolicyNames", []):
            iam.delete_user_policy(UserName=username, PolicyName=pn)
        for k in iam.list_access_keys(UserName=username).get("AccessKeyMetadata", []):
            iam.delete_access_key(UserName=username, AccessKeyId=k["AccessKeyId"])
        for g in iam.list_groups_for_user(UserName=username).get("Groups", []):
            iam.remove_user_from_group(GroupName=g["GroupName"], UserName=username)
        iam.delete_user(UserName=username)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "DeleteUser", f"arn:aws:iam::{settings.account_id}:user/{username}", tid)
    return {"deleted": True, "userName": username}


@router.post("/users/{username}/access-keys")
async def create_user_access_key(username: str, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:CreateAccessKey", f"arn:aws:iam::{settings.account_id}:user/{username}")
    iam = boto_client("iam")
    try:
        k = iam.create_access_key(UserName=username)["AccessKey"]
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "CreateAccessKey", f"arn:aws:iam::{settings.account_id}:user/{username}", tid)
    return {
        "accessKeyId": k["AccessKeyId"],
        "secretAccessKey": k["SecretAccessKey"],
        "status": k["Status"],
    }


class PolicyAttachReq(BaseModel):
    policyArn: str


@router.post("/users/{username}/policies/attach")
async def attach_user_policy(username: str, body: PolicyAttachReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:AttachUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}")
    iam = boto_client("iam")
    try:
        iam.attach_user_policy(UserName=username, PolicyArn=body.policyArn)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "AttachUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}", tid, {"policyArn": body.policyArn})
    return {"attached": True}


@router.post("/users/{username}/policies/detach")
async def detach_user_policy(username: str, body: PolicyAttachReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:DetachUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}")
    iam = boto_client("iam")
    try:
        iam.detach_user_policy(UserName=username, PolicyArn=body.policyArn)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "DetachUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}", tid, {"policyArn": body.policyArn})
    return {"detached": True}


class InlinePolicyReq(BaseModel):
    policyName: str
    document: dict[str, Any]


@router.put("/users/{username}/inline-policies")
async def put_user_inline_policy(username: str, body: InlinePolicyReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:PutUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}")
    iam = boto_client("iam")
    try:
        iam.put_user_policy(UserName=username, PolicyName=body.policyName, PolicyDocument=json.dumps(body.document))
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "PutUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}", tid, {"policyName": body.policyName})
    return {"saved": True, "policyName": body.policyName}


@router.delete("/users/{username}/inline-policies/{policy_name}")
async def delete_user_inline_policy(username: str, policy_name: str, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:DeleteUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}")
    iam = boto_client("iam")
    try:
        iam.delete_user_policy(UserName=username, PolicyName=policy_name)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "DeleteUserPolicy", f"arn:aws:iam::{settings.account_id}:user/{username}", tid)
    return {"deleted": True}


class BoundaryReq(BaseModel):
    permissionsBoundaryArn: str | None = None


@router.put("/users/{username}/boundary")
async def set_user_boundary(username: str, body: BoundaryReq, request: Request) -> dict[str, Any]:
    user_arn = f"arn:aws:iam::{settings.account_id}:user/{username}"
    if body.permissionsBoundaryArn:
        tid = _enforce(request, "iam:PutUserPermissionsBoundary", user_arn)
        set_boundary_arn(user_arn, body.permissionsBoundaryArn)
        _log(request, "PutUserPermissionsBoundary", user_arn, tid, {"policyArn": body.permissionsBoundaryArn})
    else:
        tid = _enforce(request, "iam:DeleteUserPermissionsBoundary", user_arn)
        set_boundary_arn(user_arn, None)
        _log(request, "DeleteUserPermissionsBoundary", user_arn, tid)
    return {"updated": True}


@router.get("/roles")
async def list_roles() -> dict[str, Any]:
    iam = boto_client("iam")
    out = []
    for r in iam.list_roles().get("Roles", []):
        rname = r["RoleName"]
        attached = iam.list_attached_role_policies(RoleName=rname).get("AttachedPolicies", [])
        inline = iam.list_role_policies(RoleName=rname).get("PolicyNames", [])
        out.append(
            {
                "roleName": rname,
                "roleId": r["RoleId"],
                "arn": r["Arn"],
                "description": r.get("Description", ""),
                "createDate": r["CreateDate"].isoformat(),
                "assumeRolePolicyDocument": _doc_obj(r.get("AssumeRolePolicyDocument")),
                "attachedPolicies": attached,
                "inlinePolicyNames": inline,
                "permissionsBoundary": get_boundary_arn(r["Arn"]) or (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
            }
        )
    return {"roles": out}


@router.get("/roles/{role_name}")
async def get_role_detail(role_name: str) -> dict[str, Any]:
    iam = boto_client("iam")
    try:
        r = iam.get_role(RoleName=role_name)["Role"]
    except ClientError as e:
        raise HTTPException(status_code=404, detail=str(e))
    attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
    inline_policies = []
    for pn in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        doc = iam.get_role_policy(RoleName=role_name, PolicyName=pn).get("PolicyDocument")
        inline_policies.append({"policyName": pn, "document": _doc_obj(doc)})
    return {
        "roleName": role_name,
        "roleId": r["RoleId"],
        "arn": r["Arn"],
        "description": r.get("Description", ""),
        "createDate": r["CreateDate"].isoformat(),
        "assumeRolePolicyDocument": _doc_obj(r.get("AssumeRolePolicyDocument")),
        "attachedPolicies": attached,
        "inlinePolicies": inline_policies,
        "permissionsBoundary": get_boundary_arn(r["Arn"]) or (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
    }


class CreateRoleReq(BaseModel):
    roleName: str
    description: str = ""
    assumeRolePolicyDocument: dict[str, Any] | None = None


@router.post("/roles")
async def create_role(body: CreateRoleReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:CreateRole", f"arn:aws:iam::{settings.account_id}:role/{body.roleName}")
    iam = boto_client("iam")
    trust = body.assumeRolePolicyDocument or {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": settings.root_arn}, "Action": "sts:AssumeRole"}],
    }
    try:
        r = iam.create_role(
            RoleName=body.roleName,
            Description=body.description,
            AssumeRolePolicyDocument=json.dumps(trust),
        )["Role"]
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "CreateRole", r["Arn"], tid, {"roleName": body.roleName})
    return {"roleName": r["RoleName"], "arn": r["Arn"]}


@router.delete("/roles/{role_name}")
async def delete_role(role_name: str, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:DeleteRole", f"arn:aws:iam::{settings.account_id}:role/{role_name}")
    iam = boto_client("iam")
    try:
        for p in iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", []):
            iam.detach_role_policy(RoleName=role_name, PolicyArn=p["PolicyArn"])
        for pn in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=role_name, PolicyName=pn)
        iam.delete_role(RoleName=role_name)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "DeleteRole", f"arn:aws:iam::{settings.account_id}:role/{role_name}", tid)
    return {"deleted": True}


class TrustPolicyReq(BaseModel):
    document: dict[str, Any]


@router.put("/roles/{role_name}/trust-policy")
async def update_trust_policy(role_name: str, body: TrustPolicyReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:UpdateAssumeRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}")
    iam = boto_client("iam")
    try:
        iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=json.dumps(body.document))
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "UpdateAssumeRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}", tid)
    return {"updated": True}


@router.post("/roles/{role_name}/policies/attach")
async def attach_role_policy(role_name: str, body: PolicyAttachReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:AttachRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}")
    iam = boto_client("iam")
    try:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=body.policyArn)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "AttachRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}", tid)
    return {"attached": True}


@router.post("/roles/{role_name}/policies/detach")
async def detach_role_policy(role_name: str, body: PolicyAttachReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:DetachRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}")
    iam = boto_client("iam")
    try:
        iam.detach_role_policy(RoleName=role_name, PolicyArn=body.policyArn)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "DetachRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}", tid)
    return {"detached": True}


@router.put("/roles/{role_name}/inline-policies")
async def put_role_inline_policy(role_name: str, body: InlinePolicyReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:PutRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}")
    iam = boto_client("iam")
    try:
        iam.put_role_policy(RoleName=role_name, PolicyName=body.policyName, PolicyDocument=json.dumps(body.document))
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "PutRolePolicy", f"arn:aws:iam::{settings.account_id}:role/{role_name}", tid)
    return {"saved": True}


@router.get("/policies")
async def list_policies(scope: str = "Local", search: str = "") -> dict[str, Any]:
    iam = boto_client("iam")
    sc = scope if scope in ("Local", "AWS", "All") else "Local"
    q = search.strip().lower()
    out = []
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope=sc):
        for p in page.get("Policies", []):
            if q and q not in p["PolicyName"].lower():
                continue
            out.append(
                {
                    "policyName": p["PolicyName"],
                    "arn": p["Arn"],
                    "policyId": p["PolicyId"],
                    "description": p.get("Description", ""),
                    "attachmentCount": p.get("AttachmentCount", 0),
                    "defaultVersionId": p.get("DefaultVersionId", "v1"),
                    "isAwsManaged": p["Arn"].startswith("arn:aws:iam::aws:policy/"),
                    "createDate": p["CreateDate"].isoformat(),
                }
            )
    out.sort(key=lambda item: (item["isAwsManaged"], item["policyName"].lower()))
    return {"policies": out, "total": len(out)}


@router.get("/policies/document")
async def get_policy_document(policyArn: str) -> dict[str, Any]:
    iam = boto_client("iam")
    try:
        meta = iam.get_policy(PolicyArn=policyArn)["Policy"]
        ver = iam.get_policy_version(PolicyArn=policyArn, VersionId=meta["DefaultVersionId"])["PolicyVersion"]
        return {
            "policyName": meta["PolicyName"],
            "arn": meta["Arn"],
            "description": meta.get("Description", ""),
            "defaultVersionId": meta["DefaultVersionId"],
            "isAwsManaged": meta["Arn"].startswith("arn:aws:iam::aws:policy/"),
            "document": _doc_obj(ver["Document"]),
        }
    except ClientError as e:
        raise HTTPException(status_code=404, detail=str(e))


class CreatePolicyReq(BaseModel):
    policyName: str
    description: str = ""
    document: dict[str, Any]


@router.post("/policies")
async def create_policy(body: CreatePolicyReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:CreatePolicy", f"arn:aws:iam::{settings.account_id}:policy/{body.policyName}")
    iam = boto_client("iam")
    try:
        p = iam.create_policy(
            PolicyName=body.policyName,
            Description=body.description,
            PolicyDocument=json.dumps(body.document),
        )["Policy"]
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "CreatePolicy", p["Arn"], tid)
    return {"policyName": p["PolicyName"], "arn": p["Arn"]}


class UpdatePolicyReq(BaseModel):
    policyArn: str
    document: dict[str, Any]


@router.put("/policies/document")
async def update_policy_document(body: UpdatePolicyReq, request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:CreatePolicyVersion", body.policyArn)
    iam = boto_client("iam")
    try:
        # Clean up oldest non-default versions if at Moto's 5-version limit
        vers = iam.list_policy_versions(PolicyArn=body.policyArn).get("Versions", [])
        if len(vers) >= 5:
            non_def = [v for v in vers if not v.get("IsDefaultVersion")]
            if non_def:
                non_def.sort(key=lambda x: x["CreateDate"])
                iam.delete_policy_version(PolicyArn=body.policyArn, VersionId=non_def[0]["VersionId"])
        nv = iam.create_policy_version(
            PolicyArn=body.policyArn,
            PolicyDocument=json.dumps(body.document),
            SetAsDefault=True,
        )["PolicyVersion"]
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "CreatePolicyVersion", body.policyArn, tid, {"versionId": nv["VersionId"]})
    return {"updated": True, "versionId": nv["VersionId"]}


class SimulateReq(BaseModel):
    principalArn: str
    action: str
    resourceArn: str
    region: str | None = None
    context: dict[str, Any] = {}
    anonymous: bool = False
    mode: str = "access"  # access | assume_role
    externalId: str | None = None


@router.post("/simulate")
async def simulate_policy(body: SimulateReq, request: Request) -> dict[str, Any]:
    reg = body.region or get_req_region(request)
    if body.mode == "assume_role" or body.action.lower() == "sts:assumerole":
        res = evaluate_live_assume_role(
            caller_arn=body.principalArn,
            role_name_or_arn=body.resourceArn,
            external_id=body.externalId,
            context=body.context,
            source="simulator",
            record_trace=True,
        )
        return res.to_dict()

    res = evaluate_live_access(
        principal_arn=body.principalArn,
        action=body.action,
        resource_arn=body.resourceArn,
        region=reg,
        context=body.context,
        source="simulator",
        record_trace=True,
        allow_root_implicit=False if body.anonymous else (body.principalArn == settings.root_arn),
        is_anonymous_or_external=body.anonymous,
    )
    return res.to_dict()


# ---------------------------------------------------------------------------
# IAM User Groups
# ---------------------------------------------------------------------------


def _check_iam_allowed(request: Request, action: str, resource_arn: str) -> tuple[bool, str]:
    principal = get_req_principal(request)
    region = get_req_region(request)
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=resource_arn,
        region=region,
        source="console",
        allow_root_implicit=(principal == settings.root_arn),
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source="iam.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region="us-east-1",
            principal_arn=principal,
            resource_arn=resource_arn,
            decision=res.decision,
            error_code="AccessDenied",
            error_message=f"Denied {action} on {resource_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        return False, res.trace_id
    return True, res.trace_id


def _iam_error_status(exc: ClientError) -> int:
    code = exc.response.get("Error", {}).get("Code", "")
    if code == "NoSuchEntity":
        return 404
    if code in ("EntityAlreadyExists", "DeleteConflict"):
        return 409
    return 400


@router.get("/groups")
async def list_groups(request: Request) -> dict[str, Any]:
    tid = _enforce(request, "iam:ListGroups", f"arn:aws:iam::{settings.account_id}:group/*")
    iam = boto_client("iam")
    out = []
    for g in iam.list_groups().get("Groups", []):
        gname = g["GroupName"]
        users = iam.get_group(GroupName=gname).get("Users", [])
        attached = iam.list_attached_group_policies(GroupName=gname).get("AttachedPolicies", [])
        out.append(
            {
                "groupName": gname,
                "groupId": g["GroupId"],
                "arn": g["Arn"],
                "path": g.get("Path", "/"),
                "createDate": g["CreateDate"].isoformat(),
                "userCount": len(users),
                "attachedPolicyCount": len(attached),
            }
        )
    _log(request, "ListGroups", f"arn:aws:iam::{settings.account_id}:group/*", tid)
    return {"groups": out}


def _resolve_group(iam: Any, group_name: str) -> dict[str, Any]:
    try:
        return iam.get_group(GroupName=group_name)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))


@router.get("/groups/{group_name}")
async def get_group_detail(group_name: str, request: Request) -> dict[str, Any]:
    iam = boto_client("iam")
    resp = _resolve_group(iam, group_name)
    g = resp["Group"]
    group_arn = g["Arn"]
    tid = _enforce(request, "iam:GetGroup", group_arn)
    users = [
        {
            "userName": u["UserName"],
            "userId": u["UserId"],
            "arn": u["Arn"],
            "path": u.get("Path", "/"),
            "createDate": u["CreateDate"].isoformat(),
        }
        for u in resp.get("Users", [])
    ]
    attached: list[dict[str, Any]] = []
    attached_ok, _ = _check_iam_allowed(request, "iam:ListAttachedGroupPolicies", group_arn)
    attached_policies_denied = not attached_ok
    if attached_ok:
        attached = iam.list_attached_group_policies(GroupName=group_name).get("AttachedPolicies", [])
    inline_policies: list[dict[str, Any]] = []
    inline_ok, _ = _check_iam_allowed(request, "iam:ListGroupPolicies", group_arn)
    inline_policies_denied = not inline_ok
    if inline_ok:
        for pn in iam.list_group_policies(GroupName=group_name).get("PolicyNames", []):
            get_pol_ok, _ = _check_iam_allowed(request, "iam:GetGroupPolicy", group_arn)
            if not get_pol_ok:
                inline_policies_denied = True
                continue
            doc = iam.get_group_policy(GroupName=group_name, PolicyName=pn).get("PolicyDocument")
            inline_policies.append({"policyName": pn, "document": _doc_obj(doc)})
    _log(request, "GetGroup", group_arn, tid, {"groupName": group_name})
    return {
        "groupName": g["GroupName"],
        "groupId": g["GroupId"],
        "arn": group_arn,
        "path": g.get("Path", "/"),
        "createDate": g["CreateDate"].isoformat(),
        "users": users,
        "attachedPolicies": attached,
        "inlinePolicies": inline_policies,
        "attachedPoliciesDenied": attached_policies_denied,
        "inlinePoliciesDenied": inline_policies_denied,
    }


class CreateGroupReq(BaseModel):
    groupName: str = Field(..., min_length=1, max_length=128, pattern=r"^[\w+=,.@-]+$")
    path: str = Field("/", min_length=1, max_length=512, pattern=r"^/.*$")

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        return _validate_iam_path(v)


@router.post("/groups")
async def create_group(body: CreateGroupReq, request: Request) -> dict[str, Any]:
    path = body.path if body.path.endswith("/") else f"{body.path}/"
    group_arn = f"arn:aws:iam::{settings.account_id}:group{path}{body.groupName}"
    tid = _enforce(request, "iam:CreateGroup", group_arn)
    iam = boto_client("iam")
    try:
        g = iam.create_group(GroupName=body.groupName, Path=path)["Group"]
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    _log(request, "CreateGroup", g["Arn"], tid, {"groupName": body.groupName, "path": path})
    return {
        "groupName": g["GroupName"],
        "groupId": g["GroupId"],
        "arn": g["Arn"],
        "path": g.get("Path", "/"),
        "createDate": g["CreateDate"].isoformat(),
    }


@router.delete("/groups/{group_name}")
async def delete_group(group_name: str, request: Request) -> dict[str, Any]:
    iam = boto_client("iam")
    g_resp = _resolve_group(iam, group_name)
    group_arn = g_resp["Group"]["Arn"]
    tid = _enforce(request, "iam:DeleteGroup", group_arn)
    try:
        attached = iam.list_attached_group_policies(GroupName=group_name).get("AttachedPolicies", [])
        inline_names = iam.list_group_policies(GroupName=group_name).get("PolicyNames", [])
        members = g_resp.get("Users", [])
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    # Fail closed: enforce all cascade permissions BEFORE performing any mutation.
    for _ in attached:
        _enforce(request, "iam:DetachGroupPolicy", group_arn)
    for _ in inline_names:
        _enforce(request, "iam:DeleteGroupPolicy", group_arn)
    for _ in members:
        _enforce(request, "iam:RemoveUserFromGroup", group_arn)
    try:
        for p in attached:
            iam.detach_group_policy(GroupName=group_name, PolicyArn=p["PolicyArn"])
        for pn in inline_names:
            iam.delete_group_policy(GroupName=group_name, PolicyName=pn)
        for u in members:
            iam.remove_user_from_group(GroupName=group_name, UserName=u["UserName"])
        iam.delete_group(GroupName=group_name)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    _log(request, "DeleteGroup", group_arn, tid, {"groupName": group_name})
    return {"deleted": True, "groupName": group_name}


class GroupUserReq(BaseModel):
    userName: str = Field(..., min_length=1, max_length=64, pattern=r"^[\w+=,.@-]+$")


@router.post("/groups/{group_name}/users")
async def add_user_to_group(group_name: str, body: GroupUserReq, request: Request) -> dict[str, Any]:
    iam = boto_client("iam")
    group_arn = _resolve_group(iam, group_name)["Group"]["Arn"]
    tid = _enforce(request, "iam:AddUserToGroup", group_arn)
    try:
        iam.add_user_to_group(GroupName=group_name, UserName=body.userName)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    _log(request, "AddUserToGroup", group_arn, tid, {"groupName": group_name, "userName": body.userName})
    return {"added": True, "groupName": group_name, "userName": body.userName}


@router.delete("/groups/{group_name}/users/{user_name}")
async def remove_user_from_group(group_name: str, user_name: str, request: Request) -> dict[str, Any]:
    iam = boto_client("iam")
    group_arn = _resolve_group(iam, group_name)["Group"]["Arn"]
    tid = _enforce(request, "iam:RemoveUserFromGroup", group_arn)
    try:
        iam.remove_user_from_group(GroupName=group_name, UserName=user_name)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    _log(request, "RemoveUserFromGroup", group_arn, tid, {"groupName": group_name, "userName": user_name})
    return {"removed": True, "groupName": group_name, "userName": user_name}


@router.post("/groups/{group_name}/policies")
async def attach_group_policy(group_name: str, body: PolicyAttachReq, request: Request) -> dict[str, Any]:
    iam = boto_client("iam")
    group_arn = _resolve_group(iam, group_name)["Group"]["Arn"]
    tid = _enforce(request, "iam:AttachGroupPolicy", group_arn)
    try:
        iam.attach_group_policy(GroupName=group_name, PolicyArn=body.policyArn)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    _log(request, "AttachGroupPolicy", group_arn, tid, {"groupName": group_name, "policyArn": body.policyArn})
    return {"attached": True, "groupName": group_name, "policyArn": body.policyArn}


@router.delete("/groups/{group_name}/policies")
async def detach_group_policy(group_name: str, policyArn: str, request: Request) -> dict[str, Any]:
    iam = boto_client("iam")
    group_arn = _resolve_group(iam, group_name)["Group"]["Arn"]
    tid = _enforce(request, "iam:DetachGroupPolicy", group_arn)
    try:
        iam.detach_group_policy(GroupName=group_name, PolicyArn=policyArn)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=str(e))
    _log(request, "DetachGroupPolicy", group_arn, tid, {"groupName": group_name, "policyArn": policyArn})
    return {"detached": True, "groupName": group_name, "policyArn": policyArn}


# ---------------------------------------------------------------------------
# Wave 10: Deep IAM Console Parity
# ---------------------------------------------------------------------------

_ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
_THUMBPRINT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SAML_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")
_IP_NAME_RE = re.compile(r"^[a-zA-Z0-9+=,.@_-]{1,128}$")
_MFA_NAME_RE = re.compile(r"^[a-zA-Z0-9+=,.@_-]{1,64}$")
_MAX_SAML_METADATA_BYTES = 262144  # 256 KB
_MIN_SAML_METADATA_BYTES = 1000  # AWS IAM / botocore minimum length
_BLOCKED_OIDC_HOSTS = frozenset({"localhost", "moto", "backend", "frontend", "cloudshell"})


def _sanitize_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _iam_err_msg(exc: ClientError) -> str:
    err = exc.response.get("Error", {})
    code = err.get("Code", "ClientError")
    msg = err.get("Message", "IAM operation failed")
    return f"{code}: {msg}"


def _iam_root_res() -> str:
    return f"arn:aws:iam::{settings.account_id}:*"


def _validate_idp_arn(arn: str) -> tuple[str, str]:
    """Validate identity provider ARN belongs to synthetic account. Returns (kind, name)."""
    acct = settings.account_id
    oidc_prefix = f"arn:aws:iam::{acct}:oidc-provider/"
    saml_prefix = f"arn:aws:iam::{acct}:saml-provider/"
    if (
        not arn
        or not all(33 <= ord(c) <= 126 for c in arn)
        or ".." in arn
        or "//" in arn
        or "\\" in arn
        or "*" in arn
        or "?" in arn
    ):
        raise HTTPException(status_code=400, detail="Invalid identity provider ARN.")
    if arn.startswith(oidc_prefix) and len(arn) > len(oidc_prefix):
        return "OIDC", arn[len(oidc_prefix):]
    if arn.startswith(saml_prefix) and len(arn) > len(saml_prefix):
        return "SAML", arn[len(saml_prefix):]
    raise HTTPException(
        status_code=400,
        detail=f"Identity provider ARN must belong to account {acct} (oidc-provider/ or saml-provider/).",
    )


def _validate_mfa_serial(serial_number: str) -> str:
    acct = settings.account_id
    prefix = f"arn:aws:iam::{acct}:mfa/"
    if (
        not serial_number
        or not serial_number.startswith(prefix)
        or len(serial_number) <= len(prefix)
        or not all(33 <= ord(c) <= 126 for c in serial_number)
        or ".." in serial_number
        or "//" in serial_number
        or "\\" in serial_number
        or "*" in serial_number
        or "?" in serial_number
    ):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid virtual MFA serialNumber; must match ^arn:aws:iam::{acct}:mfa/.+$",
        )
    return serial_number


def _resolve_instance_profile_arn(iam: Any, name: str) -> tuple[str, dict[str, Any] | None]:
    if not _IP_NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="Invalid instance profile name.")
    try:
        ip = iam.get_instance_profile(InstanceProfileName=name)["InstanceProfile"]
        return ip["Arn"], ip
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchEntity":
            return f"arn:aws:iam::{settings.account_id}:instance-profile/{name}", None
        raise HTTPException(status_code=_iam_error_status(exc), detail=_iam_err_msg(exc))


def _serialize_instance_profile(ip: dict[str, Any]) -> dict[str, Any]:
    return {
        "instanceProfileId": ip.get("InstanceProfileId", ""),
        "name": ip.get("InstanceProfileName", ""),
        "arn": ip.get("Arn", ""),
        "path": ip.get("Path", "/"),
        "createDate": ip["CreateDate"].isoformat() if ip.get("CreateDate") else None,
        "roles": [
            {"roleName": r.get("RoleName", ""), "arn": r.get("Arn", "")}
            for r in ip.get("Roles", [])
        ],
    }


# --- Account Summary & Security Recommendations ---


@router.get("/account-summary")
async def get_account_summary(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:GetAccountSummary", iam_res)
    iam = boto_client("iam")
    try:
        summary = iam.get_account_summary().get("SummaryMap", {})
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))

    alias: str | None = None
    alias_ok, _ = _check_iam_allowed(request, "iam:ListAccountAliases", iam_res)
    if alias_ok:
        try:
            aliases = iam.list_account_aliases().get("AccountAliases", [])
            alias = aliases[0] if aliases else None
        except ClientError:
            alias_ok = False
            alias = None

    has_password_policy: bool | None = None
    pp_ok, _ = _check_iam_allowed(request, "iam:GetAccountPasswordPolicy", iam_res)
    if pp_ok:
        try:
            iam.get_account_password_policy()
            has_password_policy = True
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "NoSuchEntity":
                has_password_policy = False
            else:
                has_password_policy = None

    oidc_ok, _ = _check_iam_allowed(request, "iam:ListOpenIDConnectProviders", iam_res)
    saml_ok, _ = _check_iam_allowed(request, "iam:ListSAMLProviders", iam_res)
    identity_providers_count: int | None = None
    if oidc_ok and saml_ok:
        try:
            oidc_cnt = len(
                iam.list_open_id_connect_providers().get("OpenIDConnectProviderList", [])
            )
            saml_cnt = len(
                iam.list_saml_providers().get("SAMLProviderList", [])
            )
            identity_providers_count = oidc_cnt + saml_cnt
        except ClientError:
            identity_providers_count = None

    instance_profiles_count: int | None = None
    ip_ok, _ = _check_iam_allowed(
        request,
        "iam:ListInstanceProfiles",
        f"arn:aws:iam::{settings.account_id}:instance-profile/*",
    )
    if ip_ok:
        try:
            instance_profiles_count = len(
                iam.list_instance_profiles().get("InstanceProfiles", [])
            )
        except ClientError:
            instance_profiles_count = None

    recommendations: list[dict[str, str]] = []
    if has_password_policy is False:
        recommendations.append(
            {
                "id": "missing-password-policy",
                "severity": "warning",
                "title": "No account password policy configured",
                "description": "Configure a strong IAM password policy enforcing length, complexity, and rotation rules.",
                "actionLabel": "Configure password policy",
                "href": "/iam/account-settings",
            }
        )

    users_ok, _ = _check_iam_allowed(
        request, "iam:ListUsers", f"arn:aws:iam::{settings.account_id}:user/*"
    )
    if users_ok:
        try:
            users = iam.list_users().get("Users", [])
            users_without_mfa: list[str] = []
            active_key_count = 0
            old_key_count = 0
            now_utc = datetime.now(timezone.utc)
            virtual_mfa_users: set[str] = set()
            vmfa_ok, _ = _check_iam_allowed(
                request,
                "iam:ListVirtualMFADevices",
                f"arn:aws:iam::{settings.account_id}:mfa/*",
            )
            if vmfa_ok:
                try:
                    virtual_mfa_users = {
                        (d.get("User") or {}).get("UserName")
                        for d in iam.list_virtual_mfa_devices().get("VirtualMFADevices", [])
                        if (d.get("User") or {}).get("UserName")
                    }
                except ClientError:
                    virtual_mfa_users = set()

            for u in users:
                uname = u["UserName"]
                user_arn = u.get("Arn", f"arn:aws:iam::{settings.account_id}:user/{uname}")
                has_mfa = uname in virtual_mfa_users
                if not has_mfa:
                    mfa_ok, _ = _check_iam_allowed(request, "iam:ListMFADevices", user_arn)
                    if mfa_ok:
                        try:
                            mfa_devs = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
                            if len(mfa_devs) == 0:
                                users_without_mfa.append(uname)
                        except ClientError:
                            pass

                keys_ok, _ = _check_iam_allowed(request, "iam:ListAccessKeys", user_arn)
                if keys_ok:
                    try:
                        for k in iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", []):
                            if k.get("Status") == "Active":
                                active_key_count += 1
                                cd = k.get("CreateDate")
                                if cd is not None:
                                    if cd.tzinfo is None:
                                        cd = cd.replace(tzinfo=timezone.utc)
                                    if (now_utc - cd).days >= 90:
                                        old_key_count += 1
                    except ClientError:
                        pass

            if users_without_mfa:
                recommendations.append(
                    {
                        "id": "users-without-mfa",
                        "severity": "warning",
                        "title": f"{len(users_without_mfa)} IAM user(s) without MFA",
                        "description": "Enable multi-factor authentication for IAM users to protect console and API access.",
                        "actionLabel": "Review users",
                        "href": "/iam/users",
                    }
                )
            if old_key_count > 0:
                recommendations.append(
                    {
                        "id": "old-access-keys",
                        "severity": "warning",
                        "title": f"{old_key_count} active access key(s) older than 90 days",
                        "description": "Rotate long-lived IAM access keys regularly or migrate workloads to temporary IAM role credentials.",
                        "actionLabel": "View credential report",
                        "href": "/iam/credential-report",
                    }
                )
            elif active_key_count > 0:
                recommendations.append(
                    {
                        "id": "active-access-keys",
                        "severity": "info",
                        "title": f"{active_key_count} active IAM user access key(s) in use",
                        "description": "Prefer short-lived STS role credentials over static IAM user access keys where possible.",
                        "actionLabel": "View credential report",
                        "href": "/iam/credential-report",
                    }
                )
        except ClientError:
            pass

    if alias_ok and not alias:
        recommendations.append(
            {
                "id": "missing-account-alias",
                "severity": "info",
                "title": "No account alias configured",
                "description": "Set a memorable IAM account alias to customize your synthetic sign-in URL.",
                "actionLabel": "Set account alias",
                "href": "/iam/account-settings",
            }
        )

    _log(request, "GetAccountSummary", iam_res, tid)
    return {
        "summary": summary,
        "alias": alias,
        "hasPasswordPolicy": has_password_policy,
        "identityProvidersCount": identity_providers_count,
        "instanceProfilesCount": instance_profiles_count,
        "recommendations": recommendations,
    }


# --- Account Alias ---


@router.get("/account-alias")
async def get_account_alias(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:ListAccountAliases", iam_res)
    iam = boto_client("iam")
    try:
        aliases = iam.list_account_aliases().get("AccountAliases", [])
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "ListAccountAliases", iam_res, tid)
    return {"alias": aliases[0] if aliases else None, "aliases": aliases}


class AccountAliasReq(BaseModel):
    alias: str = Field(..., min_length=3, max_length=63)

    @field_validator("alias")
    @classmethod
    def validate_alias(cls, v: str) -> str:
        if not _ALIAS_RE.match(v) or "--" in v:
            raise ValueError(
                "Account alias must be 3-63 lowercase alphanumeric characters or single hyphens, "
                "must start/end with alphanumeric, and must not contain '--'."
            )
        return v


@router.put("/account-alias")
async def set_account_alias(body: AccountAliasReq, request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:CreateAccountAlias", iam_res)
    iam = boto_client("iam")
    try:
        existing = iam.list_account_aliases().get("AccountAliases", [])
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))

    if existing == [body.alias]:
        return {"alias": body.alias, "aliases": [body.alias]}

    deleted_aliases: list[str] = []
    if existing:
        del_tid = _enforce(request, "iam:DeleteAccountAlias", iam_res)
        try:
            for old_alias in existing:
                iam.delete_account_alias(AccountAlias=old_alias)
                deleted_aliases.append(old_alias)
                _log(request, "DeleteAccountAlias", iam_res, del_tid, {"accountAlias": old_alias})
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))

    try:
        iam.create_account_alias(AccountAlias=body.alias)
    except ClientError as e:
        for old_alias in deleted_aliases:
            try:
                iam.create_account_alias(AccountAlias=old_alias)
            except ClientError:
                pass
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "CreateAccountAlias", iam_res, tid, {"accountAlias": body.alias})
    return {"alias": body.alias, "aliases": [body.alias]}


@router.delete("/account-alias")
async def delete_account_alias(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:DeleteAccountAlias", iam_res)
    iam = boto_client("iam")
    try:
        existing = iam.list_account_aliases().get("AccountAliases", [])
        for old_alias in existing:
            try:
                iam.delete_account_alias(AccountAlias=old_alias)
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") != "NoSuchEntity":
                    raise
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "DeleteAccountAlias", iam_res, tid)
    return {"deleted": True, "alias": None, "aliases": []}


# --- Password Policy ---


@router.get("/password-policy")
async def get_password_policy(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:GetAccountPasswordPolicy", iam_res)
    iam = boto_client("iam")
    try:
        policy = iam.get_account_password_policy().get("PasswordPolicy")
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "NoSuchEntity":
            _log(request, "GetAccountPasswordPolicy", iam_res, tid)
            return {"configured": False, "policy": None}
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "GetAccountPasswordPolicy", iam_res, tid)
    return {"configured": True, "policy": policy}


class PasswordPolicyReq(BaseModel):
    MinimumPasswordLength: int = Field(12, ge=6, le=128)
    RequireSymbols: bool = False
    RequireNumbers: bool = False
    RequireUppercaseCharacters: bool = False
    RequireLowercaseCharacters: bool = False
    AllowUsersToChangePassword: bool = True
    MaxPasswordAge: int | None = Field(default=None, ge=1, le=1095)
    PasswordReusePrevention: int | None = Field(default=None, ge=1, le=24)
    HardExpiry: bool = False


@router.put("/password-policy")
async def update_password_policy(body: PasswordPolicyReq, request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:UpdateAccountPasswordPolicy", iam_res)
    kwargs: dict[str, Any] = {
        "MinimumPasswordLength": body.MinimumPasswordLength,
        "RequireSymbols": body.RequireSymbols,
        "RequireNumbers": body.RequireNumbers,
        "RequireUppercaseCharacters": body.RequireUppercaseCharacters,
        "RequireLowercaseCharacters": body.RequireLowercaseCharacters,
        "AllowUsersToChangePassword": body.AllowUsersToChangePassword,
        "HardExpiry": body.HardExpiry,
    }
    if body.MaxPasswordAge is not None:
        kwargs["MaxPasswordAge"] = body.MaxPasswordAge
    if body.PasswordReusePrevention is not None:
        kwargs["PasswordReusePrevention"] = body.PasswordReusePrevention

    iam = boto_client("iam")
    try:
        iam.update_account_password_policy(**kwargs)
        policy = iam.get_account_password_policy().get("PasswordPolicy")
    except (ClientError, ParamValidationError) as e:
        if isinstance(e, ClientError):
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
        raise HTTPException(status_code=400, detail="Invalid password policy configuration.")
    _log(request, "UpdateAccountPasswordPolicy", iam_res, tid)
    return {"configured": True, "policy": policy}


@router.delete("/password-policy")
async def delete_password_policy(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:DeleteAccountPasswordPolicy", iam_res)
    iam = boto_client("iam")
    try:
        iam.delete_account_password_policy()
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "DeleteAccountPasswordPolicy", iam_res, tid)
    return {"deleted": True, "configured": False, "policy": None}


# --- Credential Report ---


@router.post("/credential-report")
async def generate_credential_report(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:GenerateCredentialReport", iam_res)
    iam = boto_client("iam")
    try:
        resp = iam.generate_credential_report()
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "GenerateCredentialReport", iam_res, tid)
    return {
        "state": resp.get("State", "COMPLETE"),
        "description": resp.get("Description", ""),
    }


@router.get("/credential-report")
async def get_credential_report(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid = _enforce(request, "iam:GetCredentialReport", iam_res)
    iam = boto_client("iam")
    try:
        resp = iam.get_credential_report()
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in ("NoSuchEntity", "ReportNotPresent", "ReportExpired"):
            gen_tid = _enforce(request, "iam:GenerateCredentialReport", iam_res)
            try:
                iam.generate_credential_report()
                _log(request, "GenerateCredentialReport", iam_res, gen_tid)
                resp = iam.get_credential_report()
            except ClientError as inner:
                raise HTTPException(
                    status_code=_iam_error_status(inner), detail=_iam_err_msg(inner)
                )
        else:
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))

    raw_content = resp.get("Content", b"")
    csv_text = (
        raw_content.decode("utf-8", errors="replace")
        if isinstance(raw_content, (bytes, bytearray))
        else str(raw_content)
    )
    reader = csv.DictReader(io.StringIO(csv_text))
    fieldnames = list(reader.fieldnames or [])
    rows = [dict(r) for r in reader]

    if fieldnames and not any(r.get("user") == "<root_account>" for r in rows):
        root_mfa = "false"
        root_ak = "false"
        sum_ok, _ = _check_iam_allowed(request, "iam:GetAccountSummary", iam_res)
        if sum_ok:
            try:
                smap = iam.get_account_summary().get("SummaryMap", {})
                root_mfa = "true" if smap.get("AccountMFAEnabled", 0) else "false"
                root_ak = "true" if smap.get("AccountAccessKeysPresent", 0) else "false"
            except ClientError:
                pass
        root_row = {col: "N/A" for col in fieldnames}
        root_defaults = {
            "user": "<root_account>",
            "arn": settings.root_arn,
            "user_creation_time": "2024-01-01T00:00:00+00:00",
            "password_enabled": "not_supported",
            "password_last_used": "N/A",
            "password_last_changed": "not_supported",
            "password_next_rotation": "not_supported",
            "mfa_active": root_mfa,
            "access_key_1_active": root_ak,
            "access_key_1_last_rotated": "N/A",
            "access_key_1_last_used_date": "N/A",
            "access_key_1_last_used_region": "N/A",
            "access_key_1_last_used_service": "N/A",
            "access_key_2_active": "false",
            "access_key_2_last_rotated": "N/A",
            "access_key_2_last_used_date": "N/A",
            "access_key_2_last_used_region": "N/A",
            "access_key_2_last_used_service": "N/A",
            "cert_1_active": "false",
            "cert_1_last_rotated": "N/A",
            "cert_2_active": "false",
            "cert_2_last_rotated": "N/A",
        }
        for col, val in root_defaults.items():
            if col in root_row:
                root_row[col] = val
        rows.insert(0, root_row)

    if fieldnames:
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _sanitize_csv_cell(row.get(k, "")) for k in fieldnames})
        csv_text = buf.getvalue()

    gen_time = resp.get("GeneratedTime")
    gen_iso = gen_time.isoformat() if gen_time else None
    if not gen_iso or gen_iso.startswith("2015-02-02"):
        gen_iso = datetime.now(timezone.utc).isoformat()
    _log(request, "GetCredentialReport", iam_res, tid)
    return {
        "generatedTime": gen_iso,
        "reportFormat": "text/csv",
        "csv": csv_text,
        "rows": rows,
    }


# --- Identity Providers (OIDC & SAML) ---


@router.get("/identity-providers")
async def list_identity_providers(request: Request) -> dict[str, Any]:
    iam_res = _iam_root_res()
    tid_oidc = _enforce(request, "iam:ListOpenIDConnectProviders", iam_res)
    tid_saml = _enforce(request, "iam:ListSAMLProviders", iam_res)
    iam = boto_client("iam")
    providers: list[dict[str, Any]] = []
    try:
        for entry in iam.list_open_id_connect_providers().get("OpenIDConnectProviderList", []):
            arn = entry["Arn"]
            name = arn.split(":oidc-provider/", 1)[-1]
            detail_ok, _ = _check_iam_allowed(request, "iam:GetOpenIDConnectProvider", arn)
            if not detail_ok:
                providers.append(
                    {
                        "arn": arn,
                        "type": "OIDC",
                        "name": name,
                    }
                )
                continue
            url: str | None = None
            client_ids: list[str] = []
            thumbprints: list[str] = []
            create_date: str | None = None
            try:
                detail = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
                raw_url = detail.get("Url", "")
                if raw_url:
                    url = raw_url if raw_url.startswith("http") else f"https://{raw_url}"
                client_ids = list(detail.get("ClientIDList", []))
                thumbprints = list(detail.get("ThumbprintList", []))
                if detail.get("CreateDate"):
                    create_date = detail["CreateDate"].isoformat()
            except ClientError:
                pass
            providers.append(
                {
                    "arn": arn,
                    "type": "OIDC",
                    "name": name,
                    "url": url,
                    "clientIdList": client_ids,
                    "thumbprintList": thumbprints,
                    "createDate": create_date,
                }
            )
        for entry in iam.list_saml_providers().get("SAMLProviderList", []):
            arn = entry["Arn"]
            name = arn.split(":saml-provider/", 1)[-1]
            create_date = (
                entry["CreateDate"].isoformat() if entry.get("CreateDate") else None
            )
            providers.append(
                {
                    "arn": arn,
                    "type": "SAML",
                    "name": name,
                    "url": None,
                    "clientIdList": [],
                    "thumbprintList": [],
                    "createDate": create_date,
                }
            )
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "ListOpenIDConnectProviders", iam_res, tid_oidc)
    _log(request, "ListSAMLProviders", iam_res, tid_saml)
    return {"providers": providers}


class CreateOidcProviderReq(BaseModel):
    url: str = Field(..., min_length=9, max_length=255)
    clientIdList: list[str] = Field(..., min_length=1, max_length=100)
    thumbprintList: list[str] = Field(..., min_length=1, max_length=5)

    @field_validator("url")
    @classmethod
    def validate_oidc_url(cls, v: str) -> str:
        s = v.strip()
        if not s.startswith("https://") or any(
            c.isspace() or ord(c) < 32 or ord(c) == 127 for c in s
        ):
            raise ValueError("OIDC provider URL must start with https:// and contain no whitespace or control characters.")
        parsed = urllib.parse.urlsplit(s)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("OIDC provider URL must be a valid https:// URL with a hostname and no credentials.")
        if parsed.query or parsed.fragment or "?" in s or "#" in s:
            raise ValueError("OIDC provider URL must not contain query parameters or fragments.")
        host_norm = parsed.hostname.rstrip(".").lower()
        if host_norm in _BLOCKED_OIDC_HOSTS or host_norm.endswith(".localhost"):
            raise ValueError("OIDC provider URL must not reference localhost or internal simulator hosts.")
        try:
            ip_obj = ipaddress.ip_address(host_norm.strip("[]"))
        except ValueError:
            ip_obj = None
        if ip_obj is not None and (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            raise ValueError("OIDC provider URL must not reference a private, loopback, link-local, or reserved IP address.")
        return s

    @field_validator("clientIdList")
    @classmethod
    def validate_client_ids(cls, v: list[str]) -> list[str]:
        cleaned = []
        for item in v:
            s = item.strip()
            if not s or len(s) > 255:
                raise ValueError("Each client ID must be between 1 and 255 characters.")
            cleaned.append(s)
        return cleaned

    @field_validator("thumbprintList")
    @classmethod
    def validate_thumbprints(cls, v: list[str]) -> list[str]:
        cleaned = []
        for item in v:
            s = item.strip()
            if not _THUMBPRINT_RE.match(s):
                raise ValueError("Each thumbprint must be exactly 40 hexadecimal characters.")
            cleaned.append(s.lower())
        return cleaned


@router.post("/identity-providers/oidc")
async def create_oidc_provider(body: CreateOidcProviderReq, request: Request) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(body.url)
    oidc_arn = f"arn:aws:iam::{settings.account_id}:oidc-provider/{parsed.hostname}{parsed.path}"
    tid = _enforce(request, "iam:CreateOpenIDConnectProvider", oidc_arn)
    iam = boto_client("iam")
    try:
        resp = iam.create_open_id_connect_provider(
            Url=body.url,
            ClientIDList=body.clientIdList,
            ThumbprintList=body.thumbprintList,
        )
    except (ClientError, ParamValidationError) as e:
        if isinstance(e, ClientError):
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
        raise HTTPException(status_code=400, detail="Invalid OIDC identity provider parameters.")
    arn = resp["OpenIDConnectProviderArn"]
    _log(request, "CreateOpenIDConnectProvider", arn, tid, {"url": body.url})
    return {
        "arn": arn,
        "type": "OIDC",
        "name": arn.split(":oidc-provider/", 1)[-1],
        "url": body.url,
        "clientIdList": body.clientIdList,
        "thumbprintList": body.thumbprintList,
    }


class CreateSamlProviderReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9._-]+$")
    samlMetadataDocument: str = Field(..., min_length=1, max_length=_MAX_SAML_METADATA_BYTES)


@router.post("/identity-providers/saml")
async def create_saml_provider(body: CreateSamlProviderReq, request: Request) -> dict[str, Any]:
    saml_arn = f"arn:aws:iam::{settings.account_id}:saml-provider/{body.name}"
    tid = _enforce(request, "iam:CreateSAMLProvider", saml_arn)
    doc_bytes = body.samlMetadataDocument.encode("utf-8")
    if len(doc_bytes) > _MAX_SAML_METADATA_BYTES:
        raise HTTPException(status_code=400, detail="SAML metadata document exceeds 256 KB limit.")
    lowered = doc_bytes.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise HTTPException(
            status_code=400,
            detail="SAML metadata document must not contain DOCTYPE or ENTITY declarations.",
        )
    try:
        DefusedET.fromstring(doc_bytes)
    except Exception:
        raise HTTPException(status_code=400, detail="SAML metadata document must be well-formed XML.")
    if len(doc_bytes) < _MIN_SAML_METADATA_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"SAML metadata document must be at least {_MIN_SAML_METADATA_BYTES} bytes.",
        )
    iam = boto_client("iam")
    try:
        resp = iam.create_saml_provider(
            Name=body.name,
            SAMLMetadataDocument=body.samlMetadataDocument,
        )
    except (ClientError, ParamValidationError) as e:
        if isinstance(e, ClientError):
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
        raise HTTPException(status_code=400, detail="Invalid SAML identity provider parameters.")
    arn = resp["SAMLProviderArn"]
    _log(request, "CreateSAMLProvider", arn, tid, {"name": body.name})
    return {
        "arn": arn,
        "type": "SAML",
        "name": body.name,
    }


@router.delete("/identity-providers")
async def delete_identity_provider(request: Request, arn: str = Query(..., min_length=1, max_length=2048)) -> dict[str, Any]:
    kind, _ = _validate_idp_arn(arn)
    iam = boto_client("iam")
    if kind == "OIDC":
        tid = _enforce(request, "iam:DeleteOpenIDConnectProvider", arn)
        try:
            iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=arn)
        except ClientError as e:
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
        _log(request, "DeleteOpenIDConnectProvider", arn, tid)
    else:
        tid = _enforce(request, "iam:DeleteSAMLProvider", arn)
        try:
            iam.delete_saml_provider(SAMLProviderArn=arn)
        except ClientError as e:
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
        _log(request, "DeleteSAMLProvider", arn, tid)
    return {"deleted": True, "arn": arn}


# --- Instance Profiles ---


@router.get("/instance-profiles")
async def list_instance_profiles(request: Request) -> dict[str, Any]:
    iam_res = f"arn:aws:iam::{settings.account_id}:instance-profile/*"
    tid = _enforce(request, "iam:ListInstanceProfiles", iam_res)
    iam = boto_client("iam")
    try:
        ips = iam.list_instance_profiles().get("InstanceProfiles", [])
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "ListInstanceProfiles", iam_res, tid)
    return {"instanceProfiles": [_serialize_instance_profile(ip) for ip in ips]}


class CreateInstanceProfileReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9+=,.@_-]+$")
    path: str = Field("/", min_length=1, max_length=512, pattern=r"^/.*$")
    roleName: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[\w+=,.@-]+$")

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        return _validate_iam_path(v)


@router.post("/instance-profiles")
async def create_instance_profile(body: CreateInstanceProfileReq, request: Request) -> dict[str, Any]:
    path = body.path if body.path.endswith("/") else f"{body.path}/"
    ip_arn = f"arn:aws:iam::{settings.account_id}:instance-profile{path}{body.name}"
    tid = _enforce(request, "iam:CreateInstanceProfile", ip_arn)
    role_tid: str | None = None
    if body.roleName:
        role_tid = _enforce(request, "iam:AddRoleToInstanceProfile", ip_arn)
    iam = boto_client("iam")
    try:
        ip = iam.create_instance_profile(
            InstanceProfileName=body.name,
            Path=path,
        )["InstanceProfile"]
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))

    if body.roleName:
        try:
            iam.add_role_to_instance_profile(
                InstanceProfileName=body.name,
                RoleName=body.roleName,
            )
            ip = iam.get_instance_profile(InstanceProfileName=body.name)["InstanceProfile"]
        except ClientError as e:
            try:
                iam.delete_instance_profile(InstanceProfileName=body.name)
            except ClientError:
                pass
            raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))

    _log(request, "CreateInstanceProfile", ip["Arn"], tid, {"instanceProfileName": body.name})
    if body.roleName:
        _log(
            request,
            "AddRoleToInstanceProfile",
            ip["Arn"],
            role_tid,
            {"instanceProfileName": body.name, "roleName": body.roleName},
        )
    return _serialize_instance_profile(ip)


class InstanceProfileRoleReq(BaseModel):
    roleName: str = Field(..., min_length=1, max_length=64, pattern=r"^[\w+=,.@-]+$")


@router.post("/instance-profiles/{name}/role")
async def add_role_to_instance_profile(
    name: str, body: InstanceProfileRoleReq, request: Request
) -> dict[str, Any]:
    iam = boto_client("iam")
    ip_arn, ip = _resolve_instance_profile_arn(iam, name)
    tid = _enforce(request, "iam:AddRoleToInstanceProfile", ip_arn)
    if ip is None:
        raise HTTPException(status_code=404, detail=f"NoSuchEntity: Instance profile '{name}' not found.")
    try:
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=body.roleName)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(
        request,
        "AddRoleToInstanceProfile",
        ip_arn,
        tid,
        {"instanceProfileName": name, "roleName": body.roleName},
    )
    return {"attached": True, "name": name, "roleName": body.roleName}


@router.delete("/instance-profiles/{name}/role")
async def remove_role_from_instance_profile(
    name: str,
    request: Request,
    roleName: str = Query(..., min_length=1, max_length=64, pattern=r"^[\w+=,.@-]+$"),
) -> dict[str, Any]:
    iam = boto_client("iam")
    ip_arn, ip = _resolve_instance_profile_arn(iam, name)
    tid = _enforce(request, "iam:RemoveRoleFromInstanceProfile", ip_arn)
    if ip is None:
        raise HTTPException(status_code=404, detail=f"NoSuchEntity: Instance profile '{name}' not found.")
    try:
        iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=roleName)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(
        request,
        "RemoveRoleFromInstanceProfile",
        ip_arn,
        tid,
        {"instanceProfileName": name, "roleName": roleName},
    )
    return {"removed": True, "name": name, "roleName": roleName}


@router.delete("/instance-profiles/{name}")
async def delete_instance_profile(name: str, request: Request) -> dict[str, Any]:
    iam = boto_client("iam")
    ip_arn, ip = _resolve_instance_profile_arn(iam, name)
    tid = _enforce(request, "iam:DeleteInstanceProfile", ip_arn)
    if ip is None:
        raise HTTPException(status_code=404, detail=f"NoSuchEntity: Instance profile '{name}' not found.")
    roles = ip.get("Roles", [])
    for _ in roles:
        _enforce(request, "iam:RemoveRoleFromInstanceProfile", ip_arn)
    try:
        for r in roles:
            iam.remove_role_from_instance_profile(
                InstanceProfileName=name, RoleName=r["RoleName"]
            )
        iam.delete_instance_profile(InstanceProfileName=name)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "DeleteInstanceProfile", ip_arn, tid, {"instanceProfileName": name})
    return {"deleted": True, "name": name}


# --- Virtual MFA Devices ---


@router.get("/mfa-devices")
async def list_mfa_devices(request: Request) -> dict[str, Any]:
    iam_res = f"arn:aws:iam::{settings.account_id}:mfa/*"
    tid = _enforce(request, "iam:ListVirtualMFADevices", iam_res)
    iam = boto_client("iam")
    try:
        raw_devices = iam.list_virtual_mfa_devices().get("VirtualMFADevices", [])
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    devices = []
    for d in raw_devices:
        user = d.get("User") or {}
        enable_date = d.get("EnableDate")
        devices.append(
            {
                "serialNumber": d.get("SerialNumber", ""),
                "userName": user.get("UserName"),
                "userArn": user.get("Arn"),
                "enableDate": enable_date.isoformat() if enable_date else None,
            }
        )
    _log(request, "ListVirtualMFADevices", iam_res, tid)
    return {"devices": devices}


class CreateVirtualMfaReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9+=,.@_-]+$")
    path: str = Field("/", min_length=1, max_length=512, pattern=r"^/.*$")

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        return _validate_iam_path(v)


@router.post("/mfa-devices")
async def create_mfa_device(body: CreateVirtualMfaReq, request: Request) -> dict[str, Any]:
    path = body.path if body.path.endswith("/") else f"{body.path}/"
    serial_arn = f"arn:aws:iam::{settings.account_id}:mfa{path}{body.name}"
    tid = _enforce(request, "iam:CreateVirtualMFADevice", serial_arn)
    iam = boto_client("iam")
    try:
        dev = iam.create_virtual_mfa_device(
            VirtualMFADeviceName=body.name,
            Path=path,
        )["VirtualMFADevice"]
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    raw_seed = dev.get("Base32StringSeed", b"")
    seed_str = (
        raw_seed.decode("utf-8", errors="replace")
        if isinstance(raw_seed, (bytes, bytearray))
        else str(raw_seed)
    )
    _log(
        request,
        "CreateVirtualMFADevice",
        dev["SerialNumber"],
        tid,
        {"virtualMFADeviceName": body.name},
    )
    return {
        "serialNumber": dev["SerialNumber"],
        "base32StringSeed": seed_str,
    }


@router.delete("/mfa-devices")
async def delete_mfa_device(
    request: Request, serialNumber: str = Query(..., min_length=1, max_length=512)
) -> dict[str, Any]:
    sn = _validate_mfa_serial(serialNumber)
    tid = _enforce(request, "iam:DeleteVirtualMFADevice", sn)
    iam = boto_client("iam")
    try:
        iam.delete_virtual_mfa_device(SerialNumber=sn)
    except ClientError as e:
        raise HTTPException(status_code=_iam_error_status(e), detail=_iam_err_msg(e))
    _log(request, "DeleteVirtualMFADevice", sn, tid)
    return {"deleted": True, "serialNumber": sn}
