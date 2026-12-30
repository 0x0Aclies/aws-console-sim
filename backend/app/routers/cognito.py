from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/cognito", tags=["cognito"])

_SECRET_PARAM_KEYS = ("password", "secret", "token", "hash")
_ALLOWED_EXPLICIT_AUTH_FLOWS = {
    "ALLOW_ADMIN_USER_PASSWORD_AUTH",
    "ALLOW_CUSTOM_AUTH",
    "ALLOW_USER_PASSWORD_AUTH",
    "ALLOW_USER_SRP_AUTH",
    "ALLOW_REFRESH_TOKEN_AUTH",
    "ADMIN_NO_SRP_AUTH",
    "USER_PASSWORD_AUTH",
}


def _pool_arn(region: str, pool_id: str) -> str:
    clean = pool_id.strip() or "*"
    return f"arn:aws:cognito-idp:{region}:{settings.account_id}:userpool/{clean}"


def _enforce_cog(request: Request, action: str, resource_arn: str, region: str) -> str:
    principal = get_req_principal(request)
    allow_root = principal == settings.root_arn
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=resource_arn,
        region=region,
        source="console",
        allow_root_implicit=allow_root,
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source="cognito-idp.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region=region,
            principal_arn=principal,
            resource_arn=resource_arn,
            decision=res.decision,
            error_code="AccessDeniedException",
            error_message=f"Denied {action} on {resource_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDeniedException",
                "message": f"User: {principal} is not authorized to perform: {action} on resource: {resource_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


def _log_cog(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    # Never record temporaryPassword, password, ClientSecret, or tokens in CloudTrail
    safe_params = {
        k: v
        for k, v in (params or {}).items()
        if not any(s in k.lower() for s in _SECRET_PARAM_KEYS)
    }
    record_event(
        event_source="cognito-idp.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=safe_params,
    )


def _client_error_status(err: ClientError) -> int:
    code = err.response.get("Error", {}).get("Code", "")
    if "NotFound" in code:
        return 404
    if "Exists" in code:
        return 409
    if "NotAuthorized" in code:
        return 401
    return 400


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _decode_jwt_claims(token: str | None) -> dict[str, Any] | None:
    if not token or token.count(".") < 2:
        return None
    try:
        payload_b64 = token.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _compute_secret_hash(username: str, client_id: str, client_secret: str) -> str:
    digest = hmac.new(
        client_secret.encode("utf-8"),
        f"{username}{client_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.b64encode(digest).decode("utf-8")


def _format_pool(p: dict[str, Any], region: str) -> dict[str, Any]:
    pid = p.get("Id", "")
    return {
        "id": pid,
        "arn": p.get("Arn") or _pool_arn(region, pid),
        "name": p.get("Name", ""),
        "status": p.get("Status"),
        "mfaConfiguration": p.get("MfaConfiguration", "OFF"),
        "estimatedNumberOfUsers": p.get("EstimatedNumberOfUsers", 0),
        "autoVerifiedAttributes": p.get("AutoVerifiedAttributes") or [],
        "creationDate": _iso(p.get("CreationDate")),
        "lastModifiedDate": _iso(p.get("LastModifiedDate")),
    }


def _format_user(u: dict[str, Any]) -> dict[str, Any]:
    attrs = {a["Name"]: a["Value"] for a in (u.get("Attributes") or []) if "Name" in a and "Value" in a}
    return {
        "username": u.get("Username", ""),
        "email": attrs.get("email"),
        "sub": attrs.get("sub"),
        "status": u.get("UserStatus", ""),
        "enabled": bool(u.get("Enabled", True)),
        "attributes": attrs,
        "createDate": _iso(u.get("UserCreateDate")),
        "lastModifiedDate": _iso(u.get("UserLastModifiedDate")),
    }


def _format_group(g: dict[str, Any]) -> dict[str, Any]:
    return {
        "groupName": g.get("GroupName", ""),
        "userPoolId": g.get("UserPoolId", ""),
        "description": g.get("Description", ""),
        "precedence": g.get("Precedence"),
        "creationDate": _iso(g.get("CreationDate")),
        "lastModifiedDate": _iso(g.get("LastModifiedDate")),
    }


@router.get("/pools")
async def list_user_pools(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, "*")
    tid = _enforce_cog(request, "cognito-idp:ListUserPools", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        pools = cog.list_user_pools(MaxResults=60).get("UserPools", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "ListUserPools", res_arn, reg, tid)
    return {
        "region": reg,
        "userPools": [_format_pool(p, reg) for p in pools],
    }


class CreateUserPoolReq(BaseModel):
    poolName: str = Field(..., min_length=1, max_length=128)
    autoVerifiedAttributes: list[str] | None = Field(default=None, max_length=10)
    policies: dict[str, Any] | None = None


@router.post("/pools")
async def create_user_pool(body: CreateUserPoolReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.poolName.strip()
    if not name:
        raise HTTPException(status_code=400, detail="poolName is required")
    res_arn = _pool_arn(reg, "*")
    tid = _enforce_cog(request, "cognito-idp:CreateUserPool", res_arn, reg)
    kw: dict[str, Any] = {"PoolName": name}
    if body.autoVerifiedAttributes:
        kw["AutoVerifiedAttributes"] = body.autoVerifiedAttributes
    if body.policies:
        kw["Policies"] = body.policies
    cog = boto_client("cognito-idp", region=reg)
    try:
        resp = cog.create_user_pool(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    formatted = _format_pool(resp["UserPool"], reg)
    _log_cog(request, "CreateUserPool", formatted["arn"], reg, tid, {"poolName": name})
    return formatted


@router.get("/pools/{pool_id}")
async def describe_user_pool(pool_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:DescribeUserPool", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        resp = cog.describe_user_pool(UserPoolId=pool_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "DescribeUserPool", res_arn, reg, tid, {"userPoolId": pool_id})
    return _format_pool(resp["UserPool"], reg)


@router.delete("/pools/{pool_id}")
async def delete_user_pool(pool_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:DeleteUserPool", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        cog.delete_user_pool(UserPoolId=pool_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "DeleteUserPool", res_arn, reg, tid, {"userPoolId": pool_id})
    return {"deleted": True, "userPoolId": pool_id}


@router.get("/pools/{pool_id}/clients")
async def list_app_clients(pool_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:ListUserPoolClients", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        items = cog.list_user_pool_clients(UserPoolId=pool_id, MaxResults=60).get(
            "UserPoolClients", []
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "ListUserPoolClients", res_arn, reg, tid, {"userPoolId": pool_id})
    return {
        "userPoolId": pool_id,
        "clients": [
            {
                "clientId": c.get("ClientId", ""),
                "clientName": c.get("ClientName", ""),
                "userPoolId": c.get("UserPoolId", pool_id),
            }
            for c in items
        ],
    }


class CreateAppClientReq(BaseModel):
    clientName: str = Field(..., min_length=1, max_length=128)
    generateSecret: bool = False
    explicitAuthFlows: list[str] = Field(
        default=[
            "ALLOW_USER_PASSWORD_AUTH",
            "ALLOW_ADMIN_USER_PASSWORD_AUTH",
            "ALLOW_REFRESH_TOKEN_AUTH",
        ],
        min_length=1,
        max_length=10,
    )

    @field_validator("explicitAuthFlows")
    @classmethod
    def _validate_auth_flows(cls, flows: list[str]) -> list[str]:
        invalid = [f for f in flows if f not in _ALLOWED_EXPLICIT_AUTH_FLOWS]
        if invalid:
            raise ValueError(
                f"Invalid explicitAuthFlows: {invalid}. Allowed: {sorted(_ALLOWED_EXPLICIT_AUTH_FLOWS)}"
            )
        return flows


@router.post("/pools/{pool_id}/clients")
async def create_app_client(
    pool_id: str, body: CreateAppClientReq, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:CreateUserPoolClient", res_arn, reg)
    cname = body.clientName.strip()
    if not cname:
        raise HTTPException(status_code=400, detail="clientName is required")
    cog = boto_client("cognito-idp", region=reg)
    try:
        resp = cog.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=cname,
            GenerateSecret=bool(body.generateSecret),
            ExplicitAuthFlows=body.explicitAuthFlows,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    c = resp["UserPoolClient"]
    # Never log ClientSecret in CloudTrail
    _log_cog(
        request,
        "CreateUserPoolClient",
        res_arn,
        reg,
        tid,
        {"userPoolId": pool_id, "clientName": cname, "generateSecret": bool(body.generateSecret)},
    )
    out: dict[str, Any] = {
        "clientId": c.get("ClientId", ""),
        "clientName": c.get("ClientName", cname),
        "userPoolId": c.get("UserPoolId", pool_id),
        "hasSecret": bool(c.get("ClientSecret")),
        "explicitAuthFlows": c.get("ExplicitAuthFlows") or [],
    }
    if c.get("ClientSecret"):
        out["clientSecret"] = c["ClientSecret"]
    return out


@router.delete("/pools/{pool_id}/clients/{client_id}")
async def delete_app_client(pool_id: str, client_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:DeleteUserPoolClient", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        cog.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(
        request,
        "DeleteUserPoolClient",
        res_arn,
        reg,
        tid,
        {"userPoolId": pool_id, "clientId": client_id},
    )
    return {"deleted": True, "userPoolId": pool_id, "clientId": client_id}


@router.get("/pools/{pool_id}/users")
async def list_users(pool_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:ListUsers", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        users = cog.list_users(UserPoolId=pool_id, Limit=60).get("Users", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "ListUsers", res_arn, reg, tid, {"userPoolId": pool_id})
    return {"userPoolId": pool_id, "users": [_format_user(u) for u in users]}


class CreateUserReq(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    email: str | None = Field(default=None, max_length=256)
    temporaryPassword: str | None = Field(default=None, max_length=256)
    emailVerified: bool = True
    permanent: bool = False


@router.post("/pools/{pool_id}/users")
async def create_user(pool_id: str, body: CreateUserReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:AdminCreateUser", res_arn, reg)
    if body.permanent and body.temporaryPassword:
        _enforce_cog(request, "cognito-idp:AdminSetUserPassword", res_arn, reg)
    username = body.username.strip()
    if not username:
        raise HTTPException(status_code=400, detail="username is required")
    attrs: list[dict[str, str]] = []
    if body.email:
        attrs.append({"Name": "email", "Value": body.email.strip()})
        attrs.append({"Name": "email_verified", "Value": "true" if body.emailVerified else "false"})
    kw: dict[str, Any] = {
        "UserPoolId": pool_id,
        "Username": username,
        "MessageAction": "SUPPRESS",
    }
    if attrs:
        kw["UserAttributes"] = attrs
    if body.temporaryPassword:
        kw["TemporaryPassword"] = body.temporaryPassword

    cog = boto_client("cognito-idp", region=reg)
    try:
        resp = cog.admin_create_user(**kw)
        if body.permanent and body.temporaryPassword:
            cog.admin_set_user_password(
                UserPoolId=pool_id,
                Username=username,
                Password=body.temporaryPassword,
                Permanent=True,
            )
            resp["User"] = cog.admin_get_user(UserPoolId=pool_id, Username=username)
            resp["User"]["Attributes"] = resp["User"].get("UserAttributes", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    # Never log temporaryPassword or password in CloudTrail
    _log_cog(
        request,
        "AdminCreateUser",
        res_arn,
        reg,
        tid,
        {
            "userPoolId": pool_id,
            "username": username,
            "email": body.email,
            "permanent": bool(body.permanent),
        },
    )
    return _format_user(resp["User"])


class SetPasswordReq(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)
    permanent: bool = True


@router.post("/pools/{pool_id}/users/{username}/password")
async def set_user_password(
    pool_id: str, username: str, body: SetPasswordReq, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:AdminSetUserPassword", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        cog.admin_set_user_password(
            UserPoolId=pool_id,
            Username=username,
            Password=body.password,
            Permanent=bool(body.permanent),
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(
        request,
        "AdminSetUserPassword",
        res_arn,
        reg,
        tid,
        {"userPoolId": pool_id, "username": username, "permanent": bool(body.permanent)},
    )
    return {"updated": True, "userPoolId": pool_id, "username": username, "permanent": bool(body.permanent)}


@router.delete("/pools/{pool_id}/users/{username}")
async def delete_user(pool_id: str, username: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:AdminDeleteUser", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        cog.admin_delete_user(UserPoolId=pool_id, Username=username)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "AdminDeleteUser", res_arn, reg, tid, {"userPoolId": pool_id, "username": username})
    return {"deleted": True, "userPoolId": pool_id, "username": username}


@router.get("/pools/{pool_id}/groups")
async def list_groups(pool_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:ListGroups", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        groups = cog.list_groups(UserPoolId=pool_id, Limit=60).get("Groups", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "ListGroups", res_arn, reg, tid, {"userPoolId": pool_id})
    return {"userPoolId": pool_id, "groups": [_format_group(g) for g in groups]}


class CreateGroupReq(BaseModel):
    groupName: str = Field(..., min_length=1, max_length=128)
    description: str = Field(default="", max_length=2048)
    precedence: int | None = Field(default=None, ge=0, le=2147483647)


@router.post("/pools/{pool_id}/groups")
async def create_group(pool_id: str, body: CreateGroupReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:CreateGroup", res_arn, reg)
    gname = body.groupName.strip()
    if not gname:
        raise HTTPException(status_code=400, detail="groupName is required")
    kw: dict[str, Any] = {
        "GroupName": gname,
        "UserPoolId": pool_id,
        "Description": body.description,
    }
    if body.precedence is not None:
        kw["Precedence"] = int(body.precedence)
    cog = boto_client("cognito-idp", region=reg)
    try:
        resp = cog.create_group(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(request, "CreateGroup", res_arn, reg, tid, {"userPoolId": pool_id, "groupName": gname})
    return _format_group(resp["Group"])


@router.delete("/pools/{pool_id}/groups/{group_name}")
async def delete_group(pool_id: str, group_name: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:DeleteGroup", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        cog.delete_group(GroupName=group_name, UserPoolId=pool_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(
        request,
        "DeleteGroup",
        res_arn,
        reg,
        tid,
        {"userPoolId": pool_id, "groupName": group_name},
    )
    return {"deleted": True, "userPoolId": pool_id, "groupName": group_name}


class GroupMemberReq(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)


@router.post("/pools/{pool_id}/groups/{group_name}/users")
async def add_user_to_group(
    pool_id: str, group_name: str, body: GroupMemberReq, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:AdminAddUserToGroup", res_arn, reg)
    username = body.username.strip()
    if not username:
        raise HTTPException(status_code=400, detail="username is required")
    cog = boto_client("cognito-idp", region=reg)
    try:
        cog.admin_add_user_to_group(
            UserPoolId=pool_id, Username=username, GroupName=group_name
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(
        request,
        "AdminAddUserToGroup",
        res_arn,
        reg,
        tid,
        {"userPoolId": pool_id, "groupName": group_name, "username": username},
    )
    return {"added": True, "userPoolId": pool_id, "groupName": group_name, "username": username}


@router.delete("/pools/{pool_id}/groups/{group_name}/users/{username}")
async def remove_user_from_group(
    pool_id: str, group_name: str, username: str, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    tid = _enforce_cog(request, "cognito-idp:AdminRemoveUserFromGroup", res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    try:
        cog.admin_remove_user_from_group(
            UserPoolId=pool_id, Username=username, GroupName=group_name
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cog(
        request,
        "AdminRemoveUserFromGroup",
        res_arn,
        reg,
        tid,
        {"userPoolId": pool_id, "groupName": group_name, "username": username},
    )
    return {"removed": True, "userPoolId": pool_id, "groupName": group_name, "username": username}


class TestAuthReq(BaseModel):
    clientId: str = Field(..., min_length=1, max_length=128)
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)
    authFlow: str = Field(default="ADMIN_USER_PASSWORD_AUTH", max_length=64)


@router.post("/pools/{pool_id}/auth")
async def test_auth(pool_id: str, body: TestAuthReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pool_arn(reg, pool_id)
    flow = body.authFlow.strip().upper()
    if flow not in ("ADMIN_USER_PASSWORD_AUTH", "USER_PASSWORD_AUTH"):
        raise HTTPException(
            status_code=400,
            detail="authFlow must be ADMIN_USER_PASSWORD_AUTH or USER_PASSWORD_AUTH",
        )
    iam_action = (
        "cognito-idp:InitiateAuth"
        if flow == "USER_PASSWORD_AUTH"
        else "cognito-idp:AdminInitiateAuth"
    )
    event_name = iam_action.split(":", 1)[1]
    tid = _enforce_cog(request, iam_action, res_arn, reg)
    cog = boto_client("cognito-idp", region=reg)
    auth_params: dict[str, str] = {
        "USERNAME": body.username.strip(),
        "PASSWORD": body.password,
    }
    try:
        # Compute SECRET_HASH server-side when the client has a secret (never returned or logged)
        client_meta = cog.describe_user_pool_client(
            UserPoolId=pool_id, ClientId=body.clientId
        ).get("UserPoolClient", {})
        csec = client_meta.get("ClientSecret")
        if csec:
            auth_params["SECRET_HASH"] = _compute_secret_hash(
                auth_params["USERNAME"], body.clientId, csec
            )
        # Moto 5.2.7 quirk: admin_initiate_auth rejects USER_PASSWORD_AUTH; route it to initiate_auth.
        if flow == "USER_PASSWORD_AUTH":
            resp = cog.initiate_auth(
                ClientId=body.clientId,
                AuthFlow="USER_PASSWORD_AUTH",
                AuthParameters=auth_params,
            )
        else:
            resp = cog.admin_initiate_auth(
                UserPoolId=pool_id,
                ClientId=body.clientId,
                AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                AuthParameters=auth_params,
            )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))

    _log_cog(
        request,
        event_name,
        res_arn,
        reg,
        tid,
        {"userPoolId": pool_id, "clientId": body.clientId, "username": body.username, "authFlow": flow},
    )

    auth_res = resp.get("AuthenticationResult")
    if auth_res:
        id_tok = auth_res.get("IdToken")
        acc_tok = auth_res.get("AccessToken")
        return {
            "authenticated": True,
            "authFlow": flow,
            "challengeName": None,
            "tokenType": auth_res.get("TokenType", "Bearer"),
            "expiresIn": auth_res.get("ExpiresIn"),
            "idTokenClaims": _decode_jwt_claims(id_tok),
            "accessTokenClaims": _decode_jwt_claims(acc_tok),
            "hasIdToken": bool(id_tok),
            "hasAccessToken": bool(acc_tok),
            "hasRefreshToken": bool(auth_res.get("RefreshToken")),
        }

    return {
        "authenticated": False,
        "authFlow": flow,
        "challengeName": resp.get("ChallengeName"),
        "challengeParameters": resp.get("ChallengeParameters") or {},
        "hasSession": bool(resp.get("Session")),
    }
