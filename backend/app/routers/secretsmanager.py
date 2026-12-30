from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/secretsmanager", tags=["secretsmanager"])


def _resolve_secret_arn(secret_id: str, region: str) -> str:
    if not secret_id:
        return f"arn:aws:secretsmanager:{region}:{settings.account_id}:secret:*"
    if secret_id.startswith("arn:"):
        return secret_id
    sm = boto_client("secretsmanager", region=region)
    try:
        return sm.describe_secret(SecretId=secret_id)["ARN"]
    except ClientError:
        return f"arn:aws:secretsmanager:{region}:{settings.account_id}:secret:{secret_id}*"


def _is_cmk_kms_key_id(key_id: str | None) -> bool:
    if not key_id:
        return False
    s = str(key_id).strip()
    return bool(s) and s != "alias/aws/secretsmanager" and not s.endswith(":alias/aws/secretsmanager")


def _resolve_kms_arn(key_id: str, region: str) -> str:
    if key_id.startswith("arn:aws:kms:") and ":key/" in key_id:
        return key_id
    kms = boto_client("kms", region=region)
    try:
        return kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]
    except ClientError as exc:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDeniedException",
                "message": (
                    f"Unable to resolve KMS key metadata for '{key_id}'; failing closed "
                    f"({exc.response.get('Error', {}).get('Code', 'ClientError')})."
                ),
            },
        )


def _enforce_kms_decrypt(request: Request, kms_arn: str, region: str) -> str:
    principal = get_req_principal(request)
    allow_root = principal == settings.root_arn
    res = evaluate_live_access(
        principal_arn=principal,
        action="kms:Decrypt",
        resource_arn=kms_arn,
        region=region,
        source="console",
        allow_root_implicit=allow_root,
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source="kms.amazonaws.com",
            event_name="Decrypt",
            aws_region=region,
            principal_arn=principal,
            resource_arn=kms_arn,
            decision=res.decision,
            error_code="AccessDeniedException",
            error_message=f"Denied kms:Decrypt on {kms_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDeniedException",
                "message": f"User: {principal} is not authorized to perform: kms:Decrypt on resource: {kms_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


def _enforce_sm(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="secretsmanager.amazonaws.com",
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


def _log_sm(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="secretsmanager.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _client_error_status(err: ClientError) -> int:
    code = err.response.get("Error", {}).get("Code", "")
    if "ResourceNotFound" in code or "NotFound" in code:
        return 404
    if "ResourceExists" in code:
        return 409
    return 400


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _format_secret_meta(s: dict[str, Any]) -> dict[str, Any]:
    versions = s.get("VersionIdsToStages") or s.get("SecretVersionsToStages") or {}
    return {
        "arn": s.get("ARN", ""),
        "name": s.get("Name", ""),
        "description": s.get("Description", ""),
        "kmsKeyId": s.get("KmsKeyId"),
        "rotationEnabled": s.get("RotationEnabled", False),
        "rotationRules": s.get("RotationRules"),
        "lastRotatedDate": _iso(s.get("LastRotatedDate")),
        "lastChangedDate": _iso(s.get("LastChangedDate")),
        "lastAccessedDate": _iso(s.get("LastAccessedDate")),
        "createdDate": _iso(s.get("CreatedDate")),
        "deletedDate": _iso(s.get("DeletedDate")),
        "tags": s.get("Tags") or [],
        "versionIdsToStages": versions,
    }


@router.get("/secrets")
async def list_secrets(request: Request, includePlannedDeletion: bool = False) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:secretsmanager:{reg}:{settings.account_id}:secret:*"
    tid = _enforce_sm(request, "secretsmanager:ListSecrets", res_arn, reg)
    sm = boto_client("secretsmanager", region=reg)
    try:
        kw: dict[str, Any] = {}
        if includePlannedDeletion:
            kw["IncludePlannedDeletion"] = True
        items = sm.list_secrets(**kw).get("SecretList", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_sm(request, "ListSecrets", res_arn, reg, tid)
    return {"region": reg, "secrets": [_format_secret_meta(s) for s in items]}


@router.get("/secrets/detail")
async def describe_secret(request: Request, secretId: str) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _resolve_secret_arn(secretId, reg)
    tid = _enforce_sm(request, "secretsmanager:DescribeSecret", res_arn, reg)
    sm = boto_client("secretsmanager", region=reg)
    try:
        meta = sm.describe_secret(SecretId=secretId)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    actual_arn = meta.get("ARN", res_arn)
    _log_sm(request, "DescribeSecret", actual_arn, reg, tid, {"secretId": secretId})
    return _format_secret_meta(meta)


@router.get("/secrets/value")
async def get_secret_value(
    request: Request,
    secretId: str,
    versionId: str = "",
    versionStage: str = "",
) -> dict[str, Any]:
    """Explicit secret reveal action. Always enforced by IAM and logged in CloudTrail (value redacted)."""
    reg = get_req_region(request)
    res_arn = _resolve_secret_arn(secretId, reg)
    tid = _enforce_sm(request, "secretsmanager:GetSecretValue", res_arn, reg)
    sm = boto_client("secretsmanager", region=reg)
    try:
        meta = sm.describe_secret(SecretId=secretId)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    kms_key_id = meta.get("KmsKeyId")
    if _is_cmk_kms_key_id(kms_key_id):
        kms_arn = _resolve_kms_arn(str(kms_key_id), reg)
        _enforce_kms_decrypt(request, kms_arn, reg)
    kw: dict[str, Any] = {"SecretId": secretId}
    if versionId:
        kw["VersionId"] = versionId
    if versionStage:
        kw["VersionStage"] = versionStage
    try:
        val = sm.get_secret_value(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    actual_arn = val.get("ARN", res_arn)
    # Never log SecretString / SecretBinary into CloudTrail
    _log_sm(
        request,
        "GetSecretValue",
        actual_arn,
        reg,
        tid,
        {"secretId": secretId, "versionId": val.get("VersionId"), "revealed": True},
    )
    secret_str = val.get("SecretString")
    parsed_kv = None
    if secret_str:
        try:
            maybe = json.loads(secret_str)
            if isinstance(maybe, dict):
                parsed_kv = maybe
        except json.JSONDecodeError:
            parsed_kv = None
    return {
        "arn": actual_arn,
        "name": val.get("Name", secretId),
        "versionId": val.get("VersionId"),
        "versionStages": val.get("VersionStages", []),
        "secretString": secret_str,
        "secretKeyValues": parsed_kv,
        "createdDate": _iso(val.get("CreatedDate")),
    }


class CreateSecretReq(BaseModel):
    name: str
    description: str = ""
    secretString: str | None = None
    secretKeyValues: dict[str, Any] | None = None
    kmsKeyId: str | None = None
    tags: list[dict[str, str]] = []


@router.post("/secrets")
async def create_secret(body: CreateSecretReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    res_arn = f"arn:aws:secretsmanager:{reg}:{settings.account_id}:secret:{name}*"
    tid = _enforce_sm(request, "secretsmanager:CreateSecret", res_arn, reg)
    if body.secretKeyValues is not None:
        secret_val = json.dumps(body.secretKeyValues)
    elif body.secretString is not None:
        secret_val = body.secretString
    else:
        raise HTTPException(status_code=400, detail="Provide secretString or secretKeyValues")
    kw: dict[str, Any] = {
        "Name": name,
        "Description": body.description,
        "SecretString": secret_val,
    }
    if body.kmsKeyId:
        kw["KmsKeyId"] = body.kmsKeyId
    if body.tags:
        kw["Tags"] = [{"Key": t["key"], "Value": t["value"]} for t in body.tags if "key" in t and "value" in t]
    sm = boto_client("secretsmanager", region=reg)
    try:
        resp = sm.create_secret(**kw)
        meta = sm.describe_secret(SecretId=resp["ARN"])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_sm(request, "CreateSecret", resp["ARN"], reg, tid, {"name": name, "kmsKeyId": body.kmsKeyId})
    out = _format_secret_meta(meta)
    out["versionId"] = resp.get("VersionId")
    return out


class PutSecretValueReq(BaseModel):
    secretId: str
    secretString: str | None = None
    secretKeyValues: dict[str, Any] | None = None


@router.put("/secrets/value")
async def put_secret_value(body: PutSecretValueReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _resolve_secret_arn(body.secretId, reg)
    tid = _enforce_sm(request, "secretsmanager:PutSecretValue", res_arn, reg)
    if body.secretKeyValues is not None:
        secret_val = json.dumps(body.secretKeyValues)
    elif body.secretString is not None:
        secret_val = body.secretString
    else:
        raise HTTPException(status_code=400, detail="Provide secretString or secretKeyValues")
    sm = boto_client("secretsmanager", region=reg)
    try:
        resp = sm.put_secret_value(SecretId=body.secretId, SecretString=secret_val)
        meta = sm.describe_secret(SecretId=body.secretId)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_sm(request, "PutSecretValue", resp["ARN"], reg, tid, {"secretId": body.secretId, "versionId": resp.get("VersionId")})
    return {
        "arn": resp["ARN"],
        "name": resp.get("Name", body.secretId),
        "versionId": resp.get("VersionId"),
        "versionStages": resp.get("VersionStages", []),
        "versionIdsToStages": meta.get("VersionIdsToStages", {}),
    }


class RotateSecretReq(BaseModel):
    secretId: str
    automaticallyAfterDays: int | None = None


@router.post("/secrets/rotate")
async def rotate_secret(body: RotateSecretReq, request: Request) -> dict[str, Any]:
    """Simulate secret rotation cleanly with zero external Lambda calls (AWSCURRENT/AWSPREVIOUS)."""
    reg = get_req_region(request)
    res_arn = _resolve_secret_arn(body.secretId, reg)
    tid = _enforce_sm(request, "secretsmanager:RotateSecret", res_arn, reg)
    kw: dict[str, Any] = {
        "SecretId": body.secretId,
        "RotateImmediately": False,
    }
    if body.automaticallyAfterDays is not None:
        kw["RotationRules"] = {"AutomaticallyAfterDays": max(1, min(int(body.automaticallyAfterDays), 1000))}
    sm = boto_client("secretsmanager", region=reg)
    try:
        resp = sm.rotate_secret(**kw)
        meta = sm.describe_secret(SecretId=body.secretId)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    actual_arn = resp.get("ARN", res_arn)
    _log_sm(
        request,
        "RotateSecret",
        actual_arn,
        reg,
        tid,
        {"secretId": body.secretId, "versionId": resp.get("VersionId"), "simulated": True},
    )
    return {
        "rotated": True,
        "arn": actual_arn,
        "name": resp.get("Name", body.secretId),
        "versionId": resp.get("VersionId"),
        "versionIdsToStages": meta.get("VersionIdsToStages", {}),
    }


@router.delete("/secrets")
async def delete_secret(
    request: Request,
    secretId: str,
    forceDelete: bool = False,
    recoveryWindowInDays: int = 7,
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _resolve_secret_arn(secretId, reg)
    tid = _enforce_sm(request, "secretsmanager:DeleteSecret", res_arn, reg)
    sm = boto_client("secretsmanager", region=reg)
    kw: dict[str, Any] = {"SecretId": secretId}
    if forceDelete:
        kw["ForceDeleteWithoutRecovery"] = True
    else:
        kw["RecoveryWindowInDays"] = max(7, min(int(recoveryWindowInDays), 30))
    try:
        resp = sm.delete_secret(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    actual_arn = resp.get("ARN", res_arn)
    _log_sm(
        request,
        "DeleteSecret",
        actual_arn,
        reg,
        tid,
        {"secretId": secretId, "forceDelete": forceDelete},
    )
    return {
        "deleted": True,
        "arn": actual_arn,
        "name": resp.get("Name", secretId),
        "forceDelete": forceDelete,
        "deletionDate": _iso(resp.get("DeletionDate")),
    }
