from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/ssm", tags=["ssm"])

_VALID_PARAM_TYPES = {"String", "StringList", "SecureString"}
_REDACTED_VALUE = "[encrypted]"


def _param_arn(region: str, name: str) -> str:
    clean = name.strip().lstrip("/")
    if not clean:
        return f"arn:aws:ssm:{region}:{settings.account_id}:parameter/*"
    return f"arn:aws:ssm:{region}:{settings.account_id}:parameter/{clean}"


def _is_cmk_key_id(key_id: str | None) -> bool:
    if not key_id:
        return False
    return key_id != "alias/aws/ssm" and not key_id.endswith(":alias/aws/ssm")


def _paginate_describe_parameters(ssm: Any, **kwargs: Any) -> list[dict[str, Any]]:
    paginator = ssm.get_paginator("describe_parameters")
    items: list[dict[str, Any]] = []
    for page in paginator.paginate(**kwargs):
        items.extend(page.get("Parameters", []))
    return items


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
                "message": f"Unable to resolve KMS key metadata for '{key_id}'; failing closed ({exc.response.get('Error', {}).get('Code', 'ClientError')}).",
            },
        )


def _enforce(
    request: Request,
    event_source: str,
    action: str,
    resource_arn: str,
    region: str,
) -> str:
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
            event_source=event_source,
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


def _log_ssm(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="ssm.amazonaws.com",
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
    if "NotFound" in code:
        return 404
    if "AlreadyExists" in code:
        return 409
    return 400


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _lookup_param_key_id(ssm: Any, name: str) -> str | None:
    try:
        items = _paginate_describe_parameters(
            ssm, ParameterFilters=[{"Key": "Name", "Values": [name]}]
        )
    except ClientError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to inspect SSM parameter metadata for '{name}': {exc}",
        )
    if items:
        key_id = items[0].get("KeyId")
        if key_id or items[0].get("Type") != "SecureString":
            return key_id
    else:
        return None
    try:
        hist = ssm.get_parameter_history(Name=name, WithDecryption=False).get("Parameters", [])
        if hist:
            return hist[-1].get("KeyId")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if "ParameterNotFound" in code:
            return None
        raise HTTPException(
            status_code=500,
            detail=f"Failed to inspect SSM parameter history metadata for '{name}': {exc}",
        )
    return None


def _mask_if_encrypted(param_type: str, value: str | None, with_decryption: bool) -> tuple[str | None, bool, bool]:
    """Moto 5.2.7 embeds plaintext inside 'kms:<key>:<value>' when WithDecryption=False — never leak it."""
    if param_type == "SecureString" and not with_decryption:
        return _REDACTED_VALUE, True, False
    if param_type == "SecureString":
        return value, True, True
    return value, False, False


@router.get("/parameters")
async def list_parameters(
    request: Request,
    prefix: str = "",
    path: str = "",
    recursive: bool = True,
    withDecryption: bool = False,
) -> dict[str, Any]:
    reg = get_req_region(request)
    ssm = boto_client("ssm", region=reg)

    if path:
        clean_path = path if path.startswith("/") else f"/{path}"
        res_arn = _param_arn(reg, clean_path)
        tid = _enforce(request, "ssm.amazonaws.com", "ssm:GetParametersByPath", res_arn, reg)
        # Paginate parameter metadata (fail closed on lookup error) before any decryption
        meta_by_name: dict[str, dict[str, Any]] = {}
        try:
            for meta in _paginate_describe_parameters(ssm):
                meta_by_name[meta.get("Name", "")] = meta
        except ClientError as e:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to inspect SSM parameter metadata: {e}",
            )
        try:
            items = ssm.get_parameters_by_path(
                Path=clean_path,
                Recursive=recursive,
                WithDecryption=False,
            ).get("Parameters", [])
        except ClientError as e:
            raise HTTPException(status_code=_client_error_status(e), detail=str(e))
        if withDecryption:
            for p in items:
                if p.get("Type") == "SecureString":
                    key_id = (meta_by_name.get(p.get("Name", "")) or {}).get("KeyId")
                    if _is_cmk_key_id(key_id):
                        kms_arn = _resolve_kms_arn(key_id, reg)
                        _enforce(request, "kms.amazonaws.com", "kms:Decrypt", kms_arn, reg)
            try:
                items = ssm.get_parameters_by_path(
                    Path=clean_path,
                    Recursive=recursive,
                    WithDecryption=True,
                ).get("Parameters", [])
            except ClientError as e:
                raise HTTPException(status_code=_client_error_status(e), detail=str(e))
        out = []
        for p in items:
            ptype = p.get("Type", "String")
            val, enc, dec = _mask_if_encrypted(ptype, p.get("Value"), withDecryption)
            meta = meta_by_name.get(p.get("Name", ""), {})
            out.append(
                {
                    "name": p.get("Name", ""),
                    "arn": p.get("ARN") or _param_arn(reg, p.get("Name", "")),
                    "type": ptype,
                    "value": val,
                    "encrypted": enc,
                    "decrypted": dec,
                    "description": meta.get("Description", ""),
                    "keyId": meta.get("KeyId"),
                    "version": p.get("Version", 1),
                    "tier": meta.get("Tier", "Standard"),
                    "dataType": p.get("DataType", "text"),
                    "lastModifiedDate": _iso(p.get("LastModifiedDate")),
                }
            )
        _log_ssm(
            request,
            "GetParametersByPath",
            res_arn,
            reg,
            tid,
            {"path": clean_path, "recursive": recursive, "withDecryption": withDecryption},
        )
        return {"region": reg, "parameters": out}

    res_arn = _param_arn(reg, "*")
    tid = _enforce(request, "ssm.amazonaws.com", "ssm:DescribeParameters", res_arn, reg)
    try:
        items = _paginate_describe_parameters(ssm)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    if prefix:
        items = [p for p in items if p.get("Name", "").startswith(prefix)]
    out = [
        {
            "name": p.get("Name", ""),
            "arn": _param_arn(reg, p.get("Name", "")),
            "type": p.get("Type", "String"),
            "description": p.get("Description", ""),
            "keyId": p.get("KeyId"),
            "version": p.get("Version", 1),
            "tier": p.get("Tier", "Standard"),
            "dataType": p.get("DataType", "text"),
            "lastModifiedDate": _iso(p.get("LastModifiedDate")),
        }
        for p in items
    ]
    _log_ssm(request, "DescribeParameters", res_arn, reg, tid, {"prefix": prefix} if prefix else None)
    return {"region": reg, "parameters": out}


@router.get("/parameters/value")
async def get_parameter(
    request: Request,
    name: str,
    withDecryption: bool = False,
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _param_arn(reg, name)
    tid = _enforce(request, "ssm.amazonaws.com", "ssm:GetParameter", res_arn, reg)
    ssm = boto_client("ssm", region=reg)
    key_id = _lookup_param_key_id(ssm, name)
    # Check existence and parameter type before decrypt enforcement
    try:
        raw_param = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    ptype = raw_param.get("Type", "String")
    if ptype == "SecureString" and withDecryption and _is_cmk_key_id(key_id):
        kms_arn = _resolve_kms_arn(key_id, reg)
        _enforce(request, "kms.amazonaws.com", "kms:Decrypt", kms_arn, reg)
    if ptype == "SecureString" and withDecryption:
        try:
            raw_param = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
        except ClientError as e:
            raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    val, enc, dec = _mask_if_encrypted(ptype, raw_param.get("Value"), withDecryption)
    _log_ssm(
        request,
        "GetParameter",
        raw_param.get("ARN", res_arn),
        reg,
        tid,
        {"name": name, "type": ptype, "withDecryption": withDecryption},
    )
    return {
        "name": raw_param.get("Name", name),
        "arn": raw_param.get("ARN", res_arn),
        "type": ptype,
        "value": val,
        "encrypted": enc,
        "decrypted": dec,
        "keyId": key_id,
        "version": raw_param.get("Version", 1),
        "dataType": raw_param.get("DataType", "text"),
        "lastModifiedDate": _iso(raw_param.get("LastModifiedDate")),
    }


@router.get("/parameters/history")
async def get_parameter_history(
    request: Request,
    name: str,
    withDecryption: bool = False,
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _param_arn(reg, name)
    tid = _enforce(request, "ssm.amazonaws.com", "ssm:GetParameterHistory", res_arn, reg)
    ssm = boto_client("ssm", region=reg)
    try:
        raw_hist = ssm.get_parameter_history(Name=name, WithDecryption=False).get("Parameters", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    if withDecryption:
        for h in raw_hist:
            if h.get("Type") == "SecureString" and _is_cmk_key_id(h.get("KeyId")):
                kms_arn = _resolve_kms_arn(h["KeyId"], reg)
                _enforce(request, "kms.amazonaws.com", "kms:Decrypt", kms_arn, reg)
        try:
            raw_hist = ssm.get_parameter_history(Name=name, WithDecryption=True).get("Parameters", [])
        except ClientError as e:
            raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    out = []
    for h in raw_hist:
        ptype = h.get("Type", "String")
        val, enc, dec = _mask_if_encrypted(ptype, h.get("Value"), withDecryption)
        out.append(
            {
                "name": h.get("Name", name),
                "type": ptype,
                "keyId": h.get("KeyId"),
                "description": h.get("Description", ""),
                "value": val,
                "encrypted": enc,
                "decrypted": dec,
                "version": h.get("Version", 1),
                "tier": h.get("Tier", "Standard"),
                "dataType": h.get("DataType", "text"),
                "lastModifiedDate": _iso(h.get("LastModifiedDate")),
            }
        )
    _log_ssm(
        request,
        "GetParameterHistory",
        res_arn,
        reg,
        tid,
        {"name": name, "withDecryption": withDecryption, "count": len(out)},
    )
    return {"name": name, "history": out}


class PutParameterReq(BaseModel):
    name: str
    value: str
    type: str = "String"
    description: str = ""
    overwrite: bool = False
    keyId: str | None = None
    tier: str = "Standard"


@router.put("/parameters")
@router.post("/parameters")
async def put_parameter(body: PutParameterReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    if body.type not in _VALID_PARAM_TYPES:
        raise HTTPException(status_code=400, detail=f"type must be one of {sorted(_VALID_PARAM_TYPES)}")
    res_arn = _param_arn(reg, name)
    tid = _enforce(request, "ssm.amazonaws.com", "ssm:PutParameter", res_arn, reg)
    kw: dict[str, Any] = {
        "Name": name,
        "Value": body.value,
        "Type": body.type,
        "Overwrite": body.overwrite,
        "Tier": body.tier,
    }
    if body.description:
        kw["Description"] = body.description
    if body.type == "SecureString" and body.keyId:
        kw["KeyId"] = body.keyId
    ssm = boto_client("ssm", region=reg)
    try:
        resp = ssm.put_parameter(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    # Never log parameter values (especially SecureString) in CloudTrail
    _log_ssm(
        request,
        "PutParameter",
        res_arn,
        reg,
        tid,
        {"name": name, "type": body.type, "overwrite": body.overwrite, "keyId": body.keyId},
    )
    return {
        "name": name,
        "arn": res_arn,
        "type": body.type,
        "version": resp.get("Version", 1),
        "tier": resp.get("Tier", body.tier),
    }


@router.delete("/parameters")
async def delete_parameter(request: Request, name: str) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _param_arn(reg, name)
    tid = _enforce(request, "ssm.amazonaws.com", "ssm:DeleteParameter", res_arn, reg)
    ssm = boto_client("ssm", region=reg)
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ssm(request, "DeleteParameter", res_arn, reg, tid, {"name": name})
    return {"deleted": True, "name": name}
