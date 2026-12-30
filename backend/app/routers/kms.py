from __future__ import annotations

import base64
import json
import re
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/kms", tags=["kms"])


def _enforce_kms(request: Request, action: str, key_arn: str, region: str, allow_root_recovery: bool = False) -> str:
    principal = get_req_principal(request)
    allow_root = principal == settings.root_arn
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=key_arn,
        region=region,
        source="console",
        allow_root_implicit=allow_root,
    )
    if res.decision != "ALLOWED" and not (allow_root and allow_root_recovery):
        record_event(
            event_source="kms.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region=region,
            principal_arn=principal,
            resource_arn=key_arn,
            decision=res.decision,
            error_code="AccessDeniedException",
            error_message=f"Denied {action} on {key_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDeniedException",
                "message": f"User: {principal} is not authorized to perform: {action} on resource: {key_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


def _log(request: Request, event_name: str, region: str, resource_arn: str, trace_id: str | None = None) -> None:
    record_event(
        event_source="kms.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
    )


@router.get("/keys")
async def list_keys(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    kms = boto_client("kms", region=reg)
    aliases_by_key: dict[str, list[str]] = {}
    for al in kms.list_aliases().get("Aliases", []):
        tid = al.get("TargetKeyId")
        if tid:
            aliases_by_key.setdefault(tid, []).append(al["AliasName"])

    out = []
    for k in kms.list_keys().get("Keys", []):
        kid = k["KeyId"]
        try:
            meta = kms.describe_key(KeyId=kid)["KeyMetadata"]
            pol = None
            try:
                pol = json.loads(kms.get_key_policy(KeyId=kid, PolicyName="default")["Policy"])
            except ClientError:
                pass
            out.append(
                {
                    "keyId": kid,
                    "arn": meta["Arn"],
                    "description": meta.get("Description", ""),
                    "keyState": meta.get("KeyState", "Enabled"),
                    "enabled": meta.get("Enabled", True),
                    "keyUsage": meta.get("KeyUsage", "ENCRYPT_DECRYPT"),
                    "keyManager": meta.get("KeyManager", "CUSTOMER"),
                    "aliases": aliases_by_key.get(kid, []),
                    "creationDate": meta["CreationDate"].isoformat() if meta.get("CreationDate") else None,
                    "policy": pol,
                }
            )
        except ClientError:
            continue
    return {"region": reg, "keys": out}


class CreateKeyReq(BaseModel):
    description: str = ""
    alias: str = ""
    policy: dict[str, Any] | None = None


_KMS_ALIAS_RE = re.compile(r"^alias/[a-zA-Z0-9/_-]+$")


@router.post("/keys")
async def create_key(body: CreateKeyReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_kms(request, "kms:CreateKey", f"arn:aws:kms:{reg}:{settings.account_id}:*", reg)
    kms = boto_client("kms", region=reg)
    alias_name = ""
    if body.alias:
        alias_name = body.alias if body.alias.startswith("alias/") else f"alias/{body.alias}"
        if (
            len(alias_name) > 256
            or not _KMS_ALIAS_RE.match(alias_name)
            or alias_name.startswith("alias/aws/")
        ):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Invalid KMS alias name '{alias_name}'. Must match ^alias/[a-zA-Z0-9/_-]+$, "
                    "be <= 256 characters, and not start with 'alias/aws/'."
                ),
            )
        try:
            for page in kms.get_paginator("list_aliases").paginate():
                for al in page.get("Aliases", []):
                    if al.get("AliasName") == alias_name:
                        raise HTTPException(
                            status_code=409,
                            detail=f"KMS alias already exists: {alias_name}",
                        )
        except ClientError as e:
            raise HTTPException(status_code=400, detail=str(e))
    pol = body.policy or {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnableRootPermissions",
                "Effect": "Allow",
                "Principal": {"AWS": settings.root_arn},
                "Action": "kms:*",
                "Resource": "*",
            }
        ],
    }
    try:
        meta = kms.create_key(Description=body.description, Policy=json.dumps(pol))["KeyMetadata"]
        if alias_name:
            kms.create_alias(AliasName=alias_name, TargetKeyId=meta["KeyId"])
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "CreateKey", reg, meta["Arn"], tid)
    return {"keyId": meta["KeyId"], "arn": meta["Arn"]}


class KeyPolicyReq(BaseModel):
    policy: dict[str, Any]


@router.put("/keys/{key_id}/policy")
async def update_key_policy(key_id: str, body: KeyPolicyReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    kms = boto_client("kms", region=reg)
    try:
        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    except ClientError as e:
        raise HTTPException(status_code=404, detail=str(e))
    tid = _enforce_kms(request, "kms:PutKeyPolicy", meta["Arn"], reg, allow_root_recovery=True)
    try:
        kms.put_key_policy(KeyId=key_id, PolicyName="default", Policy=json.dumps(body.policy))
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "PutKeyPolicy", reg, meta["Arn"], tid)
    return {"updated": True}


@router.post("/keys/{key_id}/toggle")
async def toggle_key(key_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    kms = boto_client("kms", region=reg)
    try:
        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    except ClientError as e:
        err_code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in err_code else 400, detail=str(e))
    if meta.get("Enabled"):
        tid = _enforce_kms(request, "kms:DisableKey", meta["Arn"], reg)
        kms.disable_key(KeyId=key_id)
        _log(request, "DisableKey", reg, meta["Arn"], tid)
        return {"enabled": False}
    tid = _enforce_kms(request, "kms:EnableKey", meta["Arn"], reg, allow_root_recovery=True)
    kms.enable_key(KeyId=key_id)
    _log(request, "EnableKey", reg, meta["Arn"], tid)
    return {"enabled": True}


class EncryptReq(BaseModel):
    plaintext: str


@router.post("/keys/{key_id}/encrypt")
async def encrypt_data(key_id: str, body: EncryptReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    kms = boto_client("kms", region=reg)
    try:
        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    except ClientError as e:
        err_code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in err_code else 400, detail=str(e))
    tid = _enforce_kms(request, "kms:Encrypt", meta["Arn"], reg)
    try:
        resp = kms.encrypt(KeyId=key_id, Plaintext=body.plaintext.encode("utf-8"))
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "Encrypt", reg, meta["Arn"], tid)
    return {"ciphertextBlob": base64.b64encode(resp["CiphertextBlob"]).decode("ascii"), "keyId": resp["KeyId"]}


class DecryptReq(BaseModel):
    ciphertextBlob: str


@router.post("/keys/{key_id}/decrypt")
async def decrypt_data(key_id: str, body: DecryptReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    kms = boto_client("kms", region=reg)
    try:
        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    except ClientError as e:
        err_code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in err_code else 400, detail=str(e))
    tid = _enforce_kms(request, "kms:Decrypt", meta["Arn"], reg)
    try:
        blob = base64.b64decode(body.ciphertextBlob)
        resp = kms.decrypt(CiphertextBlob=blob, KeyId=key_id)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 ciphertext")
    _log(request, "Decrypt", reg, meta["Arn"], tid)
    return {"plaintext": resp["Plaintext"].decode("utf-8", errors="replace"), "keyId": resp["KeyId"]}
