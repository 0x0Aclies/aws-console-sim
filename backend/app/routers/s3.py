from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Literal

from botocore.exceptions import ClientError, ParamValidationError
from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ..cloudtrail import record_event
from ..config import SUPPORTED_REGIONS, settings
from ..db import delete_s3_request_payment, get_s3_request_payment, set_s3_request_payment
from ..iam_collector import check_s3_public_policy_blocked, evaluate_live_access
from ..iam_engine import is_bucket_policy_public
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/s3", tags=["s3"])

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")
_AP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$")
_MRAP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$")
_CONFIG_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
_VPC_ID_RE = re.compile(r"^vpc-[a-z0-9]+$")
_KMS_KEY_ID_RE = re.compile(
    r"^(?:"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|alias/[a-zA-Z0-9/_-]{1,256}"
    r"|arn:aws:kms:[a-z0-9-]+:[0-9]{12}:(?:key|alias)/[a-zA-Z0-9/_-]{1,256}"
    r")$"
)
_VALID_REGIONS = {r["code"] for r in SUPPORTED_REGIONS}
_VALID_CORS_METHODS = frozenset({"GET", "PUT", "HEAD", "POST", "DELETE"})
_MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def _s3_err_status(exc: ClientError) -> int:
    code = exc.response.get("Error", {}).get("Code", "")
    if code.startswith("NoSuch") or "NotFound" in code or code == "404":
        return 404
    return 400


def _validate_bucket_name(bucket: str) -> None:
    if not _BUCKET_RE.match(bucket):
        raise HTTPException(
            status_code=400,
            detail="Invalid bucket name. Must be 3-63 chars, lowercase letters, numbers, dots, or hyphens.",
        )


def _clean_object_key(key: str) -> str:
    if not key or key.startswith("/") or "\\" in key:
        raise HTTPException(status_code=400, detail="Invalid object key")
    if ".." in key.split("/"):
        raise HTTPException(status_code=400, detail="Invalid object key")
    return key


def _validate_ap_name(name: str, label: str = "access point") -> None:
    if not _AP_NAME_RE.match(name):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {label} name. Must be 3-50 chars, lowercase letters, numbers, or hyphens.",
        )


def _validate_config_id(config_id: str) -> None:
    if not _CONFIG_ID_RE.match(config_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid Storage Lens configuration ID. Must be 1-64 alphanumeric, '.', '_', or '-' chars.",
        )
_ALLOWED_UPLOAD_ORIGINS = {
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
}


def _enforce_s3(
    request: Request,
    action: str,
    resource_arn: str,
    region: str | None = None,
    allow_root_recovery: bool = False,
) -> str:
    principal = get_req_principal(request)
    reg = region or get_req_region(request)
    allow_root = principal == settings.root_arn
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=resource_arn,
        region=reg,
        source="console",
        allow_root_implicit=allow_root,
    )
    if res.decision != "ALLOWED" and not (allow_root and allow_root_recovery):
        record_event(
            event_source="s3.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region=reg,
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


def _log_s3(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict | None = None,
) -> None:
    record_event(
        event_source="s3.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _bucket_region(bucket: str) -> str:
    s3 = boto_client("s3", region="us-east-1")
    try:
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
        return loc or "us-east-1"
    except ClientError:
        return "us-east-1"


def _compute_access_summary(bpa: dict[str, bool] | None, policy_doc: dict[str, Any] | None) -> str:
    pol_public = is_bucket_policy_public(policy_doc)
    all_bpa = bool(
        bpa
        and bpa.get("BlockPublicAcls")
        and bpa.get("IgnorePublicAcls")
        and bpa.get("BlockPublicPolicy")
        and bpa.get("RestrictPublicBuckets")
    )
    if pol_public and not (bpa and bpa.get("RestrictPublicBuckets")):
        return "Public"
    if all_bpa:
        return "Buckets and objects not public"
    return "Objects can be public"


@router.get("/buckets")
async def list_buckets(request: Request) -> dict[str, Any]:
    s3 = boto_client("s3", region="us-east-1")
    out = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        reg = _bucket_region(name)
        bs3 = boto_client("s3", region=reg)
        bpa = None
        try:
            bpa = bs3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code != "NoSuchPublicAccessBlockConfiguration":
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "AccessDenied",
                        "message": f"Cannot verify Public Access Block configuration ({err_code}). Failing closed.",
                        "decision": "EXPLICIT_DENY",
                    },
                )
        policy_doc = None
        try:
            policy_doc = json.loads(bs3.get_bucket_policy(Bucket=name)["Policy"])
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code != "NoSuchBucketPolicy":
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "AccessDenied",
                        "message": f"Cannot verify bucket policy ({err_code}). Failing closed.",
                        "decision": "EXPLICIT_DENY",
                    },
                )
        out.append(
            {
                "name": name,
                "arn": f"arn:aws:s3:::{name}",
                "region": reg,
                "creationDate": b["CreationDate"].isoformat(),
                "accessSummary": _compute_access_summary(bpa, policy_doc),
                "hasPublicPolicy": is_bucket_policy_public(policy_doc),
                "bpaAllEnabled": bool(
                    bpa
                    and bpa.get("BlockPublicAcls")
                    and bpa.get("IgnorePublicAcls")
                    and bpa.get("BlockPublicPolicy")
                    and bpa.get("RestrictPublicBuckets")
                ),
            }
        )
    return {"buckets": out}


class CreateBucketReq(BaseModel):
    name: str
    region: str | None = None
    blockPublicAccess: bool = True
    versioning: bool = False


@router.post("/buckets")
async def create_bucket(body: CreateBucketReq, request: Request) -> dict[str, Any]:
    if not _BUCKET_RE.match(body.name):
        raise HTTPException(
            status_code=400,
            detail="Invalid bucket name. Must be 3-63 chars, lowercase letters, numbers, dots, or hyphens.",
        )
    reg = body.region or get_req_region(request)
    tid = _enforce_s3(request, "s3:CreateBucket", f"arn:aws:s3:::{body.name}", reg)
    s3 = boto_client("s3", region=reg)
    kw: dict[str, Any] = {"Bucket": body.name}
    if reg != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": reg}
    try:
        s3.create_bucket(**kw)
        if body.blockPublicAccess:
            s3.put_public_access_block(
                Bucket=body.name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
        if body.versioning:
            s3.put_bucket_versioning(
                Bucket=body.name, VersioningConfiguration={"Status": "Enabled"}
            )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "CreateBucket", f"arn:aws:s3:::{body.name}", reg, tid, {"bucket": body.name})
    return {"name": body.name, "arn": f"arn:aws:s3:::{body.name}", "region": reg}


def _can_read_s3_subresource(principal: str, action: str, resource_arn: str, region: str) -> bool:
    try:
        res = evaluate_live_access(
            principal_arn=principal,
            action=action,
            resource_arn=resource_arn,
            region=region,
            source="console",
            record_trace=False,
            allow_root_implicit=(principal == settings.root_arn),
        )
        return res.decision == "ALLOWED"
    except Exception:
        return False


@router.get("/buckets/{bucket}")
async def get_bucket_detail(bucket: str, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.head_bucket(Bucket=bucket)
    except ClientError:
        raise HTTPException(status_code=404, detail=f"Bucket not found: {bucket}")
    principal = get_req_principal(request)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    can_bpa = _can_read_s3_subresource(principal, "s3:GetBucketPublicAccessBlock", bucket_arn, reg)
    can_policy = _can_read_s3_subresource(principal, "s3:GetBucketPolicy", bucket_arn, reg)
    can_encryption = _can_read_s3_subresource(principal, "s3:GetEncryptionConfiguration", bucket_arn, reg)
    can_tags = _can_read_s3_subresource(principal, "s3:GetBucketTagging", bucket_arn, reg)

    bpa = {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    if can_bpa:
        try:
            cfg = bs3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
            bpa = {
                "BlockPublicAcls": bool(cfg.get("BlockPublicAcls", False)),
                "IgnorePublicAcls": bool(cfg.get("IgnorePublicAcls", False)),
                "BlockPublicPolicy": bool(cfg.get("BlockPublicPolicy", False)),
                "RestrictPublicBuckets": bool(cfg.get("RestrictPublicBuckets", False)),
            }
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code != "NoSuchPublicAccessBlockConfiguration":
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "AccessDenied",
                        "message": f"Cannot verify Public Access Block configuration ({err_code}). Failing closed.",
                        "decision": "EXPLICIT_DENY",
                    },
                )
    policy_doc = None
    if can_policy:
        try:
            policy_doc = json.loads(bs3.get_bucket_policy(Bucket=bucket)["Policy"])
        except ClientError as e:
            err_code = e.response.get("Error", {}).get("Code", "")
            if err_code != "NoSuchBucketPolicy":
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "AccessDenied",
                        "message": f"Cannot verify bucket policy ({err_code}). Failing closed.",
                        "decision": "EXPLICIT_DENY",
                    },
                )
    versioning = "Disabled"
    try:
        versioning = bs3.get_bucket_versioning(Bucket=bucket).get("Status", "Disabled")
    except ClientError:
        pass
    encryption = None
    if can_encryption:
        try:
            enc_rules = bs3.get_bucket_encryption(Bucket=bucket).get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            if enc_rules:
                encryption = enc_rules[0].get("ApplyServerSideEncryptionByDefault", {})
        except ClientError:
            encryption = {"SSEAlgorithm": "AES256"}
    tags = []
    if can_tags:
        try:
            tags = bs3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
        except ClientError:
            pass
    return {
        "name": bucket,
        "arn": bucket_arn,
        "region": reg,
        "publicAccessBlock": bpa,
        "bucketPolicy": policy_doc,
        "hasPublicPolicy": is_bucket_policy_public(policy_doc) if can_policy else False,
        "accessSummary": _compute_access_summary(bpa, policy_doc),
        "versioning": versioning,
        "encryption": encryption,
        "tags": tags,
    }


@router.delete("/buckets/{bucket}")
async def delete_bucket(bucket: str, request: Request, force: bool = False) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:DeleteBucket", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        if force:
            # Delete all current objects (paginated)
            paginator = bs3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket):
                for o in page.get("Contents", []):
                    bs3.delete_object(Bucket=bucket, Key=o["Key"])
            # Delete all object versions and delete markers if versioned (paginated)
            ver_paginator = bs3.get_paginator("list_object_versions")
            for page in ver_paginator.paginate(Bucket=bucket):
                for v in page.get("Versions", []):
                    bs3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
                for dm in page.get("DeleteMarkers", []):
                    bs3.delete_object(Bucket=bucket, Key=dm["Key"], VersionId=dm["VersionId"])
        bs3.delete_bucket(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    delete_s3_request_payment(bucket)
    _log_s3(request, "DeleteBucket", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"deleted": True, "bucket": bucket}


@router.get("/buckets/{bucket}/objects")
async def list_objects(bucket: str, prefix: str = "", request: Request = None) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    if request:
        _enforce_s3(request, "s3:ListBucket", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        kw: dict[str, Any] = {"Bucket": bucket}
        if prefix:
            kw["Prefix"] = prefix
        resp = bs3.list_objects_v2(**kw)
        objs = [
            {
                "key": o["Key"],
                "size": o["Size"],
                "lastModified": o["LastModified"].isoformat(),
                "etag": o.get("ETag", "").strip('"'),
                "storageClass": o.get("StorageClass", "STANDARD"),
            }
            for o in resp.get("Contents", [])
        ]
        return {"bucket": bucket, "objects": objs}
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))


class PutObjectTextReq(BaseModel):
    key: str
    content: str
    contentType: str = "text/plain"


@router.post("/buckets/{bucket}/objects")
async def put_object_text(bucket: str, body: PutObjectTextReq, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    clean_key = body.key.lstrip("/")
    if not clean_key or "\\" in body.key or ".." in clean_key.split("/"):
        raise HTTPException(status_code=400, detail="Invalid object key")
    tid = _enforce_s3(request, "s3:PutObject", f"arn:aws:s3:::{bucket}/{clean_key}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_object(
            Bucket=bucket,
            Key=clean_key,
            Body=body.content.encode("utf-8"),
            ContentType=body.contentType,
        )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "PutObject", f"arn:aws:s3:::{bucket}/{clean_key}", reg, tid, {"key": clean_key})
    return {"uploaded": True, "bucket": bucket, "key": clean_key}


@router.post("/buckets/{bucket}/upload")
async def upload_object_file(
    bucket: str,
    request: Request,
    file: UploadFile = File(...),
    prefix: str = Form(""),
) -> dict[str, Any]:
    # CSRF defense: require custom X-Sim-Principal-Arn header OR matching local Origin
    origin = request.headers.get("origin")
    has_custom_hdr = bool(request.headers.get("x-sim-principal-arn"))
    if not has_custom_hdr and (not origin or origin not in _ALLOWED_UPLOAD_ORIGINS):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: upload requires X-Sim-Principal-Arn header or matching local Origin.",
        )

    reg = _bucket_region(bucket)
    raw_filename = (file.filename or "upload.bin").replace("\\", "/")
    if any(seg in ("..", ".") for seg in raw_filename.split("/") if seg != ""):
        raise HTTPException(status_code=400, detail="Invalid filename")
    filename = raw_filename.split("/")[-1]
    if not filename or filename in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid filename")

    norm_prefix = prefix.replace("\\", "/").strip("/")
    if norm_prefix and any(seg in ("..", ".") for seg in norm_prefix.split("/") if seg != ""):
        raise HTTPException(status_code=400, detail="Invalid prefix")

    key = f"{norm_prefix}/{filename}" if norm_prefix else filename
    tid = _enforce_s3(request, "s3:PutObject", f"arn:aws:s3:::{bucket}/{key}", reg)
    content = await file.read(_MAX_UPLOAD_BYTES + 1)
    if len(content) > _MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the 10 MB limit.")
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_object(
            Bucket=bucket,
            Key=key,
            Body=content,
            ContentType=file.content_type or "application/octet-stream",
        )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "PutObject", f"arn:aws:s3:::{bucket}/{key}", reg, tid, {"key": key, "size": len(content)})
    return {"uploaded": True, "bucket": bucket, "key": key, "size": len(content)}


@router.get("/buckets/{bucket}/object")
async def preview_object(bucket: str, key: str, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetObject", f"arn:aws:s3:::{bucket}/{key}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        obj = bs3.get_object(Bucket=bucket, Key=key)
        raw = obj["Body"].read(512 * 1024)
        ct = obj.get("ContentType", "application/octet-stream")
        is_text = ct.startswith("text/") or "json" in ct or "xml" in ct or "yaml" in ct or key.endswith((".txt", ".json", ".yaml", ".yml", ".md", ".csv", ".log"))
        text_preview = None
        if is_text:
            try:
                text_preview = raw.decode("utf-8")
            except UnicodeDecodeError:
                text_preview = raw.decode("latin-1", errors="replace")
        _log_s3(request, "GetObject", f"arn:aws:s3:::{bucket}/{key}", reg, tid, {"key": key})
        return {
            "bucket": bucket,
            "key": key,
            "contentType": ct,
            "size": obj.get("ContentLength", len(raw)),
            "etag": obj.get("ETag", "").strip('"'),
            "lastModified": obj["LastModified"].isoformat() if obj.get("LastModified") else None,
            "isText": is_text,
            "textPreview": text_preview,
        }
    except ClientError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/buckets/{bucket}/object/download")
async def download_object(bucket: str, key: str, request: Request) -> Response:
    reg = _bucket_region(bucket)
    _enforce_s3(request, "s3:GetObject", f"arn:aws:s3:::{bucket}/{key}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        obj = bs3.get_object(Bucket=bucket, Key=key)
        raw = obj["Body"].read()
        safe_name = key.split("/")[-1].replace('"', "").replace("\r", "").replace("\n", "")
        # Force attachment + nosniff to prevent stored XSS in browser preview/download
        return Response(
            content=raw,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    except ClientError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.delete("/buckets/{bucket}/object")
async def delete_object(bucket: str, key: str, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:DeleteObject", f"arn:aws:s3:::{bucket}/{key}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.delete_object(Bucket=bucket, Key=key)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "DeleteObject", f"arn:aws:s3:::{bucket}/{key}", reg, tid, {"key": key})
    return {"deleted": True, "key": key}


class BpaReq(BaseModel):
    BlockPublicAcls: bool
    IgnorePublicAcls: bool
    BlockPublicPolicy: bool
    RestrictPublicBuckets: bool


@router.put("/buckets/{bucket}/public-access-block")
async def update_bpa(bucket: str, body: BpaReq, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketPublicAccessBlock", f"arn:aws:s3:::{bucket}", reg, allow_root_recovery=True)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=body.model_dump(),
        )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "PutBucketPublicAccessBlock", f"arn:aws:s3:::{bucket}", reg, tid, body.model_dump())
    return {"updated": True, "publicAccessBlock": body.model_dump()}


class BucketPolicyReq(BaseModel):
    policy: dict[str, Any]


@router.put("/buckets/{bucket}/policy")
async def put_bucket_policy(bucket: str, body: BucketPolicyReq, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketPolicy", f"arn:aws:s3:::{bucket}", reg, allow_root_recovery=True)
    bs3 = boto_client("s3", region=reg)
    # Enforce OR of account-level and bucket-level BlockPublicPolicy when applying a public bucket policy
    blocked, block_msg = check_s3_public_policy_blocked(body.policy, bucket=bucket, region=reg)
    if blocked:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDenied",
                "message": block_msg,
                "decision": "EXPLICIT_DENY",
            },
        )
    try:
        bs3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(body.policy))
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "PutBucketPolicy", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"updated": True}


@router.delete("/buckets/{bucket}/policy")
async def delete_bucket_policy(bucket: str, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:DeleteBucketPolicy", f"arn:aws:s3:::{bucket}", reg, allow_root_recovery=True)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.delete_bucket_policy(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "DeleteBucketPolicy", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"deleted": True}


class VersioningReq(BaseModel):
    enabled: bool


@router.put("/buckets/{bucket}/versioning")
async def set_versioning(bucket: str, body: VersioningReq, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketVersioning", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    status = "Enabled" if body.enabled else "Suspended"
    try:
        bs3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": status})
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "PutBucketVersioning", f"arn:aws:s3:::{bucket}", reg, tid, {"status": status})
    return {"status": status}


# ---------------------------------------------------------------------------
# Account-Level Block Public Access (s3control via Moto 5.2.7)
# ---------------------------------------------------------------------------


@router.get("/account-bpa")
async def get_account_bpa(request: Request) -> dict[str, Any]:
    reg = "us-east-1"
    tid = _enforce_s3(request, "s3:GetAccountPublicAccessBlock", "*", reg)
    s3c = boto_client("s3control", region=reg)
    default_cfg = {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    try:
        raw = s3c.get_public_access_block(AccountId=settings.account_id)["PublicAccessBlockConfiguration"]
        cfg = {
            "BlockPublicAcls": bool(raw.get("BlockPublicAcls", False)),
            "IgnorePublicAcls": bool(raw.get("IgnorePublicAcls", False)),
            "BlockPublicPolicy": bool(raw.get("BlockPublicPolicy", False)),
            "RestrictPublicBuckets": bool(raw.get("RestrictPublicBuckets", False)),
        }
        configured = True
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchPublicAccessBlockConfiguration":
            cfg = default_cfg
            configured = False
        else:
            raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "GetAccountPublicAccessBlock", "*", reg, tid, {"accountId": settings.account_id})
    return {
        "accountId": settings.account_id,
        "configured": configured,
        "backend": "moto-s3control",
        "publicAccessBlock": cfg,
    }


@router.put("/account-bpa")
async def put_account_bpa(body: BpaReq, request: Request) -> dict[str, Any]:
    reg = "us-east-1"
    tid = _enforce_s3(request, "s3:PutAccountPublicAccessBlock", "*", reg, allow_root_recovery=True)
    s3c = boto_client("s3control", region=reg)
    payload = body.model_dump()
    try:
        s3c.put_public_access_block(
            AccountId=settings.account_id,
            PublicAccessBlockConfiguration=payload,
        )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "PutAccountPublicAccessBlock", "*", reg, tid, payload)
    return {
        "updated": True,
        "accountId": settings.account_id,
        "configured": True,
        "backend": "moto-s3control",
        "publicAccessBlock": payload,
    }


# ---------------------------------------------------------------------------
# Bucket Lifecycle Configuration
# ---------------------------------------------------------------------------


def _serialize_lifecycle_rule(rule: dict[str, Any]) -> dict[str, Any]:
    out = dict(rule)
    exp = out.get("Expiration")
    if isinstance(exp, dict) and exp.get("Date") is not None and hasattr(exp["Date"], "isoformat"):
        out["Expiration"] = {**exp, "Date": exp["Date"].isoformat()}
    transitions = out.get("Transitions")
    if isinstance(transitions, list):
        norm_t = []
        for t in transitions:
            if isinstance(t, dict) and t.get("Date") is not None and hasattr(t["Date"], "isoformat"):
                norm_t.append({**t, "Date": t["Date"].isoformat()})
            else:
                norm_t.append(t)
        out["Transitions"] = norm_t
    return out


class LifecycleConfigReq(BaseModel):
    rules: list[dict[str, Any]] = Field(..., min_length=1, max_length=100)


@router.get("/buckets/{bucket}/lifecycle")
async def get_bucket_lifecycle(bucket: str, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetLifecycleConfiguration", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        resp = bs3.get_bucket_lifecycle_configuration(Bucket=bucket)
        rules = [_serialize_lifecycle_rule(r) for r in resp.get("Rules", [])]
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchLifecycleConfiguration":
            rules = []
        elif code == "NoSuchBucket":
            raise HTTPException(status_code=404, detail=f"Bucket not found: {bucket}")
        else:
            raise HTTPException(status_code=400, detail=str(e))
    _log_s3(request, "GetBucketLifecycle", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "rules": rules}


@router.put("/buckets/{bucket}/lifecycle")
async def put_bucket_lifecycle(bucket: str, body: LifecycleConfigReq, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutLifecycleConfiguration", f"arn:aws:s3:::{bucket}", reg)
    normalized_rules: list[dict[str, Any]] = []
    for idx, raw_rule in enumerate(body.rules):
        if not isinstance(raw_rule, dict):
            raise HTTPException(status_code=400, detail=f"Lifecycle rule #{idx + 1} must be an object.")
        if "ID" in raw_rule:
            rule_id = raw_rule.get("ID")
            if not isinstance(rule_id, str) or not (1 <= len(rule_id) <= 255):
                raise HTTPException(
                    status_code=400,
                    detail=f"Lifecycle rule #{idx + 1} ID must be a string between 1 and 255 characters.",
                )
        if "Prefix" in raw_rule:
            prefix_val = raw_rule.get("Prefix")
            if not isinstance(prefix_val, str) or len(prefix_val) > 1024:
                raise HTTPException(
                    status_code=400,
                    detail=f"Lifecycle rule #{idx + 1} Prefix must be a string of at most 1024 characters.",
                )
        if "Filter" in raw_rule:
            flt = raw_rule.get("Filter")
            if not isinstance(flt, dict):
                raise HTTPException(
                    status_code=400,
                    detail=f"Lifecycle rule #{idx + 1} Filter must be an object.",
                )
            if "Prefix" in flt:
                fp = flt.get("Prefix")
                if not isinstance(fp, str) or len(fp) > 1024:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Lifecycle rule #{idx + 1} Filter.Prefix must be a string of at most 1024 characters.",
                    )
        if "Expiration" in raw_rule:
            exp = raw_rule.get("Expiration")
            if not isinstance(exp, dict):
                raise HTTPException(
                    status_code=400,
                    detail=f"Lifecycle rule #{idx + 1} Expiration must be an object.",
                )
            if "Days" in exp:
                days = exp.get("Days")
                if not isinstance(days, int) or isinstance(days, bool) or days < 1:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Lifecycle rule #{idx + 1} Expiration.Days must be an integer >= 1.",
                    )
        status = raw_rule.get("Status")
        if status not in ("Enabled", "Disabled"):
            raise HTTPException(
                status_code=400,
                detail=f"Lifecycle rule #{idx + 1} Status must be 'Enabled' or 'Disabled'.",
            )
        rule = dict(raw_rule)
        if "Filter" not in rule and "Prefix" not in rule:
            rule["Filter"] = {"Prefix": ""}
        normalized_rules.append(rule)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={"Rules": normalized_rules},
        )
    except ParamValidationError as e:
        raise HTTPException(status_code=400, detail=f"Invalid lifecycle rule configuration: {e}")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if code == "NoSuchBucket" else 400, detail=str(e))
    _log_s3(request, "PutBucketLifecycle", f"arn:aws:s3:::{bucket}", reg, tid, {"ruleCount": len(normalized_rules)})
    return {"updated": True, "bucket": bucket, "rules": normalized_rules}


@router.delete("/buckets/{bucket}/lifecycle")
async def delete_bucket_lifecycle(bucket: str, request: Request) -> dict[str, Any]:
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutLifecycleConfiguration", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.delete_bucket_lifecycle(Bucket=bucket)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if code == "NoSuchBucket" else 400, detail=str(e))
    _log_s3(request, "DeleteBucketLifecycle", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"deleted": True, "bucket": bucket}


# ---------------------------------------------------------------------------
# Wave 9: Bucket Properties
# ---------------------------------------------------------------------------


class TagItem(BaseModel):
    Key: str = Field(..., min_length=1, max_length=128)
    Value: str = Field("", max_length=256)


class WebsiteConfigReq(BaseModel):
    indexDocument: str = Field(..., min_length=1, max_length=256)
    errorDocument: str = Field("", max_length=256)


@router.get("/buckets/{bucket}/website")
async def get_bucket_website(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetBucketWebsite", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        resp = bs3.get_bucket_website(Bucket=bucket)
        index_doc = resp.get("IndexDocument", {}).get("Suffix", "")
        error_doc = resp.get("ErrorDocument", {}).get("Key", "")
        enabled = bool(index_doc)
        endpoint = f"http://{bucket}.s3-website-{reg}.amazonaws.com" if enabled else ""
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchWebsiteConfiguration":
            index_doc, error_doc, enabled, endpoint = "", "", False, ""
        else:
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "GetBucketWebsite", f"arn:aws:s3:::{bucket}", reg, tid)
    return {
        "bucket": bucket,
        "enabled": enabled,
        "indexDocument": index_doc,
        "errorDocument": error_doc,
        "endpoint": endpoint,
    }


@router.put("/buckets/{bucket}/website")
async def put_bucket_website(bucket: str, body: WebsiteConfigReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    if "\\" in body.indexDocument or ".." in body.indexDocument.split("/"):
        raise HTTPException(status_code=400, detail="Invalid indexDocument")
    if body.errorDocument and ("\\" in body.errorDocument or ".." in body.errorDocument.split("/")):
        raise HTTPException(status_code=400, detail="Invalid errorDocument")
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketWebsite", f"arn:aws:s3:::{bucket}", reg)
    cfg: dict[str, Any] = {"IndexDocument": {"Suffix": body.indexDocument}}
    if body.errorDocument:
        cfg["ErrorDocument"] = {"Key": body.errorDocument}
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=cfg)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    endpoint = f"http://{bucket}.s3-website-{reg}.amazonaws.com"
    _log_s3(
        request,
        "PutBucketWebsite",
        f"arn:aws:s3:::{bucket}",
        reg,
        tid,
        {"indexDocument": body.indexDocument, "errorDocument": body.errorDocument},
    )
    return {
        "updated": True,
        "bucket": bucket,
        "enabled": True,
        "indexDocument": body.indexDocument,
        "errorDocument": body.errorDocument,
        "endpoint": endpoint,
    }


@router.delete("/buckets/{bucket}/website")
async def delete_bucket_website(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:DeleteBucketWebsite", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.delete_bucket_website(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "DeleteBucketWebsite", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"deleted": True, "bucket": bucket}


class EncryptionConfigReq(BaseModel):
    sseAlgorithm: Literal["AES256", "aws:kms"]
    kmsMasterKeyId: str = Field("", max_length=2048)


@router.get("/buckets/{bucket}/encryption")
async def get_bucket_encryption(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetEncryptionConfiguration", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    sse_alg = "AES256"
    kms_key_id = ""
    try:
        resp = bs3.get_bucket_encryption(Bucket=bucket)
        rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        if rules:
            default = rules[0].get("ApplyServerSideEncryptionByDefault", {})
            sse_alg = str(default.get("SSEAlgorithm", "AES256"))
            kms_key_id = str(default.get("KMSMasterKeyID", "") or "")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code != "ServerSideEncryptionConfigurationNotFoundError":
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "GetBucketEncryption", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "sseAlgorithm": sse_alg, "kmsMasterKeyId": kms_key_id}


@router.put("/buckets/{bucket}/encryption")
async def put_bucket_encryption(bucket: str, body: EncryptionConfigReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutEncryptionConfiguration", f"arn:aws:s3:::{bucket}", reg)
    default_cfg: dict[str, str] = {"SSEAlgorithm": body.sseAlgorithm}
    kms_key_id = ""
    if body.sseAlgorithm == "aws:kms" and body.kmsMasterKeyId.strip():
        kms_key_id = body.kmsMasterKeyId.strip()
        if not _KMS_KEY_ID_RE.match(kms_key_id) or ".." in kms_key_id:
            raise HTTPException(
                status_code=400,
                detail="Invalid kmsMasterKeyId. Must be a KMS key UUID, alias/<name>, or arn:aws:kms:<region>:<account>:(key|alias)/<id>.",
            )
        default_cfg["KMSMasterKeyID"] = kms_key_id
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": default_cfg}]
            },
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(
        request,
        "PutBucketEncryption",
        f"arn:aws:s3:::{bucket}",
        reg,
        tid,
        {"sseAlgorithm": body.sseAlgorithm, "kmsMasterKeyId": kms_key_id},
    )
    return {
        "updated": True,
        "bucket": bucket,
        "sseAlgorithm": body.sseAlgorithm,
        "kmsMasterKeyId": kms_key_id,
    }


class BucketTagsReq(BaseModel):
    tags: list[TagItem] = Field(..., max_length=50)


@router.get("/buckets/{bucket}/tags")
async def get_bucket_tags(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetBucketTagging", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        tags = bs3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchTagSet":
            tags = []
        else:
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "GetBucketTagging", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "tags": tags}


@router.put("/buckets/{bucket}/tags")
async def put_bucket_tags(bucket: str, body: BucketTagsReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketTagging", f"arn:aws:s3:::{bucket}", reg)
    tag_set = [t.model_dump() for t in body.tags]
    bs3 = boto_client("s3", region=reg)
    try:
        if tag_set:
            bs3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag_set})
        else:
            try:
                bs3.delete_bucket_tagging(Bucket=bucket)
            except ClientError as inner:
                if inner.response.get("Error", {}).get("Code", "") != "NoSuchTagSet":
                    raise
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "PutBucketTagging", f"arn:aws:s3:::{bucket}", reg, tid, {"tagCount": len(tag_set)})
    return {"updated": True, "bucket": bucket, "tags": tag_set}


@router.delete("/buckets/{bucket}/tags")
async def delete_bucket_tags(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketTagging", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.delete_bucket_tagging(Bucket=bucket)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code != "NoSuchTagSet":
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "DeleteBucketTagging", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"deleted": True, "bucket": bucket}


class LoggingConfigReq(BaseModel):
    enabled: bool
    targetBucket: str = ""
    targetPrefix: str = Field("", max_length=512)
    grantLogDeliveryAcl: bool = True


@router.get("/buckets/{bucket}/logging")
async def get_bucket_logging(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetBucketLogging", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        resp = bs3.get_bucket_logging(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    le = resp.get("LoggingEnabled")
    _log_s3(request, "GetBucketLogging", f"arn:aws:s3:::{bucket}", reg, tid)
    return {
        "bucket": bucket,
        "enabled": bool(le),
        "targetBucket": le.get("TargetBucket", "") if le else "",
        "targetPrefix": le.get("TargetPrefix", "") if le else "",
    }


@router.put("/buckets/{bucket}/logging")
async def put_bucket_logging(bucket: str, body: LoggingConfigReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketLogging", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    if body.enabled:
        target_bucket = body.targetBucket.strip()
        if not target_bucket or not _BUCKET_RE.match(target_bucket):
            raise HTTPException(
                status_code=400,
                detail="Invalid targetBucket name for server access logging.",
            )
        if "\\" in body.targetPrefix or ".." in body.targetPrefix.split("/"):
            raise HTTPException(status_code=400, detail="Invalid targetPrefix.")
        try:
            bs3.head_bucket(Bucket=bucket)
        except ClientError as e:
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
        target_reg = _bucket_region(target_bucket)
        ts3 = boto_client("s3", region=target_reg)
        try:
            ts3.head_bucket(Bucket=target_bucket)
        except ClientError as e:
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
        if body.grantLogDeliveryAcl:
            acl_tid = _enforce_s3(request, "s3:PutBucketAcl", f"arn:aws:s3:::{target_bucket}", target_reg)
            try:
                ts3.put_bucket_acl(Bucket=target_bucket, ACL="log-delivery-write")
            except ClientError as e:
                raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
            _log_s3(
                request,
                "PutBucketAcl",
                f"arn:aws:s3:::{target_bucket}",
                target_reg,
                acl_tid,
                {"acl": "log-delivery-write"},
            )
        status_payload: dict[str, Any] = {
            "LoggingEnabled": {
                "TargetBucket": target_bucket,
                "TargetPrefix": body.targetPrefix,
            }
        }
        out_target = target_bucket
        out_prefix = body.targetPrefix
    else:
        status_payload = {}
        out_target = ""
        out_prefix = ""
    try:
        bs3.put_bucket_logging(Bucket=bucket, BucketLoggingStatus=status_payload)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(
        request,
        "PutBucketLogging",
        f"arn:aws:s3:::{bucket}",
        reg,
        tid,
        {"enabled": body.enabled, "targetBucket": out_target, "targetPrefix": out_prefix},
    )
    return {
        "updated": True,
        "bucket": bucket,
        "enabled": body.enabled,
        "targetBucket": out_target,
        "targetPrefix": out_prefix,
    }


class AccelerateConfigReq(BaseModel):
    enabled: bool


@router.get("/buckets/{bucket}/accelerate")
async def get_bucket_accelerate(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetAccelerateConfiguration", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        resp = bs3.get_bucket_accelerate_configuration(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    status = resp.get("Status") or "Suspended"
    if status not in ("Enabled", "Suspended"):
        status = "Suspended"
    _log_s3(request, "GetAccelerateConfiguration", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "status": status}


@router.put("/buckets/{bucket}/accelerate")
async def put_bucket_accelerate(bucket: str, body: AccelerateConfigReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutAccelerateConfiguration", f"arn:aws:s3:::{bucket}", reg)
    status = "Enabled" if body.enabled else "Suspended"
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_bucket_accelerate_configuration(
            Bucket=bucket,
            AccelerateConfiguration={"Status": status},
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "PutAccelerateConfiguration", f"arn:aws:s3:::{bucket}", reg, tid, {"status": status})
    return {"updated": True, "bucket": bucket, "status": status}


class RequestPaymentReq(BaseModel):
    payer: Literal["BucketOwner", "Requester"]


@router.get("/buckets/{bucket}/request-payment")
async def get_bucket_request_payment(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetBucketRequestPayment", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        resp = bs3.get_bucket_request_payment(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    # Moto 5.2.7 returns an empty <RequestPaymentConfiguration/> XML; fall back to SQLite mirror
    payer = resp.get("Payer") or get_s3_request_payment(bucket)
    if payer not in ("BucketOwner", "Requester"):
        payer = "BucketOwner"
    _log_s3(request, "GetBucketRequestPayment", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "payer": payer}


@router.put("/buckets/{bucket}/request-payment")
async def put_bucket_request_payment(bucket: str, body: RequestPaymentReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketRequestPayment", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.head_bucket(Bucket=bucket)
        bs3.put_bucket_request_payment(
            Bucket=bucket,
            RequestPaymentConfiguration={"Payer": body.payer},
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    set_s3_request_payment(bucket, body.payer)
    _log_s3(request, "PutBucketRequestPayment", f"arn:aws:s3:::{bucket}", reg, tid, {"payer": body.payer})
    return {"updated": True, "bucket": bucket, "payer": body.payer}


# ---------------------------------------------------------------------------
# Wave 9: Bucket Permissions (CORS & Object Ownership)
# ---------------------------------------------------------------------------


class CorsConfigReq(BaseModel):
    rules: list[dict[str, Any]] = Field(..., min_length=1, max_length=100)


@router.get("/buckets/{bucket}/cors")
async def get_bucket_cors(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetBucketCORS", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        rules = bs3.get_bucket_cors(Bucket=bucket).get("CORSRules", [])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchCORSConfiguration":
            rules = []
        else:
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "GetBucketCORS", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "rules": rules}


@router.put("/buckets/{bucket}/cors")
async def put_bucket_cors(bucket: str, body: CorsConfigReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketCORS", f"arn:aws:s3:::{bucket}", reg)
    for idx, rule in enumerate(body.rules):
        if not isinstance(rule, dict):
            raise HTTPException(status_code=400, detail=f"CORS rule #{idx + 1} must be an object.")
        methods = rule.get("AllowedMethods")
        if not isinstance(methods, list) or not methods or not all(
            isinstance(m, str) and m.upper() in _VALID_CORS_METHODS for m in methods
        ):
            raise HTTPException(
                status_code=400,
                detail=f"CORS rule #{idx + 1} AllowedMethods must be a non-empty list of GET/PUT/HEAD/POST/DELETE.",
            )
        origins = rule.get("AllowedOrigins")
        if not isinstance(origins, list) or not origins or not all(isinstance(o, str) and o for o in origins):
            raise HTTPException(
                status_code=400,
                detail=f"CORS rule #{idx + 1} AllowedOrigins must be a non-empty list of strings.",
            )
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": body.rules})
    except ParamValidationError as e:
        raise HTTPException(status_code=400, detail=f"Invalid CORS configuration: {e}")
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "PutBucketCORS", f"arn:aws:s3:::{bucket}", reg, tid, {"ruleCount": len(body.rules)})
    return {"updated": True, "bucket": bucket, "rules": body.rules}


@router.delete("/buckets/{bucket}/cors")
async def delete_bucket_cors(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketCORS", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.delete_bucket_cors(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "DeleteBucketCORS", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"deleted": True, "bucket": bucket}


class OwnershipControlsReq(BaseModel):
    objectOwnership: Literal["BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter"]


@router.get("/buckets/{bucket}/ownership")
async def get_bucket_ownership(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetBucketOwnershipControls", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    ownership = "BucketOwnerEnforced"
    try:
        resp = bs3.get_bucket_ownership_controls(Bucket=bucket)
        rules = resp.get("OwnershipControls", {}).get("Rules", [])
        if rules and rules[0].get("ObjectOwnership"):
            ownership = str(rules[0]["ObjectOwnership"])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code != "OwnershipControlsNotFoundError":
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "GetBucketOwnershipControls", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "objectOwnership": ownership}


@router.put("/buckets/{bucket}/ownership")
async def put_bucket_ownership(
    bucket: str, body: OwnershipControlsReq, request: Request
) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutBucketOwnershipControls", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        bs3.put_bucket_ownership_controls(
            Bucket=bucket,
            OwnershipControls={"Rules": [{"ObjectOwnership": body.objectOwnership}]},
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(
        request,
        "PutBucketOwnershipControls",
        f"arn:aws:s3:::{bucket}",
        reg,
        tid,
        {"objectOwnership": body.objectOwnership},
    )
    return {"updated": True, "bucket": bucket, "objectOwnership": body.objectOwnership}


# ---------------------------------------------------------------------------
# Wave 9: Objects Deep Operations
# ---------------------------------------------------------------------------


@router.get("/buckets/{bucket}/versions")
async def list_object_versions(bucket: str, request: Request, prefix: str = "") -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:ListBucketVersions", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        kw: dict[str, Any] = {"Bucket": bucket}
        if prefix:
            kw["Prefix"] = prefix
        resp = bs3.list_object_versions(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    items: list[dict[str, Any]] = []
    for v in resp.get("Versions", []):
        items.append(
            {
                "key": v["Key"],
                "versionId": v.get("VersionId", ""),
                "isLatest": bool(v.get("IsLatest", False)),
                "size": int(v.get("Size", 0)),
                "lastModified": v["LastModified"].isoformat() if v.get("LastModified") else "",
                "etag": v.get("ETag", "").strip('"'),
                "storageClass": v.get("StorageClass", "STANDARD"),
                "isDeleteMarker": False,
            }
        )
    for dm in resp.get("DeleteMarkers", []):
        items.append(
            {
                "key": dm["Key"],
                "versionId": dm.get("VersionId", ""),
                "isLatest": bool(dm.get("IsLatest", False)),
                "size": 0,
                "lastModified": dm["LastModified"].isoformat() if dm.get("LastModified") else "",
                "etag": "",
                "storageClass": "",
                "isDeleteMarker": True,
            }
        )
    items.sort(key=lambda x: (x["key"], not x["isLatest"], x["lastModified"]), reverse=False)
    _log_s3(request, "ListObjectVersions", f"arn:aws:s3:::{bucket}", reg, tid, {"prefix": prefix})
    return {"bucket": bucket, "versions": items}


@router.get("/buckets/{bucket}/multipart-uploads")
async def list_multipart_uploads(bucket: str, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:ListBucketMultipartUploads", f"arn:aws:s3:::{bucket}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        resp = bs3.list_multipart_uploads(Bucket=bucket)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    uploads = [
        {
            "key": u["Key"],
            "uploadId": u["UploadId"],
            "initiated": u["Initiated"].isoformat() if u.get("Initiated") else "",
            "storageClass": u.get("StorageClass", "STANDARD"),
        }
        for u in resp.get("Uploads", [])
    ]
    _log_s3(request, "ListBucketMultipartUploads", f"arn:aws:s3:::{bucket}", reg, tid)
    return {"bucket": bucket, "uploads": uploads}


class CopyObjectReq(BaseModel):
    sourceBucket: str
    sourceKey: str
    destinationKey: str


@router.post("/buckets/{bucket}/copy")
async def copy_object(bucket: str, body: CopyObjectReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    _validate_bucket_name(body.sourceBucket)
    clean_src = _clean_object_key(body.sourceKey)
    clean_dst = _clean_object_key(body.destinationKey)
    src_reg = _bucket_region(body.sourceBucket)
    dst_reg = _bucket_region(bucket)
    src_tid = _enforce_s3(request, "s3:GetObject", f"arn:aws:s3:::{body.sourceBucket}/{clean_src}", src_reg)
    tid = _enforce_s3(request, "s3:PutObject", f"arn:aws:s3:::{bucket}/{clean_dst}", dst_reg)
    bs3 = boto_client("s3", region=dst_reg)
    try:
        resp = bs3.copy_object(
            Bucket=bucket,
            Key=clean_dst,
            CopySource={"Bucket": body.sourceBucket, "Key": clean_src},
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    etag = resp.get("CopyObjectResult", {}).get("ETag", "").strip('"')
    _log_s3(
        request,
        "GetObject",
        f"arn:aws:s3:::{body.sourceBucket}/{clean_src}",
        src_reg,
        src_tid,
        {"sourceBucket": body.sourceBucket, "sourceKey": clean_src},
    )
    _log_s3(
        request,
        "CopyObject",
        f"arn:aws:s3:::{bucket}/{clean_dst}",
        dst_reg,
        tid,
        {"sourceBucket": body.sourceBucket, "sourceKey": clean_src, "destinationKey": clean_dst},
    )
    return {
        "copied": True,
        "sourceBucket": body.sourceBucket,
        "sourceKey": clean_src,
        "destinationBucket": bucket,
        "destinationKey": clean_dst,
        "etag": etag,
    }


@router.get("/buckets/{bucket}/object/tags")
async def get_object_tags(bucket: str, request: Request, key: str = Query(...)) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    clean_key = _clean_object_key(key)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:GetObjectTagging", f"arn:aws:s3:::{bucket}/{clean_key}", reg)
    bs3 = boto_client("s3", region=reg)
    try:
        tags = bs3.get_object_tagging(Bucket=bucket, Key=clean_key).get("TagSet", [])
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "GetObjectTagging", f"arn:aws:s3:::{bucket}/{clean_key}", reg, tid, {"key": clean_key})
    return {"bucket": bucket, "key": clean_key, "tags": tags}


class ObjectTagsReq(BaseModel):
    key: str
    tags: list[TagItem] = Field(..., max_length=10)


@router.put("/buckets/{bucket}/object/tags")
async def put_object_tags(bucket: str, body: ObjectTagsReq, request: Request) -> dict[str, Any]:
    _validate_bucket_name(bucket)
    clean_key = _clean_object_key(body.key)
    reg = _bucket_region(bucket)
    tid = _enforce_s3(request, "s3:PutObjectTagging", f"arn:aws:s3:::{bucket}/{clean_key}", reg)
    tag_set = [t.model_dump() for t in body.tags]
    bs3 = boto_client("s3", region=reg)
    try:
        if tag_set:
            bs3.put_object_tagging(Bucket=bucket, Key=clean_key, Tagging={"TagSet": tag_set})
        else:
            bs3.delete_object_tagging(Bucket=bucket, Key=clean_key)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(
        request,
        "PutObjectTagging",
        f"arn:aws:s3:::{bucket}/{clean_key}",
        reg,
        tid,
        {"key": clean_key, "tagCount": len(tag_set)},
    )
    return {"updated": True, "bucket": bucket, "key": clean_key, "tags": tag_set}


# ---------------------------------------------------------------------------
# Wave 9: S3Control — Access Points (regional)
# ---------------------------------------------------------------------------


_AP_BPA_KEYS = frozenset(
    {
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    }
)


def _format_bpa_cfg(raw: dict[str, Any]) -> dict[str, bool]:
    return {
        "BlockPublicAcls": bool(raw.get("BlockPublicAcls", False)),
        "IgnorePublicAcls": bool(raw.get("IgnorePublicAcls", False)),
        "BlockPublicPolicy": bool(raw.get("BlockPublicPolicy", False)),
        "RestrictPublicBuckets": bool(raw.get("RestrictPublicBuckets", False)),
    }


@router.get("/access-points")
async def list_access_points(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    principal = get_req_principal(request)
    tid = _enforce_s3(
        request,
        "s3:ListAccessPoints",
        f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/*",
        reg,
    )
    s3c = boto_client("s3control", region=reg)
    try:
        resp = s3c.list_access_points(AccountId=settings.account_id)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    out: list[dict[str, Any]] = []
    for ap in resp.get("AccessPointList", []):
        ap_name = ap["Name"]
        ap_arn = ap.get("AccessPointArn") or f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/{ap_name}"
        bpa = ap.get("PublicAccessBlockConfiguration")
        # Moto 5.2.7 omits PublicAccessBlockConfiguration from ListAccessPoints; fetch via
        # GetAccessPoint when permitted so callers see the persisted BPA settings.
        if bpa is None and _can_read_s3_subresource(principal, "s3:GetAccessPoint", ap_arn, reg):
            try:
                bpa = s3c.get_access_point(
                    AccountId=settings.account_id, Name=ap_name
                ).get("PublicAccessBlockConfiguration")
            except ClientError:
                bpa = None
        entry: dict[str, Any] = {
            "name": ap_name,
            "bucket": ap.get("Bucket", ""),
            "networkOrigin": ap.get("NetworkOrigin", "Internet"),
            "vpcId": (ap.get("VpcConfiguration") or {}).get("VpcId", ""),
            "accessPointArn": ap.get("AccessPointArn", ""),
            "alias": ap.get("Alias", ""),
        }
        if isinstance(bpa, dict) and bpa:
            entry["publicAccessBlock"] = _format_bpa_cfg(bpa)
        out.append(entry)
    _log_s3(
        request,
        "ListAccessPoints",
        f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/*",
        reg,
        tid,
    )
    return {"region": reg, "accessPoints": out}


class CreateAccessPointReq(BaseModel):
    name: str
    bucket: str
    networkOrigin: Literal["Internet", "VPC"] = "Internet"
    vpcId: str = ""
    publicAccessBlock: dict[str, bool] | None = None


@router.post("/access-points")
async def create_access_point(body: CreateAccessPointReq, request: Request) -> dict[str, Any]:
    _validate_ap_name(body.name, "access point")
    _validate_bucket_name(body.bucket)
    vpc_id = body.vpcId.strip()
    if body.networkOrigin == "VPC":
        if not vpc_id or not _VPC_ID_RE.match(vpc_id):
            raise HTTPException(
                status_code=400,
                detail="Valid vpcId (e.g. vpc-12345678) is required when networkOrigin is 'VPC'.",
            )
    bpa_cfg: dict[str, bool] | None = None
    if body.publicAccessBlock is not None:
        unknown = sorted(set(body.publicAccessBlock.keys()) - _AP_BPA_KEYS)
        if unknown:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid publicAccessBlock key(s): {', '.join(unknown)}",
            )
        if body.publicAccessBlock:
            bpa_cfg = {k: bool(v) for k, v in body.publicAccessBlock.items()}
    reg = get_req_region(request)
    ap_arn = f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/{body.name}"
    tid = _enforce_s3(request, "s3:CreateAccessPoint", ap_arn, reg)
    s3c = boto_client("s3control", region=reg)
    kw: dict[str, Any] = {
        "AccountId": settings.account_id,
        "Name": body.name,
        "Bucket": body.bucket,
    }
    if body.networkOrigin == "VPC":
        kw["VpcConfiguration"] = {"VpcId": vpc_id}
    if bpa_cfg is not None:
        kw["PublicAccessBlockConfiguration"] = bpa_cfg
    try:
        resp = s3c.create_access_point(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    persisted_bpa: dict[str, bool] | None = None
    if bpa_cfg is not None:
        try:
            raw_bpa = s3c.get_access_point(
                AccountId=settings.account_id, Name=body.name
            ).get("PublicAccessBlockConfiguration")
            persisted_bpa = _format_bpa_cfg(raw_bpa) if isinstance(raw_bpa, dict) else bpa_cfg
        except ClientError:
            persisted_bpa = bpa_cfg
    log_params: dict[str, Any] = {
        "name": body.name,
        "bucket": body.bucket,
        "networkOrigin": body.networkOrigin,
    }
    if persisted_bpa is not None:
        log_params["publicAccessBlock"] = persisted_bpa
    _log_s3(
        request,
        "CreateAccessPoint",
        resp.get("AccessPointArn") or ap_arn,
        reg,
        tid,
        log_params,
    )
    result: dict[str, Any] = {
        "created": True,
        "region": reg,
        "name": body.name,
        "bucket": body.bucket,
        "networkOrigin": body.networkOrigin,
        "vpcId": vpc_id if body.networkOrigin == "VPC" else "",
        "accessPointArn": resp.get("AccessPointArn", ap_arn),
        "alias": resp.get("Alias", ""),
    }
    if persisted_bpa is not None:
        result["publicAccessBlock"] = persisted_bpa
    return result


@router.delete("/access-points/{name}")
async def delete_access_point(name: str, request: Request) -> dict[str, Any]:
    _validate_ap_name(name, "access point")
    reg = get_req_region(request)
    ap_arn = f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/{name}"
    tid = _enforce_s3(request, "s3:DeleteAccessPoint", ap_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        s3c.delete_access_point(AccountId=settings.account_id, Name=name)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "DeleteAccessPoint", ap_arn, reg, tid, {"name": name})
    return {"deleted": True, "name": name, "region": reg}


@router.get("/access-points/{name}/policy")
async def get_access_point_policy(name: str, request: Request) -> dict[str, Any]:
    _validate_ap_name(name, "access point")
    reg = get_req_region(request)
    ap_arn = f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/{name}"
    tid = _enforce_s3(request, "s3:GetAccessPointPolicy", ap_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        resp = s3c.get_access_point_policy(AccountId=settings.account_id, Name=name)
        raw_pol = resp.get("Policy", "")
        policy = json.loads(raw_pol) if raw_pol else None
        has_policy = policy is not None
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchAccessPointPolicy":
            policy = None
            has_policy = False
        else:
            raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    except json.JSONDecodeError:
        policy = None
        has_policy = False
    _log_s3(request, "GetAccessPointPolicy", ap_arn, reg, tid, {"name": name})
    return {"name": name, "policy": policy, "hasPolicy": has_policy}


class AccessPointPolicyReq(BaseModel):
    policy: dict[str, Any]


@router.put("/access-points/{name}/policy")
async def put_access_point_policy(
    name: str, body: AccessPointPolicyReq, request: Request
) -> dict[str, Any]:
    _validate_ap_name(name, "access point")
    reg = get_req_region(request)
    ap_arn = f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/{name}"
    tid = _enforce_s3(request, "s3:PutAccessPointPolicy", ap_arn, reg)
    blocked, block_msg = check_s3_public_policy_blocked(
        body.policy, access_point_name=name, region=reg
    )
    if blocked:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDenied",
                "message": block_msg,
                "decision": "EXPLICIT_DENY",
            },
        )
    s3c = boto_client("s3control", region=reg)
    try:
        s3c.put_access_point_policy(
            AccountId=settings.account_id,
            Name=name,
            Policy=json.dumps(body.policy),
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "PutAccessPointPolicy", ap_arn, reg, tid, {"name": name})
    return {"updated": True, "name": name, "hasPolicy": True}


@router.delete("/access-points/{name}/policy")
async def delete_access_point_policy(name: str, request: Request) -> dict[str, Any]:
    _validate_ap_name(name, "access point")
    reg = get_req_region(request)
    ap_arn = f"arn:aws:s3:{reg}:{settings.account_id}:accesspoint/{name}"
    tid = _enforce_s3(request, "s3:DeleteAccessPointPolicy", ap_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        s3c.delete_access_point_policy(AccountId=settings.account_id, Name=name)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "DeleteAccessPointPolicy", ap_arn, reg, tid, {"name": name})
    return {"deleted": True, "name": name}


# ---------------------------------------------------------------------------
# Wave 9: S3Control — Multi-Region Access Points (us-east-1)
# ---------------------------------------------------------------------------


@router.get("/multi-region-access-points")
async def list_multi_region_access_points(request: Request) -> dict[str, Any]:
    reg = "us-east-1"
    res_arn = f"arn:aws:s3::{settings.account_id}:accesspoint/*"
    tid = _enforce_s3(request, "s3:ListMultiRegionAccessPoints", res_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        resp = s3c.list_multi_region_access_points(AccountId=settings.account_id)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    out: list[dict[str, Any]] = []
    for ap in resp.get("AccessPoints", []):
        alias = ap.get("Alias", "")
        created_at = ap.get("CreatedAt")
        out.append(
            {
                "name": ap.get("Name", ""),
                "alias": alias,
                "status": ap.get("Status", ""),
                "createdAt": created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at or ""),
                "regions": [
                    {"bucket": r.get("Bucket", ""), "region": r.get("Region", "us-east-1")}
                    for r in ap.get("Regions", [])
                ],
                "arn": ap.get("Arn") or f"arn:aws:s3::{settings.account_id}:accesspoint/{alias}",
            }
        )
    _log_s3(request, "ListMultiRegionAccessPoints", res_arn, reg, tid)
    return {"multiRegionAccessPoints": out}


class CreateMrapReq(BaseModel):
    name: str
    buckets: list[str] = Field(..., min_length=1, max_length=20)


@router.post("/multi-region-access-points")
async def create_multi_region_access_point(body: CreateMrapReq, request: Request) -> dict[str, Any]:
    if not _MRAP_NAME_RE.match(body.name):
        raise HTTPException(
            status_code=400,
            detail="Invalid Multi-Region Access Point name. Must be 3-50 lowercase alphanumeric or hyphen chars.",
        )
    for b in body.buckets:
        _validate_bucket_name(b)
    reg = "us-east-1"
    res_arn = f"arn:aws:s3::{settings.account_id}:accesspoint/{body.name}"
    tid = _enforce_s3(request, "s3:CreateMultiRegionAccessPoint", res_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        resp = s3c.create_multi_region_access_point(
            AccountId=settings.account_id,
            Details={
                "Name": body.name,
                "Regions": [{"Bucket": b} for b in body.buckets],
            },
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(
        request,
        "CreateMultiRegionAccessPoint",
        res_arn,
        reg,
        tid,
        {"name": body.name, "buckets": body.buckets},
    )
    return {
        "created": True,
        "name": body.name,
        "buckets": body.buckets,
        "requestTokenArn": resp.get("RequestTokenARN", ""),
    }


@router.delete("/multi-region-access-points/{name}")
async def delete_multi_region_access_point(name: str, request: Request) -> dict[str, Any]:
    if not _MRAP_NAME_RE.match(name):
        raise HTTPException(
            status_code=400,
            detail="Invalid Multi-Region Access Point name.",
        )
    reg = "us-east-1"
    res_arn = f"arn:aws:s3::{settings.account_id}:accesspoint/{name}"
    tid = _enforce_s3(request, "s3:DeleteMultiRegionAccessPoint", res_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        resp = s3c.delete_multi_region_access_point(
            AccountId=settings.account_id,
            Details={"Name": name},
        )
    except NotImplementedError as e:
        raise HTTPException(status_code=501, detail=str(e))
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "DeleteMultiRegionAccessPoint", res_arn, reg, tid, {"name": name})
    return {
        "deleted": True,
        "name": name,
        "requestTokenArn": resp.get("RequestTokenARN", ""),
    }


# ---------------------------------------------------------------------------
# Wave 9: S3Control — Storage Lens (us-east-1)
# ---------------------------------------------------------------------------


@router.get("/storage-lens")
async def list_storage_lens_configs(request: Request) -> dict[str, Any]:
    reg = "us-east-1"
    res_arn = f"arn:aws:s3:{reg}:{settings.account_id}:storage-lens/*"
    tid = _enforce_s3(request, "s3:ListStorageLensConfigurations", res_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        resp = s3c.list_storage_lens_configurations(AccountId=settings.account_id)
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    configs = [
        {
            "id": item["Id"],
            "storageLensArn": item.get("StorageLensArn", ""),
            "isEnabled": bool(item.get("IsEnabled", False)),
            "homeRegion": item.get("HomeRegion", reg),
        }
        for item in resp.get("StorageLensConfigurationList", [])
    ]
    _log_s3(request, "ListStorageLensConfigurations", res_arn, reg, tid)
    return {"configurations": configs}


@router.get("/storage-lens/{config_id}")
async def get_storage_lens_config(config_id: str, request: Request) -> dict[str, Any]:
    _validate_config_id(config_id)
    reg = "us-east-1"
    res_arn = f"arn:aws:s3:{reg}:{settings.account_id}:storage-lens/{config_id}"
    tid = _enforce_s3(request, "s3:GetStorageLensConfiguration", res_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        resp = s3c.get_storage_lens_configuration(
            ConfigId=config_id, AccountId=settings.account_id
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "GetStorageLensConfiguration", res_arn, reg, tid, {"id": config_id})
    return {"id": config_id, "configuration": resp.get("StorageLensConfiguration", {})}


class StorageLensReq(BaseModel):
    id: str | None = None
    isEnabled: bool = True
    includeRegions: list[str] | None = Field(default=None, max_length=50)


@router.put("/storage-lens/{config_id}")
async def put_storage_lens_config(
    config_id: str, body: StorageLensReq, request: Request
) -> dict[str, Any]:
    _validate_config_id(config_id)
    if body.id is not None and body.id != config_id:
        raise HTTPException(status_code=400, detail="Body 'id' must match URL config_id.")
    if body.includeRegions is not None:
        bad = [r for r in body.includeRegions if r not in _VALID_REGIONS]
        if bad:
            raise HTTPException(status_code=400, detail=f"Unsupported region(s) in includeRegions: {bad}")
    reg = "us-east-1"
    res_arn = f"arn:aws:s3:{reg}:{settings.account_id}:storage-lens/{config_id}"
    tid = _enforce_s3(request, "s3:PutStorageLensConfiguration", res_arn, reg)
    cfg: dict[str, Any] = {
        "Id": config_id,
        "AccountLevel": {"BucketLevel": {}},
        "IsEnabled": body.isEnabled,
    }
    if body.includeRegions:
        cfg["Include"] = {"Regions": body.includeRegions}
    s3c = boto_client("s3control", region=reg)
    try:
        s3c.put_storage_lens_configuration(
            ConfigId=config_id,
            AccountId=settings.account_id,
            StorageLensConfiguration=cfg,
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(
        request,
        "PutStorageLensConfiguration",
        res_arn,
        reg,
        tid,
        {"id": config_id, "isEnabled": body.isEnabled},
    )
    return {
        "updated": True,
        "id": config_id,
        "storageLensArn": res_arn,
        "isEnabled": body.isEnabled,
    }


@router.delete("/storage-lens/{config_id}")
async def delete_storage_lens_config(config_id: str, request: Request) -> dict[str, Any]:
    _validate_config_id(config_id)
    reg = "us-east-1"
    res_arn = f"arn:aws:s3:{reg}:{settings.account_id}:storage-lens/{config_id}"
    tid = _enforce_s3(request, "s3:DeleteStorageLensConfiguration", res_arn, reg)
    s3c = boto_client("s3control", region=reg)
    try:
        s3c.delete_storage_lens_configuration(
            ConfigId=config_id, AccountId=settings.account_id
        )
    except ClientError as e:
        raise HTTPException(status_code=_s3_err_status(e), detail=str(e))
    _log_s3(request, "DeleteStorageLensConfiguration", res_arn, reg, tid, {"id": config_id})
    return {"deleted": True, "id": config_id}
