from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/ecr", tags=["ecr"])

_VALID_MUTABILITY = {"MUTABLE", "IMMUTABLE"}
_VALID_ENCRYPTION_TYPES = {"AES256", "KMS", "KMS_DSSE"}
_VALID_EFFECTS = {"Allow", "Deny"}
_VALID_POLICY_VERSIONS = {"2012-10-17", "2008-10-17"}
_MAX_POLICY_BYTES = 10240
_MAX_MANIFEST_BYTES = 262144
_REPO_NAME_RE = re.compile(
    r"^(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*$"
)


def _iterative_unquote(value: str, max_passes: int = 10) -> str:
    cur = value
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _validate_repo_name(repo_name: str) -> str:
    decoded = _iterative_unquote(repo_name)
    if "\\" in decoded or ".." in decoded:
        raise HTTPException(
            status_code=400,
            detail="Invalid repository name: path traversal or backslash characters are not allowed",
        )
    if decoded.startswith("/") or decoded.endswith("/") or "//" in decoded:
        raise HTTPException(
            status_code=400,
            detail="Invalid repository name: leading, trailing, or consecutive slashes are not allowed",
        )
    if not (2 <= len(decoded) <= 256) or not _REPO_NAME_RE.match(decoded):
        raise HTTPException(
            status_code=400,
            detail="Invalid repository name: must be 2-256 characters matching AWS ECR naming rules",
        )
    return decoded


def _repo_arn(region: str, repo_name: str) -> str:
    clean = repo_name.strip().lstrip("/") or "*"
    return f"arn:aws:ecr:{region}:{settings.account_id}:repository/{clean}"


def _enforce_ecr(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="ecr.amazonaws.com",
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


def _log_ecr(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="ecr.amazonaws.com",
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


def _is_nonempty_str_or_list(val: Any) -> bool:
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, list) and val:
        return all(isinstance(item, str) and bool(item.strip()) for item in val)
    return False


def _validate_principal_shape(principal: Any, idx: int, field_name: str) -> None:
    if principal == "*":
        return
    if isinstance(principal, dict) and principal:
        for pk, pv in principal.items():
            if not isinstance(pk, str) or not pk.strip():
                raise HTTPException(
                    status_code=400,
                    detail=f"Statement[{idx}].{field_name} keys must be non-empty strings",
                )
            if not _is_nonempty_str_or_list(pv):
                raise HTTPException(
                    status_code=400,
                    detail=f"Statement[{idx}].{field_name}.{pk} must be a non-empty string or list of non-empty strings",
                )
        return
    raise HTTPException(
        status_code=400,
        detail=f"Statement[{idx}].{field_name} must be '*' or a non-empty mapping",
    )


def _validate_repository_policy(raw_policy: dict[str, Any] | str) -> tuple[dict[str, Any], str]:
    if isinstance(raw_policy, str):
        if len(raw_policy.encode("utf-8")) > _MAX_POLICY_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"IAM policy document exceeds maximum size of {_MAX_POLICY_BYTES} bytes",
            )
        try:
            doc = json.loads(raw_policy)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid IAM policy JSON: {exc}")
    elif isinstance(raw_policy, dict):
        doc = raw_policy
    else:
        raise HTTPException(status_code=400, detail="policy must be a JSON object or JSON string")

    if not isinstance(doc, dict):
        raise HTTPException(status_code=400, detail="IAM policy document must be a JSON object")
    if "Version" in doc:
        ver = doc["Version"]
        if not isinstance(ver, str) or ver not in _VALID_POLICY_VERSIONS:
            raise HTTPException(
                status_code=400,
                detail=f"IAM policy Version must be one of {sorted(_VALID_POLICY_VERSIONS)}",
            )
    stmts = doc.get("Statement")
    if not isinstance(stmts, list) or not stmts:
        raise HTTPException(
            status_code=400, detail="IAM policy Statement must be a non-empty list"
        )
    for idx, stmt in enumerate(stmts):
        if not isinstance(stmt, dict):
            raise HTTPException(status_code=400, detail=f"Statement[{idx}] must be an object")
        effect = stmt.get("Effect")
        if effect not in _VALID_EFFECTS:
            raise HTTPException(
                status_code=400,
                detail=f"Statement[{idx}].Effect must be 'Allow' or 'Deny'",
            )
        has_action = "Action" in stmt
        has_not_action = "NotAction" in stmt
        if has_action == has_not_action:
            raise HTTPException(
                status_code=400,
                detail=f"Statement[{idx}] must include exactly one of Action or NotAction",
            )
        act_key = "Action" if has_action else "NotAction"
        if not _is_nonempty_str_or_list(stmt.get(act_key)):
            raise HTTPException(
                status_code=400,
                detail=f"Statement[{idx}].{act_key} must be a non-empty string or list of non-empty strings",
            )
        has_principal = "Principal" in stmt
        has_not_principal = "NotPrincipal" in stmt
        if has_principal == has_not_principal:
            raise HTTPException(
                status_code=400,
                detail=f"Statement[{idx}] must include exactly one of Principal or NotPrincipal for a repository policy",
            )
        prin_key = "Principal" if has_principal else "NotPrincipal"
        _validate_principal_shape(stmt.get(prin_key), idx, prin_key)
        if "Condition" in stmt and not isinstance(stmt["Condition"], dict):
            raise HTTPException(
                status_code=400,
                detail=f"Statement[{idx}].Condition must be an object",
            )
    serialized = json.dumps(doc)
    if len(serialized.encode("utf-8")) > _MAX_POLICY_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"IAM policy document exceeds maximum size of {_MAX_POLICY_BYTES} bytes",
        )
    return doc, serialized


def _format_repo(r: dict[str, Any], region: str) -> dict[str, Any]:
    name = r.get("repositoryName", "")
    scan_cfg = r.get("imageScanningConfiguration") or {}
    enc_cfg = r.get("encryptionConfiguration") or {}
    return {
        "repositoryName": name,
        "arn": r.get("repositoryArn") or _repo_arn(region, name),
        "registryId": r.get("registryId", settings.account_id),
        "repositoryUri": r.get("repositoryUri", ""),
        "imageTagMutability": r.get("imageTagMutability", "MUTABLE"),
        "scanOnPush": bool(scan_cfg.get("scanOnPush", False)),
        "encryptionType": enc_cfg.get("encryptionType", "AES256"),
        "kmsKey": enc_cfg.get("kmsKey"),
        "createdAt": _iso(r.get("createdAt")),
    }


def _format_image(img: dict[str, Any]) -> dict[str, Any]:
    return {
        "registryId": img.get("registryId", settings.account_id),
        "repositoryName": img.get("repositoryName", ""),
        "imageDigest": img.get("imageDigest", ""),
        "imageTags": img.get("imageTags") or [],
        "imageSizeInBytes": img.get("imageSizeInBytes", 0),
        "imagePushedAt": _iso(img.get("imagePushedAt")),
        "imageManifestMediaType": img.get("imageManifestMediaType"),
    }


@router.get("/repositories")
async def list_repositories(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _repo_arn(reg, "*")
    tid = _enforce_ecr(request, "ecr:DescribeRepositories", res_arn, reg)
    ecr = boto_client("ecr", region=reg)
    try:
        repos = ecr.describe_repositories().get("repositories", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecr(request, "DescribeRepositories", res_arn, reg, tid)
    return {
        "region": reg,
        "modeled": True,
        "repositories": [_format_repo(r, reg) for r in repos],
    }


class CreateRepoReq(BaseModel):
    repositoryName: str = Field(..., min_length=2, max_length=256)
    imageTagMutability: str = Field(default="MUTABLE", max_length=32)
    scanOnPush: bool = False
    encryptionType: str = Field(default="AES256", max_length=32)
    kmsKey: str | None = Field(default=None, max_length=2048)

    @field_validator("encryptionType")
    @classmethod
    def _validate_encryption_type(cls, val: str) -> str:
        norm = val.strip().upper()
        if norm not in _VALID_ENCRYPTION_TYPES:
            raise ValueError(f"encryptionType must be one of {sorted(_VALID_ENCRYPTION_TYPES)}")
        return norm


@router.post("/repositories")
async def create_repository(body: CreateRepoReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = _validate_repo_name(body.repositoryName.strip())
    mutability = body.imageTagMutability.strip().upper()
    if mutability not in _VALID_MUTABILITY:
        raise HTTPException(
            status_code=400,
            detail=f"imageTagMutability must be one of {sorted(_VALID_MUTABILITY)}",
        )
    res_arn = _repo_arn(reg, name)
    tid = _enforce_ecr(request, "ecr:CreateRepository", res_arn, reg)
    enc_cfg: dict[str, Any] = {"encryptionType": body.encryptionType}
    if body.encryptionType == "KMS" and body.kmsKey:
        enc_cfg["kmsKey"] = body.kmsKey
    ecr = boto_client("ecr", region=reg)
    try:
        resp = ecr.create_repository(
            repositoryName=name,
            imageTagMutability=mutability,
            imageScanningConfiguration={"scanOnPush": bool(body.scanOnPush)},
            encryptionConfiguration=enc_cfg,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    formatted = _format_repo(resp["repository"], reg)
    _log_ecr(
        request,
        "CreateRepository",
        formatted["arn"],
        reg,
        tid,
        {"repositoryName": name, "imageTagMutability": mutability, "scanOnPush": body.scanOnPush},
    )
    return formatted


@router.get("/repositories/{repo_name:path}/images")
async def list_images(repo_name: str, request: Request) -> dict[str, Any]:
    repo_name = _validate_repo_name(repo_name)
    reg = get_req_region(request)
    res_arn = _repo_arn(reg, repo_name)
    tid = _enforce_ecr(request, "ecr:DescribeImages", res_arn, reg)
    ecr = boto_client("ecr", region=reg)
    try:
        items = ecr.describe_images(repositoryName=repo_name).get("imageDetails", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecr(request, "DescribeImages", res_arn, reg, tid, {"repositoryName": repo_name})
    return {
        "region": reg,
        "repositoryName": repo_name,
        "images": [_format_image(i) for i in items],
    }


class PutImageReq(BaseModel):
    imageTag: str = Field(default="latest", max_length=128)
    imageManifest: str | None = Field(default=None, max_length=_MAX_MANIFEST_BYTES)
    imageManifestMediaType: str = Field(
        default="application/vnd.docker.distribution.manifest.v2+json",
        max_length=256,
    )


@router.post("/repositories/{repo_name:path}/images")
async def put_synthetic_image(
    repo_name: str, body: PutImageReq, request: Request
) -> dict[str, Any]:
    repo_name = _validate_repo_name(repo_name)
    reg = get_req_region(request)
    res_arn = _repo_arn(reg, repo_name)
    tid = _enforce_ecr(request, "ecr:PutImage", res_arn, reg)
    tag = body.imageTag.strip() or "latest"
    if body.imageManifest:
        if len(body.imageManifest.encode("utf-8")) > _MAX_MANIFEST_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"imageManifest exceeds maximum size of {_MAX_MANIFEST_BYTES} bytes",
            )
        manifest = body.imageManifest
    else:
        cfg_digest = "sha256:" + hashlib.sha256(f"{repo_name}:{tag}".encode("utf-8")).hexdigest()
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": body.imageManifestMediaType,
                "config": {
                    "mediaType": "application/vnd.docker.container.image.v1+json",
                    "size": 128,
                    "digest": cfg_digest,
                },
                "layers": [],
            }
        )
    ecr = boto_client("ecr", region=reg)
    try:
        resp = ecr.put_image(
            repositoryName=repo_name,
            imageManifest=manifest,
            imageManifestMediaType=body.imageManifestMediaType,
            imageTag=tag,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    img_id = resp.get("image", {}).get("imageId", {})
    _log_ecr(
        request,
        "PutImage",
        res_arn,
        reg,
        tid,
        {"repositoryName": repo_name, "imageTag": tag, "synthetic": True},
    )
    return {
        "repositoryName": repo_name,
        "imageDigest": img_id.get("imageDigest", ""),
        "imageTag": img_id.get("imageTag", tag),
    }


@router.get("/repositories/{repo_name:path}/policy")
async def get_repository_policy(repo_name: str, request: Request) -> dict[str, Any]:
    repo_name = _validate_repo_name(repo_name)
    reg = get_req_region(request)
    res_arn = _repo_arn(reg, repo_name)
    tid = _enforce_ecr(request, "ecr:GetRepositoryPolicy", res_arn, reg)
    ecr = boto_client("ecr", region=reg)
    try:
        resp = ecr.get_repository_policy(repositoryName=repo_name)
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "RepositoryPolicyNotFoundException":
            _log_ecr(request, "GetRepositoryPolicy", res_arn, reg, tid, {"repositoryName": repo_name})
            return {
                "hasPolicy": False,
                "repositoryName": repo_name,
                "policyText": None,
                "policy": None,
            }
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecr(request, "GetRepositoryPolicy", res_arn, reg, tid, {"repositoryName": repo_name})
    policy_text = resp.get("policyText", "{}")
    try:
        policy_obj = json.loads(policy_text)
    except Exception:
        policy_obj = None
    return {
        "hasPolicy": True,
        "repositoryName": resp.get("repositoryName", repo_name),
        "registryId": resp.get("registryId", settings.account_id),
        "policyText": policy_text,
        "policy": policy_obj,
    }


class SetRepoPolicyReq(BaseModel):
    policyText: dict[str, Any] | str


@router.put("/repositories/{repo_name:path}/policy")
async def set_repository_policy(
    repo_name: str, body: SetRepoPolicyReq, request: Request
) -> dict[str, Any]:
    repo_name = _validate_repo_name(repo_name)
    reg = get_req_region(request)
    res_arn = _repo_arn(reg, repo_name)
    tid = _enforce_ecr(request, "ecr:SetRepositoryPolicy", res_arn, reg)
    policy_obj, policy_text = _validate_repository_policy(body.policyText)
    ecr = boto_client("ecr", region=reg)
    try:
        resp = ecr.set_repository_policy(
            repositoryName=repo_name,
            policyText=policy_text,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecr(request, "SetRepositoryPolicy", res_arn, reg, tid, {"repositoryName": repo_name})
    return {
        "repositoryName": resp.get("repositoryName", repo_name),
        "registryId": resp.get("registryId", settings.account_id),
        "policyText": resp.get("policyText", policy_text),
        "policy": policy_obj,
    }


@router.delete("/repositories/{repo_name:path}/policy")
async def delete_repository_policy(repo_name: str, request: Request) -> dict[str, Any]:
    repo_name = _validate_repo_name(repo_name)
    reg = get_req_region(request)
    res_arn = _repo_arn(reg, repo_name)
    tid = _enforce_ecr(request, "ecr:DeleteRepositoryPolicy", res_arn, reg)
    ecr = boto_client("ecr", region=reg)
    try:
        ecr.delete_repository_policy(repositoryName=repo_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecr(request, "DeleteRepositoryPolicy", res_arn, reg, tid, {"repositoryName": repo_name})
    return {"deleted": True, "repositoryName": repo_name}


@router.delete("/repositories/{repo_name:path}")
async def delete_repository(
    repo_name: str, request: Request, force: bool = True
) -> dict[str, Any]:
    repo_name = _validate_repo_name(repo_name)
    reg = get_req_region(request)
    res_arn = _repo_arn(reg, repo_name)
    tid = _enforce_ecr(request, "ecr:DeleteRepository", res_arn, reg)
    ecr = boto_client("ecr", region=reg)
    try:
        ecr.delete_repository(repositoryName=repo_name, force=bool(force))
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecr(
        request,
        "DeleteRepository",
        res_arn,
        reg,
        tid,
        {"repositoryName": repo_name, "force": bool(force)},
    )
    return {"deleted": True, "repositoryName": repo_name, "force": bool(force)}
