from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..cloudtrail import get_event_stats, list_events, record_event
from ..config import settings
from ..db import get_trace, list_traces
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/cloudtrail", tags=["cloudtrail"])


def _enforce_ct(request: Request, action: str, region: str, resource_arn: str) -> str:
    principal = get_req_principal(request)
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
            event_source="cloudtrail.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region=region,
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


def _log_ct(
    request: Request,
    event_name: str,
    region: str,
    resource_arn: str | None = None,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="cloudtrail.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _ct_err_status(exc: ClientError) -> int:
    code = exc.response.get("Error", {}).get("Code", "")
    if "NotFound" in code:
        return 404
    if "AlreadyExists" in code:
        return 409
    return 400


@router.get("/events")
async def ct_events(
    request: Request,
    limit: int = 100,
    eventName: str | None = None,
    eventSource: str | None = None,
    principal: str | None = None,
    decision: str | None = None,
    region: str | None = None,
    requestSource: str | None = None,
    search: str | None = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ct(request, "cloudtrail:LookupEvents", reg, "*")
    return {
        "events": list_events(
            limit=limit,
            event_name=eventName,
            event_source=eventSource,
            principal=principal,
            decision=decision,
            region=region,
            request_source=requestSource,
            search=search,
        ),
        "stats": get_event_stats(),
    }


@router.get("/traces")
async def ct_traces(limit: int = 50, decision: str | None = None, principal: str | None = None) -> dict[str, Any]:
    return {"traces": list_traces(limit=limit, decision=decision, principal=principal)}


@router.get("/traces/{trace_id}")
async def ct_trace_detail(trace_id: str) -> dict[str, Any]:
    t = get_trace(trace_id)
    if not t:
        raise HTTPException(status_code=404, detail="Trace not found")
    return t


@router.get("/stats")
async def ct_stats() -> dict[str, Any]:
    return get_event_stats()


# ---------------------------------------------------------------------------
# CloudTrail Trails Management
# ---------------------------------------------------------------------------


@router.get("/trails")
async def list_trails(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:cloudtrail:{reg}:{settings.account_id}:trail/*"
    tid = _enforce_ct(request, "cloudtrail:DescribeTrails", reg, res_arn)
    ct = boto_client("cloudtrail", region=reg)
    trails_raw = ct.describe_trails().get("trailList", [])
    trails = []
    for t in trails_raw:
        name = t["Name"]
        is_logging = False
        try:
            is_logging = bool(ct.get_trail_status(Name=name).get("IsLogging", False))
        except ClientError:
            pass
        trails.append(
            {
                "name": name,
                "trailArn": t.get("TrailARN", f"arn:aws:cloudtrail:{reg}:{settings.account_id}:trail/{name}"),
                "s3BucketName": t.get("S3BucketName", ""),
                "s3KeyPrefix": t.get("S3KeyPrefix", ""),
                "homeRegion": t.get("HomeRegion", reg),
                "isMultiRegionTrail": bool(t.get("IsMultiRegionTrail", False)),
                "includeGlobalServiceEvents": bool(t.get("IncludeGlobalServiceEvents", True)),
                "logFileValidationEnabled": bool(t.get("LogFileValidationEnabled", False)),
                "isLogging": is_logging,
            }
        )
    _log_ct(request, "DescribeTrails", reg, res_arn, tid)
    return {"region": reg, "trails": trails}


class CreateTrailReq(BaseModel):
    name: str = Field(..., min_length=3, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    s3BucketName: str = Field(..., min_length=3, max_length=63, pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    isMultiRegionTrail: bool = True
    includeGlobalServiceEvents: bool = True


@router.post("/trails")
async def create_trail(body: CreateTrailReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    trail_arn = f"arn:aws:cloudtrail:{reg}:{settings.account_id}:trail/{body.name}"
    tid = _enforce_ct(request, "cloudtrail:CreateTrail", reg, trail_arn)
    ct = boto_client("cloudtrail", region=reg)
    try:
        t = ct.create_trail(
            Name=body.name,
            S3BucketName=body.s3BucketName,
            IsMultiRegionTrail=body.isMultiRegionTrail,
            IncludeGlobalServiceEvents=body.includeGlobalServiceEvents,
        )
    except ClientError as e:
        raise HTTPException(status_code=_ct_err_status(e), detail=str(e))
    out_arn = t.get("TrailARN", trail_arn)
    _log_ct(
        request,
        "CreateTrail",
        reg,
        out_arn,
        tid,
        {
            "name": body.name,
            "s3BucketName": body.s3BucketName,
            "isMultiRegionTrail": body.isMultiRegionTrail,
            "includeGlobalServiceEvents": body.includeGlobalServiceEvents,
        },
    )
    return {
        "name": t["Name"],
        "trailArn": out_arn,
        "s3BucketName": t.get("S3BucketName", body.s3BucketName),
        "homeRegion": reg,
        "isMultiRegionTrail": bool(t.get("IsMultiRegionTrail", body.isMultiRegionTrail)),
        "includeGlobalServiceEvents": bool(t.get("IncludeGlobalServiceEvents", body.includeGlobalServiceEvents)),
        "isLogging": False,
    }


class TrailLoggingReq(BaseModel):
    logging: bool


@router.post("/trails/{name}/logging")
async def set_trail_logging(name: str, body: TrailLoggingReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    trail_arn = f"arn:aws:cloudtrail:{reg}:{settings.account_id}:trail/{name}"
    action = "cloudtrail:StartLogging" if body.logging else "cloudtrail:StopLogging"
    event_name = "StartLogging" if body.logging else "StopLogging"
    tid = _enforce_ct(request, action, reg, trail_arn)
    ct = boto_client("cloudtrail", region=reg)
    try:
        if body.logging:
            ct.start_logging(Name=name)
        else:
            ct.stop_logging(Name=name)
    except ClientError as e:
        raise HTTPException(status_code=_ct_err_status(e), detail=str(e))
    _log_ct(request, event_name, reg, trail_arn, tid, {"name": name, "logging": body.logging})
    return {"name": name, "trailArn": trail_arn, "isLogging": body.logging}


@router.delete("/trails/{name}")
async def delete_trail(name: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    trail_arn = f"arn:aws:cloudtrail:{reg}:{settings.account_id}:trail/{name}"
    tid = _enforce_ct(request, "cloudtrail:DeleteTrail", reg, trail_arn)
    ct = boto_client("cloudtrail", region=reg)
    try:
        ct.delete_trail(Name=name)
    except ClientError as e:
        raise HTTPException(status_code=_ct_err_status(e), detail=str(e))
    _log_ct(request, "DeleteTrail", reg, trail_arn, tid, {"name": name})
    return {"deleted": True, "name": name}
