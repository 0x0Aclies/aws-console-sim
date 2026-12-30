from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/autoscaling", tags=["autoscaling"])


def _validate_name(value: str, label: str = "Name") -> str:
    clean = value.strip()
    if not clean:
        raise ValueError(f"{label} must not be empty or whitespace.")
    if "/" in clean or ".." in clean or "*" in clean:
        raise ValueError(f"{label} must not contain '/', '..', or '*'.")
    return clean


def _validate_name_http(value: str, label: str = "Name") -> str:
    try:
        return _validate_name(value, label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _asg_arn(region: str, name: str) -> str:
    clean = name.strip() or "*"
    return f"arn:aws:autoscaling:{region}:{settings.account_id}:autoScalingGroup:*:autoScalingGroupName/{clean}"


def _enforce_asg(request: Request, action: str, region: str, resource_arn: str) -> str:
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
            event_source="autoscaling.amazonaws.com",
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


def _log(
    request: Request,
    event_name: str,
    region: str,
    resource_arn: str | None = None,
    params: dict[str, Any] | None = None,
    trace_id: str | None = None,
) -> None:
    record_event(
        event_source="autoscaling.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        request_params=params,
        trace_id=trace_id,
    )


def _asg_err_status(exc: ClientError) -> int:
    code = exc.response.get("Error", {}).get("Code", "")
    msg = str(exc).lower()
    if "NotFound" in code or "not found" in msg:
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


def _format_asg(g: dict[str, Any], region: str) -> dict[str, Any]:
    name = g.get("AutoScalingGroupName", "")
    lt = g.get("LaunchTemplate") or {}
    return {
        "autoScalingGroupName": name,
        "arn": g.get("AutoScalingGroupARN") or _asg_arn(region, name),
        "launchTemplate": (
            {
                "launchTemplateId": lt.get("LaunchTemplateId", ""),
                "launchTemplateName": lt.get("LaunchTemplateName", ""),
                "version": lt.get("Version", "$Latest"),
            }
            if lt
            else None
        ),
        "minSize": g.get("MinSize", 0),
        "maxSize": g.get("MaxSize", 0),
        "desiredCapacity": g.get("DesiredCapacity", 0),
        "availabilityZones": list(dict.fromkeys(g.get("AvailabilityZones", []))),
        "vpcZoneIdentifier": g.get("VPCZoneIdentifier", ""),
        "targetGroupArns": g.get("TargetGroupARNs", []),
        "healthCheckType": g.get("HealthCheckType", "EC2"),
        "healthCheckGracePeriod": g.get("HealthCheckGracePeriod", 300),
        "instances": [
            {
                "instanceId": i.get("InstanceId", ""),
                "availabilityZone": i.get("AvailabilityZone", ""),
                "lifecycleState": i.get("LifecycleState", ""),
                "healthStatus": i.get("HealthStatus", ""),
            }
            for i in g.get("Instances", [])
        ],
        "createdTime": _iso(g.get("CreatedTime")),
    }


@router.get("/groups")
async def list_groups(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:autoscaling:{reg}:{settings.account_id}:autoScalingGroup:*"
    tid = _enforce_asg(request, "autoscaling:DescribeAutoScalingGroups", reg, res_arn)
    asg = boto_client("autoscaling", region=reg)
    try:
        groups = asg.describe_auto_scaling_groups().get("AutoScalingGroups", [])
    except ClientError as e:
        raise HTTPException(status_code=_asg_err_status(e), detail=str(e))
    _log(request, "DescribeAutoScalingGroups", reg, res_arn, trace_id=tid)
    return {"region": reg, "groups": [_format_asg(g, reg) for g in groups]}


class CreateAsgReq(BaseModel):
    autoScalingGroupName: str = Field(..., min_length=1, max_length=255)
    launchTemplateId: str | None = Field(None, max_length=64)
    launchTemplateName: str | None = Field(None, max_length=128)
    minSize: int = Field(0, ge=0, le=100)
    maxSize: int = Field(2, ge=0, le=100)
    desiredCapacity: int = Field(1, ge=0, le=100)
    vpcZoneIdentifier: str = Field(..., min_length=1, max_length=1024)

    @field_validator("autoScalingGroupName")
    @classmethod
    def _val_asg_name(cls, v: str) -> str:
        return _validate_name(v, "autoScalingGroupName")

    @field_validator("launchTemplateName")
    @classmethod
    def _val_lt_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_name(v, "launchTemplateName")


@router.post("/groups")
async def create_group(body: CreateAsgReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _asg_arn(reg, body.autoScalingGroupName)
    tid = _enforce_asg(request, "autoscaling:CreateAutoScalingGroup", reg, arn)
    if not body.launchTemplateId and not body.launchTemplateName:
        raise HTTPException(
            status_code=400,
            detail="Provide either launchTemplateId or launchTemplateName.",
        )
    if body.minSize > body.maxSize:
        raise HTTPException(status_code=400, detail="minSize cannot exceed maxSize.")
    if not (body.minSize <= body.desiredCapacity <= body.maxSize):
        raise HTTPException(
            status_code=400,
            detail="desiredCapacity must be between minSize and maxSize.",
        )
    lt_spec: dict[str, str] = {"Version": "$Latest"}
    if body.launchTemplateId:
        lt_spec["LaunchTemplateId"] = body.launchTemplateId
    else:
        lt_spec["LaunchTemplateName"] = body.launchTemplateName or ""
    asg = boto_client("autoscaling", region=reg)
    try:
        asg.create_auto_scaling_group(
            AutoScalingGroupName=body.autoScalingGroupName,
            LaunchTemplate=lt_spec,
            MinSize=body.minSize,
            MaxSize=body.maxSize,
            DesiredCapacity=body.desiredCapacity,
            VPCZoneIdentifier=body.vpcZoneIdentifier,
        )
        groups = asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[body.autoScalingGroupName]
        ).get("AutoScalingGroups", [])
    except ClientError as e:
        raise HTTPException(status_code=_asg_err_status(e), detail=str(e))
    formatted = _format_asg(groups[0], reg) if groups else {"autoScalingGroupName": body.autoScalingGroupName, "arn": arn}
    _log(
        request,
        "CreateAutoScalingGroup",
        reg,
        formatted["arn"],
        {
            "autoScalingGroupName": body.autoScalingGroupName,
            "minSize": body.minSize,
            "maxSize": body.maxSize,
            "desiredCapacity": body.desiredCapacity,
        },
        trace_id=tid,
    )
    return formatted


class UpdateAsgReq(BaseModel):
    minSize: int | None = Field(None, ge=0, le=100)
    maxSize: int | None = Field(None, ge=0, le=100)
    desiredCapacity: int | None = Field(None, ge=0, le=100)


@router.put("/groups/{name}")
async def update_group(name: str, body: UpdateAsgReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_name_http(name, "autoScalingGroupName")
    reg = get_req_region(request)
    arn = _asg_arn(reg, clean_name)
    tid = _enforce_asg(request, "autoscaling:UpdateAutoScalingGroup", reg, arn)
    kw: dict[str, Any] = {"AutoScalingGroupName": clean_name}
    if body.minSize is not None:
        kw["MinSize"] = body.minSize
    if body.maxSize is not None:
        kw["MaxSize"] = body.maxSize
    if body.desiredCapacity is not None:
        kw["DesiredCapacity"] = body.desiredCapacity
    asg = boto_client("autoscaling", region=reg)
    try:
        existing = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[clean_name]).get("AutoScalingGroups", [])
        if not existing:
            raise HTTPException(status_code=404, detail=f"Auto Scaling group '{clean_name}' not found.")
        cur = existing[0]
        eff_min = body.minSize if body.minSize is not None else cur.get("MinSize", 0)
        eff_max = body.maxSize if body.maxSize is not None else cur.get("MaxSize", 0)
        eff_desired = body.desiredCapacity if body.desiredCapacity is not None else cur.get("DesiredCapacity", 0)
        if eff_min > eff_max:
            raise HTTPException(status_code=400, detail="minSize cannot exceed maxSize.")
        if not (eff_min <= eff_desired <= eff_max):
            raise HTTPException(
                status_code=400,
                detail="desiredCapacity must be between minSize and maxSize.",
            )
        asg.update_auto_scaling_group(**kw)
        updated = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[clean_name]).get("AutoScalingGroups", [])
    except ClientError as e:
        raise HTTPException(status_code=_asg_err_status(e), detail=str(e))
    formatted = _format_asg(updated[0], reg) if updated else {"autoScalingGroupName": clean_name, "arn": arn}
    _log(
        request,
        "UpdateAutoScalingGroup",
        reg,
        formatted["arn"],
        {k: v for k, v in kw.items() if k != "AutoScalingGroupName"},
        trace_id=tid,
    )
    return formatted


@router.delete("/groups/{name}")
async def delete_group(
    name: str,
    request: Request,
    forceDelete: bool = Query(True),
) -> dict[str, Any]:
    clean_name = _validate_name_http(name, "autoScalingGroupName")
    reg = get_req_region(request)
    arn = _asg_arn(reg, clean_name)
    tid = _enforce_asg(request, "autoscaling:DeleteAutoScalingGroup", reg, arn)
    asg = boto_client("autoscaling", region=reg)
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=clean_name, ForceDelete=forceDelete)
    except ClientError as e:
        raise HTTPException(status_code=_asg_err_status(e), detail=str(e))
    _log(
        request,
        "DeleteAutoScalingGroup",
        reg,
        arn,
        {"autoScalingGroupName": clean_name, "forceDelete": forceDelete},
        trace_id=tid,
    )
    return {"deleted": True, "autoScalingGroupName": clean_name}
