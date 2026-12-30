from __future__ import annotations

import re
from typing import Any, Literal

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/elbv2", tags=["elbv2"])

_ELB_PROTOCOL = Literal["HTTP", "HTTPS", "TCP", "TLS", "UDP", "TCP_UDP", "GENEVE"]
_ELB_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,30}[A-Za-z0-9])?$")


def _validate_elbv2_name(value: str, label: str = "Name") -> str:
    clean = value.strip()
    if not clean or "/" in clean or ".." in clean or "*" in clean or not _ELB_NAME_RE.match(clean):
        raise ValueError(
            f"{label} must be 1-32 alphanumeric characters or hyphens and cannot start or end with a hyphen."
        )
    return clean


def _validate_elbv2_arn(arn: str, region: str, kind: str) -> str:
    clean = arn.strip()
    prefix = f"arn:aws:elasticloadbalancing:{region}:{settings.account_id}:{kind}/"
    if not clean.startswith(prefix) or len(clean) <= len(prefix) or ".." in clean or "*" in clean:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {kind} ARN for region {region} and account {settings.account_id}.",
        )
    return clean


def _enforce_elbv2(request: Request, action: str, region: str, resource_arn: str) -> str:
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
            event_source="elasticloadbalancing.amazonaws.com",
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
        event_source="elasticloadbalancing.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        request_params=params,
        trace_id=trace_id,
    )


def _elbv2_err_status(exc: ClientError) -> int:
    code = exc.response.get("Error", {}).get("Code", "")
    if "NotFound" in code:
        return 404
    if "Duplicate" in code or "AlreadyExists" in code:
        return 409
    return 400


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _format_lb(lb: dict[str, Any]) -> dict[str, Any]:
    return {
        "loadBalancerArn": lb.get("LoadBalancerArn", ""),
        "name": lb.get("LoadBalancerName", ""),
        "dnsName": lb.get("DNSName", ""),
        "canonicalHostedZoneId": lb.get("CanonicalHostedZoneId", ""),
        "type": lb.get("Type", "application"),
        "scheme": lb.get("Scheme", "internet-facing"),
        "state": lb.get("State", {}).get("Code", "provisioning"),
        "vpcId": lb.get("VpcId", ""),
        "availabilityZones": [
            {"zoneName": az.get("ZoneName", ""), "subnetId": az.get("SubnetId", "")}
            for az in lb.get("AvailabilityZones", [])
        ],
        "securityGroups": lb.get("SecurityGroups", []),
        "ipAddressType": lb.get("IpAddressType", "ipv4"),
        "createdTime": _iso(lb.get("CreatedTime")),
    }


def _format_listener(ls: dict[str, Any]) -> dict[str, Any]:
    return {
        "listenerArn": ls.get("ListenerArn", ""),
        "loadBalancerArn": ls.get("LoadBalancerArn", ""),
        "protocol": ls.get("Protocol", ""),
        "port": ls.get("Port", 0),
        "sslPolicy": ls.get("SslPolicy"),
        "defaultActions": [
            {
                "type": a.get("Type", ""),
                "targetGroupArn": a.get("TargetGroupArn", ""),
            }
            for a in ls.get("DefaultActions", [])
        ],
    }


def _format_tg(tg: dict[str, Any]) -> dict[str, Any]:
    return {
        "targetGroupArn": tg.get("TargetGroupArn", ""),
        "name": tg.get("TargetGroupName", ""),
        "protocol": tg.get("Protocol", ""),
        "port": tg.get("Port", 0),
        "vpcId": tg.get("VpcId", ""),
        "targetType": tg.get("TargetType", "instance"),
        "healthCheckProtocol": tg.get("HealthCheckProtocol", ""),
        "healthCheckPath": tg.get("HealthCheckPath", "/"),
        "healthCheckEnabled": bool(tg.get("HealthCheckEnabled", True)),
        "healthCheckIntervalSeconds": tg.get("HealthCheckIntervalSeconds"),
        "healthCheckTimeoutSeconds": tg.get("HealthCheckTimeoutSeconds"),
        "healthyThresholdCount": tg.get("HealthyThresholdCount"),
        "unhealthyThresholdCount": tg.get("UnhealthyThresholdCount"),
        "loadBalancerArns": tg.get("LoadBalancerArns", []),
    }


# ---------------------------------------------------------------------------
# Load Balancers & Listeners
# ---------------------------------------------------------------------------


@router.get("/load-balancers")
async def list_load_balancers(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:elasticloadbalancing:{reg}:{settings.account_id}:*"
    tid = _enforce_elbv2(request, "elasticloadbalancing:DescribeLoadBalancers", reg, res_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        lbs = elbv2.describe_load_balancers().get("LoadBalancers", [])
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DescribeLoadBalancers", reg, res_arn, trace_id=tid)
    return {"region": reg, "loadBalancers": [_format_lb(lb) for lb in lbs]}


class CreateLoadBalancerReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=32)
    type: Literal["application", "network", "gateway"] = "application"
    scheme: Literal["internet-facing", "internal"] = "internet-facing"
    subnets: list[str] = Field(..., min_length=1, max_length=16)
    securityGroups: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("name")
    @classmethod
    def _val_lb_name(cls, v: str) -> str:
        return _validate_elbv2_name(v, "Load balancer name")


@router.post("/load-balancers")
async def create_load_balancer(body: CreateLoadBalancerReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:elasticloadbalancing:{reg}:{settings.account_id}:loadbalancer/*/{body.name}/*"
    tid = _enforce_elbv2(request, "elasticloadbalancing:CreateLoadBalancer", reg, res_arn)
    elbv2 = boto_client("elbv2", region=reg)
    kw: dict[str, Any] = {
        "Name": body.name,
        "Type": body.type,
        "Scheme": body.scheme,
        "Subnets": body.subnets,
    }
    if body.securityGroups and body.type == "application":
        kw["SecurityGroups"] = body.securityGroups
    try:
        lb = elbv2.create_load_balancer(**kw)["LoadBalancers"][0]
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    formatted = _format_lb(lb)
    _log(
        request,
        "CreateLoadBalancer",
        reg,
        formatted["loadBalancerArn"],
        {"name": body.name, "type": body.type, "scheme": body.scheme, "subnets": body.subnets},
        trace_id=tid,
    )
    return formatted


class CreateListenerReq(BaseModel):
    loadBalancerArn: str = Field(..., min_length=1, max_length=512)
    protocol: _ELB_PROTOCOL
    port: int = Field(..., ge=1, le=65535)
    targetGroupArn: str = Field(..., min_length=1, max_length=512)

    @field_validator("protocol", mode="before")
    @classmethod
    def _norm_protocol(cls, v: Any) -> Any:
        return v.strip().upper() if isinstance(v, str) else v


@router.post("/load-balancers/listeners")
async def create_listener(body: CreateListenerReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    lb_arn = _validate_elbv2_arn(body.loadBalancerArn, reg, "loadbalancer")
    tg_arn = _validate_elbv2_arn(body.targetGroupArn, reg, "targetgroup")
    tid = _enforce_elbv2(request, "elasticloadbalancing:CreateListener", reg, lb_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        ls = elbv2.create_listener(
            LoadBalancerArn=lb_arn,
            Protocol=body.protocol,
            Port=body.port,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
        )["Listeners"][0]
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    formatted = _format_listener(ls)
    _log(
        request,
        "CreateListener",
        reg,
        formatted["listenerArn"],
        {"loadBalancerArn": lb_arn, "protocol": body.protocol, "port": body.port, "targetGroupArn": tg_arn},
        trace_id=tid,
    )
    return formatted


@router.get("/load-balancers/listeners")
async def list_listeners_query(
    request: Request,
    loadBalancerArn: str = Query(..., min_length=1, max_length=512),
) -> dict[str, Any]:
    reg = get_req_region(request)
    lb_arn = _validate_elbv2_arn(loadBalancerArn, reg, "loadbalancer")
    tid = _enforce_elbv2(request, "elasticloadbalancing:DescribeListeners", reg, lb_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn).get("Listeners", [])
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DescribeListeners", reg, lb_arn, trace_id=tid)
    return {"region": reg, "loadBalancerArn": lb_arn, "listeners": [_format_listener(ls) for ls in listeners]}


@router.delete("/load-balancers/listeners")
async def delete_listener(
    request: Request,
    listenerArn: str = Query(..., min_length=1, max_length=512),
) -> dict[str, Any]:
    reg = get_req_region(request)
    ls_arn = _validate_elbv2_arn(listenerArn, reg, "listener")
    tid = _enforce_elbv2(request, "elasticloadbalancing:DeleteListener", reg, ls_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        elbv2.delete_listener(ListenerArn=ls_arn)
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DeleteListener", reg, ls_arn, trace_id=tid)
    return {"deleted": True, "listenerArn": ls_arn}


@router.get("/load-balancers/{lb_arn:path}/listeners")
async def list_listeners(lb_arn: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    clean_arn = _validate_elbv2_arn(lb_arn, reg, "loadbalancer")
    tid = _enforce_elbv2(request, "elasticloadbalancing:DescribeListeners", reg, clean_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        listeners = elbv2.describe_listeners(LoadBalancerArn=clean_arn).get("Listeners", [])
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DescribeListeners", reg, clean_arn, trace_id=tid)
    return {"region": reg, "loadBalancerArn": clean_arn, "listeners": [_format_listener(ls) for ls in listeners]}


@router.delete("/load-balancers")
async def delete_load_balancer(
    request: Request,
    loadBalancerArn: str = Query(..., min_length=1, max_length=512),
) -> dict[str, Any]:
    reg = get_req_region(request)
    clean_arn = _validate_elbv2_arn(loadBalancerArn, reg, "loadbalancer")
    tid = _enforce_elbv2(request, "elasticloadbalancing:DeleteLoadBalancer", reg, clean_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=clean_arn)
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DeleteLoadBalancer", reg, clean_arn, trace_id=tid)
    return {"deleted": True, "loadBalancerArn": clean_arn}


# ---------------------------------------------------------------------------
# Target Groups & Target Health
# ---------------------------------------------------------------------------


@router.get("/target-groups")
async def list_target_groups(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:elasticloadbalancing:{reg}:{settings.account_id}:*"
    tid = _enforce_elbv2(request, "elasticloadbalancing:DescribeTargetGroups", reg, res_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        tgs = elbv2.describe_target_groups().get("TargetGroups", [])
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DescribeTargetGroups", reg, res_arn, trace_id=tid)
    return {"region": reg, "targetGroups": [_format_tg(tg) for tg in tgs]}


class CreateTargetGroupReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=32)
    protocol: _ELB_PROTOCOL | None = "HTTP"
    port: int | None = Field(80, ge=1, le=65535)
    vpcId: str | None = Field(None, max_length=64)
    targetType: Literal["instance", "ip", "lambda"] = "instance"
    healthCheckProtocol: _ELB_PROTOCOL | None = None
    healthCheckPath: str | None = Field(None, max_length=1024)
    healthCheckIntervalSeconds: int | None = Field(None, ge=5, le=300)
    healthCheckTimeoutSeconds: int | None = Field(None, ge=2, le=120)
    healthyThresholdCount: int | None = Field(None, ge=2, le=10)
    unhealthyThresholdCount: int | None = Field(None, ge=2, le=10)

    @field_validator("name")
    @classmethod
    def _val_tg_name(cls, v: str) -> str:
        return _validate_elbv2_name(v, "Target group name")

    @field_validator("protocol", "healthCheckProtocol", mode="before")
    @classmethod
    def _norm_protocol(cls, v: Any) -> Any:
        if v is None:
            return None
        return v.strip().upper() if isinstance(v, str) else v

    @field_validator("healthCheckPath")
    @classmethod
    def _val_hc_path(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip()
        if not clean or not clean.startswith("/"):
            raise ValueError("healthCheckPath must be non-empty and start with '/'.")
        return clean


@router.post("/target-groups")
async def create_target_group(body: CreateTargetGroupReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:elasticloadbalancing:{reg}:{settings.account_id}:targetgroup/{body.name}/*"
    tid = _enforce_elbv2(request, "elasticloadbalancing:CreateTargetGroup", reg, res_arn)
    if (
        body.healthCheckTimeoutSeconds is not None
        and body.healthCheckIntervalSeconds is not None
        and body.healthCheckTimeoutSeconds >= body.healthCheckIntervalSeconds
    ):
        raise HTTPException(
            status_code=400,
            detail="healthCheckTimeoutSeconds must be less than healthCheckIntervalSeconds.",
        )
    elbv2 = boto_client("elbv2", region=reg)
    kw: dict[str, Any] = {
        "Name": body.name,
        "TargetType": body.targetType,
    }
    if body.targetType != "lambda":
        vpc_id = (body.vpcId or "").strip()
        if not vpc_id:
            raise HTTPException(status_code=400, detail="vpcId is required when targetType is not 'lambda'.")
        if not body.protocol:
            raise HTTPException(status_code=400, detail="protocol is required when targetType is not 'lambda'.")
        if body.port is None:
            raise HTTPException(status_code=400, detail="port is required when targetType is not 'lambda'.")
        kw["Protocol"] = body.protocol
        kw["Port"] = body.port
        kw["VpcId"] = vpc_id
        if body.healthCheckProtocol is not None:
            kw["HealthCheckProtocol"] = body.healthCheckProtocol
        if body.healthCheckPath is not None:
            kw["HealthCheckPath"] = body.healthCheckPath
    if body.healthCheckIntervalSeconds is not None:
        kw["HealthCheckIntervalSeconds"] = body.healthCheckIntervalSeconds
    if body.healthCheckTimeoutSeconds is not None:
        kw["HealthCheckTimeoutSeconds"] = body.healthCheckTimeoutSeconds
    if body.healthyThresholdCount is not None:
        kw["HealthyThresholdCount"] = body.healthyThresholdCount
    if body.unhealthyThresholdCount is not None:
        kw["UnhealthyThresholdCount"] = body.unhealthyThresholdCount
    try:
        tg = elbv2.create_target_group(**kw)["TargetGroups"][0]
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    formatted = _format_tg(tg)
    _log(
        request,
        "CreateTargetGroup",
        reg,
        formatted["targetGroupArn"],
        {
            "name": body.name,
            "protocol": body.protocol if body.targetType != "lambda" else None,
            "port": body.port if body.targetType != "lambda" else None,
            "vpcId": (body.vpcId or "").strip() if body.targetType != "lambda" else None,
            "targetType": body.targetType,
            **({"healthCheckProtocol": body.healthCheckProtocol} if body.targetType != "lambda" and body.healthCheckProtocol is not None else {}),
            **({"healthCheckPath": body.healthCheckPath} if body.targetType != "lambda" and body.healthCheckPath is not None else {}),
            **({"healthCheckIntervalSeconds": body.healthCheckIntervalSeconds} if body.healthCheckIntervalSeconds is not None else {}),
            **({"healthCheckTimeoutSeconds": body.healthCheckTimeoutSeconds} if body.healthCheckTimeoutSeconds is not None else {}),
            **({"healthyThresholdCount": body.healthyThresholdCount} if body.healthyThresholdCount is not None else {}),
            **({"unhealthyThresholdCount": body.unhealthyThresholdCount} if body.unhealthyThresholdCount is not None else {}),
        },
        trace_id=tid,
    )
    return formatted


@router.get("/target-groups/health")
async def describe_target_health(
    request: Request,
    targetGroupArn: str = Query(..., min_length=1, max_length=512),
) -> dict[str, Any]:
    reg = get_req_region(request)
    tg_arn = _validate_elbv2_arn(targetGroupArn, reg, "targetgroup")
    tid = _enforce_elbv2(request, "elasticloadbalancing:DescribeTargetHealth", reg, tg_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        descs = elbv2.describe_target_health(TargetGroupArn=tg_arn).get("TargetHealthDescriptions", [])
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DescribeTargetHealth", reg, tg_arn, trace_id=tid)
    return {
        "region": reg,
        "targetGroupArn": tg_arn,
        "targets": [
            {
                "id": d.get("Target", {}).get("Id", ""),
                "port": d.get("Target", {}).get("Port"),
                "healthCheckPort": d.get("HealthCheckPort", ""),
                "state": d.get("TargetHealth", {}).get("State", "unknown"),
                "reason": d.get("TargetHealth", {}).get("Reason"),
                "description": d.get("TargetHealth", {}).get("Description"),
            }
            for d in descs
        ],
    }


class TargetRef(BaseModel):
    id: str = Field(..., min_length=1, max_length=128)
    port: int | None = Field(None, ge=1, le=65535)


class TargetsReq(BaseModel):
    targetGroupArn: str = Field(..., min_length=1, max_length=512)
    targets: list[TargetRef] = Field(..., min_length=1, max_length=100)


@router.post("/target-groups/targets/register")
async def register_targets(body: TargetsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tg_arn = _validate_elbv2_arn(body.targetGroupArn, reg, "targetgroup")
    tid = _enforce_elbv2(request, "elasticloadbalancing:RegisterTargets", reg, tg_arn)
    elbv2 = boto_client("elbv2", region=reg)
    moto_targets = [
        ({"Id": t.id, "Port": t.port} if t.port is not None else {"Id": t.id})
        for t in body.targets
    ]
    try:
        elbv2.register_targets(TargetGroupArn=tg_arn, Targets=moto_targets)
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(
        request,
        "RegisterTargets",
        reg,
        tg_arn,
        {"targetIds": [t.id for t in body.targets]},
        trace_id=tid,
    )
    return {"registered": True, "targetGroupArn": tg_arn, "count": len(body.targets)}


@router.post("/target-groups/targets/deregister")
async def deregister_targets(body: TargetsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tg_arn = _validate_elbv2_arn(body.targetGroupArn, reg, "targetgroup")
    tid = _enforce_elbv2(request, "elasticloadbalancing:DeregisterTargets", reg, tg_arn)
    elbv2 = boto_client("elbv2", region=reg)
    moto_targets = [
        ({"Id": t.id, "Port": t.port} if t.port is not None else {"Id": t.id})
        for t in body.targets
    ]
    try:
        elbv2.deregister_targets(TargetGroupArn=tg_arn, Targets=moto_targets)
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(
        request,
        "DeregisterTargets",
        reg,
        tg_arn,
        {"targetIds": [t.id for t in body.targets]},
        trace_id=tid,
    )
    return {"deregistered": True, "targetGroupArn": tg_arn, "count": len(body.targets)}


@router.delete("/target-groups")
async def delete_target_group(
    request: Request,
    targetGroupArn: str = Query(..., min_length=1, max_length=512),
) -> dict[str, Any]:
    reg = get_req_region(request)
    tg_arn = _validate_elbv2_arn(targetGroupArn, reg, "targetgroup")
    tid = _enforce_elbv2(request, "elasticloadbalancing:DeleteTargetGroup", reg, tg_arn)
    elbv2 = boto_client("elbv2", region=reg)
    try:
        elbv2.delete_target_group(TargetGroupArn=tg_arn)
    except ClientError as e:
        raise HTTPException(status_code=_elbv2_err_status(e), detail=str(e))
    _log(request, "DeleteTargetGroup", reg, tg_arn, trace_id=tid)
    return {"deleted": True, "targetGroupArn": tg_arn}
