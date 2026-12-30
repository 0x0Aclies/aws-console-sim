from __future__ import annotations

import uuid
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/route53", tags=["route53"])

_GLOBAL_REGION = "us-east-1"
_VALID_CHANGE_ACTIONS = {"CREATE", "UPSERT", "DELETE"}
_VALID_RECORD_TYPES = {"A", "AAAA", "CNAME", "TXT", "MX", "NS", "SOA", "SRV", "PTR", "ALIAS"}


def _clean_zone_id(zone_id: str) -> str:
    return zone_id.strip().removeprefix("/hostedzone/").strip("/")


def _zone_arn(zone_id: str) -> str:
    cid = _clean_zone_id(zone_id)
    if not cid or cid == "*":
        return "arn:aws:route53:::hostedzone/*"
    return f"arn:aws:route53:::hostedzone/{cid}"


def _fqdn(name: str) -> str:
    clean = name.strip()
    if not clean:
        return clean
    return clean if clean.endswith(".") else f"{clean}."


def _enforce_r53(request: Request, action: str, resource_arn: str) -> str:
    principal = get_req_principal(request)
    allow_root = principal == settings.root_arn
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=resource_arn,
        region=_GLOBAL_REGION,
        source="console",
        allow_root_implicit=allow_root,
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source="route53.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region=_GLOBAL_REGION,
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


def _log_r53(
    request: Request,
    event_name: str,
    resource_arn: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="route53.amazonaws.com",
        event_name=event_name,
        aws_region=_GLOBAL_REGION,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _client_error_status(err: ClientError) -> int:
    code = err.response.get("Error", {}).get("Code", "")
    if "NoSuchHostedZone" in code or "NotFound" in code:
        return 404
    if "AlreadyExists" in code:
        return 409
    return 400


def _format_zone(z: dict[str, Any]) -> dict[str, Any]:
    raw_id = z.get("Id", "")
    cid = _clean_zone_id(raw_id)
    cfg = z.get("Config") or {}
    return {
        "id": cid,
        "fullId": raw_id or f"/hostedzone/{cid}",
        "arn": _zone_arn(cid),
        "name": z.get("Name", ""),
        "callerReference": z.get("CallerReference", ""),
        "comment": cfg.get("Comment", ""),
        "privateZone": bool(cfg.get("PrivateZone", False)),
        "recordSetCount": z.get("ResourceRecordSetCount", 0),
    }


def _format_record(r: dict[str, Any]) -> dict[str, Any]:
    alias = r.get("AliasTarget")
    return {
        "name": r.get("Name", ""),
        "type": r.get("Type", ""),
        "ttl": r.get("TTL"),
        "values": [rr.get("Value", "") for rr in (r.get("ResourceRecords") or [])],
        "aliasTarget": (
            {
                "hostedZoneId": alias.get("HostedZoneId", ""),
                "dnsName": alias.get("DNSName", ""),
                "evaluateTargetHealth": bool(alias.get("EvaluateTargetHealth", False)),
            }
            if alias
            else None
        ),
        "isAlias": alias is not None,
    }


@router.get("/hosted-zones")
async def list_hosted_zones(request: Request) -> dict[str, Any]:
    req_reg = get_req_region(request)
    res_arn = _zone_arn("*")
    tid = _enforce_r53(request, "route53:ListHostedZones", res_arn)
    r53 = boto_client("route53", region=_GLOBAL_REGION)
    try:
        zones = r53.list_hosted_zones().get("HostedZones", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_r53(request, "ListHostedZones", res_arn, tid)
    return {
        "region": _GLOBAL_REGION,
        "requestedRegion": req_reg,
        "global": True,
        "hostedZones": [_format_zone(z) for z in zones],
    }


class CreateHostedZoneReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    comment: str = Field(default="", max_length=256)
    privateZone: bool = False
    vpcId: str | None = Field(default=None, max_length=64)
    vpcRegion: str | None = Field(default=None, max_length=32)
    callerReference: str | None = Field(default=None, max_length=128)


@router.post("/hosted-zones")
async def create_hosted_zone(body: CreateHostedZoneReq, request: Request) -> dict[str, Any]:
    req_reg = get_req_region(request)
    name = _fqdn(body.name)
    if not name or name == ".":
        raise HTTPException(status_code=400, detail="name is required")
    res_arn = _zone_arn("*")
    tid = _enforce_r53(request, "route53:CreateHostedZone", res_arn)
    kw: dict[str, Any] = {
        "Name": name,
        "CallerReference": body.callerReference or f"sim-{uuid.uuid4().hex[:12]}",
        "HostedZoneConfig": {
            "Comment": body.comment,
            "PrivateZone": bool(body.privateZone),
        },
    }
    if body.privateZone and body.vpcId:
        kw["VPC"] = {
            "VPCRegion": body.vpcRegion or req_reg,
            "VPCId": body.vpcId,
        }
    r53 = boto_client("route53", region=_GLOBAL_REGION)
    try:
        resp = r53.create_hosted_zone(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    formatted = _format_zone(resp["HostedZone"])
    _log_r53(
        request,
        "CreateHostedZone",
        formatted["arn"],
        tid,
        {"name": name, "privateZone": bool(body.privateZone)},
    )
    return {
        "region": _GLOBAL_REGION,
        "requestedRegion": req_reg,
        "global": True,
        "hostedZone": formatted,
        "delegationSet": resp.get("DelegationSet"),
    }


@router.get("/hosted-zones/{zone_id}")
async def get_hosted_zone(zone_id: str, request: Request) -> dict[str, Any]:
    req_reg = get_req_region(request)
    cid = _clean_zone_id(zone_id)
    res_arn = _zone_arn(cid)
    tid = _enforce_r53(request, "route53:GetHostedZone", res_arn)
    tid_rr = _enforce_r53(request, "route53:ListResourceRecordSets", res_arn)
    r53 = boto_client("route53", region=_GLOBAL_REGION)
    try:
        hz_resp = r53.get_hosted_zone(Id=cid)
        rr_resp = r53.list_resource_record_sets(HostedZoneId=cid)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_r53(request, "GetHostedZone", res_arn, tid, {"hostedZoneId": cid})
    _log_r53(request, "ListResourceRecordSets", res_arn, tid_rr, {"hostedZoneId": cid})
    return {
        "region": _GLOBAL_REGION,
        "requestedRegion": req_reg,
        "global": True,
        "hostedZone": _format_zone(hz_resp["HostedZone"]),
        "delegationSet": hz_resp.get("DelegationSet"),
        "vpcs": hz_resp.get("VPCs", []),
        "recordSets": [_format_record(r) for r in rr_resp.get("ResourceRecordSets", [])],
    }


@router.get("/hosted-zones/{zone_id}/records")
async def list_record_sets(zone_id: str, request: Request) -> dict[str, Any]:
    cid = _clean_zone_id(zone_id)
    res_arn = _zone_arn(cid)
    tid = _enforce_r53(request, "route53:ListResourceRecordSets", res_arn)
    r53 = boto_client("route53", region=_GLOBAL_REGION)
    try:
        rr_resp = r53.list_resource_record_sets(HostedZoneId=cid)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_r53(request, "ListResourceRecordSets", res_arn, tid, {"hostedZoneId": cid})
    return {
        "region": _GLOBAL_REGION,
        "global": True,
        "hostedZoneId": cid,
        "recordSets": [_format_record(r) for r in rr_resp.get("ResourceRecordSets", [])],
    }


class AliasTargetReq(BaseModel):
    hostedZoneId: str = Field(..., min_length=1, max_length=64)
    dnsName: str = Field(..., min_length=1, max_length=255)
    evaluateTargetHealth: bool = False


class ChangeRecordReq(BaseModel):
    action: str = Field(default="UPSERT", max_length=16)
    name: str = Field(..., min_length=1, max_length=255)
    type: str = Field(default="A", max_length=16)
    ttl: int | None = Field(default=300, ge=0, le=2147483647)
    values: list[str] = Field(default=[], max_length=100)
    aliasTarget: AliasTargetReq | None = None
    comment: str = Field(default="", max_length=256)


@router.post("/hosted-zones/{zone_id}/records")
async def change_record_sets(
    zone_id: str, body: ChangeRecordReq, request: Request
) -> dict[str, Any]:
    cid = _clean_zone_id(zone_id)
    res_arn = _zone_arn(cid)
    tid = _enforce_r53(request, "route53:ChangeResourceRecordSets", res_arn)

    action = body.action.strip().upper()
    if action not in _VALID_CHANGE_ACTIONS:
        raise HTTPException(
            status_code=400,
            detail=f"action must be one of {sorted(_VALID_CHANGE_ACTIONS)}",
        )
    rec_type = body.type.strip().upper()
    if rec_type not in _VALID_RECORD_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"type must be one of {sorted(_VALID_RECORD_TYPES)}",
        )
    rec_name = _fqdn(body.name)
    if not rec_name or rec_name == ".":
        raise HTTPException(status_code=400, detail="record name is required")

    rrs: dict[str, Any] = {
        "Name": rec_name,
        "Type": "A" if rec_type == "ALIAS" else rec_type,
    }
    if body.aliasTarget is not None or rec_type == "ALIAS":
        if body.aliasTarget is None:
            raise HTTPException(status_code=400, detail="aliasTarget is required for ALIAS records")
        if rrs["Type"] not in ("A", "AAAA"):
            rrs["Type"] = "A"
        rrs["AliasTarget"] = {
            "HostedZoneId": _clean_zone_id(body.aliasTarget.hostedZoneId),
            "DNSName": _fqdn(body.aliasTarget.dnsName),
            "EvaluateTargetHealth": bool(body.aliasTarget.evaluateTargetHealth),
        }
    else:
        if not body.values:
            raise HTTPException(status_code=400, detail="values must be non-empty for non-alias records")
        rrs["TTL"] = int(body.ttl) if body.ttl is not None else 300
        norm_values = []
        for val in body.values:
            s = str(val).strip()
            if rec_type == "TXT" and not (s.startswith('"') and s.endswith('"')):
                s = f'"{s}"'
            norm_values.append({"Value": s})
        rrs["ResourceRecords"] = norm_values

    change_batch: dict[str, Any] = {
        "Changes": [{"Action": action, "ResourceRecordSet": rrs}]
    }
    if body.comment:
        change_batch["Comment"] = body.comment

    r53 = boto_client("route53", region=_GLOBAL_REGION)
    try:
        resp = r53.change_resource_record_sets(
            HostedZoneId=cid,
            ChangeBatch=change_batch,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_r53(
        request,
        "ChangeResourceRecordSets",
        res_arn,
        tid,
        {"hostedZoneId": cid, "action": action, "name": rec_name, "type": rrs["Type"]},
    )
    info = resp.get("ChangeInfo") or {}
    return {
        "region": _GLOBAL_REGION,
        "global": True,
        "hostedZoneId": cid,
        "changeInfo": {
            "id": info.get("Id", ""),
            "status": info.get("Status", "INSYNC"),
            "submittedAt": (
                info["SubmittedAt"].isoformat()
                if hasattr(info.get("SubmittedAt"), "isoformat")
                else info.get("SubmittedAt")
            ),
        },
        "recordSet": _format_record(rrs),
    }


@router.delete("/hosted-zones/{zone_id}")
async def delete_hosted_zone(zone_id: str, request: Request) -> dict[str, Any]:
    cid = _clean_zone_id(zone_id)
    res_arn = _zone_arn(cid)
    tid = _enforce_r53(request, "route53:DeleteHostedZone", res_arn)
    r53 = boto_client("route53", region=_GLOBAL_REGION)
    try:
        r53.delete_hosted_zone(Id=cid)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_r53(request, "DeleteHostedZone", res_arn, tid, {"hostedZoneId": cid})
    return {"deleted": True, "hostedZoneId": cid, "region": _GLOBAL_REGION}
