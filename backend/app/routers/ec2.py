from __future__ import annotations

import base64
import ipaddress
import re
import threading
import time
from typing import Any, Literal

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Path, Query, Request
from pydantic import BaseModel, Field, field_validator

from ..cloudtrail import record_event
from ..config import CURATED_AMIS, INSTANCE_TYPES, SUPPORTED_REGIONS, settings
from ..db import (
    create_placement_group as db_create_placement_group,
    delete_placement_group as db_delete_placement_group,
    list_placement_groups as db_list_placement_groups,
)
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/ec2", tags=["ec2"])


def _enforce_ec2(request: Request, action: str, region: str, resource_arn: str) -> str:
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
            event_source="ec2.amazonaws.com",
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


def _name_tag(tags: list[dict[str, str]] | None) -> str:
    if not tags:
        return ""
    return next((t["Value"] for t in tags if t.get("Key") == "Name"), "")


def _log(
    request: Request,
    event_name: str,
    region: str,
    resource_arn: str | None = None,
    params: dict | None = None,
    trace_id: str | None = None,
) -> None:
    record_event(
        event_source="ec2.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        request_params=params,
        trace_id=trace_id,
    )


@router.get("/catalog")
async def get_catalog() -> dict[str, Any]:
    return {"amis": CURATED_AMIS, "instanceTypes": INSTANCE_TYPES}


@router.get("/instances")
async def list_instances(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeInstances", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    out = []
    for res in ec2.describe_instances().get("Reservations", []):
        for i in res.get("Instances", []):
            out.append(
                {
                    "instanceId": i["InstanceId"],
                    "name": _name_tag(i.get("Tags")),
                    "state": i.get("State", {}).get("Name", "unknown"),
                    "instanceType": i.get("InstanceType", ""),
                    "imageId": i.get("ImageId", ""),
                    "availabilityZone": i.get("Placement", {}).get("AvailabilityZone", ""),
                    "vpcId": i.get("VpcId", ""),
                    "subnetId": i.get("SubnetId", ""),
                    "privateIp": i.get("PrivateIpAddress", ""),
                    "publicIp": i.get("PublicIpAddress", ""),
                    "keyName": i.get("KeyName", ""),
                    "securityGroups": [
                        {"groupId": sg["GroupId"], "groupName": sg["GroupName"]}
                        for sg in i.get("SecurityGroups", [])
                    ],
                    "launchTime": i["LaunchTime"].isoformat() if i.get("LaunchTime") else None,
                    "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:instance/{i['InstanceId']}",
                }
            )
    _log(request, "DescribeInstances", reg, res_arn, trace_id=tid)
    return {"region": reg, "instances": out}


class LaunchInstanceReq(BaseModel):
    name: str = ""
    imageId: str = CURATED_AMIS[0]["imageId"]
    instanceType: str = "t3.micro"
    subnetId: str | None = None
    securityGroupIds: list[str] = []
    keyName: str | None = None
    count: int = 1


@router.post("/instances")
async def launch_instance(body: LaunchInstanceReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:RunInstances", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:instance/*")
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "ImageId": body.imageId,
        "InstanceType": body.instanceType,
        "MinCount": max(1, min(body.count, 5)),
        "MaxCount": max(1, min(body.count, 5)),
    }
    if body.name:
        kw["TagSpecifications"] = [{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": body.name}]}]
    if body.subnetId:
        kw["SubnetId"] = body.subnetId
    if body.securityGroupIds:
        kw["SecurityGroupIds"] = body.securityGroupIds
    if body.keyName:
        kw["KeyName"] = body.keyName
    try:
        res = ec2.run_instances(**kw)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    ids = [i["InstanceId"] for i in res.get("Instances", [])]
    _log(request, "RunInstances", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:instance/{ids[0]}", {"instanceIds": ids})
    return {"instanceIds": ids}


@router.post("/instances/{instance_id}/{action}")
async def instance_action(instance_id: str, action: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    ec2_action_map = {"start": "ec2:StartInstances", "stop": "ec2:StopInstances", "reboot": "ec2:RebootInstances", "terminate": "ec2:TerminateInstances"}
    if action in ec2_action_map:
        _enforce_ec2(request, ec2_action_map[action], reg, f"arn:aws:ec2:{reg}:{settings.account_id}:instance/{instance_id}")
    ec2 = boto_client("ec2", region=reg)
    try:
        if action == "start":
            ec2.start_instances(InstanceIds=[instance_id])
            ev = "StartInstances"
        elif action == "stop":
            ec2.stop_instances(InstanceIds=[instance_id])
            ev = "StopInstances"
        elif action == "reboot":
            ec2.reboot_instances(InstanceIds=[instance_id])
            ev = "RebootInstances"
        elif action == "terminate":
            ec2.terminate_instances(InstanceIds=[instance_id])
            ev = "TerminateInstances"
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported action: {action}")
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, ev, reg, f"arn:aws:ec2:{reg}:{settings.account_id}:instance/{instance_id}")
    return {"instanceId": instance_id, "action": action, "ok": True}


_VOLUME_ID_PATTERN = r"^vol-[a-z0-9]+$"
_SNAPSHOT_ID_PATTERN = r"^snap-[a-z0-9]+$"
_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
_VALID_REGIONS = {r["code"] for r in SUPPORTED_REGIONS}
_VOLUME_TYPE_LITERAL = Literal["gp2", "gp3", "io1", "io2", "st1", "sc1", "standard"]


def _format_volume(v: dict[str, Any], region: str) -> dict[str, Any]:
    vid = v["VolumeId"]
    return {
        "volumeId": vid,
        "size": v["Size"],
        "volumeType": v.get("VolumeType", "gp2"),
        "state": v.get("State", ""),
        "encrypted": bool(v.get("Encrypted", False)),
        "kmsKeyId": v.get("KmsKeyId"),
        "iops": v.get("Iops"),
        "throughput": v.get("Throughput"),
        "availabilityZone": v.get("AvailabilityZone", ""),
        "tags": v.get("Tags") or [],
        "attachments": [
            {"instanceId": a.get("InstanceId", ""), "device": a.get("Device", "")}
            for a in v.get("Attachments", [])
        ],
        "createTime": v["CreateTime"].isoformat() if v.get("CreateTime") else None,
        "arn": f"arn:aws:ec2:{region}:{settings.account_id}:volume/{vid}",
    }


@router.get("/volumes")
async def list_volumes(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeVolumes", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    vols = ec2.describe_volumes().get("Volumes", [])
    _log(request, "DescribeVolumes", reg, res_arn, trace_id=tid)
    return {
        "region": reg,
        "volumes": [_format_volume(v, reg) for v in vols],
    }


class VolumeTag(BaseModel):
    Key: str = Field(..., min_length=1, max_length=128)
    Value: str = Field("", max_length=256)


def _validate_tags(tags: list[VolumeTag] | None) -> list[dict[str, str]]:
    if not tags:
        return []
    if len(tags) > 50:
        raise HTTPException(status_code=400, detail="A maximum of 50 tags is allowed.")
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for t in tags:
        key = t.Key.strip()
        if not key:
            raise HTTPException(status_code=400, detail="Tag key must not be blank or whitespace-only.")
        if key in seen:
            raise HTTPException(status_code=400, detail=f"Duplicate tag key: '{key}'.")
        seen.add(key)
        out.append({"Key": key, "Value": t.Value})
    return out


def _resolve_kms_key_arn(key_id: str, region: str) -> str:
    kms = boto_client("kms", region=region)
    try:
        meta = kms.describe_key(KeyId=key_id).get("KeyMetadata") or {}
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
    arn = meta.get("Arn", "")
    if not arn:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDeniedException",
                "message": f"Unable to resolve KMS key ARN for '{key_id}'; failing closed.",
            },
        )
    return arn


def _enforce_kms(request: Request, action: str, kms_arn: str, region: str) -> str:
    principal = get_req_principal(request)
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=kms_arn,
        region=region,
        source="console",
        allow_root_implicit=(principal == settings.root_arn),
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source="kms.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region=region,
            principal_arn=principal,
            resource_arn=kms_arn,
            decision=res.decision,
            error_code="AccessDeniedException",
            error_message=f"Denied {action} on {kms_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDeniedException",
                "message": f"User: {principal} is not authorized to perform: {action} on resource: {kms_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


class CreateVolumeReq(BaseModel):
    availabilityZone: str | None = Field(None, min_length=1, max_length=64, pattern=r"^[a-z0-9-]+$")
    size: int = Field(8, ge=1, le=16384)
    volumeType: _VOLUME_TYPE_LITERAL = "gp3"
    iops: int | None = Field(None, ge=100, le=64000)
    throughput: int | None = Field(None, ge=125, le=1000)
    encrypted: bool | None = None
    kmsKeyId: str | None = Field(None, max_length=256)
    tags: list[VolumeTag] = Field(default_factory=list, max_length=50)

    @field_validator("kmsKeyId")
    @classmethod
    def _val_kms_key_id(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            raise ValueError("kmsKeyId must not be empty or whitespace.")
        return clean


@router.post("/volumes")
async def create_volume(body: CreateVolumeReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:volume/*"
    tid = _enforce_ec2(request, "ec2:CreateVolume", reg, res_arn)
    if body.kmsKeyId and body.encrypted is False:
        raise HTTPException(
            status_code=400,
            detail="kmsKeyId requires encrypted=true.",
        )
    if body.kmsKeyId:
        kms_arn = _resolve_kms_key_arn(body.kmsKeyId, reg)
        _enforce_kms(request, "kms:GenerateDataKeyWithoutPlaintext", kms_arn, reg)
    ec2 = boto_client("ec2", region=reg)
    az = body.availabilityZone or f"{reg}a"
    kw: dict[str, Any] = {
        "AvailabilityZone": az,
        "Size": body.size,
        "VolumeType": body.volumeType,
    }
    if body.encrypted is not None:
        kw["Encrypted"] = body.encrypted
    else:
        try:
            default_enc = bool(ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault", False))
        except ClientError:
            default_enc = False
        if default_enc:
            kw["Encrypted"] = True
    if body.iops is not None:
        kw["Iops"] = body.iops
    if body.throughput is not None:
        kw["Throughput"] = body.throughput
    if body.kmsKeyId:
        kw["KmsKeyId"] = body.kmsKeyId
    if body.tags:
        kw["TagSpecifications"] = [
            {
                "ResourceType": "volume",
                "Tags": [{"Key": t.Key, "Value": t.Value} for t in body.tags],
            }
        ]
    try:
        vol = ec2.create_volume(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    formatted = _format_volume(vol, reg)
    _log(
        request,
        "CreateVolume",
        reg,
        formatted["arn"],
        {
            "availabilityZone": az,
            "size": body.size,
            "volumeType": body.volumeType,
            "encrypted": formatted["encrypted"],
        },
        trace_id=tid,
    )
    return formatted


class ModifyVolumeReq(BaseModel):
    size: int | None = Field(None, ge=1, le=16384)
    volumeType: _VOLUME_TYPE_LITERAL | None = None
    iops: int | None = Field(None, ge=100, le=64000)
    throughput: int | None = Field(None, ge=125, le=1000)


@router.put("/volumes/{volume_id}")
async def modify_volume(
    body: ModifyVolumeReq,
    request: Request,
    volume_id: str = Path(..., pattern=_VOLUME_ID_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    vol_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:volume/{volume_id}"
    tid = _enforce_ec2(request, "ec2:ModifyVolume", reg, vol_arn)
    kw: dict[str, Any] = {"VolumeId": volume_id}
    if body.size is not None:
        kw["Size"] = body.size
    if body.volumeType is not None:
        kw["VolumeType"] = body.volumeType
    if body.iops is not None:
        kw["Iops"] = body.iops
    if body.throughput is not None:
        kw["Throughput"] = body.throughput
    if len(kw) == 1:
        raise HTTPException(
            status_code=400,
            detail="Provide at least one of size, volumeType, iops, or throughput.",
        )
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.modify_volume(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    mod = res.get("VolumeModification") or {}
    _log(
        request,
        "ModifyVolume",
        reg,
        vol_arn,
        {k: v for k, v in kw.items() if k != "VolumeId"},
        trace_id=tid,
    )
    return {
        "volumeId": mod.get("VolumeId", volume_id),
        "modificationState": mod.get("ModificationState", "completed"),
        "targetSize": mod.get("TargetSize"),
        "targetVolumeType": mod.get("TargetVolumeType"),
        "targetIops": mod.get("TargetIops"),
        "targetThroughput": mod.get("TargetThroughput"),
        "originalSize": mod.get("OriginalSize"),
        "originalVolumeType": mod.get("OriginalVolumeType"),
        "originalIops": mod.get("OriginalIops"),
        "originalThroughput": mod.get("OriginalThroughput"),
        "progress": mod.get("Progress"),
        "startTime": mod["StartTime"].isoformat() if mod.get("StartTime") else None,
        "endTime": mod["EndTime"].isoformat() if mod.get("EndTime") else None,
    }


@router.get("/ebs-encryption-default")
async def get_ebs_encryption_default(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:GetEbsEncryptionByDefault", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.get_ebs_encryption_by_default()
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    enabled = bool(res.get("EbsEncryptionByDefault", False))
    _log(request, "GetEbsEncryptionByDefault", reg, res_arn, trace_id=tid)
    return {"region": reg, "ebsEncryptionByDefault": enabled}


class EbsEncryptionDefaultReq(BaseModel):
    enabled: bool


@router.put("/ebs-encryption-default")
async def set_ebs_encryption_default(body: EbsEncryptionDefaultReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    action = "ec2:EnableEbsEncryptionByDefault" if body.enabled else "ec2:DisableEbsEncryptionByDefault"
    event_name = action.split(":")[-1]
    tid = _enforce_ec2(request, action, reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        res = (
            ec2.enable_ebs_encryption_by_default()
            if body.enabled
            else ec2.disable_ebs_encryption_by_default()
        )
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    enabled = bool(res.get("EbsEncryptionByDefault", body.enabled))
    _log(request, event_name, reg, res_arn, {"enabled": body.enabled}, trace_id=tid)
    return {"region": reg, "ebsEncryptionByDefault": enabled}


@router.get("/key-pairs")
async def list_key_pairs(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeKeyPairs", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    kps = ec2.describe_key_pairs().get("KeyPairs", [])
    _log(request, "DescribeKeyPairs", reg, res_arn, trace_id=tid)
    return {
        "region": reg,
        "keyPairs": [
            {
                "keyPairId": k.get("KeyPairId", ""),
                "keyName": k["KeyName"],
                "keyType": k.get("KeyType", "rsa"),
                "fingerprint": k.get("KeyFingerprint", ""),
                "tags": k.get("Tags") or [],
            }
            for k in kps
        ],
    }


class CreateKeyPairReq(BaseModel):
    keyName: str
    keyType: str = "ed25519"
    tags: list[VolumeTag] = Field(default_factory=list, max_length=50)


@router.post("/key-pairs")
async def create_key_pair(body: CreateKeyPairReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateKeyPair", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:key-pair/{body.keyName}")
    tags = _validate_tags(body.tags)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"KeyName": body.keyName, "KeyType": body.keyType}
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "key-pair", "Tags": tags}]
    try:
        k = ec2.create_key_pair(**kw)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "CreateKeyPair", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:key-pair/{body.keyName}")
    return {
        "keyName": k["KeyName"],
        "keyMaterial": k.get("KeyMaterial", ""),
        "fingerprint": k.get("KeyFingerprint", ""),
        "tags": k.get("Tags") or tags,
    }


@router.delete("/key-pairs/{key_name}")
async def delete_key_pair(key_name: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:DeleteKeyPair", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:key-pair/{key_name}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_key_pair(KeyName=key_name)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log(request, "DeleteKeyPair", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:key-pair/{key_name}")
    return {"deleted": True}


# ---------------------------------------------------------------------------
# EBS Snapshots
# ---------------------------------------------------------------------------


def _ec2_err_status(exc: ClientError) -> int:
    code = exc.response.get("Error", {}).get("Code", "")
    if "NotFound" in code:
        return 404
    if "AlreadyExists" in code or "Duplicate" in code:
        return 409
    return 400


@router.get("/snapshots")
async def list_snapshots(request: Request, includeAwsSnapshots: bool = False) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeSnapshots", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    snaps = ec2.describe_snapshots(OwnerIds=["self"]).get("Snapshots", [])
    # Moto 5.2.7 ignores OwnerIds filter and returns ~1,365 default AWS AMI snapshots.
    if not includeAwsSnapshots:
        snaps = [s for s in snaps if s.get("OwnerId") == settings.account_id]
    _log(request, "DescribeSnapshots", reg, res_arn, trace_id=tid)
    return {
        "region": reg,
        "snapshots": [
            {
                "snapshotId": s["SnapshotId"],
                "volumeId": s.get("VolumeId", ""),
                "volumeSize": s.get("VolumeSize", 0),
                "state": s.get("State", ""),
                "progress": s.get("Progress", ""),
                "description": s.get("Description", ""),
                "encrypted": s.get("Encrypted", False),
                "ownerId": s.get("OwnerId", ""),
                "startTime": s["StartTime"].isoformat() if s.get("StartTime") else None,
                "tags": s.get("Tags") or [],
                "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:snapshot/{s['SnapshotId']}",
            }
            for s in snaps
        ],
    }


class CreateSnapshotReq(BaseModel):
    volumeId: str = Field(..., min_length=1, max_length=64)
    description: str = Field("", max_length=255)
    tags: list[VolumeTag] = Field(default_factory=list, max_length=50)


@router.post("/snapshots")
async def create_snapshot(body: CreateSnapshotReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_ec2(
        request,
        "ec2:CreateSnapshot",
        reg,
        f"arn:aws:ec2:{reg}:{settings.account_id}:volume/{body.volumeId}",
    )
    tags = _validate_tags(body.tags)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"VolumeId": body.volumeId, "Description": body.description}
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "snapshot", "Tags": tags}]
    try:
        s = ec2.create_snapshot(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    snap_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:snapshot/{s['SnapshotId']}"
    _log(request, "CreateSnapshot", reg, snap_arn, {"volumeId": body.volumeId, "description": body.description}, trace_id=tid)
    return {
        "snapshotId": s["SnapshotId"],
        "volumeId": s.get("VolumeId", body.volumeId),
        "volumeSize": s.get("VolumeSize", 0),
        "state": s.get("State", "completed"),
        "description": s.get("Description", body.description),
        "encrypted": s.get("Encrypted", False),
        "ownerId": s.get("OwnerId", settings.account_id),
        "startTime": s["StartTime"].isoformat() if s.get("StartTime") else None,
        "tags": s.get("Tags") or tags,
        "arn": snap_arn,
    }


@router.delete("/snapshots/{snapshot_id}")
async def delete_snapshot(snapshot_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    snap_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:snapshot/{snapshot_id}"
    tid = _enforce_ec2(request, "ec2:DeleteSnapshot", reg, snap_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DeleteSnapshot", reg, snap_arn, {"snapshotId": snapshot_id}, trace_id=tid)
    return {"deleted": True, "snapshotId": snapshot_id}


class CopySnapshotReq(BaseModel):
    sourceRegion: str | None = Field(None, min_length=1, max_length=32)
    destinationRegion: str | None = Field(None, min_length=1, max_length=32)
    description: str = Field("", max_length=255)


@router.post("/snapshots/{snapshot_id}/copy")
async def copy_snapshot(
    body: CopySnapshotReq,
    request: Request,
    snapshot_id: str = Path(..., pattern=_SNAPSHOT_ID_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    src_reg = body.sourceRegion or reg
    dst_reg = body.destinationRegion or reg
    if src_reg not in _VALID_REGIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported sourceRegion: {src_reg}")
    if dst_reg not in _VALID_REGIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported destinationRegion: {dst_reg}")
    src_arn = f"arn:aws:ec2:{src_reg}:{settings.account_id}:snapshot/{snapshot_id}"
    dst_arn = f"arn:aws:ec2:{dst_reg}:{settings.account_id}:snapshot/*"
    tid = _enforce_ec2(request, "ec2:CopySnapshot", src_reg, src_arn)
    tid = _enforce_ec2(request, "ec2:CopySnapshot", dst_reg, dst_arn)
    ec2_dst = boto_client("ec2", region=dst_reg)
    try:
        res = ec2_dst.copy_snapshot(
            SourceRegion=src_reg,
            SourceSnapshotId=snapshot_id,
            Description=body.description,
        )
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    new_snap_id = res["SnapshotId"]
    new_snap_arn = f"arn:aws:ec2:{dst_reg}:{settings.account_id}:snapshot/{new_snap_id}"
    _log(
        request,
        "CopySnapshot",
        dst_reg,
        new_snap_arn,
        {
            "sourceSnapshotId": snapshot_id,
            "sourceRegion": src_reg,
            "destinationRegion": dst_reg,
            "description": body.description,
        },
        trace_id=tid,
    )
    return {
        "snapshotId": new_snap_id,
        "sourceSnapshotId": snapshot_id,
        "sourceRegion": src_reg,
        "destinationRegion": dst_reg,
        "description": body.description,
        "arn": new_snap_arn,
    }


def _parse_snapshot_permissions(snapshot_id: str, attr_resp: dict[str, Any]) -> dict[str, Any]:
    perms = attr_resp.get("CreateVolumePermissions") or []
    is_public = any(p.get("Group") == "all" for p in perms)
    shared_ids = sorted({str(p["UserId"]) for p in perms if p.get("UserId")})
    return {
        "snapshotId": snapshot_id,
        "isPublic": is_public,
        "sharedAccountIds": shared_ids,
    }


@router.get("/snapshots/{snapshot_id}/permissions")
async def get_snapshot_permissions(
    request: Request,
    snapshot_id: str = Path(..., pattern=_SNAPSHOT_ID_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    snap_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:snapshot/{snapshot_id}"
    tid = _enforce_ec2(request, "ec2:DescribeSnapshotAttribute", reg, snap_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.describe_snapshot_attribute(
            SnapshotId=snapshot_id,
            Attribute="createVolumePermission",
        )
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DescribeSnapshotAttribute", reg, snap_arn, {"snapshotId": snapshot_id}, trace_id=tid)
    return _parse_snapshot_permissions(snapshot_id, res)


class ModifySnapshotPermissionsReq(BaseModel):
    isPublic: bool | None = None
    addAccountIds: list[str] = Field(default_factory=list, max_length=50)
    removeAccountIds: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("addAccountIds", "removeAccountIds")
    @classmethod
    def _val_account_ids(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for aid in values:
            s = aid.strip()
            if not _ACCOUNT_ID_RE.fullmatch(s):
                raise ValueError(f"Invalid AWS account ID '{aid}': must be exactly 12 digits.")
            cleaned.append(s)
        return cleaned


@router.put("/snapshots/{snapshot_id}/permissions")
async def modify_snapshot_permissions(
    body: ModifySnapshotPermissionsReq,
    request: Request,
    snapshot_id: str = Path(..., pattern=_SNAPSHOT_ID_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    snap_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:snapshot/{snapshot_id}"
    tid = _enforce_ec2(request, "ec2:ModifySnapshotAttribute", reg, snap_arn)
    ec2 = boto_client("ec2", region=reg)
    # Moto 5.2.7 requires OperationType/GroupNames/UserIds rather than CreateVolumePermission dict.
    try:
        if body.isPublic is True:
            ec2.modify_snapshot_attribute(
                SnapshotId=snapshot_id,
                Attribute="createVolumePermission",
                OperationType="add",
                GroupNames=["all"],
            )
        elif body.isPublic is False:
            ec2.modify_snapshot_attribute(
                SnapshotId=snapshot_id,
                Attribute="createVolumePermission",
                OperationType="remove",
                GroupNames=["all"],
            )
        if body.addAccountIds:
            ec2.modify_snapshot_attribute(
                SnapshotId=snapshot_id,
                Attribute="createVolumePermission",
                OperationType="add",
                UserIds=body.addAccountIds,
            )
        if body.removeAccountIds:
            ec2.modify_snapshot_attribute(
                SnapshotId=snapshot_id,
                Attribute="createVolumePermission",
                OperationType="remove",
                UserIds=body.removeAccountIds,
            )
        res = ec2.describe_snapshot_attribute(
            SnapshotId=snapshot_id,
            Attribute="createVolumePermission",
        )
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(
        request,
        "ModifySnapshotAttribute",
        reg,
        snap_arn,
        {
            "snapshotId": snapshot_id,
            "isPublic": body.isPublic,
            "addAccountIds": body.addAccountIds,
            "removeAccountIds": body.removeAccountIds,
        },
        trace_id=tid,
    )
    return _parse_snapshot_permissions(snapshot_id, res)


# ---------------------------------------------------------------------------
# Elastic IPs
# ---------------------------------------------------------------------------


@router.get("/elastic-ips")
async def list_elastic_ips(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeAddresses", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    addrs = ec2.describe_addresses().get("Addresses", [])
    _log(request, "DescribeAddresses", reg, res_arn, trace_id=tid)
    return {
        "region": reg,
        "elasticIps": [
            {
                "allocationId": a.get("AllocationId", ""),
                "associationId": a.get("AssociationId"),
                "publicIp": a.get("PublicIp", ""),
                "privateIpAddress": a.get("PrivateIpAddress"),
                "instanceId": a.get("InstanceId"),
                "networkInterfaceId": a.get("NetworkInterfaceId"),
                "domain": a.get("Domain", "vpc"),
                "tags": a.get("Tags", []),
                "arn": (
                    f"arn:aws:ec2:{reg}:{settings.account_id}:elastic-ip/{a['AllocationId']}"
                    if a.get("AllocationId")
                    else ""
                ),
            }
            for a in addrs
        ],
    }


class AllocateEipReq(BaseModel):
    domain: str = Field("vpc", pattern=r"^(vpc|standard)$")


@router.post("/elastic-ips")
async def allocate_elastic_ip(request: Request, body: AllocateEipReq = AllocateEipReq()) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:elastic-ip/*"
    tid = _enforce_ec2(request, "ec2:AllocateAddress", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.allocate_address(Domain=body.domain)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    alloc_id = res.get("AllocationId", "")
    eip_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:elastic-ip/{alloc_id}" if alloc_id else res_arn
    _log(request, "AllocateAddress", reg, eip_arn, {"allocationId": alloc_id, "domain": body.domain}, trace_id=tid)
    return {
        "allocationId": alloc_id,
        "publicIp": res.get("PublicIp", ""),
        "domain": res.get("Domain", body.domain),
        "arn": eip_arn,
    }


class AssociateEipReq(BaseModel):
    instanceId: str = Field(..., min_length=1, max_length=64)


@router.post("/elastic-ips/{allocation_id}/associate")
async def associate_elastic_ip(allocation_id: str, body: AssociateEipReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    eip_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:elastic-ip/{allocation_id}"
    tid = _enforce_ec2(request, "ec2:AssociateAddress", reg, eip_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.associate_address(AllocationId=allocation_id, InstanceId=body.instanceId)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    assoc_id = res.get("AssociationId", "")
    _log(
        request,
        "AssociateAddress",
        reg,
        eip_arn,
        {"allocationId": allocation_id, "instanceId": body.instanceId, "associationId": assoc_id},
        trace_id=tid,
    )
    return {
        "allocationId": allocation_id,
        "associationId": assoc_id,
        "instanceId": body.instanceId,
    }


@router.post("/elastic-ips/{allocation_id}/disassociate")
async def disassociate_elastic_ip(allocation_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    eip_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:elastic-ip/{allocation_id}"
    tid = _enforce_ec2(request, "ec2:DisassociateAddress", reg, eip_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        addrs = ec2.describe_addresses(AllocationIds=[allocation_id]).get("Addresses", [])
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    if not addrs:
        raise HTTPException(status_code=404, detail=f"Elastic IP not found: {allocation_id}")
    assoc_id = addrs[0].get("AssociationId")
    if not assoc_id:
        raise HTTPException(status_code=400, detail=f"Elastic IP {allocation_id} is not associated with any resource.")
    try:
        ec2.disassociate_address(AssociationId=assoc_id)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DisassociateAddress", reg, eip_arn, {"allocationId": allocation_id, "associationId": assoc_id}, trace_id=tid)
    return {"disassociated": True, "allocationId": allocation_id, "associationId": assoc_id}


@router.delete("/elastic-ips/{allocation_id}")
async def release_elastic_ip(allocation_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    eip_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:elastic-ip/{allocation_id}"
    tid = _enforce_ec2(request, "ec2:ReleaseAddress", reg, eip_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.release_address(AllocationId=allocation_id)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "ReleaseAddress", reg, eip_arn, {"allocationId": allocation_id}, trace_id=tid)
    return {"released": True, "allocationId": allocation_id}


# ---------------------------------------------------------------------------
# Instance Types
# ---------------------------------------------------------------------------

_COMMON_INSTANCE_FAMILIES = ("t3.", "m5.", "c5.", "r5.")
_FAMILY_ORDER = {p: idx for idx, p in enumerate(_COMMON_INSTANCE_FAMILIES)}
_INSTANCE_TYPES_CACHE_TTL_S = 300.0
_instance_types_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_instance_types_cache_lock = threading.Lock()


def clear_instance_types_cache() -> None:
    with _instance_types_cache_lock:
        _instance_types_cache.clear()


def _validate_ec2_name(value: str, label: str = "Name") -> str:
    clean = value.strip()
    if not clean:
        raise ValueError(f"{label} must not be empty or whitespace.")
    if "/" in clean or ".." in clean or "*" in clean:
        raise ValueError(f"{label} must not contain '/', '..', or '*'.")
    return clean


def _get_raw_instance_types(region: str) -> list[dict[str, Any]]:
    now = time.monotonic()
    with _instance_types_cache_lock:
        cached = _instance_types_cache.get(region)
        if cached and (now - cached[0]) < _INSTANCE_TYPES_CACHE_TTL_S:
            return cached[1]
    ec2 = boto_client("ec2", region=region)
    raw_types = ec2.describe_instance_types().get("InstanceTypes", [])
    with _instance_types_cache_lock:
        _instance_types_cache[region] = (now, raw_types)
    return raw_types


@router.get("/instance-types")
async def list_instance_types(
    request: Request,
    prefix: str = Query("", max_length=32),
    maxResults: int = Query(50, ge=1, le=200),
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeInstanceTypes", reg, res_arn)
    try:
        raw_types = _get_raw_instance_types(reg)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))

    clean_prefix = prefix.strip().lower()
    if clean_prefix:
        filtered = [t for t in raw_types if t.get("InstanceType", "").lower().startswith(clean_prefix)]
    else:
        filtered = [t for t in raw_types if t.get("InstanceType", "").startswith(_COMMON_INSTANCE_FAMILIES)]

    def _sort_key(t: dict[str, Any]) -> tuple[int, int, int, str]:
        name = t.get("InstanceType", "")
        fam = next((i for p, i in _FAMILY_ORDER.items() if name.startswith(p)), 99)
        vcpus = int(t.get("VCpuInfo", {}).get("DefaultVCpus", 0))
        mem = int(t.get("MemoryInfo", {}).get("SizeInMiB", 0))
        return (fam, vcpus, mem, name)

    filtered.sort(key=_sort_key)
    total_count = len(filtered)
    sliced = filtered[:maxResults]
    out = [
        {
            "instanceType": t.get("InstanceType", ""),
            "vCpus": int(t.get("VCpuInfo", {}).get("DefaultVCpus", 0)),
            "memoryMiB": int(t.get("MemoryInfo", {}).get("SizeInMiB", 0)),
            "architecture": (t.get("ProcessorInfo", {}).get("SupportedArchitectures") or ["x86_64"])[0],
            "architectures": t.get("ProcessorInfo", {}).get("SupportedArchitectures") or [],
            "networkPerformance": t.get("NetworkInfo", {}).get("NetworkPerformance", ""),
            "freeTierEligible": bool(t.get("FreeTierEligible", False)),
            "currentGeneration": bool(t.get("CurrentGeneration", True)),
        }
        for t in sliced
    ]
    _log(request, "DescribeInstanceTypes", reg, res_arn, {"prefix": clean_prefix, "maxResults": maxResults}, trace_id=tid)
    return {"region": reg, "instanceTypes": out, "count": len(out), "totalCount": total_count}


# ---------------------------------------------------------------------------
# Launch Templates
# ---------------------------------------------------------------------------


def _format_launch_template(lt: dict[str, Any], region: str) -> dict[str, Any]:
    lt_id = lt.get("LaunchTemplateId", "")
    return {
        "launchTemplateId": lt_id,
        "launchTemplateName": lt.get("LaunchTemplateName", ""),
        "defaultVersionNumber": lt.get("DefaultVersionNumber", 1),
        "latestVersionNumber": lt.get("LatestVersionNumber", 1),
        "createdBy": lt.get("CreatedBy", ""),
        "createTime": lt["CreateTime"].isoformat() if lt.get("CreateTime") else None,
        "arn": f"arn:aws:ec2:{region}:{settings.account_id}:launch-template/{lt_id}",
    }


@router.get("/launch-templates")
async def list_launch_templates(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeLaunchTemplates", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        lts = ec2.describe_launch_templates().get("LaunchTemplates", [])
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DescribeLaunchTemplates", reg, res_arn, trace_id=tid)
    return {"region": reg, "launchTemplates": [_format_launch_template(lt, reg) for lt in lts]}


@router.get("/launch-templates/{lt_id}")
async def get_launch_template_versions(lt_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    lt_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:launch-template/{lt_id}"
    tid = _enforce_ec2(request, "ec2:DescribeLaunchTemplateVersions", reg, lt_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        versions = ec2.describe_launch_template_versions(LaunchTemplateId=lt_id).get("LaunchTemplateVersions", [])
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DescribeLaunchTemplateVersions", reg, lt_arn, {"launchTemplateId": lt_id}, trace_id=tid)
    return {
        "region": reg,
        "launchTemplateId": lt_id,
        "versions": [
            {
                "launchTemplateId": v.get("LaunchTemplateId", lt_id),
                "launchTemplateName": v.get("LaunchTemplateName", ""),
                "versionNumber": v.get("VersionNumber", 1),
                "versionDescription": v.get("VersionDescription", ""),
                "defaultVersion": bool(v.get("DefaultVersion", False)),
                "createdBy": v.get("CreatedBy", ""),
                "createTime": v["CreateTime"].isoformat() if v.get("CreateTime") else None,
                "launchTemplateData": v.get("LaunchTemplateData", {}),
            }
            for v in versions
        ],
    }


class CreateLaunchTemplateReq(BaseModel):
    launchTemplateName: str = Field(..., min_length=1, max_length=128)
    versionDescription: str | None = Field(None, max_length=255)
    imageId: str | None = Field(None, max_length=64)
    instanceType: str | None = Field(None, max_length=64)
    keyName: str | None = Field(None, max_length=128)
    securityGroupIds: list[str] = Field(default_factory=list, max_length=20)
    userData: str | None = Field(None, max_length=16384)

    @field_validator("launchTemplateName")
    @classmethod
    def _val_lt_name(cls, v: str) -> str:
        return _validate_ec2_name(v, "launchTemplateName")


@router.post("/launch-templates")
async def create_launch_template(body: CreateLaunchTemplateReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:launch-template/*"
    tid = _enforce_ec2(request, "ec2:CreateLaunchTemplate", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    data: dict[str, Any] = {}
    if body.imageId:
        data["ImageId"] = body.imageId
    if body.instanceType:
        data["InstanceType"] = body.instanceType
    if body.keyName:
        data["KeyName"] = body.keyName
    if body.securityGroupIds:
        data["SecurityGroupIds"] = body.securityGroupIds
    if body.userData:
        data["UserData"] = base64.b64encode(body.userData.encode("utf-8")).decode("ascii")
    kw: dict[str, Any] = {
        "LaunchTemplateName": body.launchTemplateName,
        "LaunchTemplateData": data,
    }
    if body.versionDescription is not None:
        kw["VersionDescription"] = body.versionDescription
    try:
        lt = ec2.create_launch_template(**kw)["LaunchTemplate"]
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    formatted = _format_launch_template(lt, reg)
    _log(
        request,
        "CreateLaunchTemplate",
        reg,
        formatted["arn"],
        {"launchTemplateName": body.launchTemplateName, "instanceType": body.instanceType, "imageId": body.imageId},
        trace_id=tid,
    )
    return formatted


@router.delete("/launch-templates/{lt_id}")
async def delete_launch_template(lt_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    lt_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:launch-template/{lt_id}"
    tid = _enforce_ec2(request, "ec2:DeleteLaunchTemplate", reg, lt_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_launch_template(LaunchTemplateId=lt_id)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DeleteLaunchTemplate", reg, lt_arn, {"launchTemplateId": lt_id}, trace_id=tid)
    return {"deleted": True, "launchTemplateId": lt_id}


# ---------------------------------------------------------------------------
# AMIs
# ---------------------------------------------------------------------------


@router.get("/amis")
async def list_amis(request: Request, includeAws: bool = False) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeImages", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        imgs = ec2.describe_images(Owners=["self"]).get("Images", [])
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    # Filter strictly to account-owned AMIs to avoid leaking raw Moto default catalog
    owned = [img for img in imgs if img.get("OwnerId") == settings.account_id]
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for img in owned:
        img_id = img.get("ImageId", "")
        seen_ids.add(img_id)
        out.append(
            {
                "imageId": img_id,
                "name": img.get("Name", ""),
                "description": img.get("Description", ""),
                "state": img.get("State", "available"),
                "ownerId": img.get("OwnerId", settings.account_id),
                "architecture": img.get("Architecture", "x86_64"),
                "platform": img.get("PlatformDetails") or img.get("Platform") or "Linux/UNIX",
                "rootDeviceType": img.get("RootDeviceType", "ebs"),
                "virtualizationType": img.get("VirtualizationType", "hvm"),
                "creationDate": img.get("CreationDate"),
                "sourceInstanceId": img.get("SourceInstanceId"),
                "public": bool(img.get("Public", False)),
                "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:image/{img_id}",
            }
        )
    if includeAws:
        for cur in CURATED_AMIS:
            cid = cur["imageId"]
            if cid in seen_ids:
                continue
            out.append(
                {
                    "imageId": cid,
                    "name": cur["name"],
                    "description": cur.get("description", ""),
                    "state": "available",
                    "ownerId": "amazon",
                    "architecture": cur.get("architecture", "x86_64"),
                    "platform": cur.get("platform", "Linux/UNIX"),
                    "rootDeviceType": "ebs",
                    "virtualizationType": "hvm",
                    "creationDate": None,
                    "sourceInstanceId": None,
                    "public": True,
                    "arn": f"arn:aws:ec2:{reg}::image/{cid}",
                }
            )
    _log(request, "DescribeImages", reg, res_arn, {"includeAws": includeAws}, trace_id=tid)
    return {"region": reg, "amis": out}


class CreateAmiReq(BaseModel):
    instanceId: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field("", max_length=255)
    noReboot: bool = True


@router.post("/amis")
async def create_ami(body: CreateAmiReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    inst_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:instance/{body.instanceId}"
    tid = _enforce_ec2(request, "ec2:CreateImage", reg, inst_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.create_image(
            InstanceId=body.instanceId,
            Name=body.name,
            Description=body.description,
            NoReboot=body.noReboot,
        )
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    img_id = res["ImageId"]
    img_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:image/{img_id}"
    _log(
        request,
        "CreateImage",
        reg,
        img_arn,
        {"instanceId": body.instanceId, "name": body.name, "noReboot": body.noReboot},
        trace_id=tid,
    )
    return {
        "imageId": img_id,
        "name": body.name,
        "description": body.description,
        "sourceInstanceId": body.instanceId,
        "state": "available",
        "ownerId": settings.account_id,
        "arn": img_arn,
    }


@router.delete("/amis/{image_id}")
async def deregister_ami(image_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    img_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:image/{image_id}"
    tid = _enforce_ec2(request, "ec2:DeregisterImage", reg, img_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.deregister_image(ImageId=image_id)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DeregisterImage", reg, img_arn, {"imageId": image_id}, trace_id=tid)
    return {"deleted": True, "imageId": image_id}


# ---------------------------------------------------------------------------
# Placement Groups
# Note: Moto 5.2.7 raises NotImplementedError for *_placement_group actions,
# so placement groups are persisted in SQLite (cleared on /api/reset).
# ---------------------------------------------------------------------------


@router.get("/placement-groups")
async def list_placement_groups(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    principal = get_req_principal(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribePlacementGroups", reg, res_arn)
    groups = [
        pg
        for pg in db_list_placement_groups(reg)
        if evaluate_live_access(
            principal_arn=principal,
            action="ec2:DescribePlacementGroups",
            resource_arn=pg["arn"],
            region=reg,
            source="console",
            record_trace=False,
            allow_root_implicit=(principal == settings.root_arn),
        ).decision
        == "ALLOWED"
    ]
    _log(request, "DescribePlacementGroups", reg, res_arn, trace_id=tid)
    return {"region": reg, "placementGroups": groups}


class CreatePlacementGroupReq(BaseModel):
    groupName: str = Field(..., min_length=1, max_length=255)
    strategy: Literal["cluster", "spread", "partition"] = "cluster"

    @field_validator("groupName")
    @classmethod
    def _val_pg_name(cls, v: str) -> str:
        return _validate_ec2_name(v, "groupName")


@router.post("/placement-groups")
async def create_placement_group(body: CreatePlacementGroupReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    pg_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:placement-group/{body.groupName}"
    tid = _enforce_ec2(request, "ec2:CreatePlacementGroup", reg, pg_arn)
    pg = db_create_placement_group(reg, body.groupName, body.strategy)
    if pg is None:
        raise HTTPException(
            status_code=409,
            detail=f"Placement group '{body.groupName}' already exists in region {reg}.",
        )
    _log(
        request,
        "CreatePlacementGroup",
        reg,
        pg_arn,
        {"groupName": body.groupName, "strategy": body.strategy},
        trace_id=tid,
    )
    return pg


@router.delete("/placement-groups/{group_name}")
async def delete_placement_group(group_name: str, request: Request) -> dict[str, Any]:
    try:
        clean_name = _validate_ec2_name(group_name, "groupName")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    reg = get_req_region(request)
    pg_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:placement-group/{clean_name}"
    tid = _enforce_ec2(request, "ec2:DeletePlacementGroup", reg, pg_arn)
    if not db_delete_placement_group(reg, clean_name):
        raise HTTPException(
            status_code=404,
            detail=f"Placement group '{clean_name}' not found in region {reg}.",
        )
    _log(request, "DeletePlacementGroup", reg, pg_arn, {"groupName": clean_name}, trace_id=tid)
    return {"deleted": True, "groupName": clean_name}


# ---------------------------------------------------------------------------
# Network Interfaces (ENIs)
# ---------------------------------------------------------------------------


def _format_eni(eni: dict[str, Any], region: str) -> dict[str, Any]:
    eni_id = eni.get("NetworkInterfaceId", "")
    att = eni.get("Attachment")
    formatted_att = (
        {
            "attachmentId": att.get("AttachmentId", ""),
            "instanceId": att.get("InstanceId", ""),
            "deviceIndex": att.get("DeviceIndex", 0),
            "status": att.get("Status", ""),
            "attachTime": att["AttachTime"].isoformat() if att.get("AttachTime") else None,
        }
        if att
        else None
    )
    return {
        "networkInterfaceId": eni_id,
        "subnetId": eni.get("SubnetId", ""),
        "vpcId": eni.get("VpcId", ""),
        "availabilityZone": eni.get("AvailabilityZone", ""),
        "description": eni.get("Description", ""),
        "status": eni.get("Status", "available"),
        "privateIpAddress": eni.get("PrivateIpAddress", ""),
        "macAddress": eni.get("MacAddress", ""),
        "sourceDestCheck": bool(eni.get("SourceDestCheck", True)),
        "interfaceType": eni.get("InterfaceType", "interface"),
        "groups": [
            {"groupId": g.get("GroupId", ""), "groupName": g.get("GroupName", "")}
            for g in eni.get("Groups", [])
        ],
        "attachment": formatted_att,
        "tags": eni.get("TagSet") or eni.get("Tags") or [],
        "arn": f"arn:aws:ec2:{region}:{settings.account_id}:network-interface/{eni_id}",
    }


@router.get("/network-interfaces")
async def list_network_interfaces(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    tid = _enforce_ec2(request, "ec2:DescribeNetworkInterfaces", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        enis = ec2.describe_network_interfaces().get("NetworkInterfaces", [])
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DescribeNetworkInterfaces", reg, res_arn, trace_id=tid)
    return {"region": reg, "networkInterfaces": [_format_eni(e, reg) for e in enis]}


class CreateEniReq(BaseModel):
    subnetId: str = Field(..., min_length=1, max_length=64)
    description: str = Field("", max_length=255)
    securityGroupIds: list[str] = Field(default_factory=list, max_length=20)
    privateIpAddress: str | None = None
    tags: list[VolumeTag] = Field(default_factory=list, max_length=50)

    @field_validator("privateIpAddress")
    @classmethod
    def _val_private_ip(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            raise ValueError("privateIpAddress must not be empty or whitespace.")
        try:
            addr = ipaddress.IPv4Address(clean)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 address: '{v}'.") from exc
        return str(addr)


@router.post("/network-interfaces")
async def create_network_interface(body: CreateEniReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-interface/*"
    tid = _enforce_ec2(request, "ec2:CreateNetworkInterface", reg, res_arn)
    tags = _validate_tags(body.tags)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"SubnetId": body.subnetId}
    if body.description:
        kw["Description"] = body.description
    if body.securityGroupIds:
        kw["Groups"] = body.securityGroupIds
    if body.privateIpAddress:
        kw["PrivateIpAddress"] = body.privateIpAddress
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "network-interface", "Tags": tags}]
    try:
        eni = ec2.create_network_interface(**kw)["NetworkInterface"]
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    formatted = _format_eni(eni, reg)
    _log(
        request,
        "CreateNetworkInterface",
        reg,
        formatted["arn"],
        {
            "subnetId": body.subnetId,
            "description": body.description,
            **({"privateIpAddress": body.privateIpAddress} if body.privateIpAddress else {}),
        },
        trace_id=tid,
    )
    return formatted


class AttachEniReq(BaseModel):
    instanceId: str = Field(..., min_length=1, max_length=64)
    deviceIndex: int = Field(1, ge=0, le=15)


@router.post("/network-interfaces/{eni_id}/attach")
async def attach_network_interface(eni_id: str, body: AttachEniReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    eni_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-interface/{eni_id}"
    tid = _enforce_ec2(request, "ec2:AttachNetworkInterface", reg, eni_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.attach_network_interface(
            NetworkInterfaceId=eni_id,
            InstanceId=body.instanceId,
            DeviceIndex=body.deviceIndex,
        )
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    att_id = res.get("AttachmentId", "")
    _log(
        request,
        "AttachNetworkInterface",
        reg,
        eni_arn,
        {"networkInterfaceId": eni_id, "instanceId": body.instanceId, "deviceIndex": body.deviceIndex, "attachmentId": att_id},
        trace_id=tid,
    )
    return {
        "networkInterfaceId": eni_id,
        "instanceId": body.instanceId,
        "deviceIndex": body.deviceIndex,
        "attachmentId": att_id,
    }


@router.post("/network-interfaces/{eni_id}/detach")
async def detach_network_interface(eni_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    eni_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-interface/{eni_id}"
    tid = _enforce_ec2(request, "ec2:DetachNetworkInterface", reg, eni_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        enis = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id]).get("NetworkInterfaces", [])
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    if not enis:
        raise HTTPException(status_code=404, detail=f"Network interface not found: {eni_id}")
    att = enis[0].get("Attachment") or {}
    att_id = att.get("AttachmentId")
    if not att_id:
        raise HTTPException(status_code=400, detail=f"Network interface {eni_id} is not attached to any instance.")
    try:
        ec2.detach_network_interface(AttachmentId=att_id)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(
        request,
        "DetachNetworkInterface",
        reg,
        eni_arn,
        {"networkInterfaceId": eni_id, "attachmentId": att_id},
        trace_id=tid,
    )
    return {"detached": True, "networkInterfaceId": eni_id, "attachmentId": att_id}


@router.delete("/network-interfaces/{eni_id}")
async def delete_network_interface(eni_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    eni_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-interface/{eni_id}"
    tid = _enforce_ec2(request, "ec2:DeleteNetworkInterface", reg, eni_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_network_interface(NetworkInterfaceId=eni_id)
    except ClientError as e:
        raise HTTPException(status_code=_ec2_err_status(e), detail=str(e))
    _log(request, "DeleteNetworkInterface", reg, eni_arn, {"networkInterfaceId": eni_id}, trace_id=tid)
    return {"deleted": True, "networkInterfaceId": eni_id}
