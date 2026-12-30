from __future__ import annotations

import re
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..cloudtrail import record_event
from ..config import SUPPORTED_REGIONS, settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/rds", tags=["rds"])

_DEFAULT_ENGINE_VERSIONS = {
    "postgres": "16.4",
    "mysql": "8.0.39",
    "mariadb": "10.11.8",
    "aurora-postgresql": "16.4",
    "aurora-mysql": "8.0.mysql_aurora.3.07.1",
}

_VALID_PROXY_ENGINE_FAMILIES = frozenset({"MYSQL", "POSTGRESQL", "SQLSERVER"})

_VALID_REGIONS = {r["code"] for r in SUPPORTED_REGIONS}
_REGION_ALT = "|".join(re.escape(r) for r in sorted(_VALID_REGIONS))

_ROLE_ARN_RE = re.compile(
    rf"\Aarn:aws:iam::{re.escape(settings.account_id)}:role/(?!.*\.\.)[^\s*?]+\Z"
)
_SNS_ARN_RE = re.compile(
    rf"\Aarn:aws:sns:(?:{_REGION_ALT}):{re.escape(settings.account_id)}:(?!.*\.\.)[^\s*?]+\Z"
)
_SNAPSHOT_ARN_RE = re.compile(
    rf"\Aarn:aws:rds:(?P<reg>[a-z0-9-]+):{re.escape(settings.account_id)}:snapshot:(?!.*\.\.)[^\s*?]+\Z"
)


def _db_arn(region: str, db_id: str) -> str:
    clean = db_id.strip() or "*"
    return f"arn:aws:rds:{region}:{settings.account_id}:db:{clean}"


def _cluster_arn(region: str, cluster_id: str) -> str:
    clean = cluster_id.strip() or "*"
    return f"arn:aws:rds:{region}:{settings.account_id}:cluster:{clean}"


def _snap_arn(region: str, snap_id: str) -> str:
    clean = snap_id.strip() or "*"
    return f"arn:aws:rds:{region}:{settings.account_id}:snapshot:{clean}"


def _normalize_snapshot_arn(val: str, default_region: str) -> tuple[str, str]:
    clean = val.strip()
    if clean.startswith("arn:"):
        m = _SNAPSHOT_ARN_RE.fullmatch(clean)
        if not m or m.group("reg") not in _VALID_REGIONS:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Invalid DB snapshot ARN: '{clean}'; must match "
                    f"arn:aws:rds:<region>:{settings.account_id}:snapshot:<id>"
                ),
            )
        return clean, m.group("reg")
    return f"arn:aws:rds:{default_region}:{settings.account_id}:snapshot:{clean}", default_region


def _subgrp_arn(region: str, name: str) -> str:
    clean = name.strip() or "*"
    return f"arn:aws:rds:{region}:{settings.account_id}:subgrp:{clean}"


def _pg_arn(region: str, name: str) -> str:
    clean = name.strip() or "*"
    return f"arn:aws:rds:{region}:{settings.account_id}:pg:{clean}"


def _proxy_arn(region: str, name: str) -> str:
    clean = name.strip() or "*"
    return f"arn:aws:rds:{region}:{settings.account_id}:db-proxy:{clean}"


def _es_arn(region: str, name: str) -> str:
    clean = name.strip() or "*"
    return f"arn:aws:rds:{region}:{settings.account_id}:es:{clean}"


def _event_arn(region: str) -> str:
    return f"arn:aws:rds:{region}:{settings.account_id}:*"


def _validate_ident(
    val: str,
    field_name: str,
    *,
    max_len: int = 63,
    allow_colon: bool = False,
) -> str:
    clean = val.strip()
    if not clean:
        raise HTTPException(status_code=400, detail=f"{field_name} is required")
    if len(clean) > max_len:
        raise HTTPException(
            status_code=400,
            detail=f"{field_name} exceeds maximum length of {max_len} characters",
        )
    if (
        "*" in clean
        or "?" in clean
        or "/" in clean
        or "\\" in clean
        or ".." in clean
        or any(ch.isspace() for ch in clean)
        or (not allow_colon and ":" in clean)
    ):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {field_name}: '{clean}'",
        )
    return clean


class RdsTagItem(BaseModel):
    Key: str = ""
    Value: str = Field("", max_length=256)


def _validate_and_build_tag_map(tags: list[RdsTagItem] | None) -> dict[str, str]:
    if not tags:
        return {}
    if len(tags) > 50:
        raise HTTPException(status_code=400, detail="A maximum of 50 tags is allowed.")
    out: dict[str, str] = {}
    for t in tags:
        key = t.Key.strip()
        if not key:
            raise HTTPException(status_code=400, detail="Tag key must not be blank or whitespace-only.")
        if len(key) > 128:
            raise HTTPException(status_code=400, detail="Tag key exceeds maximum length of 128 characters.")
        if key in out:
            raise HTTPException(status_code=400, detail=f"Duplicate tag key: '{key}'.")
        out[key] = t.Value
    return out


def _can_access(request: Request, action: str, resource_arn: str, region: str) -> bool:
    """Fail-closed IAM check for secondary overview counts (no trace spam)."""
    try:
        principal = get_req_principal(request)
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


def _enforce_rds(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="rds.amazonaws.com",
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


def _enforce_pass_role(request: Request, role_arn: str, region: str) -> str:
    if not _ROLE_ARN_RE.fullmatch(role_arn):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid roleArn; must match arn:aws:iam::{settings.account_id}:role/<name>",
        )
    principal = get_req_principal(request)
    allow_root = principal == settings.root_arn
    res = evaluate_live_access(
        principal_arn=principal,
        action="iam:PassRole",
        resource_arn=role_arn,
        region=region,
        source="console",
        allow_root_implicit=allow_root,
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source="iam.amazonaws.com",
            event_name="PassRole",
            aws_region=region,
            principal_arn=principal,
            resource_arn=role_arn,
            decision=res.decision,
            error_code="AccessDenied",
            error_message=f"Denied iam:PassRole on {role_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDenied",
                "message": f"User: {principal} is not authorized to perform: iam:PassRole on resource: {role_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


def _log_rds(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    safe_params = {
        k: v
        for k, v in (params or {}).items()
        if "password" not in k.lower()
    }
    record_event(
        event_source="rds.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=safe_params,
    )


def _client_error_status(err: ClientError) -> int:
    code = err.response.get("Error", {}).get("Code", "")
    if "NotFound" in code:
        return 404
    if "AlreadyExists" in code:
        return 409
    return 400


def _client_error_detail(err: ClientError) -> str:
    err_info = err.response.get("Error", {})
    code = err_info.get("Code", "ClientError")
    msg = err_info.get("Message", "RDS request failed")
    return f"{code}: {msg}"


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _format_tags(raw_tags: list[dict[str, Any]] | None) -> list[dict[str, str]]:
    return [
        {"Key": t.get("Key", ""), "Value": t.get("Value", "")}
        for t in (raw_tags or [])
        if t.get("Key")
    ]


def _format_instance(d: dict[str, Any], region: str) -> dict[str, Any]:
    endpoint = d.get("Endpoint") or {}
    ident = d.get("DBInstanceIdentifier", "")
    subgrp = d.get("DBSubnetGroup") or {}
    return {
        "dbInstanceIdentifier": ident,
        "arn": d.get("DBInstanceArn") or _db_arn(region, ident),
        "dbInstanceClass": d.get("DBInstanceClass", ""),
        "engine": d.get("Engine", ""),
        "engineVersion": d.get("EngineVersion", ""),
        "status": d.get("DBInstanceStatus", ""),
        "masterUsername": d.get("MasterUsername", ""),
        "allocatedStorage": d.get("AllocatedStorage", 0),
        "storageType": d.get("StorageType", ""),
        "publiclyAccessible": bool(d.get("PubliclyAccessible", False)),
        "storageEncrypted": bool(d.get("StorageEncrypted", False)),
        "kmsKeyId": d.get("KmsKeyId"),
        "multiAz": bool(d.get("MultiAZ", False)),
        "availabilityZone": d.get("AvailabilityZone", ""),
        "endpoint": (
            {
                "address": endpoint.get("Address", ""),
                "port": endpoint.get("Port"),
            }
            if endpoint
            else None
        ),
        "vpcSecurityGroupIds": [
            sg.get("VpcSecurityGroupId", "")
            for sg in (d.get("VpcSecurityGroups") or [])
            if sg.get("VpcSecurityGroupId")
        ],
        "instanceCreateTime": _iso(d.get("InstanceCreateTime")),
        "deletionProtection": bool(d.get("DeletionProtection", False)),
        "backupRetentionPeriod": d.get("BackupRetentionPeriod", 0),
        "dbName": d.get("DBName"),
        "dbSubnetGroupName": subgrp.get("DBSubnetGroupName"),
        "dbParameterGroups": [
            {
                "dbParameterGroupName": pg.get("DBParameterGroupName", ""),
                "parameterApplyStatus": pg.get("ParameterApplyStatus", ""),
            }
            for pg in (d.get("DBParameterGroups") or [])
        ],
        "tags": _format_tags(d.get("TagList")),
    }


def _format_cluster(c: dict[str, Any], region: str) -> dict[str, Any]:
    ident = c.get("DBClusterIdentifier", "")
    return {
        "dbClusterIdentifier": ident,
        "arn": c.get("DBClusterArn") or _cluster_arn(region, ident),
        "engine": c.get("Engine", ""),
        "engineVersion": c.get("EngineVersion", ""),
        "engineMode": c.get("EngineMode", ""),
        "status": c.get("Status", ""),
        "masterUsername": c.get("MasterUsername", ""),
        "databaseName": c.get("DatabaseName"),
        "port": c.get("Port"),
        "endpoint": c.get("Endpoint"),
        "readerEndpoint": c.get("ReaderEndpoint"),
        "dbSubnetGroupName": c.get("DBSubnetGroup"),
        "dbClusterParameterGroup": c.get("DBClusterParameterGroup"),
        "storageEncrypted": bool(c.get("StorageEncrypted", False)),
        "kmsKeyId": c.get("KmsKeyId"),
        "deletionProtection": bool(c.get("DeletionProtection", False)),
        "backupRetentionPeriod": c.get("BackupRetentionPeriod", 0),
        "multiAz": bool(c.get("MultiAZ", False)),
        "availabilityZones": list(c.get("AvailabilityZones") or []),
        "vpcSecurityGroupIds": [
            sg.get("VpcSecurityGroupId", "")
            for sg in (c.get("VpcSecurityGroups") or [])
            if sg.get("VpcSecurityGroupId")
        ],
        "members": [
            {
                "dbInstanceIdentifier": m.get("DBInstanceIdentifier", ""),
                "isClusterWriter": bool(m.get("IsClusterWriter", False)),
            }
            for m in (c.get("DBClusterMembers") or [])
        ],
        "clusterCreateTime": _iso(c.get("ClusterCreateTime")),
        "tags": _format_tags(c.get("TagList")),
    }


def _format_snapshot(s: dict[str, Any], region: str) -> dict[str, Any]:
    sid = s.get("DBSnapshotIdentifier", "")
    return {
        "dbSnapshotIdentifier": sid,
        "arn": s.get("DBSnapshotArn") or _snap_arn(region, sid),
        "dbInstanceIdentifier": s.get("DBInstanceIdentifier", ""),
        "engine": s.get("Engine", ""),
        "engineVersion": s.get("EngineVersion", ""),
        "status": s.get("Status", ""),
        "snapshotType": s.get("SnapshotType", ""),
        "allocatedStorage": s.get("AllocatedStorage", 0),
        "encrypted": bool(s.get("Encrypted", False)),
        "kmsKeyId": s.get("KmsKeyId"),
        "snapshotCreateTime": _iso(s.get("SnapshotCreateTime")),
        "sourceRegion": s.get("SourceRegion"),
        "port": s.get("Port"),
        "masterUsername": s.get("MasterUsername"),
    }


def _format_subnet_group(sg: dict[str, Any], region: str) -> dict[str, Any]:
    name = sg.get("DBSubnetGroupName", "")
    subnets = [
        {
            "subnetIdentifier": s.get("SubnetIdentifier", ""),
            "availabilityZone": (s.get("SubnetAvailabilityZone") or {}).get("Name", ""),
            "status": s.get("SubnetStatus", ""),
        }
        for s in (sg.get("Subnets") or [])
    ]
    return {
        "dbSubnetGroupName": name,
        "arn": sg.get("DBSubnetGroupArn") or _subgrp_arn(region, name),
        "description": sg.get("DBSubnetGroupDescription", ""),
        "vpcId": sg.get("VpcId", ""),
        "status": sg.get("SubnetGroupStatus", ""),
        "subnets": subnets,
        "subnetIds": [s["subnetIdentifier"] for s in subnets if s["subnetIdentifier"]],
    }


def _format_param_group(pg: dict[str, Any], region: str) -> dict[str, Any]:
    name = pg.get("DBParameterGroupName", "")
    return {
        "dbParameterGroupName": name,
        "arn": pg.get("DBParameterGroupArn") or _pg_arn(region, name),
        "dbParameterGroupFamily": pg.get("DBParameterGroupFamily", ""),
        "description": pg.get("Description", ""),
    }


def _format_parameter(p: dict[str, Any]) -> dict[str, Any]:
    return {
        "parameterName": p.get("ParameterName", ""),
        "parameterValue": p.get("ParameterValue"),
        "description": p.get("Description", ""),
        "source": p.get("Source", ""),
        "applyType": p.get("ApplyType", ""),
        "dataType": p.get("DataType", ""),
        "allowedValues": p.get("AllowedValues", ""),
        "isModifiable": bool(p.get("IsModifiable", True)),
        "applyMethod": p.get("ApplyMethod", ""),
    }


def _format_proxy(p: dict[str, Any], region: str) -> dict[str, Any]:
    name = p.get("DBProxyName", "")
    return {
        "dbProxyName": name,
        "arn": p.get("DBProxyArn") or _proxy_arn(region, name),
        "engineFamily": p.get("EngineFamily", ""),
        "status": p.get("Status", ""),
        "roleArn": p.get("RoleArn", ""),
        "vpcId": p.get("VpcId", ""),
        "vpcSubnetIds": list(p.get("VpcSubnetIds") or []),
        "vpcSecurityGroupIds": list(p.get("VpcSecurityGroupIds") or []),
        "endpoint": p.get("Endpoint", ""),
        "requireTLS": bool(p.get("RequireTLS", False)),
        "idleClientTimeout": p.get("IdleClientTimeout", 1800),
        "debugLogging": bool(p.get("DebugLogging", False)),
        "auth": list(p.get("Auth") or []),
        "createdDate": _iso(p.get("CreatedDate")),
        "updatedDate": _iso(p.get("UpdatedDate")),
    }


def _format_event(e: dict[str, Any]) -> dict[str, Any]:
    return {
        "sourceIdentifier": e.get("SourceIdentifier", ""),
        "sourceType": e.get("SourceType", ""),
        "sourceArn": e.get("SourceArn", ""),
        "message": e.get("Message", ""),
        "eventCategories": list(e.get("EventCategories") or []),
        "date": _iso(e.get("Date")),
    }


def _format_event_subscription(es: dict[str, Any], region: str) -> dict[str, Any]:
    name = es.get("CustSubscriptionId", "")
    return {
        "subscriptionName": name,
        "arn": es.get("EventSubscriptionArn") or _es_arn(region, name),
        "snsTopicArn": es.get("SnsTopicArn", ""),
        "status": es.get("Status", ""),
        "sourceType": es.get("SourceType"),
        "sourceIds": list(es.get("SourceIdsList") or []),
        "eventCategories": list(es.get("EventCategoriesList") or []),
        "enabled": bool(es.get("Enabled", True)),
    }


# ==================== Overview ====================


@router.get("/overview")
async def get_overview(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _db_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeDBInstances", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        raw_instances = rds.describe_db_instances().get("DBInstances", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    clusters_count: int | None = None
    if _can_access(request, "rds:DescribeDBClusters", _cluster_arn(reg, "*"), reg):
        try:
            clusters_count = len(rds.describe_db_clusters().get("DBClusters", []))
        except ClientError:
            clusters_count = None

    snapshots_count: int | None = None
    if _can_access(request, "rds:DescribeDBSnapshots", _snap_arn(reg, "*"), reg):
        try:
            snapshots_count = len(rds.describe_db_snapshots().get("DBSnapshots", []))
        except ClientError:
            snapshots_count = None

    subnet_groups_count: int | None = None
    if _can_access(request, "rds:DescribeDBSubnetGroups", _subgrp_arn(reg, "*"), reg):
        try:
            subnet_groups_count = len(rds.describe_db_subnet_groups().get("DBSubnetGroups", []))
        except ClientError:
            subnet_groups_count = None

    parameter_groups_count: int | None = None
    if _can_access(request, "rds:DescribeDBParameterGroups", _pg_arn(reg, "*"), reg):
        try:
            parameter_groups_count = len(rds.describe_db_parameter_groups().get("DBParameterGroups", []))
        except ClientError:
            parameter_groups_count = None

    proxies_count: int | None = None
    if _can_access(request, "rds:DescribeDBProxies", _proxy_arn(reg, "*"), reg):
        try:
            proxies_count = len(rds.describe_db_proxies().get("DBProxies", []))
        except ClientError:
            proxies_count = None

    recent_events_count: int | None = None
    recent_events: list[dict[str, Any]] = []
    if _can_access(request, "rds:DescribeEvents", _event_arn(reg), reg):
        try:
            raw_events = rds.describe_events(Duration=1440).get("Events", [])
            recent_events_count = len(raw_events)
            formatted = [_format_event(ev) for ev in raw_events]
            formatted.sort(key=lambda ev: ev.get("date") or "", reverse=True)
            recent_events = formatted[:5]
        except ClientError:
            recent_events_count = None
            recent_events = []

    _log_rds(request, "DescribeDBInstances", res_arn, reg, tid, {"overview": True})
    return {
        "region": reg,
        "dbInstancesCount": len(raw_instances),
        "dbInstancesAvailable": sum(
            1 for d in raw_instances if d.get("DBInstanceStatus") == "available"
        ),
        "dbClustersCount": clusters_count,
        "snapshotsCount": snapshots_count,
        "subnetGroupsCount": subnet_groups_count,
        "parameterGroupsCount": parameter_groups_count,
        "proxiesCount": proxies_count,
        "recentEventsCount": recent_events_count,
        "recentEvents": recent_events,
    }


# ==================== DB Instances ====================


@router.get("/instances")
async def list_instances(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _db_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeDBInstances", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_db_instances().get("DBInstances", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeDBInstances", res_arn, reg, tid)
    return {
        "region": reg,
        "modeled": True,
        "instances": [_format_instance(d, reg) for d in items],
    }


@router.get("/instances/{db_id}")
async def describe_instance(db_id: str, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:DescribeDBInstances", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_db_instances(DBInstanceIdentifier=clean_id).get("DBInstances", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    if not items:
        raise HTTPException(status_code=404, detail=f"DB instance '{clean_id}' not found")
    _log_rds(request, "DescribeDBInstances", res_arn, reg, tid, {"dbInstanceIdentifier": clean_id})
    return _format_instance(items[0], reg)


class CreateDBInstanceReq(BaseModel):
    dbInstanceIdentifier: str = Field(..., min_length=1, max_length=63)
    dbInstanceClass: str = Field(default="db.t3.micro", min_length=1, max_length=64)
    engine: str = Field(default="postgres", min_length=1, max_length=64)
    masterUsername: str = Field(..., min_length=1, max_length=63)
    masterUserPassword: str = Field(..., min_length=8, max_length=128)
    allocatedStorage: int = Field(default=20, ge=5, le=65536)
    publiclyAccessible: bool = False
    storageEncrypted: bool = True
    kmsKeyId: str | None = Field(default=None, max_length=2048)
    vpcSecurityGroupIds: list[str] | None = Field(default=None, max_length=20)
    multiAz: bool = False
    engineVersion: str | None = Field(default=None, max_length=64)
    dbName: str | None = Field(default=None, max_length=64)
    port: int | None = Field(default=None, ge=1, le=65535)
    dbSubnetGroupName: str | None = Field(default=None, max_length=255)
    dbParameterGroupName: str | None = Field(default=None, max_length=255)
    backupRetentionPeriod: int | None = Field(default=None, ge=0, le=35)
    deletionProtection: bool = False
    tags: list[RdsTagItem] | None = None


@router.post("/instances")
async def create_instance(body: CreateDBInstanceReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    db_id = _validate_ident(body.dbInstanceIdentifier, "dbInstanceIdentifier")
    tag_map = _validate_and_build_tag_map(body.tags)
    res_arn = _db_arn(reg, db_id)
    tid = _enforce_rds(request, "rds:CreateDBInstance", res_arn, reg)
    if tag_map:
        _enforce_rds(request, "rds:AddTagsToResource", res_arn, reg)

    kw: dict[str, Any] = {
        "DBInstanceIdentifier": db_id,
        "DBInstanceClass": body.dbInstanceClass,
        "Engine": body.engine,
        "MasterUsername": body.masterUsername,
        "MasterUserPassword": body.masterUserPassword,
        "AllocatedStorage": int(body.allocatedStorage),
        "PubliclyAccessible": bool(body.publiclyAccessible),
        "StorageEncrypted": bool(body.storageEncrypted),
        "MultiAZ": bool(body.multiAz),
        "DeletionProtection": bool(body.deletionProtection),
    }
    if body.kmsKeyId:
        kw["KmsKeyId"] = body.kmsKeyId
    if body.vpcSecurityGroupIds:
        kw["VpcSecurityGroupIds"] = body.vpcSecurityGroupIds
    engine_version = body.engineVersion or _DEFAULT_ENGINE_VERSIONS.get(body.engine.strip().lower())
    if engine_version:
        kw["EngineVersion"] = engine_version
    if body.dbName:
        kw["DBName"] = body.dbName
    if body.port is not None:
        kw["Port"] = int(body.port)
    if body.dbSubnetGroupName:
        kw["DBSubnetGroupName"] = _validate_ident(body.dbSubnetGroupName, "dbSubnetGroupName", max_len=255)
    if body.dbParameterGroupName:
        kw["DBParameterGroupName"] = _validate_ident(body.dbParameterGroupName, "dbParameterGroupName", max_len=255)
    if body.backupRetentionPeriod is not None:
        kw["BackupRetentionPeriod"] = int(body.backupRetentionPeriod)
    if tag_map:
        kw["Tags"] = [{"Key": k, "Value": v} for k, v in tag_map.items()]

    rds = boto_client("rds", region=reg)
    try:
        resp = rds.create_db_instance(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_instance(resp["DBInstance"], reg)
    # Never log masterUserPassword into CloudTrail
    _log_rds(
        request,
        "CreateDBInstance",
        formatted["arn"],
        reg,
        tid,
        {
            "dbInstanceIdentifier": db_id,
            "dbInstanceClass": body.dbInstanceClass,
            "engine": body.engine,
            "masterUsername": body.masterUsername,
            "allocatedStorage": body.allocatedStorage,
            "publiclyAccessible": body.publiclyAccessible,
            "storageEncrypted": body.storageEncrypted,
            "kmsKeyId": body.kmsKeyId,
            "dbSubnetGroupName": kw.get("DBSubnetGroupName"),
            "dbParameterGroupName": kw.get("DBParameterGroupName"),
            "backupRetentionPeriod": body.backupRetentionPeriod,
            "deletionProtection": bool(body.deletionProtection),
            "tagCount": len(tag_map),
            "hasPassword": True,
        },
    )
    return formatted


class ModifyDBInstanceReq(BaseModel):
    dbInstanceClass: str | None = Field(default=None, min_length=1, max_length=64)
    allocatedStorage: int | None = Field(default=None, ge=5, le=65536)
    backupRetentionPeriod: int | None = Field(default=None, ge=0, le=35)
    deletionProtection: bool | None = None
    publiclyAccessible: bool | None = None
    multiAz: bool | None = None
    vpcSecurityGroupIds: list[str] | None = Field(default=None, max_length=20)
    dbParameterGroupName: str | None = Field(default=None, max_length=255)
    applyImmediately: bool = True


@router.put("/instances/{db_id}")
async def modify_instance(db_id: str, body: ModifyDBInstanceReq, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:ModifyDBInstance", res_arn, reg)
    kw: dict[str, Any] = {
        "DBInstanceIdentifier": clean_id,
        "ApplyImmediately": bool(body.applyImmediately),
    }
    if body.dbInstanceClass is not None:
        kw["DBInstanceClass"] = body.dbInstanceClass.strip()
    if body.allocatedStorage is not None:
        kw["AllocatedStorage"] = int(body.allocatedStorage)
    if body.backupRetentionPeriod is not None:
        kw["BackupRetentionPeriod"] = int(body.backupRetentionPeriod)
    if body.deletionProtection is not None:
        kw["DeletionProtection"] = bool(body.deletionProtection)
    if body.publiclyAccessible is not None:
        kw["PubliclyAccessible"] = bool(body.publiclyAccessible)
    if body.multiAz is not None:
        kw["MultiAZ"] = bool(body.multiAz)
    if body.vpcSecurityGroupIds is not None:
        kw["VpcSecurityGroupIds"] = body.vpcSecurityGroupIds
    if body.dbParameterGroupName is not None:
        kw["DBParameterGroupName"] = _validate_ident(body.dbParameterGroupName, "dbParameterGroupName", max_len=255)

    rds = boto_client("rds", region=reg)
    try:
        resp = rds.modify_db_instance(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(
        request,
        "ModifyDBInstance",
        res_arn,
        reg,
        tid,
        {
            "dbInstanceIdentifier": clean_id,
            "updatedFields": [k for k in kw if k not in ("DBInstanceIdentifier", "ApplyImmediately")],
            "applyImmediately": bool(body.applyImmediately),
        },
    )
    return _format_instance(resp["DBInstance"], reg)


@router.get("/instances/{db_id}/tags")
async def list_instance_tags(db_id: str, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:ListTagsForResource", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        tags = rds.list_tags_for_resource(ResourceName=res_arn).get("TagList") or []
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "ListTagsForResource", res_arn, reg, tid, {"dbInstanceIdentifier": clean_id})
    return {
        "dbInstanceIdentifier": clean_id,
        "arn": res_arn,
        "tags": _format_tags(tags),
    }


class SyncRdsTagsReq(BaseModel):
    tags: list[RdsTagItem] = Field(default_factory=list)


@router.put("/instances/{db_id}/tags")
async def sync_instance_tags(db_id: str, body: SyncRdsTagsReq, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    new_map = _validate_and_build_tag_map(body.tags)
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    _enforce_rds(request, "rds:ListTagsForResource", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        existing_tags = rds.list_tags_for_resource(ResourceName=res_arn).get("TagList") or []
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    existing_map = {t.get("Key", ""): t.get("Value", "") for t in existing_tags if t.get("Key")}
    removed_keys = [k for k in existing_map if k not in new_map]
    to_put = {k: v for k, v in new_map.items() if existing_map.get(k) != v}

    remove_tid: str | None = None
    add_tid: str | None = None
    if removed_keys:
        remove_tid = _enforce_rds(request, "rds:RemoveTagsFromResource", res_arn, reg)
    if to_put:
        add_tid = _enforce_rds(request, "rds:AddTagsToResource", res_arn, reg)

    try:
        if removed_keys:
            rds.remove_tags_from_resource(ResourceName=res_arn, TagKeys=removed_keys)
        if to_put:
            rds.add_tags_to_resource(
                ResourceName=res_arn,
                Tags=[{"Key": k, "Value": v} for k, v in to_put.items()],
            )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    if removed_keys:
        _log_rds(
            request,
            "RemoveTagsFromResource",
            res_arn,
            reg,
            remove_tid,
            {"dbInstanceIdentifier": clean_id, "tagKeys": removed_keys},
        )
    if to_put:
        _log_rds(
            request,
            "AddTagsToResource",
            res_arn,
            reg,
            add_tid,
            {"dbInstanceIdentifier": clean_id, "tagCount": len(to_put)},
        )
    return {
        "dbInstanceIdentifier": clean_id,
        "arn": res_arn,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(new_map.items())],
    }


@router.post("/instances/{db_id}/start")
async def start_instance(db_id: str, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:StartDBInstance", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.start_db_instance(DBInstanceIdentifier=clean_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "StartDBInstance", res_arn, reg, tid, {"dbInstanceIdentifier": clean_id})
    return _format_instance(resp["DBInstance"], reg)


@router.post("/instances/{db_id}/stop")
async def stop_instance(db_id: str, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:StopDBInstance", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.stop_db_instance(DBInstanceIdentifier=clean_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "StopDBInstance", res_arn, reg, tid, {"dbInstanceIdentifier": clean_id})
    return _format_instance(resp["DBInstance"], reg)


@router.post("/instances/{db_id}/reboot")
async def reboot_instance(db_id: str, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:RebootDBInstance", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.reboot_db_instance(DBInstanceIdentifier=clean_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "RebootDBInstance", res_arn, reg, tid, {"dbInstanceIdentifier": clean_id})
    return _format_instance(resp["DBInstance"], reg)


@router.delete("/instances/{db_id}")
async def delete_instance(
    db_id: str,
    request: Request,
    skipFinalSnapshot: bool = True,
    finalDBSnapshotIdentifier: str = "",
) -> dict[str, Any]:
    clean_id = _validate_ident(db_id, "dbInstanceIdentifier")
    reg = get_req_region(request)
    res_arn = _db_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:DeleteDBInstance", res_arn, reg)
    kw: dict[str, Any] = {
        "DBInstanceIdentifier": clean_id,
        "SkipFinalSnapshot": bool(skipFinalSnapshot),
    }
    if not skipFinalSnapshot:
        snap_id = _validate_ident(finalDBSnapshotIdentifier, "finalDBSnapshotIdentifier", max_len=255)
        kw["FinalDBSnapshotIdentifier"] = snap_id
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.delete_db_instance(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(
        request,
        "DeleteDBInstance",
        res_arn,
        reg,
        tid,
        {"dbInstanceIdentifier": clean_id, "skipFinalSnapshot": bool(skipFinalSnapshot)},
    )
    return {
        "deleted": True,
        "dbInstanceIdentifier": clean_id,
        "skipFinalSnapshot": bool(skipFinalSnapshot),
        "instance": _format_instance(resp["DBInstance"], reg),
    }


# ==================== Aurora DB Clusters ====================


@router.get("/clusters")
async def list_clusters(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _cluster_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeDBClusters", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_db_clusters().get("DBClusters", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeDBClusters", res_arn, reg, tid)
    return {
        "region": reg,
        "clusters": [_format_cluster(c, reg) for c in items],
    }


class CreateDBClusterReq(BaseModel):
    dbClusterIdentifier: str = Field(..., min_length=1, max_length=63)
    engine: str = Field(default="aurora-postgresql", min_length=1, max_length=64)
    engineVersion: str | None = Field(default=None, max_length=64)
    masterUsername: str = Field(..., min_length=1, max_length=63)
    masterUserPassword: str = Field(..., min_length=8, max_length=128)
    databaseName: str | None = Field(default=None, max_length=64)
    dbSubnetGroupName: str | None = Field(default=None, max_length=255)
    vpcSecurityGroupIds: list[str] | None = Field(default=None, max_length=20)
    storageEncrypted: bool = True
    deletionProtection: bool = False


@router.post("/clusters")
async def create_cluster(body: CreateDBClusterReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    cluster_id = _validate_ident(body.dbClusterIdentifier, "dbClusterIdentifier")
    res_arn = _cluster_arn(reg, cluster_id)
    tid = _enforce_rds(request, "rds:CreateDBCluster", res_arn, reg)
    kw: dict[str, Any] = {
        "DBClusterIdentifier": cluster_id,
        "Engine": body.engine.strip(),
        "MasterUsername": body.masterUsername.strip(),
        "MasterUserPassword": body.masterUserPassword,
        "StorageEncrypted": bool(body.storageEncrypted),
        "DeletionProtection": bool(body.deletionProtection),
    }
    engine_version = body.engineVersion or _DEFAULT_ENGINE_VERSIONS.get(body.engine.strip().lower())
    if engine_version:
        kw["EngineVersion"] = engine_version
    if body.databaseName:
        kw["DatabaseName"] = body.databaseName.strip()
    if body.dbSubnetGroupName:
        kw["DBSubnetGroupName"] = _validate_ident(body.dbSubnetGroupName, "dbSubnetGroupName", max_len=255)
    if body.vpcSecurityGroupIds:
        kw["VpcSecurityGroupIds"] = body.vpcSecurityGroupIds

    rds = boto_client("rds", region=reg)
    try:
        resp = rds.create_db_cluster(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_cluster(resp["DBCluster"], reg)
    # Never log masterUserPassword into CloudTrail
    _log_rds(
        request,
        "CreateDBCluster",
        formatted["arn"],
        reg,
        tid,
        {
            "dbClusterIdentifier": cluster_id,
            "engine": body.engine.strip(),
            "masterUsername": body.masterUsername.strip(),
            "databaseName": body.databaseName,
            "dbSubnetGroupName": kw.get("DBSubnetGroupName"),
            "storageEncrypted": bool(body.storageEncrypted),
            "deletionProtection": bool(body.deletionProtection),
            "hasPassword": True,
        },
    )
    return formatted


@router.delete("/clusters/{cluster_id}")
async def delete_cluster(
    cluster_id: str,
    request: Request,
    skipFinalSnapshot: bool = True,
    finalDBSnapshotIdentifier: str = "",
) -> dict[str, Any]:
    clean_id = _validate_ident(cluster_id, "dbClusterIdentifier")
    reg = get_req_region(request)
    res_arn = _cluster_arn(reg, clean_id)
    tid = _enforce_rds(request, "rds:DeleteDBCluster", res_arn, reg)
    kw: dict[str, Any] = {
        "DBClusterIdentifier": clean_id,
        "SkipFinalSnapshot": bool(skipFinalSnapshot),
    }
    if not skipFinalSnapshot:
        snap_id = _validate_ident(finalDBSnapshotIdentifier, "finalDBSnapshotIdentifier", max_len=255)
        kw["FinalDBSnapshotIdentifier"] = snap_id
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.delete_db_cluster(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(
        request,
        "DeleteDBCluster",
        res_arn,
        reg,
        tid,
        {"dbClusterIdentifier": clean_id, "skipFinalSnapshot": bool(skipFinalSnapshot)},
    )
    return {
        "deleted": True,
        "dbClusterIdentifier": clean_id,
        "skipFinalSnapshot": bool(skipFinalSnapshot),
        "cluster": _format_cluster(resp["DBCluster"], reg),
    }


# ==================== DB Snapshots ====================


@router.get("/snapshots")
async def list_snapshots(
    request: Request, dbInstanceIdentifier: str = ""
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _snap_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeDBSnapshots", res_arn, reg)
    rds = boto_client("rds", region=reg)
    kw: dict[str, Any] = {}
    if dbInstanceIdentifier:
        kw["DBInstanceIdentifier"] = _validate_ident(dbInstanceIdentifier, "dbInstanceIdentifier")
    try:
        items = rds.describe_db_snapshots(**kw).get("DBSnapshots", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeDBSnapshots", res_arn, reg, tid)
    return {
        "region": reg,
        "snapshots": [_format_snapshot(s, reg) for s in items],
    }


class CreateSnapshotReq(BaseModel):
    dbSnapshotIdentifier: str = Field(..., min_length=1, max_length=255)
    dbInstanceIdentifier: str = Field(..., min_length=1, max_length=63)
    tags: list[RdsTagItem] | None = None


@router.post("/snapshots")
async def create_snapshot(body: CreateSnapshotReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    snap_id = _validate_ident(body.dbSnapshotIdentifier, "dbSnapshotIdentifier", max_len=255)
    db_id = _validate_ident(body.dbInstanceIdentifier, "dbInstanceIdentifier")
    tag_map = _validate_and_build_tag_map(body.tags)
    snap_arn, snap_reg = _normalize_snapshot_arn(snap_id, reg)
    db_arn = _db_arn(reg, db_id)
    tid = _enforce_rds(request, "rds:CreateDBSnapshot", db_arn, reg)
    tid = _enforce_rds(request, "rds:CreateDBSnapshot", snap_arn, snap_reg)
    if tag_map:
        _enforce_rds(request, "rds:AddTagsToResource", snap_arn, snap_reg)

    kw: dict[str, Any] = {
        "DBSnapshotIdentifier": snap_id,
        "DBInstanceIdentifier": db_id,
    }
    if tag_map:
        kw["Tags"] = [{"Key": k, "Value": v} for k, v in tag_map.items()]
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.create_db_snapshot(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_snapshot(resp["DBSnapshot"], reg)
    _log_rds(
        request,
        "CreateDBSnapshot",
        formatted["arn"],
        reg,
        tid,
        {"dbSnapshotIdentifier": snap_id, "dbInstanceIdentifier": db_id, "tagCount": len(tag_map)},
    )
    return formatted


class CopySnapshotReq(BaseModel):
    targetDBSnapshotIdentifier: str = Field(..., min_length=1, max_length=255)
    copyTags: bool = False
    tags: list[RdsTagItem] | None = None


@router.post("/snapshots/{snapshot_id}/copy")
async def copy_snapshot(snapshot_id: str, body: CopySnapshotReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    src_id = _validate_ident(snapshot_id, "dbSnapshotIdentifier", max_len=255, allow_colon=True)
    target_id = _validate_ident(body.targetDBSnapshotIdentifier, "targetDBSnapshotIdentifier", max_len=255)
    tag_map = _validate_and_build_tag_map(body.tags)
    src_arn, src_reg = _normalize_snapshot_arn(src_id, reg)
    target_arn, target_reg = _normalize_snapshot_arn(target_id, reg)
    tid = _enforce_rds(request, "rds:CopyDBSnapshot", src_arn, src_reg)
    if target_arn != src_arn or target_reg != src_reg:
        tid = _enforce_rds(request, "rds:CopyDBSnapshot", target_arn, target_reg)
    if tag_map:
        _enforce_rds(request, "rds:AddTagsToResource", target_arn, target_reg)

    kw: dict[str, Any] = {
        "SourceDBSnapshotIdentifier": src_id,
        "TargetDBSnapshotIdentifier": target_id,
        "CopyTags": bool(body.copyTags),
    }
    if tag_map:
        kw["Tags"] = [{"Key": k, "Value": v} for k, v in tag_map.items()]
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.copy_db_snapshot(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_snapshot(resp["DBSnapshot"], reg)
    _log_rds(
        request,
        "CopyDBSnapshot",
        formatted["arn"],
        reg,
        tid,
        {
            "sourceDBSnapshotIdentifier": src_id,
            "targetDBSnapshotIdentifier": target_id,
            "copyTags": bool(body.copyTags),
            "tagCount": len(tag_map),
        },
    )
    return formatted


class RestoreSnapshotReq(BaseModel):
    dbInstanceIdentifier: str = Field(..., min_length=1, max_length=63)
    dbInstanceClass: str | None = Field(default=None, min_length=1, max_length=64)
    dbSubnetGroupName: str | None = Field(default=None, max_length=255)
    publiclyAccessible: bool | None = None
    multiAz: bool | None = None


@router.post("/snapshots/{snapshot_id}/restore")
async def restore_snapshot(snapshot_id: str, body: RestoreSnapshotReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    snap_id = _validate_ident(snapshot_id, "dbSnapshotIdentifier", max_len=255, allow_colon=True)
    db_id = _validate_ident(body.dbInstanceIdentifier, "dbInstanceIdentifier")
    snap_arn, snap_reg = _normalize_snapshot_arn(snap_id, reg)
    db_arn = _db_arn(reg, db_id)
    tid = _enforce_rds(request, "rds:RestoreDBInstanceFromDBSnapshot", snap_arn, snap_reg)
    tid = _enforce_rds(request, "rds:RestoreDBInstanceFromDBSnapshot", db_arn, reg)
    kw: dict[str, Any] = {
        "DBInstanceIdentifier": db_id,
        "DBSnapshotIdentifier": snap_id,
    }
    if body.dbInstanceClass is not None:
        kw["DBInstanceClass"] = body.dbInstanceClass.strip()
    if body.dbSubnetGroupName is not None:
        kw["DBSubnetGroupName"] = _validate_ident(body.dbSubnetGroupName, "dbSubnetGroupName", max_len=255)
    if body.publiclyAccessible is not None:
        kw["PubliclyAccessible"] = bool(body.publiclyAccessible)
    if body.multiAz is not None:
        kw["MultiAZ"] = bool(body.multiAz)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.restore_db_instance_from_db_snapshot(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_instance(resp["DBInstance"], reg)
    _log_rds(
        request,
        "RestoreDBInstanceFromDBSnapshot",
        formatted["arn"],
        reg,
        tid,
        {"dbSnapshotIdentifier": snap_id, "dbInstanceIdentifier": db_id},
    )
    return formatted


@router.delete("/snapshots/{snapshot_id}")
async def delete_snapshot(snapshot_id: str, request: Request) -> dict[str, Any]:
    clean_id = _validate_ident(snapshot_id, "dbSnapshotIdentifier", max_len=255, allow_colon=True)
    reg = get_req_region(request)
    res_arn, res_reg = _normalize_snapshot_arn(clean_id, reg)
    tid = _enforce_rds(request, "rds:DeleteDBSnapshot", res_arn, res_reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.delete_db_snapshot(DBSnapshotIdentifier=clean_id)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DeleteDBSnapshot", res_arn, reg, tid, {"dbSnapshotIdentifier": clean_id})
    return {
        "deleted": True,
        "dbSnapshotIdentifier": clean_id,
        "snapshot": _format_snapshot(resp["DBSnapshot"], reg),
    }


# ==================== DB Subnet Groups ====================


@router.get("/subnet-groups")
async def list_subnet_groups(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _subgrp_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeDBSubnetGroups", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_db_subnet_groups().get("DBSubnetGroups", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeDBSubnetGroups", res_arn, reg, tid)
    return {
        "region": reg,
        "subnetGroups": [_format_subnet_group(sg, reg) for sg in items],
    }


class CreateSubnetGroupReq(BaseModel):
    dbSubnetGroupName: str = Field(..., min_length=1, max_length=255)
    description: str = Field(..., min_length=1, max_length=255)
    subnetIds: list[str] = Field(..., min_length=2, max_length=50)


@router.post("/subnet-groups")
async def create_subnet_group(body: CreateSubnetGroupReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = _validate_ident(body.dbSubnetGroupName, "dbSubnetGroupName", max_len=255)
    clean_subnets = [s.strip() for s in body.subnetIds if s.strip()]
    if len(clean_subnets) < 2:
        raise HTTPException(status_code=400, detail="At least 2 valid subnetIds are required")
    res_arn = _subgrp_arn(reg, name)
    tid = _enforce_rds(request, "rds:CreateDBSubnetGroup", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.create_db_subnet_group(
            DBSubnetGroupName=name,
            DBSubnetGroupDescription=body.description.strip(),
            SubnetIds=clean_subnets,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_subnet_group(resp["DBSubnetGroup"], reg)
    _log_rds(
        request,
        "CreateDBSubnetGroup",
        formatted["arn"],
        reg,
        tid,
        {"dbSubnetGroupName": name, "subnetIds": clean_subnets},
    )
    return formatted


@router.delete("/subnet-groups/{name}")
async def delete_subnet_group(name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_ident(name, "dbSubnetGroupName", max_len=255)
    reg = get_req_region(request)
    res_arn = _subgrp_arn(reg, clean_name)
    tid = _enforce_rds(request, "rds:DeleteDBSubnetGroup", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=clean_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DeleteDBSubnetGroup", res_arn, reg, tid, {"dbSubnetGroupName": clean_name})
    return {"deleted": True, "dbSubnetGroupName": clean_name}


# ==================== DB Parameter Groups ====================


@router.get("/parameter-groups")
async def list_parameter_groups(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _pg_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeDBParameterGroups", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_db_parameter_groups().get("DBParameterGroups", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeDBParameterGroups", res_arn, reg, tid)
    return {
        "region": reg,
        "parameterGroups": [_format_param_group(pg, reg) for pg in items],
    }


class CreateParameterGroupReq(BaseModel):
    dbParameterGroupName: str = Field(..., min_length=1, max_length=255)
    dbParameterGroupFamily: str = Field(..., min_length=1, max_length=128)
    description: str = Field(..., min_length=1, max_length=255)


@router.post("/parameter-groups")
async def create_parameter_group(body: CreateParameterGroupReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = _validate_ident(body.dbParameterGroupName, "dbParameterGroupName", max_len=255)
    res_arn = _pg_arn(reg, name)
    tid = _enforce_rds(request, "rds:CreateDBParameterGroup", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.create_db_parameter_group(
            DBParameterGroupName=name,
            DBParameterGroupFamily=body.dbParameterGroupFamily.strip(),
            Description=body.description.strip(),
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_param_group(resp["DBParameterGroup"], reg)
    _log_rds(
        request,
        "CreateDBParameterGroup",
        formatted["arn"],
        reg,
        tid,
        {"dbParameterGroupName": name, "dbParameterGroupFamily": body.dbParameterGroupFamily.strip()},
    )
    return formatted


@router.get("/parameter-groups/{name}/parameters")
async def describe_parameters(
    name: str,
    request: Request,
    source: str = Query("", max_length=64),
) -> dict[str, Any]:
    clean_name = _validate_ident(name, "dbParameterGroupName", max_len=255)
    reg = get_req_region(request)
    res_arn = _pg_arn(reg, clean_name)
    tid = _enforce_rds(request, "rds:DescribeDBParameters", res_arn, reg)
    kw: dict[str, Any] = {"DBParameterGroupName": clean_name}
    if source.strip():
        kw["Source"] = source.strip()
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_db_parameters(**kw).get("Parameters", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeDBParameters", res_arn, reg, tid, {"dbParameterGroupName": clean_name})
    return {
        "dbParameterGroupName": clean_name,
        "parameters": [_format_parameter(p) for p in items],
    }


class DBParameterUpdateItem(BaseModel):
    parameterName: str = Field(..., min_length=1, max_length=255)
    parameterValue: str = Field(..., max_length=1024)
    applyMethod: str = Field(default="immediate", max_length=32)


class ModifyParameterGroupReq(BaseModel):
    parameters: list[DBParameterUpdateItem] = Field(..., min_length=1, max_length=20)


@router.put("/parameter-groups/{name}/parameters")
async def modify_parameter_group(
    name: str,
    body: ModifyParameterGroupReq,
    request: Request,
) -> dict[str, Any]:
    clean_name = _validate_ident(name, "dbParameterGroupName", max_len=255)
    reg = get_req_region(request)
    res_arn = _pg_arn(reg, clean_name)
    tid = _enforce_rds(request, "rds:ModifyDBParameterGroup", res_arn, reg)
    boto_params: list[dict[str, str]] = []
    for p in body.parameters:
        pname = p.parameterName.strip()
        if not pname:
            raise HTTPException(status_code=400, detail="parameterName must not be blank")
        method = p.applyMethod.strip()
        if method not in ("immediate", "pending-reboot"):
            raise HTTPException(
                status_code=400,
                detail="applyMethod must be 'immediate' or 'pending-reboot'",
            )
        boto_params.append(
            {
                "ParameterName": pname,
                "ParameterValue": p.parameterValue,
                "ApplyMethod": method,
            }
        )
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.modify_db_parameter_group(
            DBParameterGroupName=clean_name,
            Parameters=boto_params,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(
        request,
        "ModifyDBParameterGroup",
        res_arn,
        reg,
        tid,
        {"dbParameterGroupName": clean_name, "parameterNames": [p["ParameterName"] for p in boto_params]},
    )
    return {
        "dbParameterGroupName": resp.get("DBParameterGroupName", clean_name),
        "updated": len(boto_params),
    }


@router.delete("/parameter-groups/{name}")
async def delete_parameter_group(name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_ident(name, "dbParameterGroupName", max_len=255)
    reg = get_req_region(request)
    res_arn = _pg_arn(reg, clean_name)
    tid = _enforce_rds(request, "rds:DeleteDBParameterGroup", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        rds.delete_db_parameter_group(DBParameterGroupName=clean_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DeleteDBParameterGroup", res_arn, reg, tid, {"dbParameterGroupName": clean_name})
    return {"deleted": True, "dbParameterGroupName": clean_name}


# ==================== DB Proxies ====================


@router.get("/proxies")
async def list_proxies(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _proxy_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeDBProxies", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_db_proxies().get("DBProxies", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeDBProxies", res_arn, reg, tid)
    return {
        "region": reg,
        "proxies": [_format_proxy(p, reg) for p in items],
    }


class CreateDBProxyReq(BaseModel):
    dbProxyName: str = Field(..., min_length=1, max_length=63)
    engineFamily: str = Field(..., min_length=1, max_length=32)
    roleArn: str = Field(..., min_length=1, max_length=2048)
    vpcSubnetIds: list[str] = Field(..., min_length=1, max_length=50)
    vpcSecurityGroupIds: list[str] | None = Field(default=None, max_length=20)
    requireTLS: bool = True
    idleClientTimeout: int = Field(default=1800, ge=60, le=28800)
    auth: list[dict[str, Any]] | None = None


@router.post("/proxies")
async def create_proxy(body: CreateDBProxyReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = _validate_ident(body.dbProxyName, "dbProxyName")
    engine_family = body.engineFamily.strip().upper()
    if engine_family not in _VALID_PROXY_ENGINE_FAMILIES:
        raise HTTPException(
            status_code=400,
            detail="engineFamily must be one of: MYSQL, POSTGRESQL, SQLSERVER",
        )
    role_arn = body.roleArn.strip()
    clean_subnets = [s.strip() for s in body.vpcSubnetIds if s.strip()]
    if not clean_subnets:
        raise HTTPException(status_code=400, detail="At least 1 valid vpcSubnetId is required")

    res_arn = _proxy_arn(reg, name)
    tid = _enforce_rds(request, "rds:CreateDBProxy", res_arn, reg)
    # Enforce iam:PassRole strictly BEFORE creating the proxy
    _enforce_pass_role(request, role_arn, reg)

    kw: dict[str, Any] = {
        "DBProxyName": name,
        "EngineFamily": engine_family,
        "Auth": body.auth if body.auth is not None else [],
        "RoleArn": role_arn,
        "VpcSubnetIds": clean_subnets,
        "RequireTLS": bool(body.requireTLS),
        "IdleClientTimeout": int(body.idleClientTimeout),
    }
    if body.vpcSecurityGroupIds:
        kw["VpcSecurityGroupIds"] = body.vpcSecurityGroupIds

    rds = boto_client("rds", region=reg)
    try:
        resp = rds.create_db_proxy(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_proxy(resp["DBProxy"], reg)
    _log_rds(
        request,
        "CreateDBProxy",
        formatted["arn"],
        reg,
        tid,
        {
            "dbProxyName": name,
            "engineFamily": engine_family,
            "roleArn": role_arn,
            "vpcSubnetIds": clean_subnets,
            "requireTLS": bool(body.requireTLS),
        },
    )
    return formatted


@router.delete("/proxies/{name}")
async def delete_proxy(name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_ident(name, "dbProxyName")
    reg = get_req_region(request)
    res_arn = _proxy_arn(reg, clean_name)
    tid = _enforce_rds(request, "rds:DeleteDBProxy", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.delete_db_proxy(DBProxyName=clean_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DeleteDBProxy", res_arn, reg, tid, {"dbProxyName": clean_name})
    return {
        "deleted": True,
        "dbProxyName": clean_name,
        "proxy": _format_proxy(resp["DBProxy"], reg),
    }


# ==================== Events & Event Subscriptions ====================


@router.get("/events")
async def list_events(
    request: Request,
    duration: int = Query(1440, ge=1, le=20160),
    sourceType: str = Query("", max_length=64),
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _event_arn(reg)
    tid = _enforce_rds(request, "rds:DescribeEvents", res_arn, reg)
    kw: dict[str, Any] = {"Duration": int(duration)}
    if sourceType.strip():
        kw["SourceType"] = sourceType.strip()
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_events(**kw).get("Events", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = [_format_event(ev) for ev in items]
    formatted.sort(key=lambda ev: ev.get("date") or "", reverse=True)
    _log_rds(request, "DescribeEvents", res_arn, reg, tid, {"duration": duration, "sourceType": sourceType or None})
    return {
        "region": reg,
        "events": formatted,
    }


@router.get("/event-subscriptions")
async def list_event_subscriptions(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _es_arn(reg, "*")
    tid = _enforce_rds(request, "rds:DescribeEventSubscriptions", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        items = rds.describe_event_subscriptions().get("EventSubscriptionsList", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DescribeEventSubscriptions", res_arn, reg, tid)
    return {
        "region": reg,
        "subscriptions": [_format_event_subscription(es, reg) for es in items],
    }


class CreateEventSubscriptionReq(BaseModel):
    subscriptionName: str = Field(..., min_length=1, max_length=255)
    snsTopicArn: str = Field(..., min_length=1, max_length=2048)
    sourceType: str | None = Field(default=None, max_length=64)
    eventCategories: list[str] | None = Field(default=None, max_length=50)
    enabled: bool = True


@router.post("/event-subscriptions")
async def create_event_subscription(body: CreateEventSubscriptionReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = _validate_ident(body.subscriptionName, "subscriptionName", max_len=255)
    topic_arn = body.snsTopicArn.strip()
    if not _SNS_ARN_RE.fullmatch(topic_arn):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid snsTopicArn; must match arn:aws:sns:<region>:{settings.account_id}:<topic>",
        )
    res_arn = _es_arn(reg, name)
    tid = _enforce_rds(request, "rds:CreateEventSubscription", res_arn, reg)
    kw: dict[str, Any] = {
        "SubscriptionName": name,
        "SnsTopicArn": topic_arn,
        "Enabled": bool(body.enabled),
    }
    if body.sourceType and body.sourceType.strip():
        kw["SourceType"] = body.sourceType.strip()
    if body.eventCategories:
        kw["EventCategories"] = [c.strip() for c in body.eventCategories if c.strip()]
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.create_event_subscription(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    formatted = _format_event_subscription(resp["EventSubscription"], reg)
    _log_rds(
        request,
        "CreateEventSubscription",
        formatted["arn"],
        reg,
        tid,
        {"subscriptionName": name, "snsTopicArn": topic_arn, "sourceType": kw.get("SourceType")},
    )
    return formatted


@router.delete("/event-subscriptions/{name}")
async def delete_event_subscription(name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_ident(name, "subscriptionName", max_len=255)
    reg = get_req_region(request)
    res_arn = _es_arn(reg, clean_name)
    tid = _enforce_rds(request, "rds:DeleteEventSubscription", res_arn, reg)
    rds = boto_client("rds", region=reg)
    try:
        resp = rds.delete_event_subscription(SubscriptionName=clean_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_rds(request, "DeleteEventSubscription", res_arn, reg, tid, {"subscriptionName": clean_name})
    return {
        "deleted": True,
        "subscriptionName": clean_name,
        "subscription": _format_event_subscription(resp["EventSubscription"], reg),
    }
