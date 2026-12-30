from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, StrictInt

from ..cloudtrail import record_event
from ..config import settings
from ..db import get_cw_insights_query, save_cw_insights_query
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/cloudwatch", tags=["cloudwatch"])

_VALID_ALARM_STATES = {"OK", "ALARM", "INSUFFICIENT_DATA"}
_VALID_RETENTION_DAYS = frozenset(
    {
        1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545,
        731, 1096, 1827, 2192, 2557, 2922, 3288, 3653,
    }
)
_DASHBOARD_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,255}$")
_QUERY_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,128}$")
_KMS_KEY_ID_RE = re.compile(
    r"^(?:"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|alias/[a-zA-Z0-9/_-]{1,256}"
    r"|arn:aws:kms:[a-z0-9-]+:[0-9]{12}:(?:key|alias)/[a-zA-Z0-9/_-]{1,256}"
    r")$"
)
_MAX_DASHBOARD_BYTES = 256 * 1024
_MAX_METRIC_DATA_ITEMS = 1000
_MAX_LOG_EVENTS_BATCH = 1000


def _logs_arn(region: str, log_group: str = "", log_stream: str = "") -> str:
    if not log_group:
        return f"arn:aws:logs:{region}:{settings.account_id}:*"
    if log_stream:
        return f"arn:aws:logs:{region}:{settings.account_id}:log-group:{log_group}:log-stream:{log_stream}"
    return f"arn:aws:logs:{region}:{settings.account_id}:log-group:{log_group}"


def _alarm_arn(region: str, alarm_name: str = "*") -> str:
    return f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:{alarm_name}"


def _dashboard_arn(dashboard_name: str = "*") -> str:
    return f"arn:aws:cloudwatch::{settings.account_id}:dashboard/{dashboard_name}"


def _validate_dashboard_name(name: str) -> str:
    if not _DASHBOARD_NAME_RE.fullmatch(name):
        raise HTTPException(
            status_code=400,
            detail="dashboardName must match ^[a-zA-Z0-9_-]{1,255}$",
        )
    return name


def _validate_alarm_name(name: str) -> str:
    clean = name.strip()
    if not clean or clean == "*":
        raise HTTPException(status_code=400, detail="Valid alarmName is required")
    return clean


def _validate_and_build_tag_map(tags: list[TagItem]) -> dict[str, str]:
    tag_map: dict[str, str] = {}
    for t in tags:
        key = t.Key.strip()
        if not key:
            raise HTTPException(
                status_code=400,
                detail="Tag key must not be blank or whitespace-only",
            )
        if key in tag_map:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate tag key: {key}",
            )
        tag_map[key] = t.Value
    return tag_map


def _paginate_items(
    fn: Any,
    result_key: str,
    *,
    token_param: str = "NextToken",
    token_resp_key: str = "NextToken",
    max_pages: int = 50,
    **kwargs: Any,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    call_kw = dict(kwargs)
    for _ in range(max_pages):
        resp = fn(**call_kw)
        items.extend(resp.get(result_key) or [])
        next_tok = resp.get(token_resp_key)
        if not next_tok:
            break
        call_kw[token_param] = next_tok
    return items


def _logs_arn_from_entry(region: str, entry: str) -> str:
    clean = entry.strip()
    if clean.startswith("arn:"):
        return clean[:-2] if clean.endswith(":*") else clean
    return _logs_arn(region, clean)


def _can_access(request: Request, action: str, resource_arn: str, region: str) -> bool:
    principal = get_req_principal(request)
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


def _enforce(
    request: Request,
    service_source: str,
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
            event_source=service_source,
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


def _log(
    request: Request,
    event_source: str,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source=event_source,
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
    if "NotFound" in code or "DoesNotExist" in code or "NoSuch" in code:
        return 404
    if "AlreadyExists" in code:
        return 409
    return 400


def _client_error_detail(err: ClientError) -> str:
    error = err.response.get("Error", {})
    msg = error.get("Message")
    code = error.get("Code")
    if code and msg:
        return f"{code}: {msg}"
    if msg:
        return str(msg)
    if code:
        return str(code)
    return "CloudWatch operation failed"


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _parse_dt(raw: str | None, default: datetime) -> datetime:
    if not raw:
        return default
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid ISO timestamp: {raw}")


def _format_alarm(al: dict[str, Any]) -> dict[str, Any]:
    return {
        "alarmName": al.get("AlarmName", ""),
        "alarmArn": al.get("AlarmArn", ""),
        "alarmDescription": al.get("AlarmDescription", ""),
        "stateValue": al.get("StateValue", "INSUFFICIENT_DATA"),
        "stateReason": al.get("StateReason", ""),
        "stateUpdatedTimestamp": _iso(al.get("StateUpdatedTimestamp")),
        "metricName": al.get("MetricName", ""),
        "namespace": al.get("Namespace", ""),
        "statistic": al.get("Statistic", ""),
        "period": al.get("Period", 60),
        "evaluationPeriods": al.get("EvaluationPeriods", 1),
        "threshold": al.get("Threshold", 0.0),
        "comparisonOperator": al.get("ComparisonOperator", ""),
        "unit": al.get("Unit"),
        "dimensions": [
            {"name": d.get("Name", ""), "value": d.get("Value", "")}
            for d in (al.get("Dimensions") or [])
        ],
        "actionsEnabled": al.get("ActionsEnabled", True),
        "alarmActions": al.get("AlarmActions") or [],
        "okActions": al.get("OKActions") or [],
    }


# ==================== CloudWatch Overview & Dashboards ====================


@router.get("/overview")
async def get_overview(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _alarm_arn(reg, "*")
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:DescribeAlarms", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        raw_alarms = _paginate_items(cw.describe_alarms, "MetricAlarms")
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    ok_count = 0
    alarm_count = 0
    insuff_count = 0
    formatted_alarms: list[dict[str, Any]] = []
    for a in raw_alarms:
        st = a.get("StateValue", "INSUFFICIENT_DATA")
        if st == "OK":
            ok_count += 1
        elif st == "ALARM":
            alarm_count += 1
        else:
            insuff_count += 1
        formatted_alarms.append(_format_alarm(a))

    recent_alarms = sorted(
        formatted_alarms,
        key=lambda a: a.get("stateUpdatedTimestamp") or "",
        reverse=True,
    )[:5]

    dashboards_count: int | None = None
    if _can_access(request, "cloudwatch:ListDashboards", _dashboard_arn("*"), reg):
        try:
            dashboards_count = len(_paginate_items(cw.list_dashboards, "DashboardEntries"))
        except ClientError:
            dashboards_count = None

    log_groups_count: int | None = None
    if _can_access(request, "logs:DescribeLogGroups", _logs_arn(reg), reg):
        try:
            logs = boto_client("logs", region=reg)
            log_groups_count = len(
                _paginate_items(
                    logs.describe_log_groups,
                    "logGroups",
                    token_param="nextToken",
                    token_resp_key="nextToken",
                )
            )
        except ClientError:
            log_groups_count = None

    metric_namespaces_count: int | None = None
    if _can_access(request, "cloudwatch:ListMetrics", "*", reg):
        try:
            metrics = _paginate_items(cw.list_metrics, "Metrics")
            metric_namespaces_count = len({m.get("Namespace", "") for m in metrics if m.get("Namespace")})
        except ClientError:
            metric_namespaces_count = None

    _log(request, "monitoring.amazonaws.com", "DescribeAlarms", res_arn, reg, tid, {"overview": True})
    return {
        "region": reg,
        "alarms": {
            "total": len(formatted_alarms),
            "ok": ok_count,
            "alarm": alarm_count,
            "insufficientData": insuff_count,
        },
        "dashboardsCount": dashboards_count,
        "logGroupsCount": log_groups_count,
        "metricNamespacesCount": metric_namespaces_count,
        "recentAlarms": recent_alarms,
    }


@router.get("/dashboards")
async def list_dashboards(request: Request, prefix: str = "") -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _dashboard_arn("*")
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:ListDashboards", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    kw: dict[str, Any] = {}
    if prefix:
        kw["DashboardNamePrefix"] = prefix
    try:
        entries = _paginate_items(cw.list_dashboards, "DashboardEntries", **kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    out = [
        {
            "dashboardName": d.get("DashboardName", ""),
            "dashboardArn": d.get("DashboardArn") or _dashboard_arn(d.get("DashboardName", "")),
            "lastModified": _iso(d.get("LastModified")),
            "size": d.get("Size", 0),
        }
        for d in entries
    ]
    _log(request, "monitoring.amazonaws.com", "ListDashboards", res_arn, reg, tid, {"prefix": prefix} if prefix else None)
    return {"region": reg, "dashboards": out}


@router.get("/dashboards/{dashboard_name}")
async def get_dashboard(dashboard_name: str, request: Request) -> dict[str, Any]:
    _validate_dashboard_name(dashboard_name)
    reg = get_req_region(request)
    res_arn = _dashboard_arn(dashboard_name)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:GetDashboard", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        resp = cw.get_dashboard(DashboardName=dashboard_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    raw_body = resp.get("DashboardBody", "{}")
    try:
        parsed = json.loads(raw_body)
        if not isinstance(parsed, dict):
            parsed = {}
    except (json.JSONDecodeError, TypeError):
        parsed = {}
    _log(request, "monitoring.amazonaws.com", "GetDashboard", res_arn, reg, tid, {"dashboardName": dashboard_name})
    return {
        "dashboardName": resp.get("DashboardName", dashboard_name),
        "dashboardArn": resp.get("DashboardArn") or res_arn,
        "dashboardBody": parsed,
        "rawBody": raw_body,
    }


class PutDashboardReq(BaseModel):
    dashboardBody: dict[str, Any] | str


@router.put("/dashboards/{dashboard_name}")
async def put_dashboard(dashboard_name: str, body: PutDashboardReq, request: Request) -> dict[str, Any]:
    _validate_dashboard_name(dashboard_name)
    reg = get_req_region(request)
    res_arn = _dashboard_arn(dashboard_name)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:PutDashboard", res_arn, reg)
    if isinstance(body.dashboardBody, str):
        raw_body = body.dashboardBody
        if len(raw_body.encode("utf-8")) > _MAX_DASHBOARD_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"dashboardBody exceeds maximum size of {_MAX_DASHBOARD_BYTES} bytes (256 KB)",
            )
        try:
            parsed = json.loads(raw_body)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="dashboardBody must be a valid JSON object")
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail="dashboardBody must be a valid JSON object")
    else:
        raw_body = json.dumps(body.dashboardBody)
        if len(raw_body.encode("utf-8")) > _MAX_DASHBOARD_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"dashboardBody exceeds maximum size of {_MAX_DASHBOARD_BYTES} bytes (256 KB)",
            )
    cw = boto_client("cloudwatch", region=reg)
    try:
        resp = cw.put_dashboard(DashboardName=dashboard_name, DashboardBody=raw_body)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(request, "monitoring.amazonaws.com", "PutDashboard", res_arn, reg, tid, {"dashboardName": dashboard_name})
    return {
        "saved": True,
        "dashboardName": dashboard_name,
        "dashboardArn": res_arn,
        "dashboardValidationMessages": resp.get("DashboardValidationMessages") or [],
    }


@router.delete("/dashboards/{dashboard_name}")
async def delete_dashboard(dashboard_name: str, request: Request) -> dict[str, Any]:
    _validate_dashboard_name(dashboard_name)
    reg = get_req_region(request)
    res_arn = _dashboard_arn(dashboard_name)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:DeleteDashboards", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        cw.delete_dashboards(DashboardNames=[dashboard_name])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(request, "monitoring.amazonaws.com", "DeleteDashboards", res_arn, reg, tid, {"dashboardName": dashboard_name})
    return {"deleted": True, "dashboardName": dashboard_name}


# ==================== CloudWatch Logs ====================


@router.get("/log-groups")
async def list_log_groups(request: Request, prefix: str = "") -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _logs_arn(reg)
    tid = _enforce(request, "logs.amazonaws.com", "logs:DescribeLogGroups", res_arn, reg)
    logs = boto_client("logs", region=reg)
    kw: dict[str, Any] = {}
    if prefix:
        kw["logGroupNamePrefix"] = prefix
    try:
        groups = _paginate_items(
            logs.describe_log_groups,
            "logGroups",
            token_param="nextToken",
            token_resp_key="nextToken",
            **kw,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    out = []
    for g in groups:
        lg_name = g.get("logGroupName", "")
        lg_arn = g.get("arn") or g.get("logGroupArn") or _logs_arn(reg, lg_name)
        mf_count = g.get("metricFilterCount", 0)
        if not mf_count and lg_name and _can_access(request, "logs:DescribeMetricFilters", lg_arn, reg):
            try:
                mf_count = len(
                    _paginate_items(
                        logs.describe_metric_filters,
                        "metricFilters",
                        token_param="nextToken",
                        token_resp_key="nextToken",
                        logGroupName=lg_name,
                    )
                )
            except ClientError:
                pass
        item: dict[str, Any] = {
            "logGroupName": lg_name,
            "arn": lg_arn,
            "creationTime": g.get("creationTime"),
            "retentionInDays": g.get("retentionInDays"),
            "storedBytes": g.get("storedBytes", 0),
            "metricFilterCount": mf_count,
        }
        if g.get("kmsKeyId"):
            item["kmsKeyId"] = g["kmsKeyId"]
        out.append(item)
    _log(request, "logs.amazonaws.com", "DescribeLogGroups", res_arn, reg, tid, {"prefix": prefix} if prefix else None)
    return {"region": reg, "logGroups": out}


class TagItem(BaseModel):
    Key: str = Field(..., min_length=1, max_length=128)
    Value: str = Field("", max_length=256)


class CreateLogGroupReq(BaseModel):
    logGroupName: str
    retentionInDays: StrictInt | None = None
    kmsKeyId: str | None = Field(None, max_length=256)
    tags: list[TagItem] | None = Field(None, max_length=50)


@router.post("/log-groups")
async def create_log_group(body: CreateLogGroupReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.logGroupName.strip()
    if not name:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    if body.retentionInDays is not None and (
        isinstance(body.retentionInDays, bool) or body.retentionInDays not in _VALID_RETENTION_DAYS
    ):
        raise HTTPException(
            status_code=400,
            detail=f"retentionInDays must be one of {sorted(_VALID_RETENTION_DAYS)}",
        )
    kms_key_id = body.kmsKeyId.strip() if body.kmsKeyId is not None else ""
    if kms_key_id and (not _KMS_KEY_ID_RE.fullmatch(kms_key_id) or ".." in kms_key_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid kmsKeyId. Must be a KMS key UUID, alias/<name>, or arn:aws:kms:<region>:<account>:(key|alias)/<id>.",
        )
    tag_map: dict[str, str] = {}
    if body.tags:
        tag_map = _validate_and_build_tag_map(body.tags)
    res_arn = _logs_arn(reg, name)
    tid = _enforce(request, "logs.amazonaws.com", "logs:CreateLogGroup", res_arn, reg)
    retention_tid: str | None = None
    if body.retentionInDays is not None:
        retention_tid = _enforce(request, "logs.amazonaws.com", "logs:PutRetentionPolicy", res_arn, reg)
    tag_tid: str | None = None
    if tag_map:
        tag_tid = _enforce(request, "logs.amazonaws.com", "logs:TagLogGroup", res_arn, reg)
    logs = boto_client("logs", region=reg)
    create_kw: dict[str, Any] = {"logGroupName": name}
    if kms_key_id:
        create_kw["kmsKeyId"] = kms_key_id
    if tag_map:
        create_kw["tags"] = tag_map
    try:
        logs.create_log_group(**create_kw)
        if body.retentionInDays is not None:
            logs.put_retention_policy(logGroupName=name, retentionInDays=int(body.retentionInDays))
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    create_params: dict[str, Any] = {"logGroupName": name}
    if kms_key_id:
        create_params["kmsKeyId"] = kms_key_id
    _log(request, "logs.amazonaws.com", "CreateLogGroup", res_arn, reg, tid, create_params)
    if retention_tid is not None:
        _log(
            request,
            "logs.amazonaws.com",
            "PutRetentionPolicy",
            res_arn,
            reg,
            retention_tid,
            {"logGroupName": name, "retentionInDays": int(body.retentionInDays)},
        )
    if tag_tid is not None:
        _log(
            request,
            "logs.amazonaws.com",
            "TagLogGroup",
            res_arn,
            reg,
            tag_tid,
            {"logGroupName": name, "tagCount": len(tag_map)},
        )
    resp_body: dict[str, Any] = {
        "created": True,
        "logGroupName": name,
        "arn": res_arn,
        "retentionInDays": body.retentionInDays,
    }
    if kms_key_id:
        resp_body["kmsKeyId"] = kms_key_id
    if tag_map:
        resp_body["tags"] = [{"Key": k, "Value": v} for k, v in sorted(tag_map.items())]
    return resp_body


class SetLogRetentionReq(BaseModel):
    logGroupName: str = Field(..., min_length=1, max_length=512)
    retentionInDays: StrictInt | None = None


@router.put("/log-groups/retention")
async def set_log_group_retention(body: SetLogRetentionReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.logGroupName.strip()
    if not name:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    res_arn = _logs_arn(reg, name)
    if body.retentionInDays is None:
        tid = _enforce(request, "logs.amazonaws.com", "logs:DeleteRetentionPolicy", res_arn, reg)
        logs = boto_client("logs", region=reg)
        try:
            logs.delete_retention_policy(logGroupName=name)
        except ClientError as e:
            raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
        _log(request, "logs.amazonaws.com", "DeleteRetentionPolicy", res_arn, reg, tid, {"logGroupName": name})
        return {"logGroupName": name, "retentionInDays": None}

    if isinstance(body.retentionInDays, bool) or body.retentionInDays not in _VALID_RETENTION_DAYS:
        raise HTTPException(
            status_code=400,
            detail=f"retentionInDays must be one of {sorted(_VALID_RETENTION_DAYS)}",
        )
    tid = _enforce(request, "logs.amazonaws.com", "logs:PutRetentionPolicy", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        logs.put_retention_policy(logGroupName=name, retentionInDays=int(body.retentionInDays))
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(
        request,
        "logs.amazonaws.com",
        "PutRetentionPolicy",
        res_arn,
        reg,
        tid,
        {"logGroupName": name, "retentionInDays": int(body.retentionInDays)},
    )
    return {"logGroupName": name, "retentionInDays": int(body.retentionInDays)}


@router.get("/log-groups/filter-events")
async def filter_log_events_deep(
    request: Request,
    logGroupName: str,
    filterPattern: str = "",
    logStreamName: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    startTime: int | None = None,
    endTime: int | None = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    if not group:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    if startTime is not None and endTime is not None and startTime > endTime:
        raise HTTPException(status_code=400, detail="startTime must be less than or equal to endTime")
    stream = logStreamName.strip() if logStreamName else ""
    res_arn = _logs_arn(reg, group)
    tid = _enforce(request, "logs.amazonaws.com", "logs:FilterLogEvents", res_arn, reg)
    logs = boto_client("logs", region=reg)
    kw: dict[str, Any] = {
        "logGroupName": group,
        "limit": 1000 if filterPattern else limit,
    }
    if stream:
        kw["logStreamNames"] = [stream]
    if filterPattern:
        kw["filterPattern"] = filterPattern
    if startTime is not None:
        kw["startTime"] = startTime
    if endTime is not None:
        kw["endTime"] = endTime
    events: list[dict[str, Any]] = []
    try:
        call_kw = dict(kw)
        max_pages = 5 if filterPattern else 1
        for _ in range(max_pages):
            resp = logs.filter_log_events(**call_kw)
            for ev in resp.get("events", []):
                msg = ev.get("message", "")
                if filterPattern and filterPattern not in msg:
                    continue
                events.append(
                    {
                        "eventId": ev.get("eventId"),
                        "logStreamName": ev.get("logStreamName", ""),
                        "timestamp": ev.get("timestamp"),
                        "ingestionTime": ev.get("ingestionTime"),
                        "message": msg,
                    }
                )
            next_tok = resp.get("nextToken")
            if not next_tok or len(events) >= limit:
                break
            call_kw["nextToken"] = next_tok
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    events = events[:limit]
    _log(
        request,
        "logs.amazonaws.com",
        "FilterLogEvents",
        res_arn,
        reg,
        tid,
        {
            "logGroupName": group,
            "filterPattern": filterPattern,
            **({"logStreamName": stream} if stream else {}),
            "count": len(events),
        },
    )
    return {"logGroupName": group, "events": events}


@router.get("/log-groups/metric-filters")
async def describe_metric_filters(request: Request, logGroupName: str) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    if not group:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    res_arn = _logs_arn(reg, group)
    tid = _enforce(request, "logs.amazonaws.com", "logs:DescribeMetricFilters", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        resp = logs.describe_metric_filters(logGroupName=group)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    out = [
        {
            "filterName": mf.get("filterName", ""),
            "filterPattern": mf.get("filterPattern", ""),
            "metricTransformations": mf.get("metricTransformations") or [],
            "creationTime": mf.get("creationTime"),
        }
        for mf in resp.get("metricFilters", [])
    ]
    _log(request, "logs.amazonaws.com", "DescribeMetricFilters", res_arn, reg, tid, {"logGroupName": group})
    return {"logGroupName": group, "metricFilters": out}


class PutMetricFilterReq(BaseModel):
    logGroupName: str = Field(..., min_length=1, max_length=512)
    filterName: str = Field(..., min_length=1, max_length=512)
    filterPattern: str = Field("", max_length=1024)
    metricNamespace: str = Field(..., min_length=1, max_length=255)
    metricName: str = Field(..., min_length=1, max_length=255)
    metricValue: str = Field("1", min_length=1, max_length=255)


@router.post("/log-groups/metric-filters")
async def put_metric_filter(body: PutMetricFilterReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    group = body.logGroupName.strip()
    fn = body.filterName.strip()
    ns = body.metricNamespace.strip()
    mname = body.metricName.strip()
    mval = body.metricValue.strip()
    if not group or not fn or not ns or not mname or not mval:
        raise HTTPException(
            status_code=400,
            detail="logGroupName, filterName, metricNamespace, metricName, and metricValue are required",
        )
    res_arn = _logs_arn(reg, group)
    tid = _enforce(request, "logs.amazonaws.com", "logs:PutMetricFilter", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        logs.put_metric_filter(
            logGroupName=group,
            filterName=fn,
            filterPattern=body.filterPattern,
            metricTransformations=[
                {
                    "metricName": mname,
                    "metricNamespace": ns,
                    "metricValue": mval,
                }
            ],
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(
        request,
        "logs.amazonaws.com",
        "PutMetricFilter",
        res_arn,
        reg,
        tid,
        {"logGroupName": group, "filterName": fn, "metricNamespace": ns, "metricName": mname},
    )
    return {
        "created": True,
        "logGroupName": group,
        "filterName": fn,
        "filterPattern": body.filterPattern,
        "metricNamespace": ns,
        "metricName": mname,
        "metricValue": mval,
    }


@router.delete("/log-groups/metric-filters")
async def delete_metric_filter(
    request: Request,
    logGroupName: str,
    filterName: str,
) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    fn = filterName.strip()
    if not group or not fn:
        raise HTTPException(status_code=400, detail="logGroupName and filterName are required")
    res_arn = _logs_arn(reg, group)
    tid = _enforce(request, "logs.amazonaws.com", "logs:DeleteMetricFilter", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        logs.delete_metric_filter(logGroupName=group, filterName=fn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(
        request,
        "logs.amazonaws.com",
        "DeleteMetricFilter",
        res_arn,
        reg,
        tid,
        {"logGroupName": group, "filterName": fn},
    )
    return {"deleted": True, "logGroupName": group, "filterName": fn}


@router.get("/log-groups/subscription-filters")
async def describe_subscription_filters(request: Request, logGroupName: str) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    if not group:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    res_arn = _logs_arn(reg, group)
    tid = _enforce(request, "logs.amazonaws.com", "logs:DescribeSubscriptionFilters", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        resp = logs.describe_subscription_filters(logGroupName=group)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    filters = resp.get("subscriptionFilters") or []
    _log(request, "logs.amazonaws.com", "DescribeSubscriptionFilters", res_arn, reg, tid, {"logGroupName": group})
    return {"logGroupName": group, "subscriptionFilters": filters}


@router.get("/log-groups/tags")
async def get_log_group_tags(request: Request, logGroupName: str) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    if not group:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    res_arn = _logs_arn(reg, group)
    tid = _enforce(request, "logs.amazonaws.com", "logs:ListTagsLogGroup", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        resp = logs.list_tags_log_group(logGroupName=group)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    tags_map = resp.get("tags") or {}
    _log(request, "logs.amazonaws.com", "ListTagsLogGroup", res_arn, reg, tid, {"logGroupName": group})
    return {
        "logGroupName": group,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(tags_map.items())],
    }


class SyncLogGroupTagsReq(BaseModel):
    logGroupName: str = Field(..., min_length=1, max_length=512)
    tags: list[TagItem] = Field(default_factory=list, max_length=50)


@router.put("/log-groups/tags")
async def sync_log_group_tags(body: SyncLogGroupTagsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    group = body.logGroupName.strip()
    if not group:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    new_map = _validate_and_build_tag_map(body.tags)
    res_arn = _logs_arn(reg, group)
    _enforce(request, "logs.amazonaws.com", "logs:ListTagsLogGroup", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        existing_map = logs.list_tags_log_group(logGroupName=group).get("tags") or {}
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    removed_keys = [k for k in existing_map if k not in new_map]
    to_put = {k: v for k, v in new_map.items() if existing_map.get(k) != v}
    untag_tid: str | None = None
    tag_tid: str | None = None
    if removed_keys:
        untag_tid = _enforce(request, "logs.amazonaws.com", "logs:UntagLogGroup", res_arn, reg)
    if to_put:
        tag_tid = _enforce(request, "logs.amazonaws.com", "logs:TagLogGroup", res_arn, reg)
    try:
        if removed_keys:
            logs.untag_log_group(logGroupName=group, tags=removed_keys)
        if to_put:
            logs.tag_log_group(logGroupName=group, tags=to_put)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    if removed_keys:
        _log(
            request,
            "logs.amazonaws.com",
            "UntagLogGroup",
            res_arn,
            reg,
            untag_tid,
            {"logGroupName": group, "tagKeys": removed_keys},
        )
    if to_put:
        _log(
            request,
            "logs.amazonaws.com",
            "TagLogGroup",
            res_arn,
            reg,
            tag_tid,
            {"logGroupName": group, "tagCount": len(to_put)},
        )
    return {
        "logGroupName": group,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(new_map.items())],
    }


@router.delete("/log-groups/streams")
async def delete_log_stream(
    request: Request,
    logGroupName: str,
    logStreamName: str,
) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    stream = logStreamName.strip()
    if not group or not stream:
        raise HTTPException(status_code=400, detail="logGroupName and logStreamName are required")
    res_arn = _logs_arn(reg, group, stream)
    tid = _enforce(request, "logs.amazonaws.com", "logs:DeleteLogStream", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        logs.delete_log_stream(logGroupName=group, logStreamName=stream)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(
        request,
        "logs.amazonaws.com",
        "DeleteLogStream",
        res_arn,
        reg,
        tid,
        {"logGroupName": group, "logStreamName": stream},
    )
    return {"deleted": True, "logGroupName": group, "logStreamName": stream}


class StartInsightsQueryReq(BaseModel):
    logGroupNames: list[str] = Field(..., min_length=1, max_length=20)
    queryString: str = Field(..., min_length=1, max_length=10000)
    startTime: int
    endTime: int


@router.post("/insights/query")
async def start_insights_query(body: StartInsightsQueryReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    groups = [g.strip() for g in body.logGroupNames]
    if not groups or any(not g for g in groups):
        raise HTTPException(status_code=400, detail="logGroupNames must contain valid non-empty log group names")
    if body.startTime > body.endTime:
        raise HTTPException(status_code=400, detail="startTime must be less than or equal to endTime")
    tid = ""
    for g in groups:
        tid = _enforce(request, "logs.amazonaws.com", "logs:StartQuery", _logs_arn_from_entry(reg, g), reg)
    logs = boto_client("logs", region=reg)
    try:
        resp = logs.start_query(
            logGroupNames=groups,
            startTime=int(body.startTime),
            endTime=int(body.endTime),
            queryString=body.queryString,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    query_id = resp.get("queryId", "")
    if query_id:
        save_cw_insights_query(query_id, reg, get_req_principal(request), groups)
    _log(
        request,
        "logs.amazonaws.com",
        "StartQuery",
        _logs_arn_from_entry(reg, groups[0]),
        reg,
        tid,
        {"logGroupNames": groups, "queryId": query_id},
    )
    return {"queryId": query_id}


@router.get("/insights/query/{query_id}")
async def get_insights_query_results(query_id: str, request: Request) -> dict[str, Any]:
    if not _QUERY_ID_RE.fullmatch(query_id):
        raise HTTPException(status_code=400, detail="Invalid queryId")
    reg = get_req_region(request)
    res_arn = _logs_arn(reg)
    tid = _enforce(request, "logs.amazonaws.com", "logs:GetQueryResults", res_arn, reg)
    principal = get_req_principal(request)
    rec = get_cw_insights_query(query_id, region=reg)
    if rec is not None:
        for g in rec.get("logGroups", []):
            g_arn = _logs_arn_from_entry(reg, str(g))
            g_eval = evaluate_live_access(
                principal_arn=principal,
                action="logs:StartQuery",
                resource_arn=g_arn,
                region=reg,
                source="console",
                allow_root_implicit=(principal == settings.root_arn),
            )
            if g_eval.decision != "ALLOWED":
                record_event(
                    event_source="logs.amazonaws.com",
                    event_name="GetQueryResults",
                    aws_region=reg,
                    principal_arn=principal,
                    resource_arn=g_arn,
                    decision=g_eval.decision,
                    error_code="AccessDeniedException",
                    error_message=f"Denied logs:GetQueryResults on query {query_id} (requires logs:StartQuery on {g_arn})",
                    request_source="console",
                    trace_id=g_eval.trace_id,
                )
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "AccessDeniedException",
                        "message": (
                            f"User: {principal} is not authorized to perform: logs:GetQueryResults "
                            f"on query: {query_id} (requires logs:StartQuery on resource: {g_arn})"
                        ),
                        "decision": g_eval.decision,
                        "trace": g_eval.to_dict(),
                    },
                )
    elif principal != settings.root_arn:
        # Fail closed when query ownership metadata is absent so untracked queries
        # cannot bypass log-group-scoped logs:StartQuery permissions.
        fallback_arn = _logs_arn(reg)
        fb_eval = evaluate_live_access(
            principal_arn=principal,
            action="logs:StartQuery",
            resource_arn=fallback_arn,
            region=reg,
            source="console",
            allow_root_implicit=False,
        )
        if fb_eval.decision != "ALLOWED":
            record_event(
                event_source="logs.amazonaws.com",
                event_name="GetQueryResults",
                aws_region=reg,
                principal_arn=principal,
                resource_arn=fallback_arn,
                decision=fb_eval.decision,
                error_code="AccessDeniedException",
                error_message=f"Denied logs:GetQueryResults on untracked query {query_id} (requires logs:StartQuery on {fallback_arn})",
                request_source="console",
                trace_id=fb_eval.trace_id,
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "AccessDeniedException",
                    "message": (
                        f"User: {principal} is not authorized to perform: logs:GetQueryResults "
                        f"on untracked query: {query_id} (requires logs:StartQuery on resource: {fallback_arn})"
                    ),
                    "decision": fb_eval.decision,
                    "trace": fb_eval.to_dict(),
                },
            )
    logs = boto_client("logs", region=reg)
    try:
        resp = logs.get_query_results(queryId=query_id)
    except ClientError as e:
        http_status = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        code = e.response.get("Error", {}).get("Code", "")
        msg = str(e.response.get("Error", {}).get("Message", ""))
        if (
            "KeyError" in code
            or "NotFound" in code
            or "DoesNotExist" in code
            or (rec is None and http_status == 500 and "500 Internal Server Error" in msg)
        ):
            raise HTTPException(status_code=404, detail=f"Query not found: {query_id}")
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(
        request,
        "logs.amazonaws.com",
        "GetQueryResults",
        res_arn,
        reg,
        tid,
        {"queryId": query_id},
    )
    return {
        "queryId": query_id,
        "status": resp.get("status", "Complete"),
        "statistics": resp.get("statistics") or {},
        "results": resp.get("results") or [],
    }


@router.delete("/log-groups")
async def delete_log_group_query(request: Request, logGroupName: str) -> dict[str, Any]:
    return await _do_delete_log_group(request, logGroupName)


@router.delete("/log-groups/{log_group_name:path}")
async def delete_log_group_path(log_group_name: str, request: Request) -> dict[str, Any]:
    # Prefer DELETE /log-groups?logGroupName=... for log group names with a leading '/'.
    return await _do_delete_log_group(request, log_group_name)


async def _do_delete_log_group(request: Request, raw_name: str) -> dict[str, Any]:
    reg = get_req_region(request)
    name = raw_name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="logGroupName is required")
    res_arn = _logs_arn(reg, name)
    tid = _enforce(request, "logs.amazonaws.com", "logs:DeleteLogGroup", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log(request, "logs.amazonaws.com", "DeleteLogGroup", res_arn, reg, tid, {"logGroupName": name})
    return {"deleted": True, "logGroupName": name}


@router.get("/log-groups/streams")
async def list_log_streams(
    request: Request,
    logGroupName: str,
    prefix: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    reg = get_req_region(request)
    name = logGroupName.strip()
    res_arn = _logs_arn(reg, name)
    tid = _enforce(request, "logs.amazonaws.com", "logs:DescribeLogStreams", res_arn, reg)
    logs = boto_client("logs", region=reg)
    kw: dict[str, Any] = {
        "logGroupName": name,
        "limit": max(1, min(limit, 50)),
    }
    if prefix:
        kw["logStreamNamePrefix"] = prefix
    try:
        streams = logs.describe_log_streams(**kw).get("logStreams", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    out = [
        {
            "logStreamName": s.get("logStreamName", ""),
            "arn": s.get("arn") or _logs_arn(reg, name, s.get("logStreamName", "")),
            "creationTime": s.get("creationTime"),
            "firstEventTimestamp": s.get("firstEventTimestamp"),
            "lastEventTimestamp": s.get("lastEventTimestamp"),
            "lastIngestionTime": s.get("lastIngestionTime"),
            "storedBytes": s.get("storedBytes", 0),
        }
        for s in streams
    ]
    _log(request, "logs.amazonaws.com", "DescribeLogStreams", res_arn, reg, tid, {"logGroupName": name})
    return {"region": reg, "logGroupName": name, "logStreams": out}


class CreateLogStreamReq(BaseModel):
    logGroupName: str
    logStreamName: str


@router.post("/log-groups/streams")
async def create_log_stream(body: CreateLogStreamReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    group = body.logGroupName.strip()
    stream = body.logStreamName.strip()
    if not group or not stream:
        raise HTTPException(status_code=400, detail="logGroupName and logStreamName are required")
    res_arn = _logs_arn(reg, group, stream)
    tid = _enforce(request, "logs.amazonaws.com", "logs:CreateLogStream", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log(
        request,
        "logs.amazonaws.com",
        "CreateLogStream",
        res_arn,
        reg,
        tid,
        {"logGroupName": group, "logStreamName": stream},
    )
    return {"created": True, "logGroupName": group, "logStreamName": stream, "arn": res_arn}


class LogEventItem(BaseModel):
    timestamp: int | None = None
    message: str


class PutLogEventsReq(BaseModel):
    logGroupName: str
    logStreamName: str
    events: list[LogEventItem]


@router.post("/log-groups/events")
async def put_log_events(body: PutLogEventsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    group = body.logGroupName.strip()
    stream = body.logStreamName.strip()
    if not group or not stream:
        raise HTTPException(status_code=400, detail="logGroupName and logStreamName are required")
    if not body.events or len(body.events) > _MAX_LOG_EVENTS_BATCH:
        raise HTTPException(
            status_code=400,
            detail=f"events must contain between 1 and {_MAX_LOG_EVENTS_BATCH} entries",
        )
    res_arn = _logs_arn(reg, group, stream)
    tid = _enforce(request, "logs.amazonaws.com", "logs:PutLogEvents", res_arn, reg)
    now_ms = int(time.time() * 1000)
    log_events = sorted(
        [
            {"timestamp": int(ev.timestamp) if ev.timestamp is not None else now_ms + i, "message": ev.message}
            for i, ev in enumerate(body.events)
        ],
        key=lambda e: e["timestamp"],
    )
    logs = boto_client("logs", region=reg)
    try:
        resp = logs.put_log_events(
            logGroupName=group,
            logStreamName=stream,
            logEvents=log_events,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log(
        request,
        "logs.amazonaws.com",
        "PutLogEvents",
        res_arn,
        reg,
        tid,
        {"logGroupName": group, "logStreamName": stream, "count": len(log_events)},
    )
    return {
        "accepted": len(log_events),
        "nextSequenceToken": resp.get("nextSequenceToken"),
        "rejectedLogEventsInfo": resp.get("rejectedLogEventsInfo"),
    }


@router.get("/log-groups/events")
async def get_log_events(
    request: Request,
    logGroupName: str,
    logStreamName: str,
    limit: int = 100,
    startFromHead: bool = True,
) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    stream = logStreamName.strip()
    res_arn = _logs_arn(reg, group, stream)
    tid = _enforce(request, "logs.amazonaws.com", "logs:GetLogEvents", res_arn, reg)
    logs = boto_client("logs", region=reg)
    try:
        resp = logs.get_log_events(
            logGroupName=group,
            logStreamName=stream,
            limit=max(1, min(limit, 1000)),
            startFromHead=startFromHead,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    events = [
        {
            "timestamp": ev.get("timestamp"),
            "ingestionTime": ev.get("ingestionTime"),
            "message": ev.get("message", ""),
        }
        for ev in resp.get("events", [])
    ]
    _log(
        request,
        "logs.amazonaws.com",
        "GetLogEvents",
        res_arn,
        reg,
        tid,
        {"logGroupName": group, "logStreamName": stream, "count": len(events)},
    )
    return {
        "logGroupName": group,
        "logStreamName": stream,
        "events": events,
        "nextForwardToken": resp.get("nextForwardToken"),
        "nextBackwardToken": resp.get("nextBackwardToken"),
    }


@router.get("/log-groups/filter")
async def filter_log_events(
    request: Request,
    logGroupName: str,
    filterPattern: str = "",
    logStreamName: str = "",
    limit: int = 100,
) -> dict[str, Any]:
    reg = get_req_region(request)
    group = logGroupName.strip()
    res_arn = _logs_arn(reg, group, logStreamName.strip() if logStreamName else "")
    tid = _enforce(request, "logs.amazonaws.com", "logs:FilterLogEvents", res_arn, reg)
    logs = boto_client("logs", region=reg)
    kw: dict[str, Any] = {
        "logGroupName": group,
        "limit": max(1, min(limit, 1000)),
    }
    if logStreamName.strip():
        kw["logStreamNames"] = [logStreamName.strip()]
    if filterPattern:
        kw["filterPattern"] = filterPattern
    try:
        resp = logs.filter_log_events(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    events = [
        {
            "eventId": ev.get("eventId"),
            "logStreamName": ev.get("logStreamName", ""),
            "timestamp": ev.get("timestamp"),
            "ingestionTime": ev.get("ingestionTime"),
            "message": ev.get("message", ""),
        }
        for ev in resp.get("events", [])
    ]
    # Also ensure simple case-sensitive substring consistency if Moto returned unfiltered results
    if filterPattern:
        events = [ev for ev in events if filterPattern in ev["message"]]
    _log(
        request,
        "logs.amazonaws.com",
        "FilterLogEvents",
        res_arn,
        reg,
        tid,
        {"logGroupName": group, "filterPattern": filterPattern, "count": len(events)},
    )
    return {
        "logGroupName": group,
        "filterPattern": filterPattern,
        "events": events,
    }


# ==================== CloudWatch Metrics ====================


@router.get("/metrics")
async def list_metrics(
    request: Request,
    namespace: str = "",
    metricName: str = "",
) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:ListMetrics", "*", reg)
    cw = boto_client("cloudwatch", region=reg)
    kw: dict[str, Any] = {}
    if namespace:
        kw["Namespace"] = namespace
    if metricName:
        kw["MetricName"] = metricName
    try:
        metrics = _paginate_items(cw.list_metrics, "Metrics", **kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    out = [
        {
            "namespace": m.get("Namespace", ""),
            "metricName": m.get("MetricName", ""),
            "dimensions": [
                {"name": d.get("Name", ""), "value": d.get("Value", "")}
                for d in (m.get("Dimensions") or [])
            ],
        }
        for m in metrics
    ]
    _log(request, "monitoring.amazonaws.com", "ListMetrics", "*", reg, tid, kw or None)
    return {"region": reg, "metrics": out}


class MetricDimension(BaseModel):
    name: str
    value: str


class MetricDatum(BaseModel):
    metricName: str
    value: float
    unit: str = "None"
    timestamp: str | None = None
    dimensions: list[MetricDimension] = []


class PutMetricDataReq(BaseModel):
    namespace: str
    metricData: list[MetricDatum]


@router.post("/metrics")
async def put_metric_data(body: PutMetricDataReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    ns = body.namespace.strip()
    if not ns:
        raise HTTPException(status_code=400, detail="namespace is required")
    if not body.metricData or len(body.metricData) > _MAX_METRIC_DATA_ITEMS:
        raise HTTPException(
            status_code=400,
            detail=f"metricData must contain between 1 and {_MAX_METRIC_DATA_ITEMS} items",
        )
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:PutMetricData", "*", reg)
    payload: list[dict[str, Any]] = []
    for item in body.metricData:
        datum: dict[str, Any] = {
            "MetricName": item.metricName,
            "Value": float(item.value),
        }
        if item.unit and item.unit != "None":
            datum["Unit"] = item.unit
        if item.timestamp:
            datum["Timestamp"] = _parse_dt(item.timestamp, datetime.now(timezone.utc))
        if item.dimensions:
            datum["Dimensions"] = [{"Name": d.name, "Value": d.value} for d in item.dimensions]
        payload.append(datum)
    cw = boto_client("cloudwatch", region=reg)
    try:
        cw.put_metric_data(Namespace=ns, MetricData=payload)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log(
        request,
        "monitoring.amazonaws.com",
        "PutMetricData",
        "*",
        reg,
        tid,
        {"namespace": ns, "count": len(payload)},
    )
    return {"published": True, "namespace": ns, "count": len(payload)}


@router.get("/metrics/statistics")
async def get_metric_statistics(
    request: Request,
    namespace: str,
    metricName: str,
    startTime: str | None = None,
    endTime: str | None = None,
    period: int = 60,
    statistics: str = "Average,Maximum,Minimum,Sum,SampleCount",
    dimensions: str = "",
) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:GetMetricStatistics", "*", reg)
    now = datetime.now(timezone.utc)
    start_dt = _parse_dt(startTime, now - timedelta(hours=1))
    end_dt = _parse_dt(endTime, now + timedelta(minutes=5))
    stat_list = [s.strip() for s in statistics.split(",") if s.strip()]
    if not stat_list:
        stat_list = ["Average"]
    kw: dict[str, Any] = {
        "Namespace": namespace,
        "MetricName": metricName,
        "StartTime": start_dt,
        "EndTime": end_dt,
        "Period": max(60, int(period)),
        "Statistics": stat_list,
    }
    if dimensions:
        try:
            raw_dims = json.loads(dimensions)
            if isinstance(raw_dims, list):
                kw["Dimensions"] = [
                    {"Name": str(d.get("name") or d.get("Name", "")), "Value": str(d.get("value") or d.get("Value", ""))}
                    for d in raw_dims
                    if isinstance(d, dict)
                ]
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="dimensions must be valid JSON array")
    cw = boto_client("cloudwatch", region=reg)
    try:
        resp = cw.get_metric_statistics(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    datapoints = sorted(
        [
            {
                "timestamp": _iso(dp.get("Timestamp")),
                "average": dp.get("Average"),
                "maximum": dp.get("Maximum"),
                "minimum": dp.get("Minimum"),
                "sum": dp.get("Sum"),
                "sampleCount": dp.get("SampleCount"),
                "unit": dp.get("Unit"),
            }
            for dp in resp.get("Datapoints", [])
        ],
        key=lambda d: d["timestamp"] or "",
    )
    _log(
        request,
        "monitoring.amazonaws.com",
        "GetMetricStatistics",
        "*",
        reg,
        tid,
        {"namespace": namespace, "metricName": metricName},
    )
    return {
        "label": resp.get("Label", metricName),
        "namespace": namespace,
        "metricName": metricName,
        "datapoints": datapoints,
    }


# ==================== CloudWatch Alarms ====================


@router.get("/alarms")
async def describe_alarms(
    request: Request,
    alarmNamePrefix: str = "",
    stateValue: str = "",
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _alarm_arn(reg, "*")
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:DescribeAlarms", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    kw: dict[str, Any] = {}
    if alarmNamePrefix:
        kw["AlarmNamePrefix"] = alarmNamePrefix
    if stateValue:
        if stateValue not in _VALID_ALARM_STATES:
            raise HTTPException(status_code=400, detail=f"stateValue must be one of {sorted(_VALID_ALARM_STATES)}")
        kw["StateValue"] = stateValue
    try:
        alarms = _paginate_items(cw.describe_alarms, "MetricAlarms", **kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    out = [_format_alarm(a) for a in alarms]
    _log(request, "monitoring.amazonaws.com", "DescribeAlarms", res_arn, reg, tid, kw or None)
    return {"region": reg, "alarms": out}


class PutAlarmReq(BaseModel):
    alarmName: str
    metricName: str
    namespace: str
    statistic: str = "Average"
    period: int = 60
    evaluationPeriods: int = 1
    threshold: float = 0.0
    comparisonOperator: str = "GreaterThanThreshold"
    alarmDescription: str = ""
    unit: str | None = None
    dimensions: list[MetricDimension] = []
    actionsEnabled: bool = True
    alarmActions: list[str] = []
    okActions: list[str] = []
    treatMissingData: str = "missing"


@router.post("/alarms")
async def put_metric_alarm(body: PutAlarmReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.alarmName.strip()
    if not name:
        raise HTTPException(status_code=400, detail="alarmName is required")
    res_arn = _alarm_arn(reg, name)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:PutMetricAlarm", res_arn, reg)
    kw: dict[str, Any] = {
        "AlarmName": name,
        "MetricName": body.metricName,
        "Namespace": body.namespace,
        "Statistic": body.statistic,
        "Period": max(60, int(body.period)),
        "EvaluationPeriods": max(1, int(body.evaluationPeriods)),
        "Threshold": float(body.threshold),
        "ComparisonOperator": body.comparisonOperator,
        "AlarmDescription": body.alarmDescription,
        "ActionsEnabled": body.actionsEnabled,
        "TreatMissingData": body.treatMissingData,
    }
    if body.unit:
        kw["Unit"] = body.unit
    if body.dimensions:
        kw["Dimensions"] = [{"Name": d.name, "Value": d.value} for d in body.dimensions]
    if body.alarmActions:
        kw["AlarmActions"] = body.alarmActions
    if body.okActions:
        kw["OKActions"] = body.okActions
    cw = boto_client("cloudwatch", region=reg)
    try:
        cw.put_metric_alarm(**kw)
        created = cw.describe_alarms(AlarmNames=[name]).get("MetricAlarms", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log(request, "monitoring.amazonaws.com", "PutMetricAlarm", res_arn, reg, tid, {"alarmName": name})
    return _format_alarm(created[0]) if created else {"alarmName": name, "alarmArn": res_arn}


class DeleteAlarmsReq(BaseModel):
    alarmNames: list[str]


@router.post("/alarms/delete")
async def delete_alarms_batch(body: DeleteAlarmsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    names = [n.strip() for n in body.alarmNames if n.strip()]
    if not names:
        raise HTTPException(status_code=400, detail="alarmNames cannot be empty")
    trace_id = ""
    for n in names:
        trace_id = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:DeleteAlarms", _alarm_arn(reg, n), reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        cw.delete_alarms(AlarmNames=names)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log(
        request,
        "monitoring.amazonaws.com",
        "DeleteAlarms",
        _alarm_arn(reg, names[0]),
        reg,
        trace_id,
        {"alarmNames": names},
    )
    return {"deleted": True, "alarmNames": names}


@router.delete("/alarms/{alarm_name}")
async def delete_alarm(alarm_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_alarm_name(alarm_name)
    reg = get_req_region(request)
    res_arn = _alarm_arn(reg, clean_name)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:DeleteAlarms", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        cw.delete_alarms(AlarmNames=[clean_name])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log(request, "monitoring.amazonaws.com", "DeleteAlarms", res_arn, reg, tid, {"alarmNames": [clean_name]})
    return {"deleted": True, "alarmName": clean_name}


class SetAlarmStateReq(BaseModel):
    stateValue: Literal["OK", "ALARM", "INSUFFICIENT_DATA"]
    stateReason: str = Field("Simulated state transition", min_length=1, max_length=1024)


@router.post("/alarms/{alarm_name}/state")
async def set_alarm_state(alarm_name: str, body: SetAlarmStateReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_alarm_name(alarm_name)
    reg = get_req_region(request)
    res_arn = _alarm_arn(reg, clean_name)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:SetAlarmState", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        cw.set_alarm_state(
            AlarmName=clean_name,
            StateValue=body.stateValue,
            StateReason=body.stateReason,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    updated: list[dict[str, Any]] = []
    if _can_access(request, "cloudwatch:DescribeAlarms", res_arn, reg):
        try:
            updated = cw.describe_alarms(AlarmNames=[clean_name]).get("MetricAlarms", [])
        except ClientError:
            updated = []
    _log(
        request,
        "monitoring.amazonaws.com",
        "SetAlarmState",
        res_arn,
        reg,
        tid,
        {"alarmName": clean_name, "stateValue": body.stateValue, "stateReason": body.stateReason},
    )
    return _format_alarm(updated[0]) if updated else {
        "alarmName": clean_name,
        "stateValue": body.stateValue,
        "stateReason": body.stateReason,
    }


@router.get("/alarms/{alarm_name}/tags")
async def get_alarm_tags(alarm_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_alarm_name(alarm_name)
    reg = get_req_region(request)
    res_arn = _alarm_arn(reg, clean_name)
    tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:ListTagsForResource", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        resp = cw.list_tags_for_resource(ResourceARN=res_arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    tags = [
        {"Key": t.get("Key", ""), "Value": t.get("Value", "")}
        for t in (resp.get("Tags") or [])
    ]
    _log(request, "monitoring.amazonaws.com", "ListTagsForResource", res_arn, reg, tid, {"alarmName": clean_name})
    return {"alarmName": clean_name, "tags": tags}


class SyncAlarmTagsReq(BaseModel):
    tags: list[TagItem] = Field(default_factory=list, max_length=50)


@router.put("/alarms/{alarm_name}/tags")
async def sync_alarm_tags(alarm_name: str, body: SyncAlarmTagsReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_alarm_name(alarm_name)
    new_map = _validate_and_build_tag_map(body.tags)
    reg = get_req_region(request)
    res_arn = _alarm_arn(reg, clean_name)
    _enforce(request, "monitoring.amazonaws.com", "cloudwatch:ListTagsForResource", res_arn, reg)
    cw = boto_client("cloudwatch", region=reg)
    try:
        existing_tags = cw.list_tags_for_resource(ResourceARN=res_arn).get("Tags") or []
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    existing_map = {t.get("Key", ""): t.get("Value", "") for t in existing_tags if t.get("Key")}
    removed_keys = [k for k in existing_map if k not in new_map]
    to_put = {k: v for k, v in new_map.items() if existing_map.get(k) != v}
    untag_tid: str | None = None
    tag_tid: str | None = None
    if removed_keys:
        untag_tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:UntagResource", res_arn, reg)
    if to_put:
        tag_tid = _enforce(request, "monitoring.amazonaws.com", "cloudwatch:TagResource", res_arn, reg)
    try:
        if removed_keys:
            cw.untag_resource(ResourceARN=res_arn, TagKeys=removed_keys)
        if to_put:
            cw.tag_resource(
                ResourceARN=res_arn,
                Tags=[{"Key": k, "Value": v} for k, v in to_put.items()],
            )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    if removed_keys:
        _log(
            request,
            "monitoring.amazonaws.com",
            "UntagResource",
            res_arn,
            reg,
            untag_tid,
            {"alarmName": clean_name, "tagKeys": removed_keys},
        )
    if to_put:
        _log(
            request,
            "monitoring.amazonaws.com",
            "TagResource",
            res_arn,
            reg,
            tag_tid,
            {"alarmName": clean_name, "tagCount": len(to_put)},
        )
    return {
        "alarmName": clean_name,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(new_map.items())],
    }
