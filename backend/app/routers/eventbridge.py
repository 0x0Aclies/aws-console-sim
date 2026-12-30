from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import SUPPORTED_REGIONS, settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .lambda_svc import invoke_lambda_simulated
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/events", tags=["eventbridge"])

MAX_EB_ENTRIES = 10
MAX_PATTERN_DEPTH = 16
_VALID_REGIONS = {r["code"] for r in SUPPORTED_REGIONS}
_TARGET_ARN_RE = re.compile(
    r"^arn:aws:([a-z0-9-]+):([a-z0-9-]+):(\d{12}):([A-Za-z0-9._:/-]+)$"
)


def _events_arn(region: str, resource: str = "*") -> str:
    return f"arn:aws:events:{region}:{settings.account_id}:{resource}"


def _enforce_events(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="events.amazonaws.com",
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


def _log_events(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="events.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _matches_value_cond(cond: Any, actual: Any, exists: bool) -> bool:
    if isinstance(cond, dict):
        if "prefix" in cond:
            return exists and isinstance(actual, str) and actual.startswith(str(cond["prefix"]))
        if "exists" in cond:
            return exists == bool(cond["exists"])
        if "anything-but" in cond:
            ab = cond["anything-but"]
            if isinstance(ab, list):
                return exists and actual not in ab
            return exists and actual != ab
        return False
    return exists and actual == cond


def _matches_pattern(pattern: dict[str, Any], event: dict[str, Any], _depth: int = 0) -> bool:
    """Evaluate AWS EventBridge JSON event pattern against an event envelope."""
    if _depth > MAX_PATTERN_DEPTH:
        return False
    for key, rule_val in pattern.items():
        exists = key in event
        actual = event.get(key)
        if isinstance(rule_val, dict):
            if not isinstance(actual, dict) or not _matches_pattern(rule_val, actual, _depth + 1):
                return False
        elif isinstance(rule_val, list):
            actual_vals = actual if isinstance(actual, list) else [actual]
            matched = False
            for cond in rule_val:
                if any(_matches_value_cond(cond, av, exists) for av in actual_vals):
                    matched = True
                    break
            if not matched:
                return False
        else:
            if actual != rule_val:
                return False
    return True


def _format_rule(r: dict[str, Any], targets: list[dict[str, Any]], bus_name: str) -> dict[str, Any]:
    pattern_parsed = None
    if r.get("EventPattern"):
        try:
            pattern_parsed = json.loads(r["EventPattern"])
        except json.JSONDecodeError:
            pattern_parsed = r["EventPattern"]
    return {
        "name": r.get("Name", ""),
        "arn": r.get("Arn", ""),
        "state": r.get("State", "ENABLED"),
        "description": r.get("Description", ""),
        "eventPattern": pattern_parsed,
        "eventPatternRaw": r.get("EventPattern"),
        "scheduleExpression": r.get("ScheduleExpression"),
        "eventBusName": r.get("EventBusName", bus_name),
        "targetsCount": len(targets),
        "targets": [
            {
                "id": t.get("Id", ""),
                "arn": t.get("Arn", ""),
                "input": t.get("Input"),
                "inputPath": t.get("InputPath"),
            }
            for t in targets
        ],
    }


@router.get("/buses")
async def list_buses(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_events(request, "events:ListEventBuses", _events_arn(reg, "event-bus/*"), reg)
    eb = boto_client("events", region=reg)
    try:
        buses = [
            {
                "name": b.get("Name", "default"),
                "arn": b.get("Arn", ""),
                "policy": b.get("Policy"),
            }
            for b in eb.list_event_buses().get("EventBuses", [])
        ]
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_events(request, "ListEventBuses", _events_arn(reg, "event-bus/*"), reg, tid)
    return {"region": reg, "buses": buses}


@router.get("/rules")
async def list_rules(request: Request, eventBusName: str = "default") -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_events(request, "events:ListRules", _events_arn(reg, "rule/*"), reg)
    eb = boto_client("events", region=reg)
    try:
        raw_rules = eb.list_rules(EventBusName=eventBusName).get("Rules", [])
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    out = []
    for r in raw_rules:
        try:
            targets = eb.list_targets_by_rule(Rule=r["Name"], EventBusName=eventBusName).get("Targets", [])
        except ClientError:
            targets = []
        out.append(_format_rule(r, targets, eventBusName))
    _log_events(request, "ListRules", _events_arn(reg, "rule/*"), reg, tid, {"eventBusName": eventBusName})
    return {"region": reg, "eventBusName": eventBusName, "rules": out}


@router.get("/rules/{rule_name}")
async def describe_rule(rule_name: str, request: Request, eventBusName: str = "default") -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{rule_name}")
    tid = _enforce_events(request, "events:DescribeRule", arn, reg)
    _enforce_events(request, "events:ListTargetsByRule", arn, reg)
    eb = boto_client("events", region=reg)
    try:
        r = eb.describe_rule(Name=rule_name, EventBusName=eventBusName)
        targets = eb.list_targets_by_rule(Rule=rule_name, EventBusName=eventBusName).get("Targets", [])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_events(request, "DescribeRule", arn, reg, tid, {"rule": rule_name})
    return _format_rule(r, targets, eventBusName)


class PutRuleReq(BaseModel):
    name: str
    eventBusName: str = "default"
    description: str = ""
    eventPattern: dict[str, Any] | str | None = None
    scheduleExpression: str | None = None
    state: str = "ENABLED"


@router.post("/rules")
async def put_rule(body: PutRuleReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{body.name}")
    tid = _enforce_events(request, "events:PutRule", arn, reg)
    eb = boto_client("events", region=reg)
    kwargs: dict[str, Any] = {
        "Name": body.name,
        "EventBusName": body.eventBusName,
        "Description": body.description,
        "State": body.state.upper() if body.state.upper() in ("ENABLED", "DISABLED") else "ENABLED",
    }
    if body.eventPattern is not None:
        if isinstance(body.eventPattern, dict):
            kwargs["EventPattern"] = json.dumps(body.eventPattern)
        elif body.eventPattern.strip():
            kwargs["EventPattern"] = body.eventPattern
    if body.scheduleExpression:
        kwargs["ScheduleExpression"] = body.scheduleExpression
    try:
        resp = eb.put_rule(**kwargs)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_events(request, "PutRule", resp["RuleArn"], reg, tid, {"rule": body.name})
    return {"name": body.name, "ruleArn": resp["RuleArn"], "state": kwargs["State"]}


@router.delete("/rules/{rule_name}")
async def delete_rule(rule_name: str, request: Request, eventBusName: str = "default") -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{rule_name}")
    tid = _enforce_events(request, "events:DeleteRule", arn, reg)
    eb = boto_client("events", region=reg)
    try:
        # Remove targets first (AWS / Moto requirement before deleting a rule)
        targets = eb.list_targets_by_rule(Rule=rule_name, EventBusName=eventBusName).get("Targets", [])
        if targets:
            eb.remove_targets(
                Rule=rule_name,
                EventBusName=eventBusName,
                Ids=[t["Id"] for t in targets],
            )
        eb.delete_rule(Name=rule_name, EventBusName=eventBusName)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_events(request, "DeleteRule", arn, reg, tid, {"rule": rule_name})
    return {"deleted": True, "name": rule_name}


@router.post("/rules/{rule_name}/enable")
async def enable_rule(rule_name: str, request: Request, eventBusName: str = "default") -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{rule_name}")
    tid = _enforce_events(request, "events:EnableRule", arn, reg)
    eb = boto_client("events", region=reg)
    try:
        eb.enable_rule(Name=rule_name, EventBusName=eventBusName)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_events(request, "EnableRule", arn, reg, tid, {"rule": rule_name})
    return {"name": rule_name, "state": "ENABLED"}


@router.post("/rules/{rule_name}/disable")
async def disable_rule(rule_name: str, request: Request, eventBusName: str = "default") -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{rule_name}")
    tid = _enforce_events(request, "events:DisableRule", arn, reg)
    eb = boto_client("events", region=reg)
    try:
        eb.disable_rule(Name=rule_name, EventBusName=eventBusName)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_events(request, "DisableRule", arn, reg, tid, {"rule": rule_name})
    return {"name": rule_name, "state": "DISABLED"}


@router.get("/rules/{rule_name}/targets")
async def list_targets(rule_name: str, request: Request, eventBusName: str = "default") -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{rule_name}")
    tid = _enforce_events(request, "events:ListTargetsByRule", arn, reg)
    eb = boto_client("events", region=reg)
    try:
        targets = eb.list_targets_by_rule(Rule=rule_name, EventBusName=eventBusName).get("Targets", [])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_events(request, "ListTargetsByRule", arn, reg, tid, {"rule": rule_name})
    return {
        "rule": rule_name,
        "targets": [
            {
                "id": t.get("Id", ""),
                "arn": t.get("Arn", ""),
                "input": t.get("Input"),
                "inputPath": t.get("InputPath"),
            }
            for t in targets
        ],
    }


class TargetDef(BaseModel):
    id: str
    arn: str
    input: str | None = None
    inputPath: str | None = None


class PutTargetsReq(BaseModel):
    targets: list[TargetDef]
    eventBusName: str = "default"


@router.post("/rules/{rule_name}/targets")
async def put_targets(rule_name: str, body: PutTargetsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{rule_name}")
    tid = _enforce_events(request, "events:PutTargets", arn, reg)
    eb = boto_client("events", region=reg)
    aws_targets = []
    for t in body.targets:
        entry: dict[str, Any] = {"Id": t.id, "Arn": t.arn}
        if t.input is not None:
            entry["Input"] = t.input
        if t.inputPath is not None:
            entry["InputPath"] = t.inputPath
        aws_targets.append(entry)
    try:
        resp = eb.put_targets(Rule=rule_name, EventBusName=body.eventBusName, Targets=aws_targets)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_events(request, "PutTargets", arn, reg, tid, {"rule": rule_name, "count": len(aws_targets)})
    return {"failedEntryCount": resp.get("FailedEntryCount", 0), "failedEntries": resp.get("FailedEntries", [])}


class RemoveTargetsReq(BaseModel):
    ids: list[str]
    eventBusName: str = "default"


@router.post("/rules/{rule_name}/targets/remove")
async def remove_targets(rule_name: str, body: RemoveTargetsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _events_arn(reg, f"rule/{rule_name}")
    tid = _enforce_events(request, "events:RemoveTargets", arn, reg)
    eb = boto_client("events", region=reg)
    try:
        resp = eb.remove_targets(Rule=rule_name, EventBusName=body.eventBusName, Ids=body.ids)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_events(request, "RemoveTargets", arn, reg, tid, {"rule": rule_name, "ids": body.ids})
    return {"failedEntryCount": resp.get("FailedEntryCount", 0), "failedEntries": resp.get("FailedEntries", [])}


class EventEntry(BaseModel):
    source: str
    detailType: str
    detail: dict[str, Any] | str = {}
    eventBusName: str = "default"
    resources: list[str] = []


class PutEventsReq(BaseModel):
    entries: list[EventEntry]


@router.post("/events")
async def put_events(body: PutEventsReq, request: Request) -> dict[str, Any]:
    """Match ENABLED rules and dispatch events to SQS, SNS, and simulated Lambda targets.

    Works around Moto 5.2.7 Rule.send_to_targets NotImplementedError for SNS/Lambda targets
    while avoiding duplicate SQS delivery.
    """
    reg = get_req_region(request)
    if len(body.entries) > MAX_EB_ENTRIES:
        raise HTTPException(
            status_code=400,
            detail=f"EventBridge PutEvents accepts at most {MAX_EB_ENTRIES} entries per request",
        )
    buses = sorted({(ent.eventBusName or "default").split(":event-bus/")[-1] for ent in body.entries}) or ["default"]
    tid = ""
    for bus in buses:
        tid = _enforce_events(request, "events:PutEvents", _events_arn(reg, f"event-bus/{bus}"), reg)
    eb = boto_client("events", region=reg)
    sqs = boto_client("sqs", region=reg)
    sns = boto_client("sns", region=reg)

    entries_out: list[dict[str, str]] = []
    deliveries: list[dict[str, Any]] = []
    rules_cache: dict[str, list[tuple[dict[str, Any], list[dict[str, Any]]]]] = {}

    for ent in body.entries:
        bus_name = ent.eventBusName or "default"
        if bus_name not in rules_cache:
            try:
                raw_rules = eb.list_rules(EventBusName=bus_name).get("Rules", [])
            except ClientError:
                raw_rules = []
            loaded = []
            for r in raw_rules:
                try:
                    tgts = eb.list_targets_by_rule(Rule=r["Name"], EventBusName=bus_name).get("Targets", [])
                except ClientError:
                    tgts = []
                loaded.append((r, tgts))
            rules_cache[bus_name] = loaded

        event_id = str(uuid.uuid4())
        detail_obj = ent.detail
        if isinstance(detail_obj, str):
            try:
                detail_obj = json.loads(detail_obj)
            except json.JSONDecodeError:
                detail_obj = {"raw": ent.detail}

        envelope = {
            "version": "0",
            "id": event_id,
            "detail-type": ent.detailType,
            "source": ent.source,
            "account": settings.account_id,
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "region": reg,
            "resources": ent.resources,
            "detail": detail_obj,
        }
        entries_out.append({"eventId": event_id})

        for r, targets in rules_cache[bus_name]:
            if r.get("State") != "ENABLED":
                continue
            pat_str = r.get("EventPattern")
            if not pat_str:
                continue
            try:
                pat = json.loads(pat_str)
            except json.JSONDecodeError:
                continue
            if not _matches_pattern(pat, envelope):
                continue

            for t in targets:
                t_arn = t.get("Arn", "")
                t_id = t.get("Id", "")
                payload_str = t.get("Input") if t.get("Input") is not None else json.dumps(envelope)
                m_arn = _TARGET_ARN_RE.match(t_arn)
                if not m_arn:
                    deliveries.append(
                        {
                            "ruleName": r["Name"],
                            "targetId": t_id,
                            "targetArn": t_arn,
                            "targetType": "unknown",
                            "status": "FAILED",
                            "error": f"Invalid target ARN format: {t_arn}",
                        }
                    )
                    continue
                t_svc, t_reg, t_acct, t_res = m_arn.groups()
                if t_reg not in _VALID_REGIONS or t_acct != settings.account_id:
                    deliveries.append(
                        {
                            "ruleName": r["Name"],
                            "targetId": t_id,
                            "targetArn": t_arn,
                            "targetType": t_svc,
                            "status": "FAILED",
                            "error": f"Unsupported target region or account in ARN: {t_arn}",
                        }
                    )
                    continue

                try:
                    if t_svc == "sqs":
                        q_name = t_res
                        target_sqs = boto_client("sqs", region=t_reg) if t_reg != reg else sqs
                        q_url = target_sqs.get_queue_url(QueueName=q_name)["QueueUrl"]
                        send_kw: dict[str, Any] = {"QueueUrl": q_url, "MessageBody": payload_str}
                        if q_name.endswith(".fifo"):
                            send_kw["MessageGroupId"] = "eventbridge"
                            send_kw["MessageDeduplicationId"] = f"{event_id}-{t_id}"
                        target_sqs.send_message(**send_kw)
                        deliveries.append(
                            {
                                "ruleName": r["Name"],
                                "targetId": t_id,
                                "targetArn": t_arn,
                                "targetType": "sqs",
                                "status": "DELIVERED",
                            }
                        )
                    elif t_svc == "sns":
                        target_sns = boto_client("sns", region=t_reg) if t_reg != reg else sns
                        target_sns.publish(TopicArn=t_arn, Message=payload_str)
                        deliveries.append(
                            {
                                "ruleName": r["Name"],
                                "targetId": t_id,
                                "targetArn": t_arn,
                                "targetType": "sns",
                                "status": "DELIVERED",
                            }
                        )
                    elif t_svc == "lambda":
                        fn_name = t_arn.split(":function:", 1)[1].split(":", 1)[0] if ":function:" in t_arn else t_arn.rsplit(":", 1)[-1]
                        lam_payload = json.loads(payload_str) if payload_str.startswith("{") else {"raw": payload_str}
                        lres = invoke_lambda_simulated(
                            region=t_reg,
                            function_name=fn_name,
                            payload=lam_payload,
                            invocation_type="Event",
                        )
                        deliveries.append(
                            {
                                "ruleName": r["Name"],
                                "targetId": t_id,
                                "targetArn": t_arn,
                                "targetType": "lambda",
                                "status": "SIMULATED_INVOKED" if not lres.get("functionError") else "ERROR",
                                "requestId": lres.get("requestId"),
                            }
                        )
                    else:
                        deliveries.append(
                            {
                                "ruleName": r["Name"],
                                "targetId": t_id,
                                "targetArn": t_arn,
                                "targetType": t_svc,
                                "status": "UNSUPPORTED_TARGET",
                            }
                        )
                except Exception as exc:
                    deliveries.append(
                        {
                            "ruleName": r["Name"],
                            "targetId": t_id,
                            "targetArn": t_arn,
                            "targetType": t_svc,
                            "status": "FAILED",
                            "error": str(exc),
                        }
                    )

    _log_events(
        request,
        "PutEvents",
        _events_arn(reg, f"event-bus/{buses[0]}"),
        reg,
        tid,
        {"entryCount": len(body.entries), "deliveryCount": len(deliveries)},
    )
    return {
        "failedEntryCount": 0,
        "entries": entries_out,
        "deliveries": deliveries,
    }
