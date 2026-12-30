from __future__ import annotations

import json
import re
import uuid
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/sqs", tags=["sqs"])

MAX_SQS_BODY_BYTES = 256 * 1024
MAX_SQS_POLICY_BYTES = 256 * 1024
MAX_SQS_VISIBILITY_TIMEOUT = 43200
MAX_SQS_RETENTION_MIN = 60
MAX_SQS_RETENTION_MAX = 1209600
MAX_SQS_DELAY_SECONDS = 900
MAX_SQS_WAIT_TIME_SECONDS = 20
MAX_SQS_MAX_RECEIVE_COUNT = 1000
MAX_SQS_TAGS = 50
MAX_SQS_TAG_KEY_LEN = 128
MAX_SQS_TAG_VALUE_LEN = 256

_SQS_ARN_RE = re.compile(
    rf"\Aarn:aws:sqs:(?P<reg>[a-z0-9-]+):{re.escape(settings.account_id)}:(?P<name>[A-Za-z0-9._-]+)\Z"
)


class SqsTagItem(BaseModel):
    Key: str
    Value: str = ""


def _queue_arn(region: str, queue_name: str) -> str:
    return f"arn:aws:sqs:{region}:{settings.account_id}:{queue_name}"


def _queue_name_from_url(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


def _client_error_status(err: ClientError) -> int:
    code = err.response.get("Error", {}).get("Code", "")
    if "NonExistentQueue" in code or "NotFound" in code:
        return 404
    if "QueueNameExists" in code or "AlreadyExists" in code:
        return 409
    return 400


def _client_error_detail(err: ClientError) -> str:
    err_info = err.response.get("Error", {})
    code = err_info.get("Code", "ClientError")
    msg = err_info.get("Message", "SQS request failed")
    return f"{code}: {msg}"


def _validate_queue_name(queue_name: str) -> str:
    clean = queue_name.strip()
    if not clean or "*" in clean or ".." in clean or "/" in clean or "\\" in clean or any(ch.isspace() for ch in clean):
        raise HTTPException(status_code=400, detail=f"Invalid SQS queue name '{queue_name}'")
    return clean


def _validate_dlq_arn(dlq_arn: str, region: str) -> str:
    clean = dlq_arn.strip()
    m = _SQS_ARN_RE.fullmatch(clean)
    if not m or ".." in clean or m.group("reg") != region:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid deadLetterQueueArn '{dlq_arn}'; must match "
                f"arn:aws:sqs:{region}:{settings.account_id}:<queueName>"
            ),
        )
    return clean


def _validate_json_object_field(
    value: str | dict[str, Any] | None,
    field_name: str,
    *,
    allow_empty: bool = False,
) -> str | None:
    if value is None:
        return None
    if isinstance(value, dict):
        encoded = json.dumps(value)
        if len(encoded.encode("utf-8")) > MAX_SQS_POLICY_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"{field_name} exceeds maximum size of {MAX_SQS_POLICY_BYTES} bytes (256 KB)",
            )
        return encoded
    if isinstance(value, str):
        if value.strip() == "":
            if allow_empty:
                return ""
            raise HTTPException(status_code=400, detail=f"{field_name} must be a valid JSON object")
        if len(value.encode("utf-8")) > MAX_SQS_POLICY_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"{field_name} exceeds maximum size of {MAX_SQS_POLICY_BYTES} bytes (256 KB)",
            )
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"{field_name} must be valid JSON: {exc.msg}")
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail=f"{field_name} must be a JSON object")
        return json.dumps(parsed)
    raise HTTPException(status_code=400, detail=f"{field_name} must be a JSON object or JSON string")


def _validate_tags(raw_tags: dict[str, str] | list[SqsTagItem] | None) -> dict[str, str]:
    if raw_tags is None:
        return {}
    pairs: list[tuple[str, str]] = []
    if isinstance(raw_tags, dict):
        for k, v in raw_tags.items():
            pairs.append((str(k), "" if v is None else str(v)))
    else:
        for item in raw_tags:
            pairs.append((item.Key, item.Value))
    if len(pairs) > MAX_SQS_TAGS:
        raise HTTPException(status_code=400, detail=f"Maximum of {MAX_SQS_TAGS} tags allowed per queue")
    out: dict[str, str] = {}
    for k, v in pairs:
        k = k.strip()
        if not k:
            raise HTTPException(status_code=400, detail="Tag key must not be blank")
        if len(k) > MAX_SQS_TAG_KEY_LEN:
            raise HTTPException(status_code=400, detail=f"Tag key exceeds maximum of {MAX_SQS_TAG_KEY_LEN} characters")
        if len(v) > MAX_SQS_TAG_VALUE_LEN:
            raise HTTPException(
                status_code=400, detail=f"Tag value exceeds maximum of {MAX_SQS_TAG_VALUE_LEN} characters"
            )
        if k in out:
            raise HTTPException(status_code=400, detail=f"Duplicate tag key '{k}'")
        out[k] = v
    return out


def _can_sqs(request: Request, action: str, resource_arn: str, region: str) -> bool:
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


def _format_tags(tag_map: dict[str, str] | None) -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in sorted((tag_map or {}).items())]


def _enforce_sqs(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="sqs.amazonaws.com",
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


def _log_sqs(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="sqs.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _format_queue(name: str, url: str, attrs: dict[str, str]) -> dict[str, Any]:
    redrive = None
    if attrs.get("RedrivePolicy"):
        try:
            redrive = json.loads(attrs["RedrivePolicy"])
        except json.JSONDecodeError:
            redrive = attrs["RedrivePolicy"]
    return {
        "queueName": name,
        "queueUrl": url,
        "queueArn": attrs.get("QueueArn", ""),
        "isFifo": name.endswith(".fifo") or attrs.get("FifoQueue") == "true",
        "contentBasedDeduplication": attrs.get("ContentBasedDeduplication") == "true",
        "approximateNumberOfMessages": int(attrs.get("ApproximateNumberOfMessages", 0)),
        "approximateNumberOfMessagesNotVisible": int(attrs.get("ApproximateNumberOfMessagesNotVisible", 0)),
        "approximateNumberOfMessagesDelayed": int(attrs.get("ApproximateNumberOfMessagesDelayed", 0)),
        "visibilityTimeout": int(attrs.get("VisibilityTimeout", 30)),
        "messageRetentionPeriod": int(attrs.get("MessageRetentionPeriod", 345600)),
        "delaySeconds": int(attrs.get("DelaySeconds", 0)),
        "receiveMessageWaitTimeSeconds": int(attrs.get("ReceiveMessageWaitTimeSeconds", 0)),
        "policy": attrs.get("Policy", ""),
        "redrivePolicy": redrive,
        "createdTimestamp": attrs.get("CreatedTimestamp"),
        "attributes": attrs,
    }


def _resolve_queue_url(sqs: Any, queue_name: str) -> str:
    try:
        return sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))


@router.get("/queues")
async def list_queues(request: Request, prefix: str = "") -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_sqs(request, "sqs:ListQueues", _queue_arn(reg, "*"), reg)
    sqs = boto_client("sqs", region=reg)
    try:
        kw = {"QueueNamePrefix": prefix} if prefix else {}
        urls = sqs.list_queues(**kw).get("QueueUrls", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    queues = []
    for url in urls:
        name = _queue_name_from_url(url)
        q_arn = _queue_arn(reg, name)
        if _can_sqs(request, "sqs:GetQueueAttributes", q_arn, reg):
            try:
                attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"]).get("Attributes", {})
            except ClientError:
                attrs = {}
            queues.append(_format_queue(name, url, attrs))
        else:
            queues.append(
                {
                    "queueName": name,
                    "queueUrl": url,
                    "queueArn": q_arn,
                    "isFifo": name.endswith(".fifo"),
                    "contentBasedDeduplication": None,
                    "approximateNumberOfMessages": None,
                    "approximateNumberOfMessagesNotVisible": None,
                    "approximateNumberOfMessagesDelayed": None,
                    "visibilityTimeout": None,
                    "messageRetentionPeriod": None,
                    "delaySeconds": None,
                    "receiveMessageWaitTimeSeconds": None,
                    "policy": None,
                    "redrivePolicy": None,
                    "createdTimestamp": None,
                    "attributes": None,
                }
            )
    _log_sqs(request, "ListQueues", _queue_arn(reg, "*"), reg, tid)
    return {"region": reg, "queues": queues}


@router.get("/queues/{queue_name}")
async def get_queue(queue_name: str, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:GetQueueAttributes", arn, reg)
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    try:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"]).get("Attributes", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sqs(request, "GetQueueAttributes", attrs.get("QueueArn", arn), reg, tid, {"queueName": queue_name})
    return _format_queue(queue_name, url, attrs)


class CreateQueueReq(BaseModel):
    queueName: str
    fifo: bool = False
    contentBasedDeduplication: bool = False
    visibilityTimeout: int = 30
    messageRetentionPeriod: int = 345600
    delaySeconds: int = 0
    receiveMessageWaitTimeSeconds: int = 0
    deadLetterQueueArn: str | None = None
    maxReceiveCount: int = 5
    policy: str | dict[str, Any] | None = None
    tags: dict[str, str] | list[SqsTagItem] | None = None


@router.post("/queues")
async def create_queue(body: CreateQueueReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    qname = _validate_queue_name(body.queueName)
    if body.fifo and not qname.endswith(".fifo"):
        qname = f"{qname}.fifo"
    arn = _queue_arn(reg, qname)
    tid = _enforce_sqs(request, "sqs:CreateQueue", arn, reg)

    if body.visibilityTimeout < 0 or body.visibilityTimeout > MAX_SQS_VISIBILITY_TIMEOUT:
        raise HTTPException(
            status_code=400,
            detail=f"visibilityTimeout must be between 0 and {MAX_SQS_VISIBILITY_TIMEOUT} seconds",
        )
    if body.messageRetentionPeriod < MAX_SQS_RETENTION_MIN or body.messageRetentionPeriod > MAX_SQS_RETENTION_MAX:
        raise HTTPException(
            status_code=400,
            detail=(
                f"messageRetentionPeriod must be between {MAX_SQS_RETENTION_MIN} and "
                f"{MAX_SQS_RETENTION_MAX} seconds"
            ),
        )
    if body.delaySeconds < 0 or body.delaySeconds > MAX_SQS_DELAY_SECONDS:
        raise HTTPException(
            status_code=400,
            detail=f"delaySeconds must be between 0 and {MAX_SQS_DELAY_SECONDS} seconds",
        )
    if body.receiveMessageWaitTimeSeconds < 0 or body.receiveMessageWaitTimeSeconds > MAX_SQS_WAIT_TIME_SECONDS:
        raise HTTPException(
            status_code=400,
            detail=f"receiveMessageWaitTimeSeconds must be between 0 and {MAX_SQS_WAIT_TIME_SECONDS} seconds",
        )
    if body.maxReceiveCount < 1 or body.maxReceiveCount > MAX_SQS_MAX_RECEIVE_COUNT:
        raise HTTPException(
            status_code=400,
            detail=f"maxReceiveCount must be between 1 and {MAX_SQS_MAX_RECEIVE_COUNT}",
        )
    policy_str = _validate_json_object_field(body.policy, "policy", allow_empty=False)
    tag_map = _validate_tags(body.tags)

    tag_tid: str | None = None
    if tag_map:
        tag_tid = _enforce_sqs(request, "sqs:TagQueue", arn, reg)

    attrs: dict[str, str] = {
        "VisibilityTimeout": str(body.visibilityTimeout),
        "MessageRetentionPeriod": str(body.messageRetentionPeriod),
        "DelaySeconds": str(body.delaySeconds),
        "ReceiveMessageWaitTimeSeconds": str(body.receiveMessageWaitTimeSeconds),
    }
    if qname.endswith(".fifo"):
        attrs["FifoQueue"] = "true"
        if body.contentBasedDeduplication:
            attrs["ContentBasedDeduplication"] = "true"
    if body.deadLetterQueueArn:
        dlq_arn = _validate_dlq_arn(body.deadLetterQueueArn, reg)
        attrs["RedrivePolicy"] = json.dumps(
            {
                "deadLetterTargetArn": dlq_arn,
                "maxReceiveCount": body.maxReceiveCount,
            }
        )
    if policy_str is not None:
        attrs["Policy"] = policy_str

    sqs = boto_client("sqs", region=reg)
    kwargs: dict[str, Any] = {"QueueName": qname, "Attributes": attrs}
    if tag_map:
        kwargs["tags"] = tag_map
    try:
        url = sqs.create_queue(**kwargs)["QueueUrl"]
        full_attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"]).get("Attributes", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    q_arn = full_attrs.get("QueueArn", arn)
    _log_sqs(request, "CreateQueue", q_arn, reg, tid, {"queueName": qname})
    if tag_map:
        _log_sqs(request, "TagQueue", q_arn, reg, tag_tid, {"queueName": qname, "tagKeys": sorted(tag_map.keys())})
    return _format_queue(qname, url, full_attrs)


class UpdateQueueReq(BaseModel):
    visibilityTimeout: int | None = None
    messageRetentionPeriod: int | None = None
    delaySeconds: int | None = None
    receiveMessageWaitTimeSeconds: int | None = None
    deadLetterQueueArn: str | None = None
    maxReceiveCount: int | None = None
    policy: str | dict[str, Any] | None = None


@router.put("/queues/{queue_name}")
async def update_queue(queue_name: str, body: UpdateQueueReq, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:SetQueueAttributes", arn, reg)

    attrs: dict[str, str] = {}
    if body.visibilityTimeout is not None:
        if body.visibilityTimeout < 0 or body.visibilityTimeout > MAX_SQS_VISIBILITY_TIMEOUT:
            raise HTTPException(
                status_code=400,
                detail=f"visibilityTimeout must be between 0 and {MAX_SQS_VISIBILITY_TIMEOUT} seconds",
            )
        attrs["VisibilityTimeout"] = str(body.visibilityTimeout)
    if body.messageRetentionPeriod is not None:
        if body.messageRetentionPeriod < MAX_SQS_RETENTION_MIN or body.messageRetentionPeriod > MAX_SQS_RETENTION_MAX:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"messageRetentionPeriod must be between {MAX_SQS_RETENTION_MIN} and "
                    f"{MAX_SQS_RETENTION_MAX} seconds"
                ),
            )
        attrs["MessageRetentionPeriod"] = str(body.messageRetentionPeriod)
    if body.delaySeconds is not None:
        if body.delaySeconds < 0 or body.delaySeconds > MAX_SQS_DELAY_SECONDS:
            raise HTTPException(
                status_code=400,
                detail=f"delaySeconds must be between 0 and {MAX_SQS_DELAY_SECONDS} seconds",
            )
        attrs["DelaySeconds"] = str(body.delaySeconds)
    if body.receiveMessageWaitTimeSeconds is not None:
        if body.receiveMessageWaitTimeSeconds < 0 or body.receiveMessageWaitTimeSeconds > MAX_SQS_WAIT_TIME_SECONDS:
            raise HTTPException(
                status_code=400,
                detail=f"receiveMessageWaitTimeSeconds must be between 0 and {MAX_SQS_WAIT_TIME_SECONDS} seconds",
            )
        attrs["ReceiveMessageWaitTimeSeconds"] = str(body.receiveMessageWaitTimeSeconds)
    if body.maxReceiveCount is not None:
        if body.maxReceiveCount < 1 or body.maxReceiveCount > MAX_SQS_MAX_RECEIVE_COUNT:
            raise HTTPException(
                status_code=400,
                detail=f"maxReceiveCount must be between 1 and {MAX_SQS_MAX_RECEIVE_COUNT}",
            )
    if body.policy is not None:
        policy_str = _validate_json_object_field(body.policy, "policy", allow_empty=True)
        attrs["Policy"] = policy_str if policy_str is not None else ""

    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)

    if body.deadLetterQueueArn is not None:
        if body.deadLetterQueueArn.strip() == "":
            attrs["RedrivePolicy"] = ""
        else:
            dlq_arn = _validate_dlq_arn(body.deadLetterQueueArn, reg)
            mrc = body.maxReceiveCount if body.maxReceiveCount is not None else 5
            attrs["RedrivePolicy"] = json.dumps(
                {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": mrc}
            )
    elif body.maxReceiveCount is not None:
        try:
            existing_attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"]).get(
                "Attributes", {}
            )
        except ClientError as e:
            raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
        raw_rp = existing_attrs.get("RedrivePolicy")
        if not raw_rp:
            raise HTTPException(
                status_code=400,
                detail="Cannot update maxReceiveCount without an existing RedrivePolicy or deadLetterQueueArn",
            )
        try:
            rp = json.loads(raw_rp)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Existing RedrivePolicy is not valid JSON")
        rp["maxReceiveCount"] = body.maxReceiveCount
        attrs["RedrivePolicy"] = json.dumps(rp)

    if not attrs:
        raise HTTPException(status_code=400, detail="No queue attributes provided to update")

    try:
        sqs.set_queue_attributes(QueueUrl=url, Attributes=attrs)
        full_attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"]).get("Attributes", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sqs(
        request,
        "SetQueueAttributes",
        full_attrs.get("QueueArn", arn),
        reg,
        tid,
        {"queueName": queue_name, "updatedAttributes": sorted(attrs.keys())},
    )
    return _format_queue(queue_name, url, full_attrs)


@router.delete("/queues/{queue_name}")
async def delete_queue(queue_name: str, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:DeleteQueue", arn, reg)
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sqs(request, "DeleteQueue", arn, reg, tid, {"queueName": queue_name})
    return {"deleted": True, "queueName": queue_name}


@router.get("/queues/{queue_name}/tags")
async def list_queue_tags(queue_name: str, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:ListQueueTags", arn, reg)
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    try:
        tag_map = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sqs(request, "ListQueueTags", arn, reg, tid, {"queueName": queue_name})
    return {"queueName": queue_name, "tags": _format_tags(tag_map)}


class SetQueueTagsReq(BaseModel):
    tags: list[SqsTagItem] | dict[str, str]


@router.put("/queues/{queue_name}/tags")
async def set_queue_tags(queue_name: str, body: SetQueueTagsReq, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    desired = _validate_tags(body.tags)

    tid = _enforce_sqs(request, "sqs:ListQueueTags", arn, reg)
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    try:
        existing = sqs.list_queue_tags(QueueUrl=url).get("Tags", {}) or {}
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    to_untag = [k for k in existing.keys() if k not in desired]
    to_tag = {k: v for k, v in desired.items() if existing.get(k) != v}

    untag_tid: str | None = None
    tag_tid: str | None = None
    if to_untag:
        untag_tid = _enforce_sqs(request, "sqs:UntagQueue", arn, reg)
    if to_tag:
        tag_tid = _enforce_sqs(request, "sqs:TagQueue", arn, reg)

    try:
        if to_untag:
            sqs.untag_queue(QueueUrl=url, TagKeys=to_untag)
        if to_tag:
            sqs.tag_queue(QueueUrl=url, Tags=to_tag)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    if to_untag:
        _log_sqs(request, "UntagQueue", arn, reg, untag_tid or tid, {"queueName": queue_name, "tagKeys": sorted(to_untag)})
    if to_tag:
        _log_sqs(request, "TagQueue", arn, reg, tag_tid or tid, {"queueName": queue_name, "tagKeys": sorted(to_tag.keys())})
    return {"queueName": queue_name, "tags": _format_tags(desired)}


@router.get("/queues/{queue_name}/dead-letter-sources")
async def list_dead_letter_source_queues(queue_name: str, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:ListDeadLetterSourceQueues", arn, reg)
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    try:
        resp = sqs.list_dead_letter_source_queues(QueueUrl=url)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    urls = resp.get("queueUrls") or resp.get("QueueUrls") or []
    sources = []
    for src_url in urls:
        src_name = _queue_name_from_url(src_url)
        sources.append(
            {
                "queueName": src_name,
                "queueUrl": src_url,
                "queueArn": _queue_arn(reg, src_name),
            }
        )
    _log_sqs(
        request,
        "ListDeadLetterSourceQueues",
        arn,
        reg,
        tid,
        {"queueName": queue_name, "count": len(sources)},
    )
    return {"queueName": queue_name, "sourceQueues": sources}


class SendMessageReq(BaseModel):
    messageBody: str
    messageAttributes: dict[str, str] = {}
    delaySeconds: int = 0
    messageGroupId: str | None = None
    messageDeduplicationId: str | None = None


@router.post("/queues/{queue_name}/messages")
async def send_message(queue_name: str, body: SendMessageReq, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:SendMessage", arn, reg)
    if len(body.messageBody.encode("utf-8")) > MAX_SQS_BODY_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"SQS message body exceeds maximum of {MAX_SQS_BODY_BYTES} bytes (256 KB)",
        )
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    kwargs: dict[str, Any] = {"QueueUrl": url, "MessageBody": body.messageBody}
    if body.messageAttributes:
        kwargs["MessageAttributes"] = {
            k: {"DataType": "String", "StringValue": str(v)} for k, v in body.messageAttributes.items()
        }
    if queue_name.endswith(".fifo"):
        kwargs["MessageGroupId"] = body.messageGroupId or "default"
        kwargs["MessageDeduplicationId"] = body.messageDeduplicationId or str(uuid.uuid4())
    elif body.delaySeconds > 0:
        kwargs["DelaySeconds"] = min(body.delaySeconds, MAX_SQS_DELAY_SECONDS)
    try:
        resp = sqs.send_message(**kwargs)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sqs(request, "SendMessage", arn, reg, tid, {"queueName": queue_name, "messageId": resp.get("MessageId")})
    return {
        "messageId": resp.get("MessageId"),
        "md5OfMessageBody": resp.get("MD5OfMessageBody"),
        "sequenceNumber": resp.get("SequenceNumber"),
    }


@router.get("/queues/{queue_name}/messages")
async def receive_messages(
    queue_name: str,
    request: Request,
    maxMessages: int = 10,
    visibilityTimeout: int = 0,
    delete: bool = False,
) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:ReceiveMessage", arn, reg)
    if delete:
        _enforce_sqs(request, "sqs:DeleteMessage", arn, reg)
    if visibilityTimeout < 0 or visibilityTimeout > MAX_SQS_VISIBILITY_TIMEOUT:
        raise HTTPException(
            status_code=400,
            detail=f"visibilityTimeout must be between 0 and {MAX_SQS_VISIBILITY_TIMEOUT} seconds",
        )
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    vt = 30 if (delete and visibilityTimeout == 0) else visibilityTimeout
    try:
        resp = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=max(1, min(maxMessages, 10)),
            VisibilityTimeout=vt,
            AttributeNames=["All"],
            MessageAttributeNames=["All"],
            WaitTimeSeconds=0,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    msgs = resp.get("Messages", [])
    out = []
    for m in msgs:
        if delete and m.get("ReceiptHandle"):
            try:
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            except ClientError:
                pass
        out.append(
            {
                "messageId": m.get("MessageId"),
                "receiptHandle": m.get("ReceiptHandle"),
                "body": m.get("Body", ""),
                "md5OfBody": m.get("MD5OfBody"),
                "attributes": m.get("Attributes", {}),
                "messageAttributes": {
                    k: v.get("StringValue", "") for k, v in (m.get("MessageAttributes") or {}).items()
                },
                "deleted": delete,
            }
        )
    _log_sqs(request, "ReceiveMessage", arn, reg, tid, {"queueName": queue_name, "count": len(out), "delete": delete})
    return {"queueName": queue_name, "peek": not delete, "messages": out}


class DeleteMessageReq(BaseModel):
    receiptHandle: str


@router.post("/queues/{queue_name}/messages/delete")
async def delete_message(queue_name: str, body: DeleteMessageReq, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:DeleteMessage", arn, reg)
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    try:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=body.receiptHandle)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sqs(request, "DeleteMessage", arn, reg, tid, {"queueName": queue_name})
    return {"deleted": True, "queueName": queue_name}


@router.post("/queues/{queue_name}/purge")
async def purge_queue(queue_name: str, request: Request) -> dict[str, Any]:
    queue_name = _validate_queue_name(queue_name)
    reg = get_req_region(request)
    arn = _queue_arn(reg, queue_name)
    tid = _enforce_sqs(request, "sqs:PurgeQueue", arn, reg)
    sqs = boto_client("sqs", region=reg)
    url = _resolve_queue_url(sqs, queue_name)
    try:
        sqs.purge_queue(QueueUrl=url)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sqs(request, "PurgeQueue", arn, reg, tid, {"queueName": queue_name})
    return {"purged": True, "queueName": queue_name}
