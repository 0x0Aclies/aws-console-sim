from __future__ import annotations

import json
import re
from typing import Any, Literal

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/sns", tags=["sns"])

ALLOWED_SNS_PROTOCOLS = frozenset({"sqs", "email", "email-json", "sms"})
ALLOWED_SNS_PLATFORMS = ("APNS", "APNS_SANDBOX", "GCM", "ADM", "BAIDU", "MPNS", "WNS")
MAX_SNS_BODY_BYTES = 256 * 1024
MAX_SNS_POLICY_BYTES = 256 * 1024
MAX_SNS_SUBJECT_CHARS = 100
MAX_SNS_TAGS = 50
MAX_SNS_TAG_KEY_LEN = 128
MAX_SNS_TAG_VALUE_LEN = 256

_SNS_TOPIC_NAME_RE = re.compile(r"\A[A-Za-z0-9_-]+(?:\.fifo)?\Z")
_SNS_SUB_ARN_RE = re.compile(
    rf"\Aarn:aws:sns:(?P<reg>[a-z0-9-]+):{re.escape(settings.account_id)}:(?P<topic>[^:/\s*?]+):(?P<sid>[^:/\s*?]+)\Z"
)
_SNS_PLATFORM_APP_ARN_RE = re.compile(
    rf"\Aarn:aws:sns:(?P<reg>[a-z0-9-]+):{re.escape(settings.account_id)}:app/(?P<plat>{'|'.join(ALLOWED_SNS_PLATFORMS)})/(?P<name>[^:/\s*?]+)\Z"
)
_SNS_SENSITIVE_ATTR_KEYS = frozenset({"PlatformCredential", "PlatformPrincipal"})


class SnsTagItem(BaseModel):
    Key: str
    Value: str = ""


def _topic_arn(region: str, name: str) -> str:
    return f"arn:aws:sns:{region}:{settings.account_id}:{name}"


def _platform_app_arn(region: str, platform: str, name: str) -> str:
    return f"arn:aws:sns:{region}:{settings.account_id}:app/{platform}/{name}"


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
    msg = err_info.get("Message", "SNS request failed")
    return f"{code}: {msg}"


def _validate_topic_name(topic_name: str) -> str:
    clean = topic_name.strip()
    if not clean or not _SNS_TOPIC_NAME_RE.fullmatch(clean):
        raise HTTPException(status_code=400, detail=f"Invalid SNS topic name '{topic_name}'")
    return clean


def _validate_subscription_arn(arn: str, region: str) -> str:
    clean = arn.strip()
    m = _SNS_SUB_ARN_RE.fullmatch(clean)
    if not m or ".." in clean or "\\" in clean or m.group("reg") != region:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid subscriptionArn '{arn}'; must match "
                f"arn:aws:sns:{region}:{settings.account_id}:<topic>:<subscriptionId>"
            ),
        )
    return clean


def _validate_platform_app_arn(arn: str, region: str) -> str:
    clean = arn.strip()
    m = _SNS_PLATFORM_APP_ARN_RE.fullmatch(clean)
    if not m or ".." in clean or "\\" in clean or m.group("reg") != region:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid platformApplicationArn '{arn}'; must match "
                f"arn:aws:sns:{region}:{settings.account_id}:app/<PLATFORM>/<name>"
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
        if len(encoded.encode("utf-8")) > MAX_SNS_POLICY_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"{field_name} exceeds maximum size of {MAX_SNS_POLICY_BYTES} bytes (256 KB)",
            )
        return encoded
    if isinstance(value, str):
        if value.strip() == "":
            if allow_empty:
                return ""
            raise HTTPException(status_code=400, detail=f"{field_name} must be a valid JSON object")
        if len(value.encode("utf-8")) > MAX_SNS_POLICY_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"{field_name} exceeds maximum size of {MAX_SNS_POLICY_BYTES} bytes (256 KB)",
            )
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"{field_name} must be valid JSON: {exc.msg}")
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail=f"{field_name} must be a JSON object")
        return json.dumps(parsed)
    raise HTTPException(status_code=400, detail=f"{field_name} must be a JSON object or JSON string")


def _validate_tags(raw_tags: list[SnsTagItem] | None) -> list[dict[str, str]]:
    if not raw_tags:
        return []
    if len(raw_tags) > MAX_SNS_TAGS:
        raise HTTPException(status_code=400, detail=f"Maximum of {MAX_SNS_TAGS} tags allowed per topic")
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for item in raw_tags:
        k = item.Key.strip()
        v = item.Value
        if not k:
            raise HTTPException(status_code=400, detail="Tag key must not be blank")
        if len(k) > MAX_SNS_TAG_KEY_LEN:
            raise HTTPException(status_code=400, detail=f"Tag key exceeds maximum of {MAX_SNS_TAG_KEY_LEN} characters")
        if len(v) > MAX_SNS_TAG_VALUE_LEN:
            raise HTTPException(
                status_code=400, detail=f"Tag value exceeds maximum of {MAX_SNS_TAG_VALUE_LEN} characters"
            )
        if k in seen:
            raise HTTPException(status_code=400, detail=f"Duplicate tag key '{k}'")
        seen.add(k)
        out.append({"Key": k, "Value": v})
    return out


def _format_tags(raw_tags: list[dict[str, Any]] | None) -> list[dict[str, str]]:
    items = [
        {"Key": t.get("Key", ""), "Value": t.get("Value", "")}
        for t in (raw_tags or [])
        if t.get("Key")
    ]
    return sorted(items, key=lambda x: x["Key"])


def _can_sns(request: Request, action: str, resource_arn: str, region: str) -> bool:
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


def _enforce_sns(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="sns.amazonaws.com",
            event_name=action.split(":")[-1],
            aws_region=region,
            principal_arn=principal,
            resource_arn=resource_arn,
            decision=res.decision,
            error_code="AuthorizationError",
            error_message=f"Denied {action} on {resource_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AuthorizationError",
                "message": f"User: {principal} is not authorized to perform: {action} on resource: {resource_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


def _log_sns(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    safe_params = (
        {k: v for k, v in params.items() if k not in ("platformCredential", "platformPrincipal", "PlatformCredential", "PlatformPrincipal")}
        if params
        else None
    )
    record_event(
        event_source="sns.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=safe_params,
    )


def _format_subscription(s: dict[str, Any]) -> dict[str, Any]:
    return {
        "subscriptionArn": s.get("SubscriptionArn", ""),
        "topicArn": s.get("TopicArn", ""),
        "protocol": s.get("Protocol", ""),
        "endpoint": s.get("Endpoint", ""),
        "owner": s.get("Owner", settings.account_id),
    }


def _format_platform_app(app_obj: dict[str, Any]) -> dict[str, Any]:
    arn = app_obj.get("PlatformApplicationArn", "")
    parts = arn.split(":app/", 1)
    platform = ""
    name = arn
    if len(parts) == 2 and "/" in parts[1]:
        platform, name = parts[1].split("/", 1)
    raw_attrs = app_obj.get("Attributes") or {}
    safe_attrs = {k: v for k, v in raw_attrs.items() if k not in _SNS_SENSITIVE_ATTR_KEYS}
    return {
        "platformApplicationArn": arn,
        "name": name,
        "platform": platform,
        "enabled": raw_attrs.get("Enabled", "true").lower() != "false",
        "hasCredential": bool(raw_attrs.get("PlatformCredential")),
        "attributes": safe_attrs,
    }


@router.get("/overview")
async def overview(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_sns(request, "sns:ListTopics", _topic_arn(reg, "*"), reg)
    sns = boto_client("sns", region=reg)
    try:
        topics_count = len(sns.list_topics().get("Topics", []))
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    subs_count: int | None = None
    if _can_sns(request, "sns:ListSubscriptions", _topic_arn(reg, "*"), reg):
        try:
            subs_count = len(sns.list_subscriptions().get("Subscriptions", []))
        except ClientError:
            subs_count = None

    apps_count: int | None = None
    if _can_sns(request, "sns:ListPlatformApplications", f"arn:aws:sns:{reg}:{settings.account_id}:app/*", reg):
        try:
            apps_count = len(sns.list_platform_applications().get("PlatformApplications", []))
        except ClientError:
            apps_count = None

    _log_sns(request, "ListTopics", _topic_arn(reg, "*"), reg, tid)
    return {
        "region": reg,
        "topicsCount": topics_count,
        "subscriptionsCount": subs_count,
        "platformAppsCount": apps_count,
    }


@router.get("/topics")
async def list_topics(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_sns(request, "sns:ListTopics", _topic_arn(reg, "*"), reg)
    sns = boto_client("sns", region=reg)
    try:
        raw_topics = sns.list_topics().get("Topics", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    topics = []
    for t in raw_topics:
        tarn = t["TopicArn"]
        tname = tarn.rsplit(":", 1)[-1]
        attrs: dict[str, str] | None = None
        if _can_sns(request, "sns:GetTopicAttributes", tarn, reg):
            try:
                attrs = sns.get_topic_attributes(TopicArn=tarn).get("Attributes", {})
            except ClientError:
                attrs = {}
        subs_count: int | None = None
        if _can_sns(request, "sns:ListSubscriptionsByTopic", tarn, reg):
            try:
                subs_count = len(sns.list_subscriptions_by_topic(TopicArn=tarn).get("Subscriptions", []))
            except ClientError:
                subs_count = 0
        topics.append(
            {
                "topicName": tname,
                "topicArn": tarn,
                "displayName": attrs.get("DisplayName", "") if attrs is not None else None,
                "isFifo": tname.endswith(".fifo") or (attrs.get("FifoTopic") == "true" if attrs is not None else False),
                "subscriptionCount": subs_count,
                "subscriptionsConfirmed": int(attrs.get("SubscriptionsConfirmed", 0)) if attrs is not None else None,
                "subscriptionsPending": int(attrs.get("SubscriptionsPending", 0)) if attrs is not None else None,
            }
        )
    _log_sns(request, "ListTopics", _topic_arn(reg, "*"), reg, tid)
    return {"region": reg, "topics": topics}


@router.get("/topics/{topic_name}")
async def get_topic(topic_name: str, request: Request) -> dict[str, Any]:
    topic_name = _validate_topic_name(topic_name)
    reg = get_req_region(request)
    tarn = _topic_arn(reg, topic_name)
    tid = _enforce_sns(request, "sns:GetTopicAttributes", tarn, reg)
    _enforce_sns(request, "sns:ListSubscriptionsByTopic", tarn, reg)
    sns = boto_client("sns", region=reg)
    try:
        attrs = sns.get_topic_attributes(TopicArn=tarn).get("Attributes", {})
        subs = [_format_subscription(s) for s in sns.list_subscriptions_by_topic(TopicArn=tarn).get("Subscriptions", [])]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "GetTopicAttributes", tarn, reg, tid, {"topicName": topic_name})
    return {
        "topicName": topic_name,
        "topicArn": tarn,
        "displayName": attrs.get("DisplayName", ""),
        "isFifo": topic_name.endswith(".fifo") or attrs.get("FifoTopic") == "true",
        "policy": attrs.get("Policy", ""),
        "deliveryPolicy": attrs.get("DeliveryPolicy", ""),
        "kmsMasterKeyId": attrs.get("KmsMasterKeyId", ""),
        "attributes": attrs,
        "subscriptions": subs,
    }


class CreateTopicReq(BaseModel):
    name: str
    displayName: str = ""
    fifo: bool = False
    kmsMasterKeyId: str | None = None
    policy: str | dict[str, Any] | None = None
    tags: list[SnsTagItem] | None = None


@router.post("/topics")
async def create_topic(body: CreateTopicReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = _validate_topic_name(body.name)
    if body.fifo and not name.endswith(".fifo"):
        name = f"{name}.fifo"
    tarn = _topic_arn(reg, name)
    tid = _enforce_sns(request, "sns:CreateTopic", tarn, reg)

    policy_str = _validate_json_object_field(body.policy, "policy", allow_empty=False)
    validated_tags = _validate_tags(body.tags)

    tag_tid: str | None = None
    if validated_tags:
        tag_tid = _enforce_sns(request, "sns:TagResource", tarn, reg)

    attrs: dict[str, str] = {}
    if body.displayName:
        attrs["DisplayName"] = body.displayName
    if name.endswith(".fifo"):
        attrs["FifoTopic"] = "true"
    if body.kmsMasterKeyId is not None and body.kmsMasterKeyId.strip():
        attrs["KmsMasterKeyId"] = body.kmsMasterKeyId.strip()
    if policy_str is not None:
        attrs["Policy"] = policy_str

    sns = boto_client("sns", region=reg)
    kwargs: dict[str, Any] = {"Name": name, "Attributes": attrs}
    if validated_tags:
        kwargs["Tags"] = validated_tags
    try:
        resp = sns.create_topic(**kwargs)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    created_arn = resp["TopicArn"]
    _log_sns(request, "CreateTopic", created_arn, reg, tid, {"topicName": name})
    if validated_tags:
        _log_sns(
            request,
            "TagResource",
            created_arn,
            reg,
            tag_tid,
            {"topicName": name, "tagKeys": sorted(t["Key"] for t in validated_tags)},
        )
    return {"topicName": name, "topicArn": created_arn, "displayName": body.displayName}


class UpdateTopicReq(BaseModel):
    displayName: str | None = None
    policy: str | dict[str, Any] | None = None
    deliveryPolicy: str | dict[str, Any] | None = None
    kmsMasterKeyId: str | None = None


@router.put("/topics/{topic_name}")
async def update_topic(topic_name: str, body: UpdateTopicReq, request: Request) -> dict[str, Any]:
    topic_name = _validate_topic_name(topic_name)
    reg = get_req_region(request)
    tarn = _topic_arn(reg, topic_name)
    tid = _enforce_sns(request, "sns:SetTopicAttributes", tarn, reg)

    updates: list[tuple[str, str]] = []
    if body.displayName is not None:
        updates.append(("DisplayName", body.displayName))
    if body.policy is not None:
        policy_str = _validate_json_object_field(body.policy, "policy", allow_empty=True)
        updates.append(("Policy", policy_str if policy_str is not None else ""))
    if body.deliveryPolicy is not None:
        dp_str = _validate_json_object_field(body.deliveryPolicy, "deliveryPolicy", allow_empty=True)
        updates.append(("DeliveryPolicy", dp_str if dp_str is not None else ""))
    if body.kmsMasterKeyId is not None:
        updates.append(("KmsMasterKeyId", body.kmsMasterKeyId.strip()))

    if not updates:
        raise HTTPException(status_code=400, detail="No topic attributes provided to update")

    sns = boto_client("sns", region=reg)
    try:
        for attr_name, attr_val in updates:
            sns.set_topic_attributes(TopicArn=tarn, AttributeName=attr_name, AttributeValue=attr_val)
        attrs = sns.get_topic_attributes(TopicArn=tarn).get("Attributes", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    _log_sns(
        request,
        "SetTopicAttributes",
        tarn,
        reg,
        tid,
        {"topicName": topic_name, "updatedAttributes": [k for k, _ in updates]},
    )
    return {
        "topicName": topic_name,
        "topicArn": tarn,
        "displayName": attrs.get("DisplayName", ""),
        "isFifo": topic_name.endswith(".fifo") or attrs.get("FifoTopic") == "true",
        "policy": attrs.get("Policy", ""),
        "deliveryPolicy": attrs.get("DeliveryPolicy", ""),
        "kmsMasterKeyId": attrs.get("KmsMasterKeyId", ""),
        "attributes": attrs,
    }


@router.delete("/topics/{topic_name}")
async def delete_topic(topic_name: str, request: Request) -> dict[str, Any]:
    topic_name = _validate_topic_name(topic_name)
    reg = get_req_region(request)
    tarn = _topic_arn(reg, topic_name)
    tid = _enforce_sns(request, "sns:DeleteTopic", tarn, reg)
    sns = boto_client("sns", region=reg)
    try:
        sns.delete_topic(TopicArn=tarn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "DeleteTopic", tarn, reg, tid, {"topicName": topic_name})
    return {"deleted": True, "topicName": topic_name}


@router.get("/topics/{topic_name}/tags")
async def list_topic_tags(topic_name: str, request: Request) -> dict[str, Any]:
    topic_name = _validate_topic_name(topic_name)
    reg = get_req_region(request)
    tarn = _topic_arn(reg, topic_name)
    tid = _enforce_sns(request, "sns:ListTagsForResource", tarn, reg)
    sns = boto_client("sns", region=reg)
    try:
        raw_tags = sns.list_tags_for_resource(ResourceArn=tarn).get("Tags", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "ListTagsForResource", tarn, reg, tid, {"topicName": topic_name})
    return {"topicName": topic_name, "topicArn": tarn, "tags": _format_tags(raw_tags)}


class SetTopicTagsReq(BaseModel):
    tags: list[SnsTagItem]


@router.put("/topics/{topic_name}/tags")
async def set_topic_tags(topic_name: str, body: SetTopicTagsReq, request: Request) -> dict[str, Any]:
    topic_name = _validate_topic_name(topic_name)
    reg = get_req_region(request)
    tarn = _topic_arn(reg, topic_name)
    validated = _validate_tags(body.tags)
    desired = {t["Key"]: t["Value"] for t in validated}

    tid = _enforce_sns(request, "sns:ListTagsForResource", tarn, reg)
    sns = boto_client("sns", region=reg)
    try:
        existing_list = sns.list_tags_for_resource(ResourceArn=tarn).get("Tags", []) or []
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    existing = {t["Key"]: t.get("Value", "") for t in existing_list if t.get("Key")}

    to_untag = [k for k in existing.keys() if k not in desired]
    to_tag = [{"Key": k, "Value": v} for k, v in desired.items() if existing.get(k) != v]

    untag_tid: str | None = None
    tag_tid: str | None = None
    if to_untag:
        untag_tid = _enforce_sns(request, "sns:UntagResource", tarn, reg)
    if to_tag:
        tag_tid = _enforce_sns(request, "sns:TagResource", tarn, reg)

    try:
        if to_untag:
            sns.untag_resource(ResourceArn=tarn, TagKeys=to_untag)
        if to_tag:
            sns.tag_resource(ResourceArn=tarn, Tags=to_tag)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    if to_untag:
        _log_sns(
            request,
            "UntagResource",
            tarn,
            reg,
            untag_tid or tid,
            {"topicName": topic_name, "tagKeys": sorted(to_untag)},
        )
    if to_tag:
        _log_sns(
            request,
            "TagResource",
            tarn,
            reg,
            tag_tid or tid,
            {"topicName": topic_name, "tagKeys": sorted(t["Key"] for t in to_tag)},
        )
    return {
        "topicName": topic_name,
        "topicArn": tarn,
        "tags": _format_tags([{"Key": k, "Value": v} for k, v in desired.items()]),
    }


@router.get("/subscriptions")
async def list_subscriptions(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_sns(request, "sns:ListSubscriptions", _topic_arn(reg, "*"), reg)
    sns = boto_client("sns", region=reg)
    try:
        raw_subs = sns.list_subscriptions().get("Subscriptions", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "ListSubscriptions", _topic_arn(reg, "*"), reg, tid)
    return {"region": reg, "subscriptions": [_format_subscription(s) for s in raw_subs]}


@router.get("/subscriptions/attributes")
async def get_subscription_attributes(
    request: Request,
    subscriptionArn: str = Query(..., min_length=1),
) -> dict[str, Any]:
    reg = get_req_region(request)
    sub_arn = _validate_subscription_arn(subscriptionArn, reg)
    tid = _enforce_sns(request, "sns:GetSubscriptionAttributes", sub_arn, reg)
    sns = boto_client("sns", region=reg)
    try:
        attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn).get("Attributes", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "GetSubscriptionAttributes", sub_arn, reg, tid)
    return {
        "subscriptionArn": sub_arn,
        "topicArn": attrs.get("TopicArn", ""),
        "protocol": attrs.get("Protocol", ""),
        "endpoint": attrs.get("Endpoint", ""),
        "filterPolicy": attrs.get("FilterPolicy", ""),
        "rawMessageDelivery": attrs.get("RawMessageDelivery", "false").lower() == "true",
        "attributes": attrs,
    }


class SetSubscriptionAttrsReq(BaseModel):
    subscriptionArn: str
    filterPolicy: str | dict[str, Any] | None = None
    rawMessageDelivery: bool | None = None


@router.put("/subscriptions/attributes")
async def set_subscription_attributes(body: SetSubscriptionAttrsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    sub_arn = _validate_subscription_arn(body.subscriptionArn, reg)
    tid = _enforce_sns(request, "sns:SetSubscriptionAttributes", sub_arn, reg)

    updates: list[tuple[str, str]] = []
    if body.filterPolicy is not None:
        fp_str = _validate_json_object_field(body.filterPolicy, "filterPolicy", allow_empty=True)
        updates.append(("FilterPolicy", fp_str if fp_str is not None else ""))
    if body.rawMessageDelivery is not None:
        updates.append(("RawMessageDelivery", "true" if body.rawMessageDelivery else "false"))

    if not updates:
        raise HTTPException(status_code=400, detail="No subscription attributes provided to update")

    sns = boto_client("sns", region=reg)
    try:
        for attr_name, attr_val in updates:
            sns.set_subscription_attributes(
                SubscriptionArn=sub_arn,
                AttributeName=attr_name,
                AttributeValue=attr_val,
            )
        attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn).get("Attributes", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    _log_sns(
        request,
        "SetSubscriptionAttributes",
        sub_arn,
        reg,
        tid,
        {"updatedAttributes": [k for k, _ in updates]},
    )
    return {
        "subscriptionArn": sub_arn,
        "topicArn": attrs.get("TopicArn", ""),
        "protocol": attrs.get("Protocol", ""),
        "endpoint": attrs.get("Endpoint", ""),
        "filterPolicy": attrs.get("FilterPolicy", ""),
        "rawMessageDelivery": attrs.get("RawMessageDelivery", "false").lower() == "true",
        "attributes": attrs,
    }


@router.get("/platform-applications")
async def list_platform_applications(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:sns:{reg}:{settings.account_id}:app/*"
    tid = _enforce_sns(request, "sns:ListPlatformApplications", res_arn, reg)
    sns = boto_client("sns", region=reg)
    try:
        raw_apps = sns.list_platform_applications().get("PlatformApplications", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "ListPlatformApplications", res_arn, reg, tid)
    return {"region": reg, "platformApplications": [_format_platform_app(a) for a in raw_apps]}


class CreatePlatformAppReq(BaseModel):
    name: str
    platform: Literal["APNS", "APNS_SANDBOX", "GCM", "ADM", "BAIDU", "MPNS", "WNS"]
    platformCredential: str
    platformPrincipal: str | None = None


@router.post("/platform-applications")
async def create_platform_application(body: CreatePlatformAppReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.name.strip()
    if not name or "*" in name or ".." in name or "/" in name or "\\" in name or ":" in name or any(ch.isspace() for ch in name):
        raise HTTPException(status_code=400, detail=f"Invalid platform application name '{body.name}'")
    if not body.platformCredential or not body.platformCredential.strip():
        raise HTTPException(status_code=400, detail="platformCredential must not be blank")

    app_arn = _platform_app_arn(reg, body.platform, name)
    tid = _enforce_sns(request, "sns:CreatePlatformApplication", app_arn, reg)

    attrs: dict[str, str] = {"PlatformCredential": body.platformCredential}
    if body.platformPrincipal is not None and body.platformPrincipal != "":
        attrs["PlatformPrincipal"] = body.platformPrincipal

    sns = boto_client("sns", region=reg)
    try:
        resp = sns.create_platform_application(Name=name, Platform=body.platform, Attributes=attrs)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    created_arn = resp.get("PlatformApplicationArn", app_arn)
    # Never log platformCredential or platformPrincipal to CloudTrail
    _log_sns(
        request,
        "CreatePlatformApplication",
        created_arn,
        reg,
        tid,
        {"name": name, "platform": body.platform},
    )
    return {
        "platformApplicationArn": created_arn,
        "name": name,
        "platform": body.platform,
        "enabled": True,
        "hasCredential": True,
    }


@router.delete("/platform-applications")
async def delete_platform_application(
    request: Request,
    platformApplicationArn: str = Query(..., min_length=1),
) -> dict[str, Any]:
    reg = get_req_region(request)
    app_arn = _validate_platform_app_arn(platformApplicationArn, reg)
    tid = _enforce_sns(request, "sns:DeletePlatformApplication", app_arn, reg)
    sns = boto_client("sns", region=reg)
    try:
        sns.delete_platform_application(PlatformApplicationArn=app_arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "DeletePlatformApplication", app_arn, reg, tid)
    return {"deleted": True, "platformApplicationArn": app_arn}


class SubscribeReq(BaseModel):
    protocol: str
    endpoint: str


@router.post("/topics/{topic_name}/subscriptions")
async def subscribe(topic_name: str, body: SubscribeReq, request: Request) -> dict[str, Any]:
    topic_name = _validate_topic_name(topic_name)
    reg = get_req_region(request)
    tarn = _topic_arn(reg, topic_name)
    tid = _enforce_sns(request, "sns:Subscribe", tarn, reg)
    proto = body.protocol.strip().lower()
    if proto not in ALLOWED_SNS_PROTOCOLS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unsupported SNS subscription protocol '{body.protocol}'. "
                f"Allowed protocols: {', '.join(sorted(ALLOWED_SNS_PROTOCOLS))}."
            ),
        )
    sns = boto_client("sns", region=reg)
    try:
        resp = sns.subscribe(TopicArn=tarn, Protocol=proto, Endpoint=body.endpoint)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(
        request,
        "Subscribe",
        tarn,
        reg,
        tid,
        {"protocol": proto, "endpoint": body.endpoint},
    )
    return {
        "subscriptionArn": resp.get("SubscriptionArn", ""),
        "topicArn": tarn,
        "protocol": proto,
        "endpoint": body.endpoint,
    }


class UnsubscribeReq(BaseModel):
    subscriptionArn: str


@router.post("/subscriptions/unsubscribe")
async def unsubscribe(body: UnsubscribeReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    sub_arn = _validate_subscription_arn(body.subscriptionArn, reg)
    tid = _enforce_sns(request, "sns:Unsubscribe", sub_arn, reg)
    sns = boto_client("sns", region=reg)
    try:
        sns.unsubscribe(SubscriptionArn=sub_arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "Unsubscribe", sub_arn, reg, tid)
    return {"unsubscribed": True, "subscriptionArn": sub_arn}


class PublishReq(BaseModel):
    message: str
    subject: str | None = None
    messageAttributes: dict[str, str] = {}
    messageGroupId: str | None = None
    messageDeduplicationId: str | None = None


@router.post("/topics/{topic_name}/publish")
async def publish_message(topic_name: str, body: PublishReq, request: Request) -> dict[str, Any]:
    topic_name = _validate_topic_name(topic_name)
    reg = get_req_region(request)
    tarn = _topic_arn(reg, topic_name)
    tid = _enforce_sns(request, "sns:Publish", tarn, reg)
    if len(body.message.encode("utf-8")) > MAX_SNS_BODY_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"SNS message exceeds maximum of {MAX_SNS_BODY_BYTES} bytes (256 KB)",
        )
    if body.subject is not None and len(body.subject) > MAX_SNS_SUBJECT_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"SNS subject exceeds maximum of {MAX_SNS_SUBJECT_CHARS} characters",
        )
    sns = boto_client("sns", region=reg)
    kwargs: dict[str, Any] = {"TopicArn": tarn, "Message": body.message}
    if body.subject:
        kwargs["Subject"] = body.subject
    if body.messageAttributes:
        kwargs["MessageAttributes"] = {
            k: {"DataType": "String", "StringValue": str(v)} for k, v in body.messageAttributes.items()
        }
    if topic_name.endswith(".fifo"):
        kwargs["MessageGroupId"] = body.messageGroupId or "default"
        if body.messageDeduplicationId:
            kwargs["MessageDeduplicationId"] = body.messageDeduplicationId
    try:
        resp = sns.publish(**kwargs)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_sns(request, "Publish", tarn, reg, tid, {"topicName": topic_name, "messageId": resp.get("MessageId")})
    return {"messageId": resp.get("MessageId"), "sequenceNumber": resp.get("SequenceNumber")}
