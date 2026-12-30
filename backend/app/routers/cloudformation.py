from __future__ import annotations

import json
import re
from typing import Any, Literal

import yaml
from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Path, Request
from pydantic import BaseModel, Field, model_validator

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/cloudformation", tags=["cloudformation"])

MAX_TEMPLATE_BYTES = 256 * 1024

_CFN_TAGS = (
    "!Ref",
    "!Sub",
    "!GetAtt",
    "!Join",
    "!If",
    "!Select",
    "!Split",
    "!FindInMap",
    "!Base64",
    "!Equals",
    "!And",
    "!Or",
    "!Not",
    "!Condition",
    "!Cidr",
    "!ImportValue",
    "!GetAZs",
    "!Transform",
)


class _CfnSafeLoader(yaml.SafeLoader):
    """SafeLoader subclass accepting CloudFormation intrinsic short tags without anchors/aliases/merge keys."""

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise yaml.constructor.ConstructorError(
                None,
                None,
                "YAML anchors/aliases are not allowed",
                event.start_mark,
            )
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                "YAML anchors/aliases are not allowed",
                event.start_mark,
            )
        node = super().compose_node(parent, index)
        if getattr(node, "anchor", None) is not None:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                "YAML anchors/aliases are not allowed",
                node.start_mark,
            )
        return node

    def compose_alias(self, anchor: Any) -> yaml.Node:
        raise yaml.constructor.ConstructorError(
            None,
            None,
            "YAML anchors/aliases are not allowed",
        )

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        for key_node, _value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge" or (
                isinstance(key_node, yaml.ScalarNode)
                and key_node.value == "<<"
                and not key_node.style
            ):
                raise yaml.constructor.ConstructorError(
                    None,
                    None,
                    "YAML anchors/aliases are not allowed",
                    key_node.start_mark,
                )
        super().flatten_mapping(node)


def _cfn_tag_constructor(loader: _CfnSafeLoader, tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        val = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        val = loader.construct_sequence(node)
    elif isinstance(node, yaml.MappingNode):
        val = loader.construct_mapping(node)
    else:
        val = None
    return {f"Fn::{tag_suffix}" if tag_suffix != "Ref" else "Ref": val}


for _tag in _CFN_TAGS:
    _short = _tag.lstrip("!")
    _CfnSafeLoader.add_constructor(
        _tag,
        lambda loader, node, s=_short: _cfn_tag_constructor(loader, s, node),
    )


def _safe_parse_template(template_body: str) -> tuple[dict[str, Any] | None, str | None]:
    """Enforce max 256 KB size and parse JSON/YAML strictly with yaml.safe_load semantics."""
    raw_bytes = template_body.encode("utf-8")
    if len(raw_bytes) > MAX_TEMPLATE_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"TemplateBody exceeds maximum size of {MAX_TEMPLATE_BYTES} bytes (256 KB)",
        )
    stripped = template_body.strip()
    if not stripped:
        return None, "TemplateBody is empty"
    try:
        if stripped.startswith("{"):
            parsed = json.loads(stripped)
        else:
            loader = _CfnSafeLoader(stripped)
            try:
                parsed = loader.get_single_data()
            finally:
                loader.dispose()
    except yaml.constructor.ConstructorError as exc:
        if "YAML anchors/aliases are not allowed" in str(exc):
            raise HTTPException(
                status_code=400,
                detail="YAML anchors/aliases are not allowed",
            )
        return None, f"Template syntax error: {exc}"
    except Exception as exc:
        return None, f"Template syntax error: {exc}"
    if not isinstance(parsed, dict):
        return None, "Template root must be a JSON/YAML object"
    if "Resources" not in parsed or not isinstance(parsed.get("Resources"), dict):
        return None, "Template must contain a 'Resources' mapping"
    return parsed, None


_CFN_NAME_PATTERN = r"^[a-zA-Z][-a-zA-Z0-9]{0,127}$"
_CFN_NAME_RE = re.compile(r"\A[a-zA-Z][-a-zA-Z0-9]{0,127}\Z")


def _validate_cfn_arn(arn: str, region: str, resource_type: str) -> str:
    clean = arn.strip()
    pattern = rf"\Aarn:aws:cloudformation:{re.escape(region)}:{re.escape(settings.account_id)}:{re.escape(resource_type)}/.+\Z"
    if (
        not clean
        or "*" in clean
        or ".." in clean.split("/")
        or "\\" in clean
        or any(ch.isspace() for ch in clean)
        or not re.fullmatch(pattern, clean)
    ):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid CloudFormation {resource_type} ARN: {arn}",
        )
    return clean


def _validate_stack_ref(value: str, region: str) -> str:
    clean = value.strip()
    if not clean:
        raise HTTPException(status_code=400, detail="stackName is required")
    if clean.startswith("arn:"):
        return _validate_cfn_arn(clean, region, "stack")
    if not _CFN_NAME_RE.fullmatch(clean):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid stackName '{clean}': must match {_CFN_NAME_PATTERN} or be a valid CloudFormation stack ARN",
        )
    return clean


def _stack_arn(region: str, stack_name: str) -> str:
    clean = stack_name.strip()
    if clean.startswith("arn:"):
        return _validate_cfn_arn(clean, region, "stack")
    return f"arn:aws:cloudformation:{region}:{settings.account_id}:stack/{clean}/*"


def _stack_set_arn(region: str, stack_set_name: str) -> str:
    clean = stack_set_name.strip()
    if clean.startswith("arn:"):
        return _validate_cfn_arn(clean, region, "stackset")
    return f"arn:aws:cloudformation:{region}:{settings.account_id}:stackset/{clean}:*"


def _changeset_matches_stack(cs: dict[str, Any], stack_ref: str) -> bool:
    return cs.get("StackName") == stack_ref or cs.get("StackId") == stack_ref


def _normalize_cfn_parameters(params: list[Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for p in params:
        if isinstance(p, dict):
            key = p.get("ParameterKey") if "ParameterKey" in p else p.get("parameterKey")
            val = p.get("ParameterValue") if "ParameterValue" in p else p.get("parameterValue")
            if key is not None and val is not None:
                out.append({"ParameterKey": str(key), "ParameterValue": str(val)})
        elif hasattr(p, "ParameterKey") and getattr(p, "ParameterKey") is not None:
            val = getattr(p, "ParameterValue", None)
            if val is None:
                val = getattr(p, "parameterValue", "")
            out.append({"ParameterKey": str(p.ParameterKey), "ParameterValue": str(val)})
        elif hasattr(p, "parameterKey") and getattr(p, "parameterKey") is not None:
            val = getattr(p, "parameterValue", None)
            if val is None:
                val = getattr(p, "ParameterValue", "")
            out.append({"ParameterKey": str(p.parameterKey), "ParameterValue": str(val)})
    return out


def _format_change_set_summary(cs: dict[str, Any]) -> dict[str, Any]:
    return {
        "changeSetId": cs.get("ChangeSetId", ""),
        "changeSetName": cs.get("ChangeSetName", ""),
        "executionStatus": cs.get("ExecutionStatus", ""),
        "status": cs.get("Status", ""),
        "statusReason": cs.get("StatusReason", ""),
        "description": cs.get("Description", ""),
        "creationTime": _iso(cs.get("CreationTime")),
    }


def _enforce_cfn(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="cloudformation.amazonaws.com",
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


def _log_cfn(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="cloudformation.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _client_error_status(err: ClientError) -> int:
    msg = str(err).lower()
    if "does not exist" in msg or "not found" in msg:
        return 404
    if "already exists" in msg:
        return 409
    return 400


def _format_stack_summary(s: dict[str, Any]) -> dict[str, Any]:
    return {
        "stackId": s.get("StackId", ""),
        "stackName": s.get("StackName", ""),
        "stackStatus": s.get("StackStatus", ""),
        "description": s.get("TemplateDescription") or s.get("Description") or "",
        "creationTime": _iso(s.get("CreationTime")),
        "lastUpdatedTime": _iso(s.get("LastUpdatedTime")),
        "deletionTime": _iso(s.get("DeletionTime")),
        "driftStatus": (s.get("DriftInformation") or {}).get("StackDriftStatus"),
    }


def _extract_parsed_params(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    params = parsed.get("Parameters") or {}
    if not isinstance(params, dict):
        return []
    out = []
    for k, v in params.items():
        if isinstance(v, dict):
            out.append(
                {
                    "parameterKey": k,
                    "defaultValue": v.get("Default"),
                    "noEcho": bool(v.get("NoEcho", False)),
                    "description": v.get("Description", ""),
                    "type": v.get("Type", "String"),
                }
            )
    return out


class ValidateTemplateReq(BaseModel):
    templateBody: str = Field(..., max_length=MAX_TEMPLATE_BYTES)


@router.post("/templates/validate")
async def validate_template(body: ValidateTemplateReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:cloudformation:{reg}:{settings.account_id}:*"
    tid = _enforce_cfn(request, "cloudformation:ValidateTemplate", res_arn, reg)
    parsed, err = _safe_parse_template(body.templateBody)
    if err or parsed is None:
        return {
            "valid": False,
            "errors": [err or "Invalid template"],
            "parameters": [],
            "description": "",
            "resourceTypes": [],
            "capabilities": [],
        }

    warnings: list[str] = []
    moto_caps: list[str] = []
    cfn = boto_client("cloudformation", region=reg)
    try:
        resp = cfn.validate_template(TemplateBody=body.templateBody)
        moto_caps = resp.get("Capabilities", [])
    except ClientError as exc:
        msg = exc.response.get("Error", {}).get("Message", str(exc))
        # Moto quirk: raises "Stack with id Parameter <X> not used. does not exist" for unused params
        if "not used" in msg.lower():
            warnings.append(msg)
        else:
            return {
                "valid": False,
                "errors": [msg],
                "parameters": _extract_parsed_params(parsed),
                "description": str(parsed.get("Description", "")),
                "resourceTypes": sorted({str(r.get("Type", "")) for r in parsed["Resources"].values() if isinstance(r, dict) and r.get("Type")}),
                "capabilities": moto_caps,
            }

    res_types = sorted(
        {str(r.get("Type", "")) for r in parsed["Resources"].values() if isinstance(r, dict) and r.get("Type")}
    )
    _log_cfn(request, "ValidateTemplate", res_arn, reg, tid, {"resourceCount": len(parsed["Resources"])})
    return {
        "valid": True,
        "errors": [],
        "warnings": warnings,
        "description": str(parsed.get("Description", "")),
        "parameters": _extract_parsed_params(parsed),
        "resourceCount": len(parsed["Resources"]),
        "resourceTypes": res_types,
        "capabilities": moto_caps,
    }


@router.get("/stacks")
async def list_stacks(request: Request, status: str = "active") -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:cloudformation:{reg}:{settings.account_id}:stack/*"
    tid = _enforce_cfn(request, "cloudformation:ListStacks", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        summaries = cfn.list_stacks().get("StackSummaries", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    mode = status.strip().lower()
    if mode == "active":
        summaries = [s for s in summaries if s.get("StackStatus") != "DELETE_COMPLETE"]
    elif mode == "deleted":
        summaries = [s for s in summaries if s.get("StackStatus") == "DELETE_COMPLETE"]
    elif mode != "all":
        raise HTTPException(status_code=400, detail="status must be one of: active, all, deleted")
    _log_cfn(request, "ListStacks", res_arn, reg, tid, {"status": mode})
    return {"region": reg, "stacks": [_format_stack_summary(s) for s in summaries]}


@router.get("/stacks/{stack_name}")
async def describe_stack(stack_name: str, request: Request, stackId: str = "") -> dict[str, Any]:
    reg = get_req_region(request)
    clean_name = _validate_stack_ref(stack_name, reg)
    lookup = _validate_stack_ref(stackId, reg) if stackId.strip() else clean_name
    res_arn = _stack_arn(reg, lookup)
    tid = _enforce_cfn(request, "cloudformation:DescribeStacks", res_arn, reg)
    _enforce_cfn(request, "cloudformation:DescribeStackResources", res_arn, reg)
    _enforce_cfn(request, "cloudformation:DescribeStackEvents", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        stacks = cfn.describe_stacks(StackName=lookup).get("Stacks", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    if not stacks:
        raise HTTPException(status_code=404, detail=f"Stack '{lookup}' not found")
    s = stacks[0]
    actual_id = s.get("StackId", lookup)
    resources = []
    try:
        for r in cfn.describe_stack_resources(StackName=actual_id).get("StackResources", []):
            resources.append(
                {
                    "logicalResourceId": r.get("LogicalResourceId", ""),
                    "physicalResourceId": r.get("PhysicalResourceId", ""),
                    "resourceType": r.get("ResourceType", ""),
                    "resourceStatus": r.get("ResourceStatus", ""),
                    "resourceStatusReason": r.get("ResourceStatusReason", ""),
                    "timestamp": _iso(r.get("Timestamp")),
                }
            )
    except ClientError:
        pass
    events = []
    try:
        for ev in cfn.describe_stack_events(StackName=actual_id).get("StackEvents", []):
            events.append(
                {
                    "eventId": ev.get("EventId", ""),
                    "logicalResourceId": ev.get("LogicalResourceId", ""),
                    "physicalResourceId": ev.get("PhysicalResourceId", ""),
                    "resourceType": ev.get("ResourceType", ""),
                    "resourceStatus": ev.get("ResourceStatus", ""),
                    "resourceStatusReason": ev.get("ResourceStatusReason", ""),
                    "timestamp": _iso(ev.get("Timestamp")),
                }
            )
    except ClientError:
        pass
    _log_cfn(request, "DescribeStacks", actual_id, reg, tid, {"stackName": s.get("StackName", stack_name)})
    return {
        "stackId": actual_id,
        "stackName": s.get("StackName", stack_name),
        "stackStatus": s.get("StackStatus", ""),
        "description": s.get("Description", ""),
        "creationTime": _iso(s.get("CreationTime")),
        "lastUpdatedTime": _iso(s.get("LastUpdatedTime")),
        "disableRollback": bool(s.get("DisableRollback", False)),
        "enableTerminationProtection": bool(s.get("EnableTerminationProtection", False)),
        "parameters": [
            {"parameterKey": p.get("ParameterKey", ""), "parameterValue": p.get("ParameterValue", "")}
            for p in (s.get("Parameters") or [])
        ],
        "outputs": [
            {
                "outputKey": o.get("OutputKey", ""),
                "outputValue": o.get("OutputValue", ""),
                "description": o.get("Description", ""),
                "exportName": o.get("ExportName"),
            }
            for o in (s.get("Outputs") or [])
        ],
        "tags": s.get("Tags") or [],
        "resources": resources,
        "events": events,
    }


class StackParam(BaseModel):
    parameterKey: str
    parameterValue: str


class CreateStackReq(BaseModel):
    stackName: str
    templateBody: str = Field(..., max_length=MAX_TEMPLATE_BYTES)
    parameters: list[StackParam] = []
    capabilities: list[str] = []
    tags: list[dict[str, str]] = []
    disableRollback: bool = False


@router.post("/stacks")
async def create_stack(body: CreateStackReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.stackName.strip()
    if not name or not _CFN_NAME_RE.fullmatch(name):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid stackName '{name}': must match {_CFN_NAME_PATTERN}",
        )
    res_arn = _stack_arn(reg, name)
    tid = _enforce_cfn(request, "cloudformation:CreateStack", res_arn, reg)
    parsed, err = _safe_parse_template(body.templateBody)
    if err or parsed is None:
        raise HTTPException(status_code=400, detail=err or "Invalid template")
    kw: dict[str, Any] = {
        "StackName": name,
        "TemplateBody": body.templateBody,
        "DisableRollback": body.disableRollback,
    }
    if body.parameters:
        kw["Parameters"] = [
            {"ParameterKey": p.parameterKey, "ParameterValue": p.parameterValue}
            for p in body.parameters
        ]
    if body.capabilities:
        kw["Capabilities"] = body.capabilities
    if body.tags:
        kw["Tags"] = [{"Key": t["key"], "Value": t["value"]} for t in body.tags if "key" in t and "value" in t]
    cfn = boto_client("cloudformation", region=reg)
    try:
        resp = cfn.create_stack(**kw)
        stack_id = resp["StackId"]
        desc = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(request, "CreateStack", stack_id, reg, tid, {"stackName": name})
    return {
        "stackId": stack_id,
        "stackName": name,
        "stackStatus": desc.get("StackStatus", "CREATE_COMPLETE"),
    }


class UpdateStackReq(BaseModel):
    templateBody: str = Field(..., max_length=MAX_TEMPLATE_BYTES)
    parameters: list[StackParam] = []
    capabilities: list[str] = []


@router.put("/stacks/{stack_name}")
async def update_stack(stack_name: str, body: UpdateStackReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    stack_name = _validate_stack_ref(stack_name, reg)
    res_arn = _stack_arn(reg, stack_name)
    tid = _enforce_cfn(request, "cloudformation:UpdateStack", res_arn, reg)
    parsed, err = _safe_parse_template(body.templateBody)
    if err or parsed is None:
        raise HTTPException(status_code=400, detail=err or "Invalid template")
    kw: dict[str, Any] = {
        "StackName": stack_name,
        "TemplateBody": body.templateBody,
    }
    if body.parameters:
        kw["Parameters"] = [
            {"ParameterKey": p.parameterKey, "ParameterValue": p.parameterValue}
            for p in body.parameters
        ]
    if body.capabilities:
        kw["Capabilities"] = body.capabilities
    cfn = boto_client("cloudformation", region=reg)
    try:
        resp = cfn.update_stack(**kw)
        stack_id = resp["StackId"]
        desc = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(request, "UpdateStack", stack_id, reg, tid, {"stackName": stack_name})
    return {
        "stackId": stack_id,
        "stackName": stack_name,
        "stackStatus": desc.get("StackStatus", "UPDATE_COMPLETE"),
    }


@router.delete("/stacks/{stack_name}")
async def delete_stack(stack_name: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    stack_name = _validate_stack_ref(stack_name, reg)
    res_arn = _stack_arn(reg, stack_name)
    tid = _enforce_cfn(request, "cloudformation:DeleteStack", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        # Resolve full StackId first so CloudTrail records the exact ARN
        actual_id = res_arn
        try:
            st = cfn.describe_stacks(StackName=stack_name).get("Stacks", [])
            if st:
                actual_id = st[0].get("StackId", res_arn)
        except ClientError:
            pass
        cfn.delete_stack(StackName=stack_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(request, "DeleteStack", actual_id, reg, tid, {"stackName": stack_name})
    return {"deleted": True, "stackName": stack_name, "stackId": actual_id}


# ---------------------------------------------------------------------------
# Change Sets
# ---------------------------------------------------------------------------


@router.get("/stacks/{stack_name}/change-sets")
async def list_change_sets(stack_name: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    stack_name = _validate_stack_ref(stack_name, reg)
    res_arn = _stack_arn(reg, stack_name)
    tid = _enforce_cfn(request, "cloudformation:ListChangeSets", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        summaries = cfn.list_change_sets(StackName=stack_name).get("Summaries", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    # Moto 5.2.7 ignores StackName filter in list_change_sets; filter explicitly.
    filtered = [s for s in summaries if _changeset_matches_stack(s, stack_name)]
    _log_cfn(request, "ListChangeSets", res_arn, reg, tid, {"stackName": stack_name})
    return {
        "stackName": stack_name,
        "changeSets": [_format_change_set_summary(s) for s in filtered],
    }


class ChangeSetParam(BaseModel):
    parameterKey: str | None = Field(None, min_length=1, max_length=255)
    parameterValue: str | None = Field(None, max_length=4096)
    ParameterKey: str | None = Field(None, min_length=1, max_length=255)
    ParameterValue: str | None = Field(None, max_length=4096)

    @model_validator(mode="after")
    def _check_pair(self) -> "ChangeSetParam":
        key = self.parameterKey if self.parameterKey is not None else self.ParameterKey
        val = self.parameterValue if self.parameterValue is not None else self.ParameterValue
        if key is None or val is None:
            raise ValueError(
                "Each parameter must include parameterKey/parameterValue (or ParameterKey/ParameterValue) strings."
            )
        return self


class CreateChangeSetReq(BaseModel):
    changeSetName: str = Field(..., pattern=_CFN_NAME_PATTERN)
    templateBody: str = Field(..., max_length=MAX_TEMPLATE_BYTES)
    description: str = Field("", max_length=1024)
    parameters: list[ChangeSetParam] = Field(default_factory=list, max_length=100)
    capabilities: list[str] = Field(default_factory=list)
    changeSetType: Literal["CREATE", "UPDATE"] | None = None


@router.post("/stacks/{stack_name}/change-sets")
async def create_change_set(stack_name: str, body: CreateChangeSetReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = _validate_stack_ref(stack_name, reg)
    res_arn = _stack_arn(reg, name)
    tid = _enforce_cfn(request, "cloudformation:CreateChangeSet", res_arn, reg)
    parsed, err = _safe_parse_template(body.templateBody)
    if err or parsed is None:
        raise HTTPException(status_code=400, detail=err or "Invalid template")
    cfn = boto_client("cloudformation", region=reg)
    cs_type = body.changeSetType
    if cs_type is None:
        try:
            cfn.describe_stacks(StackName=name)
            cs_type = "UPDATE"
        except ClientError as exc:
            if "does not exist" in str(exc).lower():
                cs_type = "CREATE"
            else:
                raise HTTPException(status_code=_client_error_status(exc), detail=str(exc))
    kw: dict[str, Any] = {
        "StackName": name,
        "ChangeSetName": body.changeSetName,
        "TemplateBody": body.templateBody,
        "ChangeSetType": cs_type,
    }
    if body.description:
        kw["Description"] = body.description
    norm_params = _normalize_cfn_parameters(body.parameters)
    if norm_params:
        kw["Parameters"] = norm_params
    if body.capabilities:
        kw["Capabilities"] = body.capabilities
    try:
        resp = cfn.create_change_set(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    cs_id = resp.get("Id", "")
    stack_id = resp.get("StackId", "")
    _log_cfn(
        request,
        "CreateChangeSet",
        cs_id or res_arn,
        reg,
        tid,
        {"stackName": name, "changeSetName": body.changeSetName, "changeSetType": cs_type},
    )
    return {
        "changeSetId": cs_id,
        "changeSetName": body.changeSetName,
        "stackId": stack_id,
        "stackName": name,
        "changeSetType": cs_type,
    }


@router.get("/stacks/{stack_name}/change-sets/{change_set_name}")
async def describe_change_set(
    stack_name: str,
    request: Request,
    change_set_name: str = Path(..., pattern=_CFN_NAME_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    stack_name = _validate_stack_ref(stack_name, reg)
    res_arn = _stack_arn(reg, stack_name)
    tid = _enforce_cfn(request, "cloudformation:DescribeChangeSet", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        cs = cfn.describe_change_set(StackName=stack_name, ChangeSetName=change_set_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    if not _changeset_matches_stack(cs, stack_name):
        raise HTTPException(
            status_code=404,
            detail=f"ChangeSet '{change_set_name}' does not exist for stack '{stack_name}'",
        )
    changes = []
    for ch in cs.get("Changes") or []:
        rc = ch.get("ResourceChange") or {}
        changes.append(
            {
                "action": rc.get("Action", ""),
                "logicalResourceId": rc.get("LogicalResourceId", ""),
                "resourceType": rc.get("ResourceType", ""),
                "physicalResourceId": rc.get("PhysicalResourceId"),
                "replacement": rc.get("Replacement"),
            }
        )
    out = _format_change_set_summary(cs)
    out["stackId"] = cs.get("StackId", "")
    out["stackName"] = cs.get("StackName", stack_name)
    out["changes"] = changes
    _log_cfn(
        request,
        "DescribeChangeSet",
        out["changeSetId"] or res_arn,
        reg,
        tid,
        {"stackName": stack_name, "changeSetName": change_set_name},
    )
    return out


@router.post("/stacks/{stack_name}/change-sets/{change_set_name}/execute")
async def execute_change_set(
    stack_name: str,
    request: Request,
    change_set_name: str = Path(..., pattern=_CFN_NAME_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    stack_name = _validate_stack_ref(stack_name, reg)
    res_arn = _stack_arn(reg, stack_name)
    tid = _enforce_cfn(request, "cloudformation:ExecuteChangeSet", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    # Pre-check existence because Moto raises UnboundLocalError on missing change sets.
    try:
        cs = cfn.describe_change_set(StackName=stack_name, ChangeSetName=change_set_name)
        if not _changeset_matches_stack(cs, stack_name):
            raise HTTPException(
                status_code=404,
                detail=f"ChangeSet '{change_set_name}' does not exist for stack '{stack_name}'",
            )
        cs_id = cs.get("ChangeSetId", "")
        cfn.execute_change_set(StackName=stack_name, ChangeSetName=change_set_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(
        request,
        "ExecuteChangeSet",
        cs_id or res_arn,
        reg,
        tid,
        {"stackName": stack_name, "changeSetName": change_set_name},
    )
    return {
        "executed": True,
        "stackName": stack_name,
        "changeSetName": change_set_name,
        "changeSetId": cs_id,
    }


@router.delete("/stacks/{stack_name}/change-sets/{change_set_name}")
async def delete_change_set(
    stack_name: str,
    request: Request,
    change_set_name: str = Path(..., pattern=_CFN_NAME_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    stack_name = _validate_stack_ref(stack_name, reg)
    res_arn = _stack_arn(reg, stack_name)
    tid = _enforce_cfn(request, "cloudformation:DeleteChangeSet", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        cs = cfn.describe_change_set(StackName=stack_name, ChangeSetName=change_set_name)
        if not _changeset_matches_stack(cs, stack_name):
            raise HTTPException(
                status_code=404,
                detail=f"ChangeSet '{change_set_name}' does not exist for stack '{stack_name}'",
            )
        cs_id = cs.get("ChangeSetId", "")
        cfn.delete_change_set(StackName=stack_name, ChangeSetName=change_set_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(
        request,
        "DeleteChangeSet",
        cs_id or res_arn,
        reg,
        tid,
        {"stackName": stack_name, "changeSetName": change_set_name},
    )
    return {
        "deleted": True,
        "stackName": stack_name,
        "changeSetName": change_set_name,
        "changeSetId": cs_id,
    }


# ---------------------------------------------------------------------------
# StackSets
# ---------------------------------------------------------------------------


@router.get("/stacksets")
async def list_stack_sets(
    request: Request,
    status: Literal["ACTIVE", "DELETED"] = "ACTIVE",
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:cloudformation:{reg}:{settings.account_id}:stackset/*"
    tid = _enforce_cfn(request, "cloudformation:ListStackSets", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        summaries = cfn.list_stack_sets(Status=status).get("Summaries", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(request, "ListStackSets", res_arn, reg, tid, {"status": status})
    return {
        "region": reg,
        "stackSets": [
            {
                "stackSetName": s.get("StackSetName", ""),
                "stackSetId": s.get("StackSetId", ""),
                "description": s.get("Description", ""),
                "status": s.get("Status", ""),
                "permissionModel": s.get("PermissionModel", ""),
            }
            for s in summaries
        ],
    }


@router.get("/stacksets/{stack_set_name}")
async def describe_stack_set(
    request: Request,
    stack_set_name: str = Path(..., pattern=_CFN_NAME_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _stack_set_arn(reg, stack_set_name)
    tid = _enforce_cfn(request, "cloudformation:DescribeStackSet", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        ss = cfn.describe_stack_set(StackSetName=stack_set_name).get("StackSet") or {}
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    ss_arn = ss.get("StackSetARN", res_arn)
    _log_cfn(request, "DescribeStackSet", ss_arn, reg, tid, {"stackSetName": stack_set_name})
    return {
        "stackSetName": ss.get("StackSetName", stack_set_name),
        "stackSetId": ss.get("StackSetId", ""),
        "stackSetArn": ss_arn,
        "description": ss.get("Description", ""),
        "status": ss.get("Status", ""),
        "permissionModel": ss.get("PermissionModel", ""),
        "templateBody": ss.get("TemplateBody", ""),
        "parameters": [
            {"parameterKey": p.get("ParameterKey", ""), "parameterValue": p.get("ParameterValue", "")}
            for p in (ss.get("Parameters") or [])
        ],
        "capabilities": ss.get("Capabilities") or [],
    }


class CreateStackSetReq(BaseModel):
    stackSetName: str = Field(..., pattern=_CFN_NAME_PATTERN)
    description: str = Field("", max_length=1024)
    templateBody: str = Field(..., max_length=MAX_TEMPLATE_BYTES)
    capabilities: list[str] = Field(default_factory=list)


@router.post("/stacksets")
async def create_stack_set(body: CreateStackSetReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _stack_set_arn(reg, body.stackSetName)
    tid = _enforce_cfn(request, "cloudformation:CreateStackSet", res_arn, reg)
    parsed, err = _safe_parse_template(body.templateBody)
    if err or parsed is None:
        raise HTTPException(status_code=400, detail=err or "Invalid template")
    kw: dict[str, Any] = {
        "StackSetName": body.stackSetName,
        "TemplateBody": body.templateBody,
    }
    if body.description:
        kw["Description"] = body.description
    if body.capabilities:
        kw["Capabilities"] = body.capabilities
    cfn = boto_client("cloudformation", region=reg)
    try:
        resp = cfn.create_stack_set(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    ss_id = resp.get("StackSetId", "")
    _log_cfn(
        request,
        "CreateStackSet",
        f"arn:aws:cloudformation:{reg}:{settings.account_id}:stackset/{ss_id}" if ss_id else res_arn,
        reg,
        tid,
        {"stackSetName": body.stackSetName},
    )
    return {
        "stackSetName": body.stackSetName,
        "stackSetId": ss_id,
    }


@router.delete("/stacksets/{stack_set_name}")
async def delete_stack_set(
    request: Request,
    stack_set_name: str = Path(..., pattern=_CFN_NAME_PATTERN),
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _stack_set_arn(reg, stack_set_name)
    tid = _enforce_cfn(request, "cloudformation:DeleteStackSet", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        ss = cfn.describe_stack_set(StackSetName=stack_set_name).get("StackSet") or {}
        ss_arn = ss.get("StackSetARN", res_arn)
        ss_id = ss.get("StackSetId", "")
        cfn.delete_stack_set(StackSetName=stack_set_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(request, "DeleteStackSet", ss_arn, reg, tid, {"stackSetName": stack_set_name})
    return {"deleted": True, "stackSetName": stack_set_name, "stackSetId": ss_id}


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


@router.get("/exports")
async def list_exports(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:cloudformation:{reg}:{settings.account_id}:*"
    tid = _enforce_cfn(request, "cloudformation:ListExports", res_arn, reg)
    cfn = boto_client("cloudformation", region=reg)
    try:
        exports = cfn.list_exports().get("Exports", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_cfn(request, "ListExports", res_arn, reg, tid)
    return {
        "region": reg,
        "exports": [
            {
                "name": e.get("Name", ""),
                "value": e.get("Value", ""),
                "exportingStackId": e.get("ExportingStackId", ""),
            }
            for e in exports
        ],
    }
