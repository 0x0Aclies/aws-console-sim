from __future__ import annotations

import ast
import io
import json
import math
import re
import time
import uuid
import zipfile
from datetime import datetime
from typing import Annotated, Any, Literal

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..cloudtrail import record_event
from ..config import settings
from ..db import (
    delete_lambda_source,
    get_lambda_invocation_summary,
    get_lambda_source,
    list_lambda_invocations,
    record_lambda_invocation,
    save_lambda_source,
)
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/lambda", tags=["lambda"])

MAX_LAMBDA_CODE_BYTES = 256 * 1024
MAX_LAMBDA_PAYLOAD_BYTES = 256 * 1024
MAX_LAMBDA_FILENAME_CHARS = 128

_ROLE_ARN_RE = re.compile(
    rf"\Aarn:aws:iam::{re.escape(settings.account_id)}:role/(?!.*\.\.)[^\s*?]+\Z"
)
_ESM_ARN_RE = re.compile(
    rf"\Aarn:aws:(sqs|dynamodb|kinesis):(?P<region>[a-z0-9-]+):{re.escape(settings.account_id)}:(?!.*\.\.)[^\s*?]+\Z"
)
_ALIAS_NAME_RE = r"^[a-zA-Z0-9_-]{1,128}$"
_STATEMENT_ID_RE = r"^[a-zA-Z0-9_-]{1,100}$"
_LAYER_NAME_RE = r"^[a-zA-Z0-9_-]{1,140}$"
_FN_NAME_RE = r"^[a-zA-Z0-9_-]{1,140}$"
_LAMBDA_FN_NAME_RE = re.compile(r"\A[a-zA-Z0-9_-]{1,140}\Z")
_ESM_UUID_RE = re.compile(r"\A[a-zA-Z0-9_-]{1,128}\Z")
_PERM_ACTION_RE = re.compile(r"\Alambda:[A-Za-z*]+\Z")
_PERM_PRINCIPAL_SERVICE_RE = re.compile(r"\A[a-z0-9-]+(?:\.[a-z0-9-]+)*\.amazonaws\.com\Z")
_PERM_PRINCIPAL_ACCT_RE = re.compile(r"\A\d{12}\Z")
_PERM_PRINCIPAL_IAM_ARN_RE = re.compile(
    r"\Aarn:aws:iam::\d{12}:(?:root|(?:user|role)/(?!.*\.\.)[^\s*?]+)\Z"
)
_PERM_SOURCE_ARN_RE = re.compile(r"\Aarn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[^\s]+\Z")

DEFAULT_LAMBDA_CODE = """import json


def lambda_handler(event, context):
    return {
        "statusCode": 200,
        "body": json.dumps({"message": "Hello from simulated Lambda!", "event": event}),
    }
"""

LAMBDA_BLUEPRINTS: list[dict[str, str]] = [
    {
        "id": "python-hello-api",
        "name": "Python Hello API",
        "runtime": "python3.12",
        "handler": "lambda_function.lambda_handler",
        "description": "Minimal HTTP/API Gateway Lambda handler returning a JSON greeting.",
        "filename": "lambda_function.py",
        "code": (
            "import json\n\n\n"
            "def lambda_handler(event, context):\n"
            "    name = (event or {}).get('name', 'world')\n"
            "    return {\n"
            "        'statusCode': 200,\n"
            "        'headers': {'Content-Type': 'application/json'},\n"
            "        'body': json.dumps({'message': f'Hello, {name}!'}),\n"
            "    }\n"
        ),
    },
    {
        "id": "python-sqs-consumer",
        "name": "Python SQS Consumer",
        "runtime": "python3.12",
        "handler": "lambda_function.lambda_handler",
        "description": "Batch processor template for SQS event source mappings.",
        "filename": "lambda_function.py",
        "code": (
            "import json\n\n\n"
            "def lambda_handler(event, context):\n"
            "    records = (event or {}).get('Records', [])\n"
            "    processed = [r.get('messageId') for r in records]\n"
            "    return {\n"
            "        'statusCode': 200,\n"
            "        'batchItemFailures': [],\n"
            "        'body': json.dumps({'processedCount': len(processed), 'messageIds': processed}),\n"
            "    }\n"
        ),
    },
    {
        "id": "nodejs-hello-http",
        "name": "Node.js Hello HTTP",
        "runtime": "nodejs20.x",
        "handler": "index.handler",
        "description": "ES module Node.js 20 Lambda starter for Function URLs and API Gateway.",
        "filename": "index.mjs",
        "code": (
            "export const handler = async (event) => {\n"
            "  return {\n"
            "    statusCode: 200,\n"
            "    headers: { 'Content-Type': 'application/json' },\n"
            "    body: JSON.stringify({ message: 'Hello from Node.js Lambda!', event }),\n"
            "  };\n"
            "};\n"
        ),
    },
    {
        "id": "python-error-demo",
        "name": "Python Error Demo",
        "runtime": "python3.12",
        "handler": "lambda_function.lambda_handler",
        "description": "Testing blueprint demonstrating structured simulated error handling.",
        "filename": "lambda_function.py",
        "code": (
            "import json\n\n\n"
            "def lambda_handler(event, context):\n"
            "    if isinstance(event, dict) and event.get('fail'):\n"
            "        raise RuntimeError('Simulated business logic failure')\n"
            "    return {\n"
            "        'statusCode': 200,\n"
            "        'body': json.dumps({'status': 'ok', 'tip': 'Pass {\"_simulateError\": \"boom\"} to trigger error trace'}),\n"
            "    }\n"
        ),
    },
]


def _fn_arn(region: str, name: str) -> str:
    return f"arn:aws:lambda:{region}:{settings.account_id}:function:{name}"


def _layer_arn(region: str, name: str = "*") -> str:
    return f"arn:aws:lambda:{region}:{settings.account_id}:layer:{name}"


def _esm_arn(region: str, esm_uuid: str = "*") -> str:
    return f"arn:aws:lambda:{region}:{settings.account_id}:event-source-mapping:{esm_uuid}"


def _iso_str(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val)


def _raise_client_error(exc: ClientError) -> None:
    err = exc.response.get("Error") or {}
    code = str(err.get("Code", ""))
    msg = str(err.get("Message") or code or "Lambda service error")
    if "NotFound" in code or code == "NoSuchEntity":
        status = 404
    elif "Conflict" in code or "AlreadyExists" in code:
        status = 409
    else:
        status = 400
    raise HTTPException(status_code=status, detail=msg)


def _can_lambda_secondary(principal: str, action: str, resource_arn: str, region: str) -> bool:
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


def _enforce_pass_role(request: Request, role_arn: str, region: str) -> None:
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
            error_code="AccessDeniedException",
            error_message=f"Denied iam:PassRole on {role_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDeniedException",
                "message": f"User: {principal} is not authorized to perform: iam:PassRole on resource: {role_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )


def _validate_lambda_code(code: str, filename: str) -> None:
    if len(filename) > MAX_LAMBDA_FILENAME_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Filename exceeds maximum length of {MAX_LAMBDA_FILENAME_CHARS} characters",
        )
    if len(code.encode("utf-8")) > MAX_LAMBDA_CODE_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"Code size exceeds maximum of {MAX_LAMBDA_CODE_BYTES} bytes (256 KB)",
        )


def _validate_lambda_payload_size(payload: Any) -> int:
    try:
        raw = json.dumps(payload, default=str).encode("utf-8")
    except Exception:
        raw = str(payload).encode("utf-8")
    return len(raw)


def _normalize_zip_filename(filename: str) -> str:
    raw = (filename or "lambda_function.py").strip()
    if not raw:
        return "lambda_function.py"
    if "\\" in raw or raw.startswith("/"):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename: must be a relative POSIX path without leading '/' or '\\'",
        )
    raw_parts = raw.split("/")
    if any(p == ".." for p in raw_parts):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename: path traversal ('..') is not allowed",
        )
    parts = [p for p in raw_parts if p and p != "."]
    if not parts:
        raise HTTPException(
            status_code=400,
            detail="Invalid filename: path must refer to a file",
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename: control characters are not allowed",
        )
    return "/".join(parts)


def _build_zip_bytes(filename: str, code: str) -> bytes:
    safe_name = _normalize_zip_filename(filename)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(safe_name, code.encode("utf-8"))
    return buf.getvalue()


def _enforce_lambda(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="lambda.amazonaws.com",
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


def _log_lambda(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="lambda.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _format_config(cfg: dict[str, Any]) -> dict[str, Any]:
    env_vars = (cfg.get("Environment") or {}).get("Variables") or {}
    return {
        "functionName": cfg.get("FunctionName", ""),
        "functionArn": cfg.get("FunctionArn", ""),
        "runtime": cfg.get("Runtime", "python3.12"),
        "role": cfg.get("Role", ""),
        "handler": cfg.get("Handler", ""),
        "description": cfg.get("Description", ""),
        "timeout": cfg.get("Timeout", 3),
        "memorySize": cfg.get("MemorySize", 128),
        "codeSize": cfg.get("CodeSize", 0),
        "codeSha256": cfg.get("CodeSha256", ""),
        "state": cfg.get("State", "Active"),
        "lastModified": cfg.get("LastModified", ""),
        "packageType": cfg.get("PackageType", "Zip"),
        "architectures": cfg.get("Architectures", ["x86_64"]),
        "environment": env_vars,
    }


def _inspect_python_handler(source_code: str, handler: str, runtime: str) -> tuple[str | None, str | None]:
    """Static AST check only (NEVER executes untrusted code on the host).

    Returns (error_type, error_message) if syntax error or missing handler is detected.
    """
    if not runtime.startswith("python"):
        return None, None
    handler_fn = handler.rsplit(".", 1)[-1] if "." in handler else handler
    try:
        tree = ast.parse(source_code)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        detail = f"{exc.msg} (line {exc.lineno})" if isinstance(exc, SyntaxError) else str(exc)
        return "Runtime.UserCodeSyntaxError", f"{type(exc).__name__}: {detail}"

    defined = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    if handler_fn and handler_fn not in defined:
        return (
            "Runtime.HandlerNotFound",
            f"Handler '{handler_fn}' missing on module '{handler.rsplit('.', 1)[0] if '.' in handler else 'lambda_function'}'",
        )
    return None, None


def invoke_lambda_simulated(
    *,
    region: str,
    function_name: str,
    payload: Any = None,
    invocation_type: str = "RequestResponse",
) -> dict[str, Any]:
    """Safe, Docker-free simulated Lambda invocation backed by Moto metadata + SQLite logs.

    NEVER spawns Docker containers and NEVER exec()s untrusted user code on the host.
    """
    started = time.perf_counter()
    req_payload = payload if payload is not None else {}
    if _validate_lambda_payload_size(req_payload) > MAX_LAMBDA_PAYLOAD_BYTES:
        raise ClientError(
            {
                "Error": {
                    "Code": "RequestEntityTooLargeException",
                    "Message": f"Payload size exceeds maximum of {MAX_LAMBDA_PAYLOAD_BYTES} bytes (256 KB)",
                }
            },
            "Invoke",
        )
    lam = boto_client("lambda", region=region)
    cfg = lam.get_function_configuration(FunctionName=function_name)
    req_id = str(uuid.uuid4())
    mem_size = int(cfg.get("MemorySize", 128))
    if invocation_type == "DryRun":
        return {
            "statusCode": 204,
            "functionError": None,
            "requestId": req_id,
            "executedVersion": "$LATEST",
            "durationMs": 0.0,
            "billedDurationMs": 0,
            "memorySize": mem_size,
            "maxMemoryUsed": 0,
            "payload": None,
            "logOutput": "",
            "executionMode": "simulated",
        }
    src = get_lambda_source(region, function_name)
    source_code = src["sourceCode"] if src else DEFAULT_LAMBDA_CODE
    runtime = cfg.get("Runtime", "python3.12")
    handler = cfg.get("Handler", "lambda_function.lambda_handler")
    env_vars = (cfg.get("Environment") or {}).get("Variables") or {}

    err_type, err_msg = _inspect_python_handler(source_code, handler, runtime)
    if not err_type and isinstance(req_payload, dict) and req_payload.get("_simulateError"):
        err_type = "SimulatedFunctionError"
        err_msg = str(req_payload["_simulateError"])

    is_error = err_type is not None
    function_error: str | None = "Unhandled" if is_error else None
    status_code = 202 if invocation_type == "Event" else 200

    if invocation_type == "Event":
        response_payload: dict[str, Any] = {}
    elif is_error:
        response_payload = {
            "errorType": err_type,
            "errorMessage": err_msg,
            "requestId": req_id,
            "stackTrace": [f'File "{src["filename"] if src else "lambda_function.py"}", handler "{handler}"'],
        }
    else:
        response_payload = {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(
                {
                    "message": f"Simulated execution of {function_name} succeeded",
                    "functionName": function_name,
                    "handler": handler,
                    "runtime": runtime,
                    "requestId": req_id,
                    "input": req_payload,
                    "envKeys": sorted(env_vars.keys()),
                }
            ),
            "simulated": True,
        }

    elapsed_ms = max(round((time.perf_counter() - started) * 1000.0 + 4.2, 2), 1.0)
    billed_ms = int(math.ceil(elapsed_ms))
    max_mem = min(mem_size, max(32, int(mem_size * 0.42)))

    log_lines = [
        f"START RequestId: {req_id} Version: $LATEST",
        f"[SIM] Invoking {function_name} ({runtime}, handler={handler}) without Docker",
        f"[SIM] Event keys: {list(req_payload.keys()) if isinstance(req_payload, dict) else type(req_payload).__name__}",
    ]
    if is_error:
        log_lines.append(f"[ERROR] {err_type}: {err_msg}")
    else:
        log_lines.append(f"[INFO] Completed simulated handler {handler} with statusCode=200")
    log_lines.extend(
        [
            f"END RequestId: {req_id}",
            (
                f"REPORT RequestId: {req_id}\tDuration: {elapsed_ms:.2f} ms\t"
                f"Billed Duration: {billed_ms} ms\tMemory Size: {mem_size} MB\t"
                f"Max Memory Used: {max_mem} MB"
            ),
        ]
    )
    log_output = "\n".join(log_lines)

    record_lambda_invocation(
        invocation_id=req_id,
        region=region,
        function_name=function_name,
        status_code=status_code,
        is_error=is_error,
        duration_ms=elapsed_ms,
        request_payload=req_payload,
        response_payload=response_payload,
        log_output=log_output,
    )

    return {
        "statusCode": status_code,
        "functionError": function_error,
        "requestId": req_id,
        "executedVersion": "$LATEST",
        "durationMs": elapsed_ms,
        "billedDurationMs": billed_ms,
        "memorySize": mem_size,
        "maxMemoryUsed": max_mem,
        "payload": response_payload,
        "logOutput": log_output,
        "executionMode": "simulated",
    }


@router.get("/dashboard")
async def lambda_dashboard(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    principal = get_req_principal(request)
    tid = _enforce_lambda(request, "lambda:ListFunctions", _fn_arn(reg, "*"), reg)
    lam = boto_client("lambda", region=reg)
    try:
        raw_fns = lam.list_functions().get("Functions", [])
    except ClientError as e:
        _raise_client_error(e)

    runtimes: dict[str, int] = {}
    total_code_bytes = 0
    for fn in raw_fns:
        rt = str(fn.get("Runtime") or "unknown")
        runtimes[rt] = runtimes.get(rt, 0) + 1
        total_code_bytes += int(fn.get("CodeSize") or 0)

    layers_count: int | None = None
    if _can_lambda_secondary(principal, "lambda:ListLayers", _layer_arn(reg, "*"), reg):
        try:
            layers_count = len(lam.list_layers().get("Layers", []))
        except ClientError:
            layers_count = None

    esm_count: int | None = None
    if _can_lambda_secondary(principal, "lambda:ListEventSourceMappings", _esm_arn(reg, "*"), reg):
        try:
            esm_count = len(lam.list_event_source_mappings().get("EventSourceMappings", []))
        except ClientError:
            esm_count = None

    inv_summary = get_lambda_invocation_summary(reg, limit=10)
    _log_lambda(request, "ListFunctions", _fn_arn(reg, "*"), reg, tid, {"dashboard": True})
    return {
        "region": reg,
        "functionCount": len(raw_fns),
        "totalCodeBytes": total_code_bytes,
        "layersCount": layers_count,
        "eventSourceMappingsCount": esm_count,
        "runtimes": runtimes,
        "recentInvocations": inv_summary["recentInvocations"],
        "totalInvocations": inv_summary["totalInvocations"],
        "errorInvocations": inv_summary["errorInvocations"],
    }


@router.get("/blueprints")
async def list_blueprints() -> dict[str, Any]:
    return {"blueprints": LAMBDA_BLUEPRINTS}


@router.get("/functions")
async def list_functions(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_lambda(request, "lambda:ListFunctions", _fn_arn(reg, "*"), reg)
    lam = boto_client("lambda", region=reg)
    try:
        fns = [_format_config(f) for f in lam.list_functions().get("Functions", [])]
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_lambda(request, "ListFunctions", _fn_arn(reg, "*"), reg, tid)
    return {"region": reg, "functions": fns}


@router.get("/functions/{function_name}")
async def get_function(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:GetFunction", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.get_function(FunctionName=function_name)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    detail = _format_config(resp["Configuration"])
    src = get_lambda_source(reg, function_name)
    detail["codeSummary"] = {
        "repositoryType": (resp.get("Code") or {}).get("RepositoryType", "S3"),
        "codeSize": detail["codeSize"],
        "codeSha256": detail["codeSha256"],
        "filename": src["filename"] if src else "lambda_function.py",
        "sourceCode": src["sourceCode"] if src else DEFAULT_LAMBDA_CODE,
        "updatedAt": src["updatedAt"] if src else detail["lastModified"],
        "executionMode": "simulated",
    }
    detail["recentInvocations"] = list_lambda_invocations(reg, function_name, limit=10)
    _log_lambda(request, "GetFunction", arn, reg, tid)
    return detail


class CreateFunctionReq(BaseModel):
    functionName: str = Field(..., min_length=1, max_length=140, pattern=_FN_NAME_RE)
    runtime: str = "python3.12"
    roleArn: str = Field(..., min_length=1, max_length=2048)
    handler: str = "lambda_function.lambda_handler"
    description: str = Field("", max_length=512)
    timeout: int = Field(3, ge=1, le=900)
    memorySize: int = Field(128, ge=128, le=10240)
    architectures: list[Literal["x86_64", "arm64"]] | None = None
    environment: dict[str, str] = {}
    code: str = ""
    filename: str = "lambda_function.py"


@router.post("/functions")
async def create_function(body: CreateFunctionReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, body.functionName)
    tid = _enforce_lambda(request, "lambda:CreateFunction", arn, reg)
    _enforce_pass_role(request, body.roleArn, reg)
    code_str = body.code if body.code.strip() else DEFAULT_LAMBDA_CODE
    filename = _normalize_zip_filename(body.filename)
    _validate_lambda_code(code_str, filename)
    zip_bytes = _build_zip_bytes(filename, code_str)
    lam = boto_client("lambda", region=reg)
    try:
        kwargs: dict[str, Any] = {
            "FunctionName": body.functionName,
            "Runtime": body.runtime,
            "Role": body.roleArn,
            "Handler": body.handler,
            "Code": {"ZipFile": zip_bytes},
            "Description": body.description,
            "Timeout": body.timeout,
            "MemorySize": body.memorySize,
        }
        if body.architectures:
            kwargs["Architectures"] = list(dict.fromkeys(body.architectures))
        if body.environment:
            kwargs["Environment"] = {"Variables": body.environment}
        created = lam.create_function(**kwargs)
    except ClientError as e:
        _raise_client_error(e)
    save_lambda_source(reg, body.functionName, filename, code_str)
    _log_lambda(request, "CreateFunction", created["FunctionArn"], reg, tid, {"functionName": body.functionName})
    return _format_config(created)


class UpdateConfigReq(BaseModel):
    description: str | None = Field(None, max_length=512)
    runtime: str | None = None
    handler: str | None = None
    roleArn: str | None = None
    timeout: int | None = Field(None, ge=1, le=900)
    memorySize: int | None = Field(None, ge=128, le=10240)
    environment: dict[str, str] | None = None


@router.put("/functions/{function_name}/configuration")
async def update_function_configuration(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: UpdateConfigReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:UpdateFunctionConfiguration", arn, reg)
    if body.roleArn is not None:
        _enforce_pass_role(request, body.roleArn, reg)
    lam = boto_client("lambda", region=reg)
    kwargs: dict[str, Any] = {"FunctionName": function_name}
    if body.description is not None:
        kwargs["Description"] = body.description
    if body.runtime is not None:
        kwargs["Runtime"] = body.runtime
    if body.handler is not None:
        kwargs["Handler"] = body.handler
    if body.roleArn is not None:
        kwargs["Role"] = body.roleArn
    if body.timeout is not None:
        kwargs["Timeout"] = body.timeout
    if body.memorySize is not None:
        kwargs["MemorySize"] = body.memorySize
    if body.environment is not None:
        kwargs["Environment"] = {"Variables": body.environment}
    try:
        updated = lam.update_function_configuration(**kwargs)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "UpdateFunctionConfiguration", arn, reg, tid, {"functionName": function_name})
    return _format_config(updated)


class UpdateCodeReq(BaseModel):
    code: str
    filename: str = "lambda_function.py"


@router.put("/functions/{function_name}/code")
async def update_function_code(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: UpdateCodeReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:UpdateFunctionCode", arn, reg)
    filename = _normalize_zip_filename(body.filename)
    _validate_lambda_code(body.code, filename)
    zip_bytes = _build_zip_bytes(filename, body.code)
    lam = boto_client("lambda", region=reg)
    try:
        updated = lam.update_function_code(FunctionName=function_name, ZipFile=zip_bytes)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    save_lambda_source(reg, function_name, filename, body.code)
    _log_lambda(request, "UpdateFunctionCode", arn, reg, tid, {"functionName": function_name})
    return _format_config(updated)


@router.delete("/functions/{function_name}")
async def delete_function(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:DeleteFunction", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        lam.delete_function(FunctionName=function_name)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    delete_lambda_source(reg, function_name)
    _log_lambda(request, "DeleteFunction", arn, reg, tid, {"functionName": function_name})
    return {"deleted": True, "functionName": function_name}


class InvokeReq(BaseModel):
    payload: Any = {}
    invocationType: Literal["RequestResponse", "Event", "DryRun"] = "RequestResponse"


@router.post("/functions/{function_name}/invoke")
async def invoke_function(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: InvokeReq,
    request: Request,
) -> Any:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:InvokeFunction", arn, reg)
    if _validate_lambda_payload_size(body.payload) > MAX_LAMBDA_PAYLOAD_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"Payload size exceeds maximum of {MAX_LAMBDA_PAYLOAD_BYTES} bytes (256 KB)",
        )
    try:
        res = invoke_lambda_simulated(
            region=reg,
            function_name=function_name,
            payload=body.payload,
            invocation_type=body.invocationType,
        )
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_lambda(request, "Invoke", arn, reg, tid, {"functionName": function_name, "invocationType": body.invocationType})
    if body.invocationType == "DryRun":
        return Response(status_code=204)
    return res


@router.get("/functions/{function_name}/invocations")
async def get_invocations(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
    limit: int = 20,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    _enforce_lambda(request, "lambda:GetFunction", arn, reg)
    return {"functionName": function_name, "invocations": list_lambda_invocations(reg, function_name, limit=limit)}


# --- Versions ---

def _format_version(v: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": v.get("Version", ""),
        "functionArn": v.get("FunctionArn", ""),
        "description": v.get("Description", ""),
        "runtime": v.get("Runtime", ""),
        "handler": v.get("Handler", ""),
        "codeSize": int(v.get("CodeSize") or 0),
        "codeSha256": v.get("CodeSha256", ""),
        "lastModified": _iso_str(v.get("LastModified")) or "",
    }


@router.get("/functions/{function_name}/versions")
async def list_versions(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:ListVersionsByFunction", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.list_versions_by_function(FunctionName=function_name)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "ListVersionsByFunction", arn, reg, tid, {"functionName": function_name})
    return {
        "functionName": function_name,
        "versions": [_format_version(v) for v in resp.get("Versions", [])],
    }


class PublishVersionReq(BaseModel):
    description: str = Field("", max_length=256)


@router.post("/functions/{function_name}/versions")
async def publish_version(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
    body: PublishVersionReq = PublishVersionReq(),
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:PublishVersion", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.publish_version(FunctionName=function_name, Description=body.description)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "PublishVersion",
        resp.get("FunctionArn", arn),
        reg,
        tid,
        {"functionName": function_name, "version": resp.get("Version", "")},
    )
    return _format_version(resp)


# --- Aliases ---

def _format_alias(a: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": a.get("Name", ""),
        "aliasArn": a.get("AliasArn", ""),
        "functionVersion": a.get("FunctionVersion", ""),
        "description": a.get("Description", ""),
    }


@router.get("/functions/{function_name}/aliases")
async def list_aliases(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:ListAliases", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.list_aliases(FunctionName=function_name)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "ListAliases", arn, reg, tid, {"functionName": function_name})
    return {
        "functionName": function_name,
        "aliases": [_format_alias(a) for a in resp.get("Aliases", [])],
    }


class CreateAliasReq(BaseModel):
    name: str = Field(..., pattern=_ALIAS_NAME_RE)
    functionVersion: str = Field(..., min_length=1, max_length=64)
    description: str = Field("", max_length=256)


@router.post("/functions/{function_name}/aliases")
async def create_alias(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: CreateAliasReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:CreateAlias", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.create_alias(
            FunctionName=function_name,
            Name=body.name,
            FunctionVersion=body.functionVersion,
            Description=body.description,
        )
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "CreateAlias",
        resp.get("AliasArn", arn),
        reg,
        tid,
        {"functionName": function_name, "alias": body.name, "version": body.functionVersion},
    )
    return _format_alias(resp)


class UpdateAliasReq(BaseModel):
    functionVersion: str = Field(..., min_length=1, max_length=64)
    description: str = Field("", max_length=256)


@router.put("/functions/{function_name}/aliases/{alias_name}")
async def update_alias(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    alias_name: Annotated[str, Path(pattern=_ALIAS_NAME_RE)],
    body: UpdateAliasReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:UpdateAlias", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.update_alias(
            FunctionName=function_name,
            Name=alias_name,
            FunctionVersion=body.functionVersion,
            Description=body.description,
        )
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "UpdateAlias",
        resp.get("AliasArn", arn),
        reg,
        tid,
        {"functionName": function_name, "alias": alias_name, "version": body.functionVersion},
    )
    return _format_alias(resp)


@router.delete("/functions/{function_name}/aliases/{alias_name}")
async def delete_alias(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    alias_name: Annotated[str, Path(pattern=_ALIAS_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:DeleteAlias", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        lam.delete_alias(FunctionName=function_name, Name=alias_name)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "DeleteAlias",
        arn,
        reg,
        tid,
        {"functionName": function_name, "alias": alias_name},
    )
    return {"deleted": True, "functionName": function_name, "name": alias_name}


# --- Function URL ---

@router.get("/functions/{function_name}/url")
async def get_function_url(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:GetFunctionUrlConfig", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.get_function_url_config(FunctionName=function_name)
    except ClientError as e:
        code = (e.response.get("Error") or {}).get("Code", "")
        if "NotFound" in code:
            _log_lambda(request, "GetFunctionUrlConfig", arn, reg, tid, {"configured": False})
            return {
                "functionName": function_name,
                "configured": False,
                "functionUrl": None,
                "authType": None,
                "cors": None,
                "creationTime": None,
            }
        _raise_client_error(e)
    _log_lambda(request, "GetFunctionUrlConfig", arn, reg, tid, {"configured": True})
    return {
        "functionName": function_name,
        "configured": True,
        "functionUrl": resp.get("FunctionUrl"),
        "authType": resp.get("AuthType"),
        "cors": resp.get("Cors"),
        "creationTime": _iso_str(resp.get("CreationTime")),
    }


CorsItem = Annotated[str, Field(min_length=1, max_length=256)]


class FunctionUrlCorsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    AllowOrigins: list[CorsItem] | None = Field(None, max_length=100)
    AllowMethods: list[Annotated[str, Field(min_length=1, max_length=16)]] | None = Field(None, max_length=20)
    AllowHeaders: list[CorsItem] | None = Field(None, max_length=100)
    ExposeHeaders: list[CorsItem] | None = Field(None, max_length=100)
    AllowCredentials: bool | None = None
    MaxAge: int | None = Field(None, ge=0, le=86400)


class FunctionUrlReq(BaseModel):
    authType: Literal["NONE", "AWS_IAM"] = "NONE"
    cors: FunctionUrlCorsConfig | None = None


@router.put("/functions/{function_name}/url")
async def upsert_function_url(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: FunctionUrlReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    principal = get_req_principal(request)
    can_create = _can_lambda_secondary(principal, "lambda:CreateFunctionUrlConfig", arn, reg)
    can_update = _can_lambda_secondary(principal, "lambda:UpdateFunctionUrlConfig", arn, reg)
    if not can_create and not can_update:
        _enforce_lambda(request, "lambda:CreateFunctionUrlConfig", arn, reg)

    lam = boto_client("lambda", region=reg)
    exists = False
    try:
        lam.get_function_url_config(FunctionName=function_name)
        exists = True
    except ClientError as e:
        code = (e.response.get("Error") or {}).get("Code", "")
        if "NotFound" not in code:
            _raise_client_error(e)

    action = "lambda:UpdateFunctionUrlConfig" if exists else "lambda:CreateFunctionUrlConfig"
    event_name = "UpdateFunctionUrlConfig" if exists else "CreateFunctionUrlConfig"
    tid = _enforce_lambda(request, action, arn, reg)

    kwargs: dict[str, Any] = {"FunctionName": function_name, "AuthType": body.authType}
    cors_payload = body.cors.model_dump(exclude_none=True) if body.cors is not None else None
    if cors_payload is not None:
        kwargs["Cors"] = cors_payload
    try:
        if exists:
            resp = lam.update_function_url_config(**kwargs)
            # Moto 5.x skips empty Cors={} updates due to a truthiness check.
            if cors_payload == {} and resp.get("Cors"):
                lam.delete_function_url_config(FunctionName=function_name)
                resp = lam.create_function_url_config(**kwargs)
        else:
            resp = lam.create_function_url_config(**kwargs)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, event_name, arn, reg, tid, {"functionName": function_name, "authType": body.authType})
    return {
        "functionName": function_name,
        "configured": True,
        "functionUrl": resp.get("FunctionUrl"),
        "authType": resp.get("AuthType"),
        "cors": resp.get("Cors"),
        "creationTime": _iso_str(resp.get("CreationTime")),
    }


@router.delete("/functions/{function_name}/url")
async def delete_function_url(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:DeleteFunctionUrlConfig", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        lam.delete_function_url_config(FunctionName=function_name)
    except ClientError as e:
        code = (e.response.get("Error") or {}).get("Code", "")
        if "NotFound" not in code:
            _raise_client_error(e)
    _log_lambda(request, "DeleteFunctionUrlConfig", arn, reg, tid, {"functionName": function_name})
    return {"deleted": True, "functionName": function_name}


# --- Resource-Based Policy (Permissions) ---

@router.get("/functions/{function_name}/policy")
async def get_function_policy(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:GetPolicy", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.get_policy(FunctionName=function_name)
    except ClientError as e:
        code = (e.response.get("Error") or {}).get("Code", "")
        if "NotFound" in code:
            _log_lambda(request, "GetPolicy", arn, reg, tid, {"hasPolicy": False})
            return {"functionName": function_name, "hasPolicy": False, "policy": None, "statements": []}
        _raise_client_error(e)

    raw_policy = resp.get("Policy") or "{}"
    try:
        policy_doc = json.loads(raw_policy) if isinstance(raw_policy, str) else raw_policy
    except Exception:
        policy_doc = {}
    stmts = policy_doc.get("Statement", []) if isinstance(policy_doc, dict) else []
    if isinstance(stmts, dict):
        stmts = [stmts]
    _log_lambda(request, "GetPolicy", arn, reg, tid, {"hasPolicy": True})
    return {
        "functionName": function_name,
        "hasPolicy": True,
        "policy": policy_doc,
        "statements": stmts,
    }


class AddPermissionReq(BaseModel):
    statementId: str = Field(..., pattern=_STATEMENT_ID_RE)
    action: str = Field("lambda:InvokeFunction", min_length=1, max_length=128)
    principal: str = Field(..., min_length=1, max_length=256)
    sourceArn: str | None = Field(None, max_length=512)

    @field_validator("action")
    @classmethod
    def _validate_action(cls, v: str) -> str:
        if not _PERM_ACTION_RE.fullmatch(v):
            raise ValueError("action must match lambda:<Action> or lambda:*")
        return v

    @field_validator("principal")
    @classmethod
    def _validate_principal(cls, v: str) -> str:
        if (
            v == "*"
            or _PERM_PRINCIPAL_SERVICE_RE.fullmatch(v)
            or _PERM_PRINCIPAL_ACCT_RE.fullmatch(v)
            or _PERM_PRINCIPAL_IAM_ARN_RE.fullmatch(v)
        ):
            return v
        raise ValueError(
            "principal must be '*', '*.amazonaws.com', a 12-digit account ID, "
            "or arn:aws:iam::<12-digit>:(root|user/<name>|role/<name>)"
        )

    @field_validator("sourceArn")
    @classmethod
    def _validate_source_arn(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if not _PERM_SOURCE_ARN_RE.fullmatch(v):
            raise ValueError("sourceArn must be a well-formed arn: with no whitespace or newlines")
        return v


@router.post("/functions/{function_name}/policy/statements")
async def add_function_permission(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: AddPermissionReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:AddPermission", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        existing = lam.get_policy(FunctionName=function_name)
        doc = json.loads(existing.get("Policy") or "{}")
        stmts = doc.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]
        if any(s.get("Sid") == body.statementId for s in stmts if isinstance(s, dict)):
            raise HTTPException(
                status_code=409,
                detail=f"The statement id ({body.statementId}) provided already exists.",
            )
    except ClientError as e:
        code = (e.response.get("Error") or {}).get("Code", "")
        if "NotFound" not in code:
            _raise_client_error(e)

    kwargs: dict[str, Any] = {
        "FunctionName": function_name,
        "StatementId": body.statementId,
        "Action": body.action,
        "Principal": body.principal,
    }
    if body.sourceArn and body.sourceArn.strip():
        kwargs["SourceArn"] = body.sourceArn.strip()
    try:
        resp = lam.add_permission(**kwargs)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "AddPermission",
        arn,
        reg,
        tid,
        {"functionName": function_name, "statementId": body.statementId, "principal": body.principal},
    )
    raw_stmt = resp.get("Statement") or "{}"
    try:
        stmt_obj = json.loads(raw_stmt) if isinstance(raw_stmt, str) else raw_stmt
    except Exception:
        stmt_obj = {}
    return {"functionName": function_name, "statement": stmt_obj}


@router.delete("/functions/{function_name}/policy/statements/{statement_id}")
async def remove_function_permission(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    statement_id: Annotated[str, Path(pattern=_STATEMENT_ID_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:RemovePermission", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        lam.remove_permission(FunctionName=function_name, StatementId=statement_id)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "RemovePermission",
        arn,
        reg,
        tid,
        {"functionName": function_name, "statementId": statement_id},
    )
    return {"deleted": True, "functionName": function_name, "statementId": statement_id}


# --- Concurrency ---

@router.get("/functions/{function_name}/concurrency")
async def get_function_concurrency(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:GetFunctionConcurrency", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.get_function_concurrency(FunctionName=function_name)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "GetFunctionConcurrency", arn, reg, tid, {"functionName": function_name})
    return {
        "functionName": function_name,
        "reservedConcurrentExecutions": resp.get("ReservedConcurrentExecutions"),
    }


class PutConcurrencyReq(BaseModel):
    reservedConcurrentExecutions: int = Field(..., ge=0, le=1000)


@router.put("/functions/{function_name}/concurrency")
async def put_function_concurrency(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: PutConcurrencyReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:PutFunctionConcurrency", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.put_function_concurrency(
            FunctionName=function_name,
            ReservedConcurrentExecutions=body.reservedConcurrentExecutions,
        )
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "PutFunctionConcurrency",
        arn,
        reg,
        tid,
        {"functionName": function_name, "reservedConcurrentExecutions": body.reservedConcurrentExecutions},
    )
    return {
        "functionName": function_name,
        "reservedConcurrentExecutions": resp.get("ReservedConcurrentExecutions"),
    }


@router.delete("/functions/{function_name}/concurrency")
async def delete_function_concurrency(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:DeleteFunctionConcurrency", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        lam.delete_function_concurrency(FunctionName=function_name)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "DeleteFunctionConcurrency", arn, reg, tid, {"functionName": function_name})
    return {"deleted": True, "functionName": function_name, "reservedConcurrentExecutions": None}


# --- Function Tags ---

@router.get("/functions/{function_name}/tags")
async def list_function_tags(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    tid = _enforce_lambda(request, "lambda:ListTags", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.list_tags(Resource=arn)
    except ClientError as e:
        _raise_client_error(e)
    tags_map = resp.get("Tags") or {}
    _log_lambda(request, "ListTags", arn, reg, tid, {"functionName": function_name})
    return {
        "functionName": function_name,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(tags_map.items())],
    }


class TagItem(BaseModel):
    Key: str = Field(..., min_length=1, max_length=128)
    Value: str = Field("", max_length=256)


class SyncTagsReq(BaseModel):
    tags: list[TagItem] = Field(default_factory=list, max_length=50)


@router.put("/functions/{function_name}/tags")
async def sync_function_tags(
    function_name: Annotated[str, Path(pattern=_FN_NAME_RE)],
    body: SyncTagsReq,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _fn_arn(reg, function_name)
    list_tid = _enforce_lambda(request, "lambda:ListTags", arn, reg)
    new_map = {t.Key: t.Value for t in body.tags}
    tag_tid: str | None = None
    if new_map:
        tag_tid = _enforce_lambda(request, "lambda:TagResource", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        existing_map = (lam.list_tags(Resource=arn)).get("Tags") or {}
    except ClientError as e:
        _raise_client_error(e)
    removed_keys = [k for k in existing_map if k not in new_map]
    untag_tid: str | None = None
    if removed_keys:
        untag_tid = _enforce_lambda(request, "lambda:UntagResource", arn, reg)
    try:
        if removed_keys:
            lam.untag_resource(Resource=arn, TagKeys=removed_keys)
        if new_map:
            lam.tag_resource(Resource=arn, Tags=new_map)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "ListTags", arn, reg, list_tid, {"functionName": function_name})
    if removed_keys:
        _log_lambda(request, "UntagResource", arn, reg, untag_tid, {"functionName": function_name, "tagKeys": removed_keys})
    if new_map:
        _log_lambda(request, "TagResource", arn, reg, tag_tid, {"functionName": function_name, "tagCount": len(new_map)})
    return {
        "functionName": function_name,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(new_map.items())],
    }


# --- Layers ---

def _format_layer_summary(layer: dict[str, Any]) -> dict[str, Any]:
    latest = layer.get("LatestMatchingVersion") or {}
    return {
        "layerName": layer.get("LayerName", ""),
        "layerArn": layer.get("LayerArn", ""),
        "latestVersion": int(latest.get("Version") or 0),
        "latestVersionArn": latest.get("LayerVersionArn", ""),
        "description": latest.get("Description", ""),
        "compatibleRuntimes": list(latest.get("CompatibleRuntimes") or []),
        "createdDate": _iso_str(latest.get("CreatedDate")) or "",
    }


def _format_layer_version(v: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": int(v.get("Version") or 0),
        "layerVersionArn": v.get("LayerVersionArn", ""),
        "description": v.get("Description", ""),
        "compatibleRuntimes": list(v.get("CompatibleRuntimes") or []),
        "createdDate": _iso_str(v.get("CreatedDate")) or "",
    }


@router.get("/layers")
async def list_layers(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _layer_arn(reg, "*")
    tid = _enforce_lambda(request, "lambda:ListLayers", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.list_layers()
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "ListLayers", arn, reg, tid)
    return {
        "region": reg,
        "layers": [_format_layer_summary(l) for l in resp.get("Layers", [])],
    }


@router.get("/layers/{layer_name}/versions")
async def list_layer_versions(
    layer_name: Annotated[str, Path(pattern=_LAYER_NAME_RE)],
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _layer_arn(reg, layer_name)
    tid = _enforce_lambda(request, "lambda:ListLayerVersions", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.list_layer_versions(LayerName=layer_name)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "ListLayerVersions", arn, reg, tid, {"layerName": layer_name})
    return {
        "layerName": layer_name,
        "versions": [_format_layer_version(v) for v in resp.get("LayerVersions", [])],
    }


class PublishLayerReq(BaseModel):
    layerName: str = Field(..., pattern=_LAYER_NAME_RE)
    description: str = Field("", max_length=256)
    compatibleRuntimes: list[str] = Field(default_factory=list, max_length=15)
    filename: str = "helper.py"
    code: str = ""


@router.post("/layers")
async def publish_layer_version(body: PublishLayerReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _layer_arn(reg, body.layerName)
    tid = _enforce_lambda(request, "lambda:PublishLayerVersion", arn, reg)
    filename = _normalize_zip_filename(body.filename or "helper.py")
    code_str = body.code if body.code else "# Simulated Lambda layer helper\n"
    _validate_lambda_code(code_str, filename)
    zip_bytes = _build_zip_bytes(filename, code_str)
    lam = boto_client("lambda", region=reg)
    kwargs: dict[str, Any] = {
        "LayerName": body.layerName,
        "Description": body.description,
        "Content": {"ZipFile": zip_bytes},
    }
    if body.compatibleRuntimes:
        kwargs["CompatibleRuntimes"] = body.compatibleRuntimes
    try:
        resp = lam.publish_layer_version(**kwargs)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "PublishLayerVersion",
        resp.get("LayerVersionArn", arn),
        reg,
        tid,
        {"layerName": body.layerName, "version": resp.get("Version", 0)},
    )
    return _format_layer_version(resp)


@router.delete("/layers/{layer_name}/versions/{version_number}")
async def delete_layer_version(
    layer_name: Annotated[str, Path(pattern=_LAYER_NAME_RE)],
    version_number: int,
    request: Request,
) -> dict[str, Any]:
    if version_number < 1:
        raise HTTPException(status_code=400, detail="version_number must be >= 1")
    reg = get_req_region(request)
    arn = f"{_layer_arn(reg, layer_name)}:{version_number}"
    tid = _enforce_lambda(request, "lambda:DeleteLayerVersion", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        lam.delete_layer_version(LayerName=layer_name, VersionNumber=version_number)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(
        request,
        "DeleteLayerVersion",
        arn,
        reg,
        tid,
        {"layerName": layer_name, "versionNumber": version_number},
    )
    return {"deleted": True, "layerName": layer_name, "version": version_number}


# --- Event Source Mappings ---

def _format_esm(m: dict[str, Any]) -> dict[str, Any]:
    fn_arn = str(m.get("FunctionArn") or "")
    fn_name = fn_arn.split(":function:", 1)[1].split(":", 1)[0] if ":function:" in fn_arn else ""
    return {
        "uuid": m.get("UUID", ""),
        "functionArn": fn_arn,
        "functionName": fn_name,
        "eventSourceArn": m.get("EventSourceArn", ""),
        "state": m.get("State", ""),
        "batchSize": int(m.get("BatchSize") or 10),
        "lastModified": _iso_str(m.get("LastModified")) or "",
    }


@router.get("/event-source-mappings")
async def list_event_source_mappings(
    request: Request,
    functionName: str | None = Query(None, max_length=140),
) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _esm_arn(reg, "*")
    tid = _enforce_lambda(request, "lambda:ListEventSourceMappings", arn, reg)
    lam = boto_client("lambda", region=reg)
    kwargs: dict[str, Any] = {}
    if functionName and functionName.strip():
        kwargs["FunctionName"] = functionName.strip()
    try:
        resp = lam.list_event_source_mappings(**kwargs)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "ListEventSourceMappings", arn, reg, tid, kwargs or None)
    return {
        "region": reg,
        "eventSourceMappings": [_format_esm(m) for m in resp.get("EventSourceMappings", [])],
    }


class CreateEsmReq(BaseModel):
    functionName: str = Field(..., min_length=1, max_length=140, pattern=_FN_NAME_RE)
    eventSourceArn: str = Field(..., min_length=1, max_length=512)
    batchSize: int = Field(10, ge=1, le=1000)
    enabled: bool = True


@router.post("/event-source-mappings")
async def create_event_source_mapping(body: CreateEsmReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    m = _ESM_ARN_RE.fullmatch(body.eventSourceArn)
    if not m or m.group("region") != reg:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid eventSourceArn; must match arn:aws:(sqs|dynamodb|kinesis):{reg}:"
                f"{settings.account_id}:<resource>"
            ),
        )
    arn = _esm_arn(reg, "*")
    tid = _enforce_lambda(request, "lambda:CreateEventSourceMapping", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.create_event_source_mapping(
            FunctionName=body.functionName,
            EventSourceArn=body.eventSourceArn,
            BatchSize=body.batchSize,
            Enabled=body.enabled,
        )
    except ClientError as e:
        _raise_client_error(e)
    esm_uuid = resp.get("UUID", "")
    _log_lambda(
        request,
        "CreateEventSourceMapping",
        _esm_arn(reg, esm_uuid),
        reg,
        tid,
        {"functionName": body.functionName, "eventSourceArn": body.eventSourceArn},
    )
    return _format_esm(resp)


class UpdateEsmReq(BaseModel):
    enabled: bool | None = None
    batchSize: int | None = Field(None, ge=1, le=1000)


@router.put("/event-source-mappings/{esm_uuid}")
async def update_event_source_mapping(
    esm_uuid: str, body: UpdateEsmReq, request: Request
) -> dict[str, Any]:
    if not _ESM_UUID_RE.fullmatch(esm_uuid):
        raise HTTPException(status_code=400, detail="Invalid event source mapping UUID")
    reg = get_req_region(request)
    arn = _esm_arn(reg, esm_uuid)
    tid = _enforce_lambda(request, "lambda:UpdateEventSourceMapping", arn, reg)
    kwargs: dict[str, Any] = {"UUID": esm_uuid}
    if body.enabled is not None:
        kwargs["Enabled"] = body.enabled
    if body.batchSize is not None:
        kwargs["BatchSize"] = body.batchSize
    lam = boto_client("lambda", region=reg)
    try:
        resp = lam.update_event_source_mapping(**kwargs)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "UpdateEventSourceMapping", arn, reg, tid, {"uuid": esm_uuid})
    return _format_esm(resp)


@router.delete("/event-source-mappings/{esm_uuid}")
async def delete_event_source_mapping(esm_uuid: str, request: Request) -> dict[str, Any]:
    if not _ESM_UUID_RE.fullmatch(esm_uuid):
        raise HTTPException(status_code=400, detail="Invalid event source mapping UUID")
    reg = get_req_region(request)
    arn = _esm_arn(reg, esm_uuid)
    tid = _enforce_lambda(request, "lambda:DeleteEventSourceMapping", arn, reg)
    lam = boto_client("lambda", region=reg)
    try:
        lam.delete_event_source_mapping(UUID=esm_uuid)
    except ClientError as e:
        _raise_client_error(e)
    _log_lambda(request, "DeleteEventSourceMapping", arn, reg, tid, {"uuid": esm_uuid})
    return {"deleted": True, "uuid": esm_uuid}
