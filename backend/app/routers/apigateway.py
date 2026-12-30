from __future__ import annotations

import json
import re
import time
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .lambda_svc import invoke_lambda_simulated
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/apigateway", tags=["apigateway"])

_LAMBDA_URI_RE = re.compile(r"function:([^/:]+)")


def _apigw_arn(region: str, suffix: str = "/restapis") -> str:
    return f"arn:aws:apigateway:{region}::{suffix}"


def _enforce_apigw(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="apigateway.amazonaws.com",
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


def _log_apigw(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="apigateway.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _invoke_url(api_id: str, region: str, stage_name: str) -> str:
    return f"https://{api_id}.execute-api.{region}.amazonaws.com/{stage_name}"


@router.get("/apis")
async def list_apis(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    tid = _enforce_apigw(request, "apigateway:GET", _apigw_arn(reg, "/restapis"), reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        items = apigw.get_rest_apis().get("items", [])
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))

    out = []
    for api in items:
        aid = api["id"]
        try:
            resources = apigw.get_resources(restApiId=aid).get("items", [])
        except ClientError:
            resources = []
        try:
            stages = [s["stageName"] for s in apigw.get_stages(restApiId=aid).get("item", [])]
        except ClientError:
            stages = []
        out.append(
            {
                "id": aid,
                "name": api.get("name", ""),
                "description": api.get("description", ""),
                "createdDate": api["createdDate"].isoformat() if api.get("createdDate") else None,
                "endpointConfiguration": api.get("endpointConfiguration", {}),
                "apiKeySource": api.get("apiKeySource", "HEADER"),
                "resourceCount": len(resources),
                "stageCount": len(stages),
                "stages": stages,
            }
        )
    _log_apigw(request, "GetRestApis", _apigw_arn(reg, "/restapis"), reg, tid)
    return {"region": reg, "apis": out}


@router.get("/apis/{api_id}")
async def get_api_detail(api_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _apigw_arn(reg, f"/restapis/{api_id}")
    tid = _enforce_apigw(request, "apigateway:GET", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        api = apigw.get_rest_api(restApiId=api_id)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))

    resources_out = []
    for r in apigw.get_resources(restApiId=api_id, embed=["methods"]).get("items", []):
        methods_out: dict[str, Any] = {}
        for mkey, mval in (r.get("resourceMethods") or {}).items():
            try:
                full_m = apigw.get_method(restApiId=api_id, resourceId=r["id"], httpMethod=mkey)
                methods_out[mkey] = {
                    "httpMethod": mkey,
                    "authorizationType": full_m.get("authorizationType", "NONE"),
                    "apiKeyRequired": full_m.get("apiKeyRequired", False),
                    "methodIntegration": full_m.get("methodIntegration"),
                    "methodResponses": full_m.get("methodResponses", {}),
                }
            except ClientError:
                methods_out[mkey] = {"httpMethod": mkey, "authorizationType": mval.get("authorizationType", "NONE")}
        resources_out.append(
            {
                "id": r["id"],
                "parentId": r.get("parentId"),
                "path": r.get("path", "/"),
                "pathPart": r.get("pathPart", ""),
                "methods": methods_out,
            }
        )
    resources_out.sort(key=lambda x: x["path"])

    stages_out = [
        {
            "stageName": s["stageName"],
            "deploymentId": s.get("deploymentId", ""),
            "description": s.get("description", ""),
            "createdDate": s["createdDate"].isoformat() if s.get("createdDate") else None,
            "invokeUrl": _invoke_url(api_id, reg, s["stageName"]),
        }
        for s in apigw.get_stages(restApiId=api_id).get("item", [])
    ]
    deployments_out = [
        {
            "id": d["id"],
            "description": d.get("description", ""),
            "createdDate": d["createdDate"].isoformat() if d.get("createdDate") else None,
        }
        for d in apigw.get_deployments(restApiId=api_id).get("items", [])
    ]
    _log_apigw(request, "GetRestApi", arn, reg, tid, {"restApiId": api_id})
    return {
        "id": api["id"],
        "name": api.get("name", ""),
        "description": api.get("description", ""),
        "createdDate": api["createdDate"].isoformat() if api.get("createdDate") else None,
        "endpointConfiguration": api.get("endpointConfiguration", {}),
        "resources": resources_out,
        "stages": stages_out,
        "deployments": deployments_out,
    }


class CreateApiReq(BaseModel):
    name: str
    description: str = ""
    endpointType: str = "REGIONAL"


@router.post("/apis")
async def create_api(body: CreateApiReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _apigw_arn(reg, "/restapis")
    tid = _enforce_apigw(request, "apigateway:POST", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        api = apigw.create_rest_api(
            name=body.name,
            description=body.description,
            endpointConfiguration={"types": [body.endpointType]},
        )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_apigw(request, "CreateRestApi", _apigw_arn(reg, f"/restapis/{api['id']}"), reg, tid, {"name": body.name})
    return {
        "id": api["id"],
        "name": api.get("name", ""),
        "description": api.get("description", ""),
        "endpointConfiguration": api.get("endpointConfiguration", {}),
        "createdDate": api["createdDate"].isoformat() if api.get("createdDate") else None,
    }


@router.delete("/apis/{api_id}")
async def delete_api(api_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _apigw_arn(reg, f"/restapis/{api_id}")
    tid = _enforce_apigw(request, "apigateway:DELETE", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        apigw.delete_rest_api(restApiId=api_id)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))
    _log_apigw(request, "DeleteRestApi", arn, reg, tid, {"restApiId": api_id})
    return {"deleted": True, "id": api_id}


class CreateResourceReq(BaseModel):
    parentId: str
    pathPart: str


@router.post("/apis/{api_id}/resources")
async def create_resource(api_id: str, body: CreateResourceReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _apigw_arn(reg, f"/restapis/{api_id}/resources")
    tid = _enforce_apigw(request, "apigateway:POST", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        res = apigw.create_resource(
            restApiId=api_id,
            parentId=body.parentId,
            pathPart=body.pathPart.strip("/"),
        )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_apigw(request, "CreateResource", arn, reg, tid, {"pathPart": body.pathPart})
    return {
        "id": res["id"],
        "parentId": res.get("parentId"),
        "path": res.get("path"),
        "pathPart": res.get("pathPart"),
    }


@router.delete("/apis/{api_id}/resources/{resource_id}")
async def delete_resource(api_id: str, resource_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _apigw_arn(reg, f"/restapis/{api_id}/resources/{resource_id}")
    tid = _enforce_apigw(request, "apigateway:DELETE", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        apigw.delete_resource(restApiId=api_id, resourceId=resource_id)
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_apigw(request, "DeleteResource", arn, reg, tid, {"resourceId": resource_id})
    return {"deleted": True, "resourceId": resource_id}


class PutMethodReq(BaseModel):
    authorizationType: str = "NONE"
    apiKeyRequired: bool = False
    statusCode: str = "200"


@router.put("/apis/{api_id}/resources/{resource_id}/methods/{http_method}")
async def put_method(
    api_id: str, resource_id: str, http_method: str, body: PutMethodReq, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    hm = http_method.upper()
    arn = _apigw_arn(reg, f"/restapis/{api_id}/resources/{resource_id}/methods/{hm}")
    tid = _enforce_apigw(request, "apigateway:PUT", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        m = apigw.put_method(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod=hm,
            authorizationType=body.authorizationType,
            apiKeyRequired=body.apiKeyRequired,
        )
        try:
            apigw.put_method_response(
                restApiId=api_id,
                resourceId=resource_id,
                httpMethod=hm,
                statusCode=body.statusCode,
            )
        except ClientError:
            pass
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_apigw(request, "PutMethod", arn, reg, tid, {"httpMethod": hm})
    return {
        "httpMethod": m.get("httpMethod", hm),
        "authorizationType": m.get("authorizationType", "NONE"),
        "apiKeyRequired": m.get("apiKeyRequired", False),
    }


class PutIntegrationReq(BaseModel):
    type: str = "MOCK"
    uri: str = ""
    integrationHttpMethod: str = "POST"
    statusCode: str = "200"
    responseBody: str = '{"message": "Hello from API Gateway MOCK"}'
    responseHeaders: dict[str, str] = {}


@router.put("/apis/{api_id}/resources/{resource_id}/methods/{http_method}/integration")
async def put_integration(
    api_id: str, resource_id: str, http_method: str, body: PutIntegrationReq, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    hm = http_method.upper()
    itype = body.type.upper()
    arn = _apigw_arn(reg, f"/restapis/{api_id}/resources/{resource_id}/methods/{hm}/integration")
    tid = _enforce_apigw(request, "apigateway:PUT", arn, reg)
    apigw = boto_client("apigateway", region=reg)

    kwargs: dict[str, Any] = {
        "restApiId": api_id,
        "resourceId": resource_id,
        "httpMethod": hm,
        "type": itype,
    }
    if itype == "MOCK":
        try:
            sc_int = int(body.statusCode)
        except ValueError:
            sc_int = 200
        kwargs["requestTemplates"] = {"application/json": json.dumps({"statusCode": sc_int})}
    else:
        uri = body.uri.strip()
        if itype in ("AWS", "AWS_PROXY") and uri and not uri.startswith("arn:aws:apigateway:"):
            if uri.startswith("arn:aws:lambda:"):
                lam_arn = uri
            else:
                lam_arn = f"arn:aws:lambda:{reg}:{settings.account_id}:function:{uri}"
            uri = f"arn:aws:apigateway:{reg}:lambda:path/2015-03-31/functions/{lam_arn}/invocations"
        kwargs["uri"] = uri
        kwargs["integrationHttpMethod"] = body.integrationHttpMethod.upper()

    try:
        integ = apigw.put_integration(**kwargs)
        try:
            apigw.put_method_response(
                restApiId=api_id,
                resourceId=resource_id,
                httpMethod=hm,
                statusCode=body.statusCode,
                responseParameters={f"method.response.header.{k}": True for k in body.responseHeaders},
            )
        except ClientError:
            pass
        if itype == "MOCK":
            ir_kw: dict[str, Any] = {
                "restApiId": api_id,
                "resourceId": resource_id,
                "httpMethod": hm,
                "statusCode": body.statusCode,
                "responseTemplates": {"application/json": body.responseBody},
            }
            if body.responseHeaders:
                ir_kw["responseParameters"] = {
                    f"method.response.header.{k}": f"'{v}'" for k, v in body.responseHeaders.items()
                }
            try:
                apigw.put_integration_response(**ir_kw)
            except ClientError:
                pass
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_apigw(request, "PutIntegration", arn, reg, tid, {"httpMethod": hm, "type": itype})
    return integ


class CreateDeploymentReq(BaseModel):
    stageName: str
    description: str = ""


@router.post("/apis/{api_id}/deployments")
async def create_deployment(api_id: str, body: CreateDeploymentReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    arn = _apigw_arn(reg, f"/restapis/{api_id}/deployments")
    tid = _enforce_apigw(request, "apigateway:POST", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        dep = apigw.create_deployment(
            restApiId=api_id,
            stageName=body.stageName,
            description=body.description,
        )
    except ClientError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _log_apigw(request, "CreateDeployment", arn, reg, tid, {"stageName": body.stageName})
    return {
        "id": dep["id"],
        "stageName": body.stageName,
        "description": dep.get("description", ""),
        "invokeUrl": _invoke_url(api_id, reg, body.stageName),
        "createdDate": dep["createdDate"].isoformat() if dep.get("createdDate") else None,
    }


class TestInvokeReq(BaseModel):
    resourceId: str
    httpMethod: str = "GET"
    body: Any = None
    headers: dict[str, str] = {}
    queryStringParameters: dict[str, str] = {}
    stageName: str | None = None


@router.post("/apis/{api_id}/test-invoke")
async def test_invoke(api_id: str, body: TestInvokeReq, request: Request) -> dict[str, Any]:
    """Local simulated API Gateway test-invoke (works around Moto 5.2.7 NotImplementedError)."""
    started = time.perf_counter()
    reg = get_req_region(request)
    hm = body.httpMethod.upper()
    arn = _apigw_arn(reg, f"/restapis/{api_id}/resources/{body.resourceId}/methods/{hm}")
    tid = _enforce_apigw(request, "apigateway:POST", arn, reg)
    apigw = boto_client("apigateway", region=reg)
    try:
        res_info = apigw.get_resource(restApiId=api_id, resourceId=body.resourceId)
        method_info = apigw.get_method(restApiId=api_id, resourceId=body.resourceId, httpMethod=hm)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise HTTPException(status_code=404 if "NotFound" in code else 400, detail=str(e))

    integ = method_info.get("methodIntegration")
    if not integ:
        raise HTTPException(status_code=400, detail=f"No integration configured for {hm} {res_info.get('path')}")

    itype = integ.get("type", "MOCK").upper()
    path = res_info.get("path", "/")
    resp_status = 200
    resp_headers: dict[str, str] = {"Content-Type": "application/json", "X-Amzn-Sim-Mode": "simulated"}
    resp_body = ""
    logs = [
        f"Execution log for request on {hm} {path}",
        f"HTTP Method: {hm}, Resource Path: {path}, Integration Type: {itype}",
    ]

    if itype == "MOCK":
        req_tpl = (integ.get("requestTemplates") or {}).get("application/json", "")
        if req_tpl:
            try:
                parsed_tpl = json.loads(req_tpl)
                if isinstance(parsed_tpl, dict) and "statusCode" in parsed_tpl:
                    resp_status = int(parsed_tpl["statusCode"])
            except Exception:
                pass
        integ_resps = integ.get("integrationResponses") or {}
        chosen = integ_resps.get(str(resp_status)) or (next(iter(integ_resps.values())) if integ_resps else {})
        if isinstance(chosen, dict):
            tpls = chosen.get("responseTemplates") or {}
            resp_body = tpls.get("application/json") or json.dumps({"message": "MOCK response"})
            for hk, hv in (chosen.get("responseParameters") or {}).items():
                if hk.startswith("method.response.header."):
                    resp_headers[hk.replace("method.response.header.", "", 1)] = str(hv).strip("'")
        else:
            resp_body = json.dumps({"message": "MOCK response"})
        logs.append(f"MOCK integration responded with status {resp_status}")

    elif itype in ("AWS", "AWS_PROXY"):
        uri = integ.get("uri", "")
        match = _LAMBDA_URI_RE.search(uri)
        fn_name = match.group(1) if match else ""
        event_obj = {
            "resource": path,
            "path": path,
            "httpMethod": hm,
            "headers": body.headers,
            "queryStringParameters": body.queryStringParameters or None,
            "body": json.dumps(body.body) if isinstance(body.body, (dict, list)) else body.body,
            "stage": body.stageName or "test-invoke-stage",
        }
        if fn_name:
            try:
                lam_res = invoke_lambda_simulated(region=reg, function_name=fn_name, payload=event_obj)
                lam_out = lam_res["payload"]
                if isinstance(lam_out, dict) and "statusCode" in lam_out:
                    resp_status = int(lam_out.get("statusCode", 200))
                    if isinstance(lam_out.get("headers"), dict):
                        resp_headers.update({str(k): str(v) for k, v in lam_out["headers"].items()})
                    b = lam_out.get("body", "")
                    resp_body = b if isinstance(b, str) else json.dumps(b)
                else:
                    resp_status = 502 if lam_res.get("functionError") else 200
                    resp_body = json.dumps(lam_out)
                logs.append(f"Invoked Lambda '{fn_name}' (requestId={lam_res['requestId']})")
            except ClientError:
                resp_status = 502
                resp_body = json.dumps({"message": f"Target Lambda function '{fn_name}' not found"})
                logs.append(f"ERROR: Target Lambda '{fn_name}' not found")
        else:
            resp_status = 200
            resp_body = json.dumps({"message": "Simulated AWS integration", "uri": uri, "event": event_obj})
            logs.append(f"Simulated AWS integration target: {uri}")

    else:
        # HTTP / HTTP_PROXY: strictly simulated (never makes outbound SSRF calls)
        uri = integ.get("uri", "")
        resp_status = 200
        resp_body = json.dumps(
            {
                "simulated": True,
                "integrationType": itype,
                "targetUri": uri,
                "method": hm,
                "path": path,
                "note": "Outbound HTTP proxy calls are simulated locally to prevent SSRF.",
            }
        )
        logs.append(f"Simulated {itype} response for target URI {uri}")

    latency_ms = max(round((time.perf_counter() - started) * 1000.0 + 3.0, 2), 1.0)
    logs.append(f"Method completed with status: {resp_status} ({latency_ms:.2f} ms)")
    _log_apigw(request, "TestInvokeMethod", arn, reg, tid, {"httpMethod": hm, "path": path, "status": resp_status})
    return {
        "status": resp_status,
        "headers": resp_headers,
        "body": resp_body,
        "latencyMs": latency_ms,
        "log": "\n".join(logs),
        "integrationType": itype,
        "path": path,
        "httpMethod": hm,
    }
