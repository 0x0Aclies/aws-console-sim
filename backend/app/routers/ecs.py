from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/ecs", tags=["ecs"])

_VALID_LAUNCH_TYPES = {"EC2", "FARGATE", "EXTERNAL"}
_VALID_ASSIGN_PUBLIC_IP = {"ENABLED", "DISABLED"}
_VALID_NETWORK_MODES = {"bridge", "host", "awsvpc", "none"}


def _cluster_arn(region: str, name: str) -> str:
    clean = name.strip()
    if clean.startswith("arn:"):
        return clean
    return f"arn:aws:ecs:{region}:{settings.account_id}:cluster/{clean or '*'}"


def _td_arn(region: str, td: str) -> str:
    clean = td.strip()
    if clean.startswith("arn:"):
        return clean
    return f"arn:aws:ecs:{region}:{settings.account_id}:task-definition/{clean or '*'}"


def _service_arn(region: str, cluster: str, service: str) -> str:
    clean = service.strip()
    if clean.startswith("arn:"):
        return clean
    cname = cluster.rsplit("/", 1)[-1] if cluster.startswith("arn:") else cluster
    return f"arn:aws:ecs:{region}:{settings.account_id}:service/{cname}/{clean or '*'}"


def _task_arn(region: str, cluster: str, task: str) -> str:
    clean = task.strip()
    if clean.startswith("arn:"):
        return clean
    cname = cluster.rsplit("/", 1)[-1] if cluster.startswith("arn:") else cluster
    return f"arn:aws:ecs:{region}:{settings.account_id}:task/{cname}/{clean or '*'}"


def _enforce_ecs(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="ecs.amazonaws.com",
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


def _log_ecs(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="ecs.amazonaws.com",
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
    if "NotFound" in code:
        return 404
    if "AlreadyExists" in code:
        return 409
    return 400


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _format_cluster(c: dict[str, Any], region: str) -> dict[str, Any]:
    name = c.get("clusterName", "")
    return {
        "clusterArn": c.get("clusterArn") or _cluster_arn(region, name),
        "clusterName": name,
        "status": c.get("status", ""),
        "registeredContainerInstancesCount": c.get("registeredContainerInstancesCount", 0),
        "runningTasksCount": c.get("runningTasksCount", 0),
        "pendingTasksCount": c.get("pendingTasksCount", 0),
        "activeServicesCount": c.get("activeServicesCount", 0),
        "capacityProviders": c.get("capacityProviders") or [],
    }


def _format_td(td: dict[str, Any], region: str) -> dict[str, Any]:
    return {
        "taskDefinitionArn": td.get("taskDefinitionArn") or _td_arn(region, td.get("family", "")),
        "family": td.get("family", ""),
        "revision": td.get("revision", 1),
        "status": td.get("status", "ACTIVE"),
        "networkMode": td.get("networkMode", "awsvpc"),
        "requiresCompatibilities": td.get("requiresCompatibilities") or [],
        "cpu": td.get("cpu"),
        "memory": td.get("memory"),
        "executionRoleArn": td.get("executionRoleArn"),
        "taskRoleArn": td.get("taskRoleArn"),
        "containerDefinitions": td.get("containerDefinitions") or [],
        "registeredAt": _iso(td.get("registeredAt")),
    }


def _format_service(s: dict[str, Any], region: str, cluster: str) -> dict[str, Any]:
    name = s.get("serviceName", "")
    return {
        "serviceArn": s.get("serviceArn") or _service_arn(region, cluster, name),
        "serviceName": name,
        "clusterArn": s.get("clusterArn") or _cluster_arn(region, cluster),
        "status": s.get("status", ""),
        "taskDefinition": s.get("taskDefinition", ""),
        "desiredCount": s.get("desiredCount", 0),
        "runningCount": s.get("runningCount", 0),
        "pendingCount": s.get("pendingCount", 0),
        "launchType": s.get("launchType", "FARGATE"),
        "createdAt": _iso(s.get("createdAt")),
    }


def _format_task(t: dict[str, Any], region: str, cluster: str) -> dict[str, Any]:
    return {
        "taskArn": t.get("taskArn") or _task_arn(region, cluster, "*"),
        "clusterArn": t.get("clusterArn") or _cluster_arn(region, cluster),
        "taskDefinitionArn": t.get("taskDefinitionArn", ""),
        "lastStatus": t.get("lastStatus", ""),
        "desiredStatus": t.get("desiredStatus", ""),
        "launchType": t.get("launchType", ""),
        "cpu": t.get("cpu"),
        "memory": t.get("memory"),
        "createdAt": _iso(t.get("createdAt")),
        "stoppedReason": t.get("stoppedReason"),
    }


@router.get("/clusters")
async def list_clusters(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _cluster_arn(reg, "*")
    tid = _enforce_ecs(request, "ecs:ListClusters", res_arn, reg)
    tid_desc = _enforce_ecs(request, "ecs:DescribeClusters", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    try:
        arns = ecs.list_clusters().get("clusterArns", [])
        clusters = ecs.describe_clusters(clusters=arns).get("clusters", []) if arns else []
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "ListClusters", res_arn, reg, tid)
    _log_ecs(request, "DescribeClusters", res_arn, reg, tid_desc)
    return {
        "region": reg,
        "modeled": True,
        "clusters": [_format_cluster(c, reg) for c in clusters],
    }


class CreateClusterReq(BaseModel):
    clusterName: str = Field(..., min_length=1, max_length=255)
    capacityProviders: list[str] | None = Field(default=None, max_length=20)


@router.post("/clusters")
async def create_cluster(body: CreateClusterReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    name = body.clusterName.strip()
    if not name:
        raise HTTPException(status_code=400, detail="clusterName is required")
    res_arn = _cluster_arn(reg, name)
    tid = _enforce_ecs(request, "ecs:CreateCluster", res_arn, reg)
    kw: dict[str, Any] = {"clusterName": name}
    if body.capacityProviders:
        kw["capacityProviders"] = body.capacityProviders
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.create_cluster(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    formatted = _format_cluster(resp["cluster"], reg)
    _log_ecs(request, "CreateCluster", formatted["clusterArn"], reg, tid, {"clusterName": name})
    return formatted


@router.delete("/clusters/{cluster_name}")
async def delete_cluster(cluster_name: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _cluster_arn(reg, cluster_name)
    tid = _enforce_ecs(request, "ecs:DeleteCluster", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.delete_cluster(cluster=cluster_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "DeleteCluster", res_arn, reg, tid, {"clusterName": cluster_name})
    return {"deleted": True, "cluster": _format_cluster(resp["cluster"], reg)}


@router.get("/task-definitions")
async def list_task_definitions(request: Request, familyPrefix: str = "") -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _td_arn(reg, "*")
    tid = _enforce_ecs(request, "ecs:ListTaskDefinitions", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    kw: dict[str, Any] = {}
    if familyPrefix:
        kw["familyPrefix"] = familyPrefix
    principal = get_req_principal(request)
    allow_root = principal == settings.root_arn
    try:
        arns = ecs.list_task_definitions(**kw).get("taskDefinitionArns", [])
        tds = []
        for arn in arns:
            desc_res = evaluate_live_access(
                principal_arn=principal,
                action="ecs:DescribeTaskDefinition",
                resource_arn=_td_arn(reg, arn),
                region=reg,
                source="console",
                allow_root_implicit=allow_root,
            )
            if desc_res.decision != "ALLOWED":
                continue
            try:
                td = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
                tds.append(_format_td(td, reg))
            except ClientError:
                pass
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "ListTaskDefinitions", res_arn, reg, tid)
    return {"region": reg, "taskDefinitions": tds, "taskDefinitionArns": arns}


class RegisterTaskDefReq(BaseModel):
    family: str = Field(..., min_length=1, max_length=255)
    containerDefinitions: list[dict[str, Any]] = Field(..., min_length=1, max_length=10)
    cpu: str = Field(default="256", max_length=32)
    memory: str = Field(default="512", max_length=32)
    requiresCompatibilities: list[str] = Field(default=["FARGATE"], max_length=5)
    networkMode: str = Field(default="awsvpc", max_length=32)
    executionRoleArn: str | None = Field(default=None, max_length=2048)
    taskRoleArn: str | None = Field(default=None, max_length=2048)

    @field_validator("networkMode")
    @classmethod
    def _validate_network_mode(cls, val: str) -> str:
        norm = val.strip().lower()
        if norm not in _VALID_NETWORK_MODES:
            raise ValueError(f"networkMode must be one of {sorted(_VALID_NETWORK_MODES)}")
        return norm


@router.post("/task-definitions")
async def register_task_definition(body: RegisterTaskDefReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    family = body.family.strip()
    if not family:
        raise HTTPException(status_code=400, detail="family is required")
    res_arn = _td_arn(reg, f"{family}:*")
    tid = _enforce_ecs(request, "ecs:RegisterTaskDefinition", res_arn, reg)

    # Moto 5.2.7 quirk: _calculate_task_resource_requirements crashes with TypeError
    # if any containerDefinition omits numeric memory or cpu (or sets them to None).
    default_mem = int(body.memory) if str(body.memory).isdigit() else 512
    default_cpu = int(body.cpu) if str(body.cpu).isdigit() else 256
    norm_containers: list[dict[str, Any]] = []
    for cd in body.containerDefinitions:
        item = dict(cd)
        if item.get("memory") is None:
            item["memory"] = default_mem
        if item.get("cpu") is None:
            item["cpu"] = default_cpu
        if item.get("essential") is None:
            item["essential"] = True
        norm_containers.append(item)

    kw: dict[str, Any] = {
        "family": family,
        "containerDefinitions": norm_containers,
        "cpu": str(body.cpu),
        "memory": str(body.memory),
        "requiresCompatibilities": body.requiresCompatibilities,
        "networkMode": body.networkMode,
    }
    if body.executionRoleArn:
        kw["executionRoleArn"] = body.executionRoleArn
    if body.taskRoleArn:
        kw["taskRoleArn"] = body.taskRoleArn

    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.register_task_definition(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    formatted = _format_td(resp["taskDefinition"], reg)
    _log_ecs(
        request,
        "RegisterTaskDefinition",
        formatted["taskDefinitionArn"],
        reg,
        tid,
        {
            "family": family,
            "executionRoleArn": body.executionRoleArn,
            "taskRoleArn": body.taskRoleArn,
        },
    )
    return formatted


@router.get("/task-definitions/{family_or_rev:path}")
async def describe_task_definition(family_or_rev: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _td_arn(reg, family_or_rev)
    tid = _enforce_ecs(request, "ecs:DescribeTaskDefinition", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.describe_task_definition(taskDefinition=family_or_rev)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "DescribeTaskDefinition", res_arn, reg, tid, {"taskDefinition": family_or_rev})
    return _format_td(resp["taskDefinition"], reg)


@router.delete("/task-definitions/{family_or_rev:path}")
async def deregister_task_definition(family_or_rev: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _td_arn(reg, family_or_rev)
    tid = _enforce_ecs(request, "ecs:DeregisterTaskDefinition", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.deregister_task_definition(taskDefinition=family_or_rev)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "DeregisterTaskDefinition", res_arn, reg, tid, {"taskDefinition": family_or_rev})
    return {
        "deregistered": True,
        "taskDefinition": _format_td(resp["taskDefinition"], reg),
    }


@router.get("/clusters/{cluster_name}/services")
async def list_services(cluster_name: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    cl_arn = _cluster_arn(reg, cluster_name)
    tid = _enforce_ecs(request, "ecs:ListServices", cl_arn, reg)
    tid_desc = _enforce_ecs(request, "ecs:DescribeServices", _service_arn(reg, cluster_name, "*"), reg)
    ecs = boto_client("ecs", region=reg)
    try:
        arns = ecs.list_services(cluster=cluster_name).get("serviceArns", [])
        svcs = ecs.describe_services(cluster=cluster_name, services=arns).get("services", []) if arns else []
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "ListServices", cl_arn, reg, tid, {"cluster": cluster_name})
    _log_ecs(request, "DescribeServices", cl_arn, reg, tid_desc, {"cluster": cluster_name})
    return {
        "region": reg,
        "cluster": cluster_name,
        "services": [_format_service(s, reg, cluster_name) for s in svcs],
    }


class CreateServiceReq(BaseModel):
    serviceName: str = Field(..., min_length=1, max_length=255)
    taskDefinition: str = Field(..., min_length=1, max_length=2048)
    desiredCount: int = Field(default=1, ge=0, le=100)
    launchType: str = Field(default="FARGATE", max_length=32)

    @field_validator("launchType")
    @classmethod
    def _validate_service_launch_type(cls, val: str) -> str:
        norm = val.strip().upper()
        if norm not in _VALID_LAUNCH_TYPES:
            raise ValueError(f"launchType must be one of {sorted(_VALID_LAUNCH_TYPES)}")
        return norm


@router.post("/clusters/{cluster_name}/services")
async def create_service(
    cluster_name: str, body: CreateServiceReq, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    sname = body.serviceName.strip()
    if not sname:
        raise HTTPException(status_code=400, detail="serviceName is required")
    res_arn = _service_arn(reg, cluster_name, sname)
    tid = _enforce_ecs(request, "ecs:CreateService", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.create_service(
            cluster=cluster_name,
            serviceName=sname,
            taskDefinition=body.taskDefinition,
            desiredCount=int(body.desiredCount),
            launchType=body.launchType,
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    formatted = _format_service(resp["service"], reg, cluster_name)
    _log_ecs(
        request,
        "CreateService",
        formatted["serviceArn"],
        reg,
        tid,
        {
            "cluster": cluster_name,
            "serviceName": sname,
            "taskDefinition": body.taskDefinition,
            "desiredCount": body.desiredCount,
        },
    )
    return formatted


class UpdateServiceReq(BaseModel):
    desiredCount: int | None = Field(default=None, ge=0, le=100)
    taskDefinition: str | None = Field(default=None, max_length=2048)


@router.put("/clusters/{cluster_name}/services/{service_name}")
async def update_service(
    cluster_name: str, service_name: str, body: UpdateServiceReq, request: Request
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _service_arn(reg, cluster_name, service_name)
    tid = _enforce_ecs(request, "ecs:UpdateService", res_arn, reg)
    kw: dict[str, Any] = {"cluster": cluster_name, "service": service_name}
    if body.desiredCount is not None:
        kw["desiredCount"] = int(body.desiredCount)
    if body.taskDefinition:
        kw["taskDefinition"] = body.taskDefinition
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.update_service(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(
        request,
        "UpdateService",
        res_arn,
        reg,
        tid,
        {"cluster": cluster_name, "service": service_name, "desiredCount": body.desiredCount},
    )
    return _format_service(resp["service"], reg, cluster_name)


@router.delete("/clusters/{cluster_name}/services/{service_name}")
async def delete_service(
    cluster_name: str, service_name: str, request: Request, force: bool = True
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _service_arn(reg, cluster_name, service_name)
    tid = _enforce_ecs(request, "ecs:DeleteService", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.delete_service(cluster=cluster_name, service=service_name, force=bool(force))
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(
        request,
        "DeleteService",
        res_arn,
        reg,
        tid,
        {"cluster": cluster_name, "service": service_name, "force": bool(force)},
    )
    return {"deleted": True, "service": _format_service(resp["service"], reg, cluster_name)}


@router.get("/clusters/{cluster_name}/tasks")
async def list_tasks(
    cluster_name: str, request: Request, desiredStatus: str = ""
) -> dict[str, Any]:
    reg = get_req_region(request)
    cl_arn = _cluster_arn(reg, cluster_name)
    tid = _enforce_ecs(request, "ecs:ListTasks", cl_arn, reg)
    tid_desc = _enforce_ecs(request, "ecs:DescribeTasks", _task_arn(reg, cluster_name, "*"), reg)
    ecs = boto_client("ecs", region=reg)
    kw: dict[str, Any] = {"cluster": cluster_name}
    if desiredStatus.upper() in ("RUNNING", "PENDING", "STOPPED"):
        kw["desiredStatus"] = desiredStatus.upper()
    try:
        arns = ecs.list_tasks(**kw).get("taskArns", [])
        tasks = ecs.describe_tasks(cluster=cluster_name, tasks=arns).get("tasks", []) if arns else []
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "ListTasks", cl_arn, reg, tid, {"cluster": cluster_name})
    _log_ecs(request, "DescribeTasks", cl_arn, reg, tid_desc, {"cluster": cluster_name})
    return {
        "region": reg,
        "cluster": cluster_name,
        "tasks": [_format_task(t, reg, cluster_name) for t in tasks],
    }


class RunTaskReq(BaseModel):
    taskDefinition: str = Field(..., min_length=1, max_length=2048)
    count: int = Field(default=1, ge=1, le=10)
    launchType: str = Field(default="FARGATE", max_length=32)
    subnets: list[str] | None = Field(default=None, max_length=16)
    assignPublicIp: str = Field(default="DISABLED", max_length=16)

    @field_validator("launchType")
    @classmethod
    def _validate_run_launch_type(cls, val: str) -> str:
        norm = val.strip().upper()
        if norm not in _VALID_LAUNCH_TYPES:
            raise ValueError(f"launchType must be one of {sorted(_VALID_LAUNCH_TYPES)}")
        return norm

    @field_validator("assignPublicIp")
    @classmethod
    def _validate_assign_public_ip(cls, val: str) -> str:
        norm = val.strip().upper()
        if norm not in _VALID_ASSIGN_PUBLIC_IP:
            raise ValueError(f"assignPublicIp must be one of {sorted(_VALID_ASSIGN_PUBLIC_IP)}")
        return norm


@router.post("/clusters/{cluster_name}/tasks/run")
async def run_task(cluster_name: str, body: RunTaskReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    td_arn = _td_arn(reg, body.taskDefinition)
    tid = _enforce_ecs(request, "ecs:RunTask", td_arn, reg)
    ecs = boto_client("ecs", region=reg)
    kw: dict[str, Any] = {
        "cluster": cluster_name,
        "taskDefinition": body.taskDefinition,
        "count": int(body.count),
        "launchType": body.launchType or "FARGATE",
    }
    # Moto 5.2.7 quirk: Fargate forces networkMode='awsvpc', which requires a valid EC2 subnet.
    subnets = list(body.subnets or [])
    if not subnets and kw["launchType"] == "FARGATE":
        try:
            ec2 = boto_client("ec2", region=reg)
            avail = ec2.describe_subnets().get("Subnets", [])
            if avail:
                subnets = [avail[0]["SubnetId"]]
        except ClientError:
            pass
    if subnets:
        kw["networkConfiguration"] = {
            "awsvpcConfiguration": {
                "subnets": subnets,
                "assignPublicIp": body.assignPublicIp,
            }
        }
    try:
        resp = ecs.run_task(**kw)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    tasks = [_format_task(t, reg, cluster_name) for t in resp.get("tasks", [])]
    _log_ecs(
        request,
        "RunTask",
        td_arn,
        reg,
        tid,
        {
            "cluster": cluster_name,
            "taskDefinition": body.taskDefinition,
            "count": body.count,
            "launchType": kw["launchType"],
        },
    )
    return {
        "region": reg,
        "cluster": cluster_name,
        "tasks": tasks,
        "failures": resp.get("failures", []),
    }


class StopTaskReq(BaseModel):
    task: str = Field(..., min_length=1, max_length=2048)
    reason: str = Field(default="Stopped via simulator console", max_length=255)


@router.post("/clusters/{cluster_name}/tasks/stop")
async def stop_task(cluster_name: str, body: StopTaskReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = _task_arn(reg, cluster_name, body.task)
    tid = _enforce_ecs(request, "ecs:StopTask", res_arn, reg)
    ecs = boto_client("ecs", region=reg)
    try:
        resp = ecs.stop_task(cluster=cluster_name, task=body.task, reason=body.reason)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=str(e))
    _log_ecs(request, "StopTask", res_arn, reg, tid, {"cluster": cluster_name, "task": body.task})
    return {"stopped": True, "task": _format_task(resp["task"], reg, cluster_name)}
