from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request, Response, WebSocket
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .aws_proxy import proxy_aws_request
from .cloudshell import handle_cloudshell_ws
from .config import settings
from .db import init_db
from .moto_client import boto_client
from .routers import (
    apigateway,
    autoscaling,
    billing,
    cloudformation,
    cloudtrail,
    cloudwatch,
    cognito,
    dynamodb,
    ec2,
    ecr,
    ecs,
    elbv2,
    eventbridge,
    iam,
    kms,
    lambda_svc,
    rds,
    route53,
    s3,
    scenarios,
    secretsmanager,
    sns,
    sqs,
    ssm,
    sts,
    system,
    vpc,
)
from .snapshots import seed_baseline

logger = logging.getLogger("aws_console_sim")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    init_db()
    if settings.seed_baseline_on_start:
        try:
            # Seed baseline only when Moto looks empty
            s3_client = boto_client("s3", region="us-east-1")
            if not s3_client.list_buckets().get("Buckets"):
                seed_baseline()
                logger.info("Baseline environment seeded.")
        except Exception as exc:
            logger.warning("Skipping baseline seed on startup: %s", exc)
    yield


app = FastAPI(
    title="AWS Management Console Simulator API",
    version="1.16.0",
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def _validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    if request.url.path.startswith("/api/services/cloudformation/"):
        for err in exc.errors():
            if err.get("type") == "string_too_long" and "templateBody" in err.get("loc", ()):
                return JSONResponse(
                    status_code=400,
                    content={
                        "detail": (
                            f"TemplateBody exceeds maximum size of "
                            f"{cloudformation.MAX_TEMPLATE_BYTES} bytes (256 KB)"
                        )
                    },
                )
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(exc.errors())})

# Restrict CORS strictly to local console origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "X-Sim-Principal-Arn",
        "X-Sim-Region",
        "X-Amz-Date",
        "X-Amz-Security-Token",
        "X-Amz-Target",
        "X-Amz-Content-Sha256",
    ],
    expose_headers=["X-Sim-Trace-Id", "X-Sim-Decision"],
)

# Console REST routers
app.include_router(system.router)
app.include_router(iam.router)
app.include_router(sts.router)
app.include_router(s3.router)
app.include_router(vpc.router)
app.include_router(ec2.router)
app.include_router(elbv2.router)
app.include_router(autoscaling.router)
app.include_router(kms.router)
app.include_router(lambda_svc.router)
app.include_router(dynamodb.router)
app.include_router(apigateway.router)
app.include_router(sqs.router)
app.include_router(sns.router)
app.include_router(eventbridge.router)
app.include_router(cloudwatch.router)
app.include_router(secretsmanager.router)
app.include_router(ssm.router)
app.include_router(cloudformation.router)
app.include_router(route53.router)
app.include_router(rds.router)
app.include_router(ecr.router)
app.include_router(ecs.router)
app.include_router(cognito.router)
app.include_router(billing.router)
app.include_router(cloudtrail.router)
app.include_router(scenarios.router)


@app.websocket("/ws/cloudshell")
async def cloudshell_endpoint(websocket: WebSocket) -> None:
    await handle_cloudshell_ws(websocket)


# Catch-all AWS wire-protocol proxy for aws CLI / boto3 using AWS_ENDPOINT_URL=http://127.0.0.1:8000
@app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS"],
    include_in_schema=False,
)
async def aws_wire_proxy_fallback(request: Request, full_path: str) -> Response:
    return await proxy_aws_request(request, full_path)
