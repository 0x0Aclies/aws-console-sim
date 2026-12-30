from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..db import get_conn, utc_now_iso
from ..iam_collector import evaluate_live_assume_role, parse_principal
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/sts", tags=["sts"])


@router.get("/caller-identity")
async def get_caller_identity(request: Request) -> dict[str, Any]:
    principal = get_req_principal(request)
    p_type, p_name = parse_principal(principal)
    return {
        "account": settings.account_id,
        "arn": principal,
        "userId": p_name,
        "principalType": p_type,
    }


class AssumeRoleReq(BaseModel):
    roleArn: str
    roleSessionName: str = "console-session"
    externalId: str | None = None
    sessionPolicy: dict[str, Any] | None = None
    durationSeconds: int = 3600


@router.post("/assume-role")
async def assume_role(body: AssumeRoleReq, request: Request) -> dict[str, Any]:
    if not (900 <= body.durationSeconds <= 43200):
        raise HTTPException(
            status_code=400,
            detail="durationSeconds must be between 900 and 43200 seconds.",
        )
    caller = get_req_principal(request)
    region = get_req_region(request)
    role_name = body.roleArn.split("/")[-1]
    iam = boto_client("iam")
    try:
        role = iam.get_role(RoleName=role_name)["Role"]
    except ClientError:
        raise HTTPException(status_code=404, detail=f"Role not found: {body.roleArn}")

    # Evaluate trust policy strictly! (Root can switch role in console UI via account menu,
    # OR validate trust policy cleanly; here check trust policy so labs/tests see real denials!)
    eval_res = evaluate_live_assume_role(
        caller_arn=caller,
        role_name_or_arn=role["Arn"],
        external_id=body.externalId,
        context={"aws:SourceIp": request.client.host if request.client else "127.0.0.1"},
        source="console",
    )
    if eval_res.decision != "ALLOWED" and caller != settings.root_arn:
        record_event(
            event_source="sts.amazonaws.com",
            event_name="AssumeRole",
            aws_region=region,
            principal_arn=caller,
            resource_arn=role["Arn"],
            decision=eval_res.decision,
            error_code="AccessDenied",
            error_message=f"Not authorized to perform sts:AssumeRole on {role['Arn']}",
            request_source="console",
            trace_id=eval_res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDenied",
                "message": f"User: {caller} is not authorized to perform: sts:AssumeRole on resource: {role['Arn']}",
                "decision": eval_res.decision,
                "trace": eval_res.to_dict(),
            },
        )

    ak = "ASIA" + secrets.token_hex(8).upper()
    sk = secrets.token_urlsafe(30)
    tok = "FwoGZXIvYXdz" + secrets.token_urlsafe(32)
    assumed_arn = f"arn:aws:sts::{settings.account_id}:assumed-role/{role_name}/{body.roleSessionName}"
    exp = (datetime.now(timezone.utc) + timedelta(seconds=body.durationSeconds)).strftime("%Y-%m-%dT%H:%M:%SZ")

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO sts_sessions (
                session_token, access_key_id, secret_access_key, role_arn, role_session_name,
                assumed_role_arn, caller_arn, session_policy_json, external_id, expiration, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tok,
                ak,
                sk,
                role["Arn"],
                body.roleSessionName,
                assumed_arn,
                caller,
                json.dumps(body.sessionPolicy) if body.sessionPolicy else None,
                body.externalId,
                exp,
                utc_now_iso(),
            ),
        )

    record_event(
        event_source="sts.amazonaws.com",
        event_name="AssumeRole",
        aws_region=region,
        principal_arn=caller,
        resource_arn=role["Arn"],
        decision="ALLOWED",
        request_source="console",
        trace_id=eval_res.trace_id,
        response_elements={"assumedRoleArn": assumed_arn},
    )
    return {
        "credentials": {
            "accessKeyId": ak,
            "secretAccessKey": sk,
            "sessionToken": tok,
            "expiration": exp,
        },
        "assumedRoleUser": {
            "arn": assumed_arn,
            "assumedRoleId": f"{role['RoleId']}:{body.roleSessionName}",
        },
        "trace": eval_res.to_dict(),
    }


@router.get("/sessions")
async def list_sessions() -> dict[str, Any]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT access_key_id, role_arn, role_session_name, assumed_role_arn, caller_arn, expiration, created_at, session_policy_json IS NOT NULL AS has_session_policy "
            "FROM sts_sessions ORDER BY created_at DESC LIMIT 50"
        ).fetchall()
    return {"sessions": [dict(r) for r in rows]}
