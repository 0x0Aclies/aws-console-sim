"""Synthetic CloudTrail event recorder and lookup service."""
from __future__ import annotations

import json
import uuid
from typing import Any

from .config import settings
from .db import get_conn, utc_now_iso
from .iam_collector import parse_principal

_REDACTED_KEY_SUBSTRINGS = (
    "password",
    "secret",
    "token",
    "hash",
    "userdata",
    "base32",
    "seed",
    "samlmetadatadocument",
)


def _redact_sensitive(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: (
                "[REDACTED]"
                if any(sub in str(k).lower() for sub in _REDACTED_KEY_SUBSTRINGS)
                else _redact_sensitive(v)
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_sensitive(item) for item in value]
    return value


def record_event(
    *,
    event_source: str,
    event_name: str,
    aws_region: str | None = None,
    principal_arn: str | None = None,
    resource_arn: str | None = None,
    decision: str = "ALLOWED",
    source_ip: str = "127.0.0.1",
    user_agent: str = "aws-console-sim/1.0",
    request_source: str = "console",
    error_code: str | None = None,
    error_message: str | None = None,
    request_params: dict[str, Any] | None = None,
    response_elements: dict[str, Any] | None = None,
    trace_id: str | None = None,
) -> dict[str, Any]:
    event_id = str(uuid.uuid4())
    event_time = utc_now_iso()
    reg = aws_region or settings.default_region
    p_arn = principal_arn or settings.root_arn
    p_type, p_name = parse_principal(p_arn)

    raw_event: dict[str, Any] = {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": p_type,
            "principalId": p_name,
            "arn": p_arn,
            "accountId": settings.account_id,
            "userName": p_name if p_type == "IAMUser" else None,
        },
        "eventTime": event_time,
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": reg,
        "sourceIPAddress": source_ip,
        "userAgent": user_agent,
        "requestParameters": _redact_sensitive(request_params) if request_params else {},
        "responseElements": _redact_sensitive(response_elements) if response_elements else None,
        "requestID": str(uuid.uuid4()),
        "eventID": event_id,
        "eventType": "AwsApiCall",
        "recipientAccountId": settings.account_id,
        "resources": ([{"ARN": resource_arn}] if resource_arn else []),
        "simulatorMeta": {
            "decision": decision,
            "requestSource": request_source,
            "traceId": trace_id,
        },
    }
    if error_code:
        raw_event["errorCode"] = error_code
    if error_message:
        raw_event["errorMessage"] = error_message

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO cloudtrail_events (
                event_id, event_time, event_source, event_name, aws_region, source_ip,
                user_agent, principal_arn, principal_name, principal_type, resource_arn,
                decision, error_code, error_message, request_source, trace_id, raw_event_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                event_time,
                event_source,
                event_name,
                reg,
                source_ip,
                user_agent,
                p_arn,
                p_name,
                p_type,
                resource_arn,
                decision,
                error_code,
                error_message,
                request_source,
                trace_id,
                json.dumps(raw_event),
            ),
        )
    return raw_event


def list_events(
    *,
    limit: int = 100,
    event_name: str | None = None,
    event_source: str | None = None,
    principal: str | None = None,
    decision: str | None = None,
    region: str | None = None,
    request_source: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if event_name:
        clauses.append("event_name LIKE ?")
        params.append(f"%{event_name}%")
    if event_source:
        clauses.append("event_source LIKE ?")
        params.append(f"%{event_source}%")
    if principal:
        clauses.append("(principal_arn LIKE ? OR principal_name LIKE ?)")
        params.extend([f"%{principal}%", f"%{principal}%"])
    if decision:
        clauses.append("decision = ?")
        params.append(decision)
    if region:
        clauses.append("aws_region = ?")
        params.append(region)
    if request_source:
        clauses.append("request_source = ?")
        params.append(request_source)
    if search:
        clauses.append(
            "(event_name LIKE ? OR event_source LIKE ? OR principal_name LIKE ? OR COALESCE(resource_arn,'') LIKE ? OR COALESCE(error_code,'') LIKE ?)"
        )
        like = f"%{search}%"
        params.extend([like, like, like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(min(max(limit, 1), 500))
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM cloudtrail_events {where} ORDER BY event_time DESC, rowid DESC LIMIT ?",
            params,
        ).fetchall()

    return [
        {
            "eventId": r["event_id"],
            "eventTime": r["event_time"],
            "eventSource": r["event_source"],
            "eventName": r["event_name"],
            "awsRegion": r["aws_region"],
            "sourceIp": r["source_ip"],
            "userAgent": r["user_agent"],
            "principalArn": r["principal_arn"],
            "principalName": r["principal_name"],
            "principalType": r["principal_type"],
            "resourceArn": r["resource_arn"],
            "decision": r["decision"],
            "errorCode": r["error_code"],
            "errorMessage": r["error_message"],
            "requestSource": r["request_source"],
            "traceId": r["trace_id"],
            "rawEvent": json.loads(r["raw_event_json"]),
        }
        for r in rows
    ]


def get_event_stats() -> dict[str, Any]:
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM cloudtrail_events").fetchone()[0]
        allowed = conn.execute(
            "SELECT COUNT(*) FROM cloudtrail_events WHERE decision = 'ALLOWED'"
        ).fetchone()[0]
        denied = conn.execute(
            "SELECT COUNT(*) FROM cloudtrail_events WHERE decision IN ('EXPLICIT_DENY','IMPLICIT_DENY')"
        ).fetchone()[0]
        errors = conn.execute(
            "SELECT COUNT(*) FROM cloudtrail_events WHERE error_code IS NOT NULL AND decision = 'ALLOWED'"
        ).fetchone()[0]
    return {
        "totalEvents": total,
        "allowedEvents": allowed,
        "deniedEvents": denied,
        "errorEvents": errors,
    }
