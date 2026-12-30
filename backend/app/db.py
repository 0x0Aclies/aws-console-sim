from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import settings

_lock = threading.RLock()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect(path: Path | None = None) -> sqlite3.Connection:
    db_path = path or settings.sqlite_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    with _lock:
        conn = _connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cloudtrail_events (
    event_id TEXT PRIMARY KEY,
    event_time TEXT NOT NULL,
    event_source TEXT NOT NULL,
    event_name TEXT NOT NULL,
    aws_region TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    principal_arn TEXT NOT NULL,
    principal_name TEXT NOT NULL,
    principal_type TEXT NOT NULL,
    resource_arn TEXT,
    decision TEXT NOT NULL,
    error_code TEXT,
    error_message TEXT,
    request_source TEXT NOT NULL,
    trace_id TEXT,
    raw_event_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ct_time ON cloudtrail_events(event_time DESC);
CREATE INDEX IF NOT EXISTS idx_ct_name ON cloudtrail_events(event_name);
CREATE INDEX IF NOT EXISTS idx_ct_decision ON cloudtrail_events(decision);
CREATE INDEX IF NOT EXISTS idx_ct_principal ON cloudtrail_events(principal_arn);

CREATE TABLE IF NOT EXISTS iam_traces (
    trace_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    principal_arn TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_arn TEXT NOT NULL,
    decision TEXT NOT NULL,
    source TEXT NOT NULL,
    context_json TEXT NOT NULL,
    matched_statements_json TEXT NOT NULL,
    missing_requirements_json TEXT NOT NULL,
    notes_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trace_time ON iam_traces(timestamp DESC);

CREATE TABLE IF NOT EXISTS sts_sessions (
    session_token TEXT PRIMARY KEY,
    access_key_id TEXT NOT NULL,
    secret_access_key TEXT NOT NULL,
    role_arn TEXT NOT NULL,
    role_session_name TEXT NOT NULL,
    assumed_role_arn TEXT NOT NULL,
    caller_arn TEXT NOT NULL,
    session_policy_json TEXT,
    external_id TEXT,
    expiration TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scenario_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active_scenario_id TEXT,
    loaded_at TEXT,
    last_check_json TEXT,
    revealed_hints_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS snapshots_meta (
    snapshot_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sim_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iam_boundaries (
    principal_arn TEXT PRIMARY KEY,
    policy_arn TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lambda_sources (
    region TEXT NOT NULL,
    function_name TEXT NOT NULL,
    filename TEXT NOT NULL,
    source_code TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (region, function_name)
);

CREATE TABLE IF NOT EXISTS lambda_invocations (
    invocation_id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    function_name TEXT NOT NULL,
    invoked_at TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    is_error INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL,
    request_json TEXT NOT NULL,
    response_json TEXT NOT NULL,
    log_output TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lambda_inv_fn ON lambda_invocations(region, function_name, invoked_at DESC);

CREATE TABLE IF NOT EXISTS ec2_placement_groups (
    region TEXT NOT NULL,
    group_name TEXT NOT NULL,
    group_id TEXT NOT NULL,
    strategy TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'available',
    created_at TEXT NOT NULL,
    PRIMARY KEY (region, group_name)
);

CREATE TABLE IF NOT EXISTS s3_request_payment (
    bucket TEXT PRIMARY KEY,
    payer TEXT NOT NULL DEFAULT 'BucketOwner',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cw_insights_queries (
    query_id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    principal_arn TEXT NOT NULL,
    log_groups_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def set_boundary_arn(principal_arn: str, policy_arn: str | None) -> None:
    with get_conn() as conn:
        if policy_arn:
            conn.execute(
                "INSERT OR REPLACE INTO iam_boundaries (principal_arn, policy_arn) VALUES (?, ?)",
                (principal_arn, policy_arn),
            )
        else:
            conn.execute("DELETE FROM iam_boundaries WHERE principal_arn = ?", (principal_arn,))


def get_boundary_arn(principal_arn: str) -> str | None:
    with get_conn() as conn:
        r = conn.execute(
            "SELECT policy_arn FROM iam_boundaries WHERE principal_arn = ?", (principal_arn,)
        ).fetchone()
    return r["policy_arn"] if r else None


def init_db() -> None:
    with get_conn() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(SCHEMA_SQL)
        conn.execute(
            "INSERT OR IGNORE INTO scenario_state (id, revealed_hints_json) VALUES (1, '{}')"
        )


def reset_runtime_tables(keep_snapshots: bool = True) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM cloudtrail_events")
        conn.execute("DELETE FROM iam_traces")
        conn.execute("DELETE FROM sts_sessions")
        conn.execute("DELETE FROM iam_boundaries")
        conn.execute("DELETE FROM lambda_sources")
        conn.execute("DELETE FROM lambda_invocations")
        conn.execute("DELETE FROM ec2_placement_groups")
        conn.execute("DELETE FROM s3_request_payment")
        conn.execute("DELETE FROM cw_insights_queries")
        conn.execute(r"DELETE FROM sim_meta WHERE key LIKE 'billing\_%' ESCAPE '\'")
        conn.execute(
            "UPDATE scenario_state SET active_scenario_id = NULL, loaded_at = NULL, "
            "last_check_json = NULL, revealed_hints_json = '{}' WHERE id = 1"
        )
        if not keep_snapshots:
            conn.execute("DELETE FROM snapshots_meta")


def save_trace(trace: dict[str, Any], source: str = "console", context: dict[str, Any] | None = None) -> str:
    trace_id = trace.get("traceId") or f"tr-{uuid.uuid4().hex[:12]}"
    ts = trace.get("timestamp") or utc_now_iso()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO iam_traces (
                trace_id, timestamp, principal_arn, action, resource_arn, decision,
                source, context_json, matched_statements_json, missing_requirements_json, notes_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                trace_id,
                ts,
                trace.get("principalArn", settings.root_arn),
                trace.get("action", ""),
                trace.get("resourceArn", "*"),
                trace.get("decision", "IMPLICIT_DENY"),
                source,
                json.dumps(context or {}),
                json.dumps(trace.get("matchedStatements", [])),
                json.dumps(trace.get("missingRequirements", [])),
                json.dumps(trace.get("notes", [])),
            ),
        )
    return trace_id


def list_traces(limit: int = 100, decision: str | None = None, principal: str | None = None) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if decision:
        clauses.append("decision = ?")
        params.append(decision)
    if principal:
        clauses.append("principal_arn LIKE ?")
        params.append(f"%{principal}%")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(min(max(limit, 1), 500))
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM iam_traces {where} ORDER BY timestamp DESC, rowid DESC LIMIT ?",
            params,
        ).fetchall()
    return [
        {
            "traceId": r["trace_id"],
            "timestamp": r["timestamp"],
            "principalArn": r["principal_arn"],
            "action": r["action"],
            "resourceArn": r["resource_arn"],
            "decision": r["decision"],
            "source": r["source"],
            "context": json.loads(r["context_json"]),
            "matchedStatements": json.loads(r["matched_statements_json"]),
            "missingRequirements": json.loads(r["missing_requirements_json"]),
            "notes": json.loads(r["notes_json"]),
        }
        for r in rows
    ]


def get_trace(trace_id: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM iam_traces WHERE trace_id = ?", (trace_id,)).fetchone()
    if not r:
        return None
    return {
        "traceId": r["trace_id"],
        "timestamp": r["timestamp"],
        "principalArn": r["principal_arn"],
        "action": r["action"],
        "resourceArn": r["resource_arn"],
        "decision": r["decision"],
        "source": r["source"],
        "context": json.loads(r["context_json"]),
        "matchedStatements": json.loads(r["matched_statements_json"]),
        "missingRequirements": json.loads(r["missing_requirements_json"]),
        "notes": json.loads(r["notes_json"]),
    }


def check_sqlite_ok() -> bool:
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1").fetchone()
        return True
    except Exception:
        return False


def save_lambda_source(region: str, function_name: str, filename: str, source_code: str) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO lambda_sources (region, function_name, filename, source_code, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (region, function_name, filename, source_code, utc_now_iso()),
        )


def get_lambda_source(region: str, function_name: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        r = conn.execute(
            "SELECT * FROM lambda_sources WHERE region = ? AND function_name = ?",
            (region, function_name),
        ).fetchone()
    if not r:
        return None
    return {
        "region": r["region"],
        "functionName": r["function_name"],
        "filename": r["filename"],
        "sourceCode": r["source_code"],
        "updatedAt": r["updated_at"],
    }


def delete_lambda_source(region: str, function_name: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM lambda_sources WHERE region = ? AND function_name = ?",
            (region, function_name),
        )
        conn.execute(
            "DELETE FROM lambda_invocations WHERE region = ? AND function_name = ?",
            (region, function_name),
        )


def record_lambda_invocation(
    *,
    invocation_id: str,
    region: str,
    function_name: str,
    status_code: int,
    is_error: bool,
    duration_ms: float,
    request_payload: Any,
    response_payload: Any,
    log_output: str,
) -> dict[str, Any]:
    invoked_at = utc_now_iso()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO lambda_invocations (
                invocation_id, region, function_name, invoked_at, status_code,
                is_error, duration_ms, request_json, response_json, log_output
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                invocation_id,
                region,
                function_name,
                invoked_at,
                status_code,
                1 if is_error else 0,
                duration_ms,
                json.dumps(request_payload, default=str),
                json.dumps(response_payload, default=str),
                log_output,
            ),
        )
        conn.execute(
            """
            DELETE FROM lambda_invocations
            WHERE region = ? AND function_name = ?
              AND invocation_id NOT IN (
                  SELECT invocation_id FROM lambda_invocations
                  WHERE region = ? AND function_name = ?
                  ORDER BY invoked_at DESC, rowid DESC
                  LIMIT 500
              )
            """,
            (region, function_name, region, function_name),
        )
    return {
        "requestId": invocation_id,
        "region": region,
        "functionName": function_name,
        "invokedAt": invoked_at,
        "statusCode": status_code,
        "isError": is_error,
        "durationMs": duration_ms,
        "requestPayload": request_payload,
        "responsePayload": response_payload,
        "logOutput": log_output,
    }


def list_lambda_invocations(region: str, function_name: str, limit: int = 20) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM lambda_invocations
            WHERE region = ? AND function_name = ?
            ORDER BY invoked_at DESC, rowid DESC
            LIMIT ?
            """,
            (region, function_name, min(max(limit, 1), 100)),
        ).fetchall()
    return [
        {
            "requestId": r["invocation_id"],
            "region": r["region"],
            "functionName": r["function_name"],
            "invokedAt": r["invoked_at"],
            "statusCode": r["status_code"],
            "isError": bool(r["is_error"]),
            "durationMs": r["duration_ms"],
            "requestPayload": json.loads(r["request_json"]),
            "responsePayload": json.loads(r["response_json"]),
            "logOutput": r["log_output"],
        }
        for r in rows
    ]


def get_lambda_invocation_summary(region: str, limit: int = 10) -> dict[str, Any]:
    with get_conn() as conn:
        counts = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN is_error = 1 THEN 1 ELSE 0 END), 0) AS errors
            FROM lambda_invocations
            WHERE region = ?
            """,
            (region,),
        ).fetchone()
        rows = conn.execute(
            """
            SELECT invocation_id, region, function_name, invoked_at, status_code, is_error, duration_ms
            FROM lambda_invocations
            WHERE region = ?
            ORDER BY invoked_at DESC, rowid DESC
            LIMIT ?
            """,
            (region, min(max(limit, 1), 100)),
        ).fetchall()
    return {
        "totalInvocations": int(counts["total"]) if counts else 0,
        "errorInvocations": int(counts["errors"]) if counts else 0,
        "recentInvocations": [
            {
                "requestId": r["invocation_id"],
                "region": r["region"],
                "functionName": r["function_name"],
                "invokedAt": r["invoked_at"],
                "statusCode": r["status_code"],
                "isError": bool(r["is_error"]),
                "durationMs": r["duration_ms"],
            }
            for r in rows
        ],
    }


def list_placement_groups(region: str) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM ec2_placement_groups WHERE region = ? ORDER BY created_at ASC, group_name ASC",
            (region,),
        ).fetchall()
    return [
        {
            "groupId": r["group_id"],
            "groupName": r["group_name"],
            "strategy": r["strategy"],
            "state": r["state"],
            "createTime": r["created_at"],
            "region": r["region"],
            "arn": f"arn:aws:ec2:{r['region']}:{settings.account_id}:placement-group/{r['group_name']}",
        }
        for r in rows
    ]


def create_placement_group(region: str, group_name: str, strategy: str) -> dict[str, Any] | None:
    """Insert a placement group; returns None if group_name already exists in region."""
    group_id = f"pg-{uuid.uuid4().hex[:17]}"
    created_at = utc_now_iso()
    try:
        with get_conn() as conn:
            existing = conn.execute(
                "SELECT 1 FROM ec2_placement_groups WHERE region = ? AND group_name = ?",
                (region, group_name),
            ).fetchone()
            if existing:
                return None
            conn.execute(
                """
                INSERT INTO ec2_placement_groups (region, group_name, group_id, strategy, state, created_at)
                VALUES (?, ?, ?, ?, 'available', ?)
                """,
                (region, group_name, group_id, strategy, created_at),
            )
    except sqlite3.IntegrityError:
        return None
    return {
        "groupId": group_id,
        "groupName": group_name,
        "strategy": strategy,
        "state": "available",
        "createTime": created_at,
        "region": region,
        "arn": f"arn:aws:ec2:{region}:{settings.account_id}:placement-group/{group_name}",
    }


def delete_placement_group(region: str, group_name: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute(
            "DELETE FROM ec2_placement_groups WHERE region = ? AND group_name = ?",
            (region, group_name),
        )
        return cur.rowcount > 0


def get_s3_request_payment(bucket: str) -> str:
    with get_conn() as conn:
        r = conn.execute(
            "SELECT payer FROM s3_request_payment WHERE bucket = ?", (bucket,)
        ).fetchone()
    return str(r["payer"]) if r else "BucketOwner"


def set_s3_request_payment(bucket: str, payer: str) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO s3_request_payment (bucket, payer, updated_at)
            VALUES (?, ?, ?)
            """,
            (bucket, payer, utc_now_iso()),
        )


def delete_s3_request_payment(bucket: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM s3_request_payment WHERE bucket = ?", (bucket,))


def save_cw_insights_query(
    query_id: str, region: str, principal_arn: str, log_groups: list[str]
) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO cw_insights_queries
                (query_id, region, principal_arn, log_groups_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (query_id, region, principal_arn, json.dumps(log_groups), utc_now_iso()),
        )


def get_cw_insights_query(query_id: str, region: str | None = None) -> dict[str, Any] | None:
    with get_conn() as conn:
        if region is not None:
            r = conn.execute(
                "SELECT * FROM cw_insights_queries WHERE query_id = ? AND region = ?",
                (query_id, region),
            ).fetchone()
        else:
            r = conn.execute(
                "SELECT * FROM cw_insights_queries WHERE query_id = ?",
                (query_id,),
            ).fetchone()
    if not r:
        return None
    return {
        "queryId": r["query_id"],
        "region": r["region"],
        "principalArn": r["principal_arn"],
        "logGroups": json.loads(r["log_groups_json"]),
        "createdAt": r["created_at"],
    }


def get_sim_meta(key: str) -> str | None:
    with get_conn() as conn:
        r = conn.execute("SELECT value FROM sim_meta WHERE key = ?", (key,)).fetchone()
    return str(r["value"]) if r else None


def set_sim_meta(key: str, value: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO sim_meta (key, value) VALUES (?, ?)",
            (key, value),
        )
