from __future__ import annotations

import base64
import json
import re
from decimal import Decimal
from typing import Any

from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/dynamodb", tags=["dynamodb"])

MAX_DDB_POLICY_BYTES = 256 * 1024
MAX_PARTIQL_LEN = 8192

_DDB_BILLING_MODES = frozenset({"PAY_PER_REQUEST", "PROVISIONED"})
_DDB_STREAM_VIEW_TYPES = frozenset({"KEYS_ONLY", "NEW_IMAGE", "OLD_IMAGE", "NEW_AND_OLD_IMAGES"})
_DDB_PROJECTION_TYPES = frozenset({"ALL", "KEYS_ONLY"})
_DDB_KEY_TYPES = frozenset({"S", "N", "B"})

_DDB_NAME_RE = re.compile(r"\A[A-Za-z0-9._-]{3,255}\Z")
_DDB_BACKUP_ARN_RE = re.compile(
    rf"\Aarn:aws:dynamodb:(?P<reg>[a-z0-9-]+):{re.escape(settings.account_id)}"
    r":table/(?P<table>[A-Za-z0-9._-]{3,255})/backup/(?P<bid>[A-Za-z0-9._-]+)\Z"
)
_DDB_RESOURCE_ARN_RE = re.compile(
    rf"\Aarn:aws:dynamodb:(?P<reg>[a-z0-9-]+):{re.escape(settings.account_id)}"
    r":table/(?P<table>[A-Za-z0-9._-]{3,255})(?:/(?:backup|index|stream)/[A-Za-z0-9._:-]+)?\Z"
)

_PARTIQL_ACTION_MAP: dict[str, str] = {
    "SELECT": "dynamodb:PartiQLSelect",
    "INSERT": "dynamodb:PartiQLInsert",
    "UPDATE": "dynamodb:PartiQLUpdate",
    "DELETE": "dynamodb:PartiQLDelete",
}
_PARTIQL_FORBIDDEN_KEYWORDS = frozenset(
    {"FROM", "JOIN", "UNION", "INTERSECT", "EXCEPT", "SELECT"}
)


def _table_arn(region: str, table_name: str) -> str:
    return f"arn:aws:dynamodb:{region}:{settings.account_id}:table/{table_name}"


def is_valid_ddb_name(val: str) -> bool:
    if not isinstance(val, str):
        return False
    return bool(_DDB_NAME_RE.fullmatch(val)) and ".." not in val


def is_valid_ddb_resource_arn(val: str, region: str, *, require_backup: bool = False) -> bool:
    if not isinstance(val, str) or not val:
        return False
    if "*" in val or "\\" in val or ".." in val or any(ch.isspace() for ch in val):
        return False
    pat = _DDB_BACKUP_ARN_RE if require_backup else _DDB_RESOURCE_ARN_RE
    m = pat.fullmatch(val)
    if not m:
        return False
    return m.group("reg") == region and is_valid_ddb_name(m.group("table"))


def _tokenize_partiql(clean: str) -> list[tuple[str, str, int]]:
    """Single-pass lexer producing (kind, value, paren_depth) tokens.

    Separately lexes single-quoted string literals ('', escaped as '') and
    double-quoted identifiers ("", escaped as ""). Rejects unclosed quotes,
    SQL comments (--, /*, */), and ';' outside literals/identifiers.
    """
    tokens: list[tuple[str, str, int]] = []
    n = len(clean)
    i = 0
    depth = 0

    while i < n:
        ch = clean[i]
        if ch.isspace():
            i += 1
            continue
        if ch == ";":
            raise ValueError("Multi-statement PartiQL inputs containing ';' are not allowed")
        if ch == "-" and i + 1 < n and clean[i + 1] == "-":
            raise ValueError("SQL comments are not allowed in PartiQL statements")
        if ch == "/" and i + 1 < n and clean[i + 1] == "*":
            raise ValueError("SQL comments are not allowed in PartiQL statements")
        if ch == "*" and i + 1 < n and clean[i + 1] == "/":
            raise ValueError("SQL comments are not allowed in PartiQL statements")
        if ch == "'":
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = clean[i]
                if c == "'":
                    if i + 1 < n and clean[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise ValueError("Unclosed single-quoted string literal in PartiQL statement")
            tokens.append(("STRING", "".join(buf), depth))
            continue
        if ch == '"':
            i += 1
            buf = []
            closed = False
            while i < n:
                c = clean[i]
                if c == '"':
                    if i + 1 < n and clean[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise ValueError("Unclosed double-quoted identifier in PartiQL statement")
            tokens.append(("QIDENT", "".join(buf), depth))
            continue
        if ch == "(":
            tokens.append(("LPAREN", "(", depth))
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced closing parenthesis in PartiQL statement")
            tokens.append(("RPAREN", ")", depth))
            i += 1
            continue
        if ch.isalnum() or ch == "_":
            start = i
            while i < n and (clean[i].isalnum() or clean[i] == "_"):
                i += 1
            tokens.append(("WORD", clean[start:i], depth))
            continue
        tokens.append(("OTHER", ch, depth))
        i += 1

    if depth != 0:
        raise ValueError("Unbalanced parentheses in PartiQL statement")
    return tokens


def _extract_table_from_tokens(
    tokens: list[tuple[str, str, int]],
    idx: int,
    *,
    forbid_trailing_comma: bool = False,
) -> str:
    if idx >= len(tokens):
        raise ValueError("Missing table name in PartiQL statement")
    kind, val, depth = tokens[idx]
    if depth != 0 or kind not in ("WORD", "QIDENT"):
        raise ValueError("Expected table name identifier in PartiQL statement")
    after_idx = idx + 1
    if kind == "WORD" and after_idx < len(tokens) and tokens[after_idx] == ("OTHER", "-", 0):
        raise ValueError("Invalid unquoted table name in PartiQL statement; quote names containing '-'")
    if after_idx < len(tokens) and tokens[after_idx] == ("OTHER", ".", 0):
        if after_idx + 1 >= len(tokens) or tokens[after_idx + 1][0] not in ("WORD", "QIDENT"):
            raise ValueError("Invalid table/index reference in PartiQL statement")
        after_idx += 2
    if forbid_trailing_comma and after_idx < len(tokens) and tokens[after_idx] == ("OTHER", ",", 0):
        raise ValueError("Multi-table comma joins are not allowed in PartiQL statements")
    if not is_valid_ddb_name(val):
        raise ValueError(f"Invalid DynamoDB table name '{val}' in PartiQL statement")
    return val


def parse_partiql_statement(statement: str) -> tuple[str, str]:
    """Parse a single PartiQL statement into (iam_action, table_name).

    Uses a strict single-pass lexer. Rejects empty, oversized, multi-statement (';'),
    comment, unclosed quote, subquery/join/set-op, or unparseable inputs.
    """
    if not isinstance(statement, str):
        raise ValueError("PartiQL statement must be a string")
    if len(statement) > MAX_PARTIQL_LEN:
        raise ValueError(f"PartiQL statement exceeds maximum length of {MAX_PARTIQL_LEN} characters")
    clean = statement.strip()
    if not clean:
        raise ValueError("PartiQL statement must not be empty")
    tokens = _tokenize_partiql(clean)
    if not tokens:
        raise ValueError("PartiQL statement must not be empty")

    lead_kind, lead_val, lead_depth = tokens[0]
    if lead_kind != "WORD" or lead_depth != 0:
        raise ValueError(
            "Unsupported or unparseable PartiQL statement; expected SELECT ... FROM, INSERT INTO, UPDATE, or DELETE FROM"
        )
    lead_kw = lead_val.upper()
    action = _PARTIQL_ACTION_MAP.get(lead_kw)
    if not action:
        raise ValueError(
            "Unsupported or unparseable PartiQL statement; expected SELECT ... FROM, INSERT INTO, UPDATE, or DELETE FROM"
        )

    if lead_kw == "SELECT":
        from_positions = [
            idx
            for idx, (kind, val, _depth) in enumerate(tokens[1:], start=1)
            if kind == "WORD" and val.upper() == "FROM"
        ]
        if len(from_positions) != 1 or tokens[from_positions[0]][2] != 0:
            raise ValueError("SELECT statement must contain exactly one top-level FROM clause")
        from_idx = from_positions[0]
        if from_idx < 2:
            raise ValueError("SELECT statement must include a projection before FROM")
        for idx, (kind, val, _depth) in enumerate(tokens[1:], start=1):
            if idx != from_idx and kind == "WORD" and val.upper() in _PARTIQL_FORBIDDEN_KEYWORDS:
                raise ValueError(f"Unsupported '{val.upper()}' clause in PartiQL statement")
        return action, _extract_table_from_tokens(tokens, from_idx + 1, forbid_trailing_comma=True)

    if lead_kw == "INSERT":
        if (
            len(tokens) < 3
            or tokens[1][0] != "WORD"
            or tokens[1][1].upper() != "INTO"
            or tokens[1][2] != 0
        ):
            raise ValueError("INSERT statement must be of the form INSERT INTO <table> ...")
        for kind, val, _depth in tokens[3:]:
            if kind == "WORD" and val.upper() in _PARTIQL_FORBIDDEN_KEYWORDS:
                raise ValueError(f"Unsupported '{val.upper()}' clause in PartiQL statement")
        return action, _extract_table_from_tokens(tokens, 2)

    if lead_kw == "UPDATE":
        if len(tokens) < 2:
            raise ValueError("UPDATE statement must specify a table name")
        for kind, val, _depth in tokens[2:]:
            if kind == "WORD" and val.upper() in _PARTIQL_FORBIDDEN_KEYWORDS:
                raise ValueError(f"Unsupported '{val.upper()}' clause in PartiQL statement")
        return action, _extract_table_from_tokens(tokens, 1)

    # lead_kw == "DELETE"
    if (
        len(tokens) < 3
        or tokens[1][0] != "WORD"
        or tokens[1][1].upper() != "FROM"
        or tokens[1][2] != 0
    ):
        raise ValueError("DELETE statement must be of the form DELETE FROM <table> ...")
    for kind, val, _depth in tokens[3:]:
        if kind == "WORD" and val.upper() in _PARTIQL_FORBIDDEN_KEYWORDS:
            raise ValueError(f"Unsupported '{val.upper()}' clause in PartiQL statement")
    return action, _extract_table_from_tokens(tokens, 2)


def _client_error_status(err: ClientError) -> int:
    code = err.response.get("Error", {}).get("Code", "")
    if "NotFound" in code:
        return 404
    if "AlreadyExists" in code or "InUse" in code:
        return 409
    return 400


def _client_error_detail(err: ClientError) -> str:
    err_info = err.response.get("Error", {})
    code = err_info.get("Code", "ClientError")
    msg = err_info.get("Message", "DynamoDB request failed")
    return f"{code}: {msg}"


def _validate_table_name(table_name: str) -> str:
    clean = table_name.strip()
    if not is_valid_ddb_name(clean):
        raise HTTPException(status_code=400, detail=f"Invalid DynamoDB table name '{table_name}'")
    return clean


def _validate_index_name(index_name: str) -> str:
    clean = index_name.strip()
    if not is_valid_ddb_name(clean):
        raise HTTPException(status_code=400, detail=f"Invalid DynamoDB index name '{index_name}'")
    return clean


def _validate_backup_name(backup_name: str) -> str:
    clean = backup_name.strip()
    if not is_valid_ddb_name(clean):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid DynamoDB backup name '{backup_name}'; must be 3-255 chars matching [A-Za-z0-9._-]",
        )
    return clean


def _validate_backup_arn(backup_arn: str, region: str) -> str:
    clean = backup_arn.strip()
    if not is_valid_ddb_resource_arn(clean, region, require_backup=True):
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid backupArn '{backup_arn}'; must match "
                f"arn:aws:dynamodb:{region}:{settings.account_id}:table/<tableName>/backup/<backupId>"
            ),
        )
    return clean


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid JSON numeric constant '{token}'")


def _validate_policy_json(policy: str | dict[str, Any]) -> str:
    if isinstance(policy, dict):
        try:
            encoded = json.dumps(policy, allow_nan=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Policy must be valid JSON: {exc}")
    elif isinstance(policy, str):
        if len(policy.encode("utf-8")) > MAX_DDB_POLICY_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"Policy exceeds maximum size of {MAX_DDB_POLICY_BYTES} bytes (256 KB)",
            )
        raw = policy.strip()
        if not raw:
            raise HTTPException(status_code=400, detail="Policy must be a non-empty JSON object")
        try:
            parsed = json.loads(raw, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
            raise HTTPException(status_code=400, detail=f"Policy must be valid JSON: {msg}")
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail="Policy must be a JSON object")
        try:
            encoded = json.dumps(parsed, allow_nan=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Policy must be valid JSON: {exc}")
    else:
        raise HTTPException(status_code=400, detail="Policy must be a JSON object")
    if len(encoded.encode("utf-8")) > MAX_DDB_POLICY_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"Policy exceeds maximum size of {MAX_DDB_POLICY_BYTES} bytes (256 KB)",
        )
    return encoded


def _iso(dt: Any) -> str | None:
    if dt is None:
        return None
    return dt.isoformat() if hasattr(dt, "isoformat") else str(dt)


def python_to_ddb(value: Any) -> dict[str, Any]:
    """Recursively serialize a plain JSON/Python value to a DynamoDB AttributeValue dict."""
    if value is None:
        return {"NULL": True}
    if isinstance(value, bool):
        return {"BOOL": value}
    if isinstance(value, (int, float, Decimal)):
        return {"N": str(value)}
    if isinstance(value, str):
        return {"S": value}
    if isinstance(value, (bytes, bytearray)):
        return {"B": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, list):
        return {"L": [python_to_ddb(v) for v in value]}
    if isinstance(value, dict):
        return {"M": {str(k): python_to_ddb(v) for k, v in value.items()}}
    return {"S": str(value)}


def ddb_to_python(av: dict[str, Any]) -> Any:
    """Recursively deserialize a DynamoDB AttributeValue dict to a plain JSON-safe value."""
    if not isinstance(av, dict) or not av:
        return av
    if "S" in av:
        return av["S"]
    if "N" in av:
        raw = av["N"]
        try:
            return int(raw) if "." not in raw and "e" not in raw.lower() else float(raw)
        except ValueError:
            return raw
    if "BOOL" in av:
        return bool(av["BOOL"])
    if "NULL" in av:
        return None
    if "L" in av:
        return [ddb_to_python(v) for v in av["L"]]
    if "M" in av:
        return {k: ddb_to_python(v) for k, v in av["M"].items()}
    if "SS" in av:
        return list(av["SS"])
    if "NS" in av:
        out: list[int | float | str] = []
        for n in av["NS"]:
            try:
                out.append(int(n) if "." not in n and "e" not in n.lower() else float(n))
            except ValueError:
                out.append(n)
        return out
    if "B" in av:
        raw_b = av["B"]
        if isinstance(raw_b, (bytes, bytearray)):
            return base64.b64encode(bytes(raw_b)).decode("ascii")
        return raw_b
    if "BS" in av:
        return [
            base64.b64encode(bytes(x)).decode("ascii") if isinstance(x, (bytes, bytearray)) else x
            for x in av["BS"]
        ]
    return av


def item_to_ddb(item: dict[str, Any], is_raw: bool = False) -> dict[str, Any]:
    if is_raw:
        return item
    return {str(k): python_to_ddb(v) for k, v in item.items()}


def ddb_to_item(item: dict[str, Any]) -> dict[str, Any]:
    return {k: ddb_to_python(v) for k, v in item.items()}


def _enforce_ddb(request: Request, action: str, resource_arn: str, region: str) -> str:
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
            event_source="dynamodb.amazonaws.com",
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


def _log_ddb(
    request: Request,
    event_name: str,
    resource_arn: str,
    region: str,
    trace_id: str | None = None,
    params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source="dynamodb.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        trace_id=trace_id,
        request_params=params,
    )


def _format_table(t: dict[str, Any]) -> dict[str, Any]:
    bm = (t.get("BillingModeSummary") or {}).get("BillingMode", "PROVISIONED")
    gsis = []
    for g in t.get("GlobalSecondaryIndexes", []):
        gsis.append(
            {
                "indexName": g.get("IndexName"),
                "indexArn": g.get("IndexArn"),
                "indexStatus": g.get("IndexStatus"),
                "keySchema": g.get("KeySchema", []),
                "projection": g.get("Projection", {}),
                "provisionedThroughput": g.get("ProvisionedThroughput", {}),
                "itemCount": g.get("ItemCount", 0),
                "indexSizeBytes": g.get("IndexSizeBytes", 0),
            }
        )
    return {
        "tableName": t.get("TableName", ""),
        "tableArn": t.get("TableArn", ""),
        "tableStatus": t.get("TableStatus", "ACTIVE"),
        "itemCount": t.get("ItemCount", 0),
        "tableSizeBytes": t.get("TableSizeBytes", 0),
        "billingMode": bm,
        "provisionedThroughput": t.get("ProvisionedThroughput", {}),
        "keySchema": t.get("KeySchema", []),
        "attributeDefinitions": t.get("AttributeDefinitions", []),
        "globalSecondaryIndexes": gsis,
        "gsiCount": len(gsis),
        "streamSpecification": t.get("StreamSpecification") or None,
        "latestStreamArn": t.get("LatestStreamArn"),
        "latestStreamLabel": t.get("LatestStreamLabel"),
        "creationDateTime": _iso(t.get("CreationDateTime")),
    }


def _format_backup_summary(b: dict[str, Any]) -> dict[str, Any]:
    return {
        "backupArn": b.get("BackupArn", ""),
        "backupName": b.get("BackupName", ""),
        "tableName": b.get("TableName", ""),
        "tableArn": b.get("TableArn", ""),
        "backupStatus": b.get("BackupStatus", ""),
        "backupType": b.get("BackupType", ""),
        "backupSizeBytes": b.get("BackupSizeBytes", 0),
        "backupCreationDateTime": _iso(b.get("BackupCreationDateTime")),
        "backupExpiryDateTime": _iso(b.get("BackupExpiryDateTime")),
    }


def _format_backups_config(table_name: str, desc: dict[str, Any]) -> dict[str, Any]:
    pitr = desc.get("PointInTimeRecoveryDescription") or {}
    return {
        "tableName": table_name,
        "continuousBackupsStatus": desc.get("ContinuousBackupsStatus", "DISABLED"),
        "pointInTimeRecoveryStatus": pitr.get("PointInTimeRecoveryStatus", "DISABLED"),
        "recoveryPeriodInDays": pitr.get("RecoveryPeriodInDays"),
        "earliestRestorableDateTime": _iso(pitr.get("EarliestRestorableDateTime")),
        "latestRestorableDateTime": _iso(pitr.get("LatestRestorableDateTime")),
    }


@router.get("/overview")
async def get_overview(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    principal = get_req_principal(request)
    tid = _enforce_ddb(request, "dynamodb:ListTables", _table_arn(reg, "*"), reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        names = ddb.list_tables().get("TableNames", [])
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    backups_count: int | None = None
    bk_eval = evaluate_live_access(
        principal_arn=principal,
        action="dynamodb:ListBackups",
        resource_arn=_table_arn(reg, "*"),
        region=reg,
        source="console",
        allow_root_implicit=(principal == settings.root_arn),
    )
    if bk_eval.decision == "ALLOWED":
        try:
            backups_count = len(ddb.list_backups().get("BackupSummaries", []))
        except ClientError:
            backups_count = None

    _log_ddb(request, "ListTables", _table_arn(reg, "*"), reg, tid)
    return {
        "region": reg,
        "tablesCount": len(names),
        "backupsCount": backups_count,
    }


@router.get("/tables")
async def list_tables(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    principal = get_req_principal(request)
    allow_root = principal == settings.root_arn
    tid = _enforce_ddb(request, "dynamodb:ListTables", _table_arn(reg, "*"), reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        names = ddb.list_tables().get("TableNames", [])
        tables = []
        for n in names:
            desc_eval = evaluate_live_access(
                principal_arn=principal,
                action="dynamodb:DescribeTable",
                resource_arn=_table_arn(reg, n),
                region=reg,
                source="console",
                allow_root_implicit=allow_root,
            )
            if desc_eval.decision != "ALLOWED":
                tables.append({"tableName": n})
                continue
            try:
                t = ddb.describe_table(TableName=n)["Table"]
                tables.append(_format_table(t))
            except ClientError:
                continue
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "ListTables", _table_arn(reg, "*"), reg, tid)
    return {"region": reg, "tables": tables}


@router.get("/tables/{table_name}")
async def describe_table(table_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:DescribeTable", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        t = ddb.describe_table(TableName=clean_name)["Table"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "DescribeTable", arn, reg, tid, {"tableName": clean_name})
    return _format_table(t)


class KeyDef(BaseModel):
    name: str
    type: str = "S"


class GsiDef(BaseModel):
    indexName: str
    partitionKey: KeyDef
    sortKey: KeyDef | None = None
    projectionType: str = "ALL"


class DynamoTagItem(BaseModel):
    Key: str = Field(..., min_length=1, max_length=128)
    Value: str = Field("", max_length=256)


def _validate_and_build_ddb_tag_map(tags: list[DynamoTagItem]) -> dict[str, str]:
    tag_map: dict[str, str] = {}
    for t in tags:
        key = t.Key.strip()
        if not key:
            raise HTTPException(
                status_code=400,
                detail="Tag key must not be blank or whitespace-only",
            )
        if key in tag_map:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate tag key: {key}",
            )
        tag_map[key] = t.Value
    return tag_map


def _list_ddb_tags(ddb: Any, table_arn: str) -> tuple[dict[str, str], dict[str, int]]:
    tag_map: dict[str, str] = {}
    counts: dict[str, int] = {}
    kw: dict[str, Any] = {"ResourceArn": table_arn}
    for _ in range(50):
        resp = ddb.list_tags_of_resource(**kw)
        for t in resp.get("Tags") or []:
            k = t.get("Key", "")
            v = t.get("Value", "")
            counts[k] = counts.get(k, 0) + 1
            tag_map[k] = v
        next_tok = resp.get("NextToken")
        if not next_tok:
            break
        kw["NextToken"] = next_tok
    return tag_map, counts


class CreateTableReq(BaseModel):
    tableName: str
    partitionKey: KeyDef
    sortKey: KeyDef | None = None
    billingMode: str = "PAY_PER_REQUEST"
    readCapacityUnits: int = 5
    writeCapacityUnits: int = 5
    globalSecondaryIndexes: list[GsiDef] = []
    tags: list[DynamoTagItem] | None = Field(None, max_length=50)


@router.post("/tables")
async def create_table(body: CreateTableReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(body.tableName)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tag_map: dict[str, str] = {}
    if body.tags:
        tag_map = _validate_and_build_ddb_tag_map(body.tags)
    tid = _enforce_ddb(request, "dynamodb:CreateTable", arn, reg)
    tag_tid: str | None = None
    if tag_map:
        tag_tid = _enforce_ddb(request, "dynamodb:TagResource", arn, reg)

    attr_defs_map: dict[str, str] = {body.partitionKey.name: body.partitionKey.type}
    key_schema = [{"AttributeName": body.partitionKey.name, "KeyType": "HASH"}]
    if body.sortKey and body.sortKey.name:
        attr_defs_map[body.sortKey.name] = body.sortKey.type
        key_schema.append({"AttributeName": body.sortKey.name, "KeyType": "RANGE"})

    gsis_payload = []
    for g in body.globalSecondaryIndexes:
        attr_defs_map[g.partitionKey.name] = g.partitionKey.type
        g_schema = [{"AttributeName": g.partitionKey.name, "KeyType": "HASH"}]
        if g.sortKey and g.sortKey.name:
            attr_defs_map[g.sortKey.name] = g.sortKey.type
            g_schema.append({"AttributeName": g.sortKey.name, "KeyType": "RANGE"})
        g_entry: dict[str, Any] = {
            "IndexName": g.indexName,
            "KeySchema": g_schema,
            "Projection": {"ProjectionType": g.projectionType},
        }
        if body.billingMode == "PROVISIONED":
            g_entry["ProvisionedThroughput"] = {
                "ReadCapacityUnits": max(1, body.readCapacityUnits),
                "WriteCapacityUnits": max(1, body.writeCapacityUnits),
            }
        gsis_payload.append(g_entry)

    kwargs: dict[str, Any] = {
        "TableName": clean_name,
        "KeySchema": key_schema,
        "AttributeDefinitions": [{"AttributeName": k, "AttributeType": v} for k, v in attr_defs_map.items()],
        "BillingMode": body.billingMode,
    }
    if body.billingMode == "PROVISIONED":
        kwargs["ProvisionedThroughput"] = {
            "ReadCapacityUnits": max(1, body.readCapacityUnits),
            "WriteCapacityUnits": max(1, body.writeCapacityUnits),
        }
    if gsis_payload:
        kwargs["GlobalSecondaryIndexes"] = gsis_payload
    if tag_map:
        kwargs["Tags"] = [{"Key": k, "Value": v} for k, v in tag_map.items()]

    ddb = boto_client("dynamodb", region=reg)
    try:
        t = ddb.create_table(**kwargs)["TableDescription"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "CreateTable", arn, reg, tid, {"tableName": clean_name})
    if tag_tid is not None:
        _log_ddb(
            request,
            "TagResource",
            arn,
            reg,
            tag_tid,
            {"tableName": clean_name, "tagCount": len(tag_map)},
        )
    return _format_table(t)


class UpdateCapacityReq(BaseModel):
    billingMode: str
    readCapacityUnits: int | None = None
    writeCapacityUnits: int | None = None


@router.put("/tables/{table_name}/capacity")
async def update_table_capacity(
    table_name: str, body: UpdateCapacityReq, request: Request
) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    if body.billingMode not in _DDB_BILLING_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid billingMode '{body.billingMode}'; expected PAY_PER_REQUEST or PROVISIONED",
        )
    kwargs: dict[str, Any] = {
        "TableName": clean_name,
        "BillingMode": body.billingMode,
    }
    if body.billingMode == "PROVISIONED":
        rcu = 5 if body.readCapacityUnits is None else body.readCapacityUnits
        wcu = 5 if body.writeCapacityUnits is None else body.writeCapacityUnits
        if rcu < 1 or wcu < 1:
            raise HTTPException(
                status_code=400,
                detail="readCapacityUnits and writeCapacityUnits must be >= 1 for PROVISIONED mode",
            )
        kwargs["ProvisionedThroughput"] = {
            "ReadCapacityUnits": rcu,
            "WriteCapacityUnits": wcu,
        }
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:UpdateTable", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        t = ddb.update_table(**kwargs)["TableDescription"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "UpdateTable", arn, reg, tid, {"tableName": clean_name, "billingMode": body.billingMode})
    return _format_table(t)


class UpdateStreamsReq(BaseModel):
    enabled: bool
    streamViewType: str = "NEW_AND_OLD_IMAGES"


@router.put("/tables/{table_name}/streams")
async def update_table_streams(
    table_name: str, body: UpdateStreamsReq, request: Request
) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    if body.enabled:
        if body.streamViewType not in _DDB_STREAM_VIEW_TYPES:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Invalid streamViewType '{body.streamViewType}'; expected one of "
                    f"{sorted(_DDB_STREAM_VIEW_TYPES)}"
                ),
            )
        spec: dict[str, Any] = {
            "StreamEnabled": True,
            "StreamViewType": body.streamViewType,
        }
    else:
        spec = {"StreamEnabled": False}
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:UpdateTable", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        t = ddb.update_table(TableName=clean_name, StreamSpecification=spec)["TableDescription"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "UpdateTable", arn, reg, tid, {"tableName": clean_name, "streamEnabled": body.enabled})
    return _format_table(t)


@router.get("/tables/{table_name}/ttl")
async def get_table_ttl(table_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:DescribeTimeToLive", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        desc = ddb.describe_time_to_live(TableName=clean_name).get("TimeToLiveDescription", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "DescribeTimeToLive", arn, reg, tid, {"tableName": clean_name})
    return {
        "tableName": clean_name,
        "timeToLiveStatus": desc.get("TimeToLiveStatus", "DISABLED"),
        "attributeName": desc.get("AttributeName"),
    }


class UpdateTtlReq(BaseModel):
    enabled: bool
    attributeName: str


@router.put("/tables/{table_name}/ttl")
async def update_table_ttl(
    table_name: str, body: UpdateTtlReq, request: Request
) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    attr_name = body.attributeName.strip()
    if not attr_name or len(attr_name) > 255:
        raise HTTPException(status_code=400, detail="attributeName must be 1-255 non-blank characters")
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:UpdateTimeToLive", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        ddb.update_time_to_live(
            TableName=clean_name,
            TimeToLiveSpecification={"Enabled": body.enabled, "AttributeName": attr_name},
        )
        desc = ddb.describe_time_to_live(TableName=clean_name).get("TimeToLiveDescription", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(
        request,
        "UpdateTimeToLive",
        arn,
        reg,
        tid,
        {"tableName": clean_name, "enabled": body.enabled, "attributeName": attr_name},
    )
    return {
        "tableName": clean_name,
        "timeToLiveStatus": desc.get("TimeToLiveStatus", "ENABLED" if body.enabled else "DISABLED"),
        "attributeName": desc.get("AttributeName", attr_name),
    }


@router.get("/tables/{table_name}/backups-config")
async def get_table_backups_config(table_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:DescribeContinuousBackups", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        desc = ddb.describe_continuous_backups(TableName=clean_name).get(
            "ContinuousBackupsDescription", {}
        )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "DescribeContinuousBackups", arn, reg, tid, {"tableName": clean_name})
    return _format_backups_config(clean_name, desc)


class UpdatePitrReq(BaseModel):
    enabled: bool


@router.put("/tables/{table_name}/pitr")
async def update_table_pitr(
    table_name: str, body: UpdatePitrReq, request: Request
) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:UpdateContinuousBackups", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        desc = ddb.update_continuous_backups(
            TableName=clean_name,
            PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": body.enabled},
        ).get("ContinuousBackupsDescription", {})
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(
        request,
        "UpdateContinuousBackups",
        arn,
        reg,
        tid,
        {"tableName": clean_name, "enabled": body.enabled},
    )
    return _format_backups_config(clean_name, desc)


class CreateGsiReq(BaseModel):
    indexName: str
    partitionKey: KeyDef
    sortKey: KeyDef | None = None
    projectionType: str = "ALL"
    readCapacityUnits: int | None = None
    writeCapacityUnits: int | None = None


@router.post("/tables/{table_name}/indexes")
async def create_table_index(
    table_name: str, body: CreateGsiReq, request: Request
) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    clean_idx = _validate_index_name(body.indexName)
    if body.projectionType not in _DDB_PROJECTION_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid projectionType '{body.projectionType}'; expected ALL or KEYS_ONLY",
        )
    pk_name = body.partitionKey.name.strip()
    if not pk_name or body.partitionKey.type not in _DDB_KEY_TYPES:
        raise HTTPException(status_code=400, detail="Invalid partitionKey name or type (S, N, B)")
    if body.sortKey and body.sortKey.name:
        if not body.sortKey.name.strip() or body.sortKey.type not in _DDB_KEY_TYPES:
            raise HTTPException(status_code=400, detail="Invalid sortKey name or type (S, N, B)")

    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:UpdateTable", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        current = ddb.describe_table(TableName=clean_name)["Table"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))

    # Merge with existing AttributeDefinitions: Moto 5.2.7 replaces rather than merges
    # AttributeDefinitions on update_table, which otherwise breaks restore_table_from_backup.
    attr_map: dict[str, str] = {
        a["AttributeName"]: a["AttributeType"] for a in current.get("AttributeDefinitions", [])
    }
    attr_map[pk_name] = body.partitionKey.type
    g_schema = [{"AttributeName": pk_name, "KeyType": "HASH"}]
    if body.sortKey and body.sortKey.name:
        sk_name = body.sortKey.name.strip()
        attr_map[sk_name] = body.sortKey.type
        g_schema.append({"AttributeName": sk_name, "KeyType": "RANGE"})

    create_spec: dict[str, Any] = {
        "IndexName": clean_idx,
        "KeySchema": g_schema,
        "Projection": {"ProjectionType": body.projectionType},
    }
    bm = (current.get("BillingModeSummary") or {}).get("BillingMode", "PROVISIONED")
    if bm == "PROVISIONED":
        rcu = 5 if body.readCapacityUnits is None else body.readCapacityUnits
        wcu = 5 if body.writeCapacityUnits is None else body.writeCapacityUnits
        if rcu < 1 or wcu < 1:
            raise HTTPException(
                status_code=400,
                detail="readCapacityUnits and writeCapacityUnits must be >= 1 for PROVISIONED tables",
            )
        create_spec["ProvisionedThroughput"] = {
            "ReadCapacityUnits": rcu,
            "WriteCapacityUnits": wcu,
        }

    try:
        t = ddb.update_table(
            TableName=clean_name,
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": v} for k, v in attr_map.items()],
            GlobalSecondaryIndexUpdates=[{"Create": create_spec}],
        )["TableDescription"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(
        request,
        "UpdateTable",
        arn,
        reg,
        tid,
        {"tableName": clean_name, "createIndex": clean_idx},
    )
    return _format_table(t)


@router.delete("/tables/{table_name}/indexes/{index_name}")
async def delete_table_index(
    table_name: str, index_name: str, request: Request
) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    clean_idx = _validate_index_name(index_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:UpdateTable", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        t = ddb.update_table(
            TableName=clean_name,
            GlobalSecondaryIndexUpdates=[{"Delete": {"IndexName": clean_idx}}],
        )["TableDescription"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(
        request,
        "UpdateTable",
        arn,
        reg,
        tid,
        {"tableName": clean_name, "deleteIndex": clean_idx},
    )
    return _format_table(t)


@router.get("/backups")
async def list_backups(
    request: Request,
    tableName: str | None = Query(default=None),
) -> dict[str, Any]:
    reg = get_req_region(request)
    kwargs: dict[str, Any] = {}
    if tableName is not None and tableName.strip() != "":
        clean_name = _validate_table_name(tableName)
        arn = _table_arn(reg, clean_name)
        kwargs["TableName"] = clean_name
    else:
        arn = _table_arn(reg, "*")
    tid = _enforce_ddb(request, "dynamodb:ListBackups", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        resp = ddb.list_backups(**kwargs)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    backups = [_format_backup_summary(b) for b in resp.get("BackupSummaries", [])]
    _log_ddb(request, "ListBackups", arn, reg, tid, kwargs or None)
    return {"region": reg, "backups": backups}


class CreateBackupReq(BaseModel):
    tableName: str
    backupName: str


@router.post("/backups")
async def create_backup(body: CreateBackupReq, request: Request) -> dict[str, Any]:
    clean_table = _validate_table_name(body.tableName)
    clean_backup = _validate_backup_name(body.backupName)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_table)
    tid = _enforce_ddb(request, "dynamodb:CreateBackup", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        bk = ddb.create_backup(TableName=clean_table, BackupName=clean_backup)["BackupDetails"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(
        request,
        "CreateBackup",
        arn,
        reg,
        tid,
        {"tableName": clean_table, "backupName": clean_backup},
    )
    return {
        "backupArn": bk.get("BackupArn", ""),
        "backupName": bk.get("BackupName", clean_backup),
        "tableName": clean_table,
        "tableArn": arn,
        "backupStatus": bk.get("BackupStatus", ""),
        "backupType": bk.get("BackupType", "USER"),
        "backupSizeBytes": bk.get("BackupSizeBytes", 0),
        "backupCreationDateTime": _iso(bk.get("BackupCreationDateTime")),
    }


class RestoreBackupReq(BaseModel):
    backupArn: str
    targetTableName: str


@router.post("/backups/restore")
async def restore_table_from_backup(body: RestoreBackupReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    clean_bk_arn = _validate_backup_arn(body.backupArn, reg)
    clean_target = _validate_table_name(body.targetTableName)
    target_arn = _table_arn(reg, clean_target)
    tid = _enforce_ddb(request, "dynamodb:RestoreTableFromBackup", clean_bk_arn, reg)
    target_tid = _enforce_ddb(request, "dynamodb:RestoreTableFromBackup", target_arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        t = ddb.restore_table_from_backup(
            BackupArn=clean_bk_arn,
            TargetTableName=clean_target,
        )["TableDescription"]
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(
        request,
        "RestoreTableFromBackup",
        target_arn,
        reg,
        target_tid or tid,
        {"backupArn": clean_bk_arn, "targetTableName": clean_target},
    )
    return _format_table(t)


@router.delete("/backups")
async def delete_backup(
    request: Request,
    backupArn: str = Query(...),
) -> dict[str, Any]:
    reg = get_req_region(request)
    clean_bk_arn = _validate_backup_arn(backupArn, reg)
    tid = _enforce_ddb(request, "dynamodb:DeleteBackup", clean_bk_arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        ddb.delete_backup(BackupArn=clean_bk_arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "DeleteBackup", clean_bk_arn, reg, tid, {"backupArn": clean_bk_arn})
    return {"deleted": True, "backupArn": clean_bk_arn}


@router.get("/tables/{table_name}/policy")
async def get_table_policy(table_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:GetResourcePolicy", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "GetResourcePolicy", arn, reg, tid, {"tableName": clean_name})
    return {
        "tableName": clean_name,
        "resourceArn": arn,
        "policy": resp.get("Policy", ""),
        "revisionId": resp.get("RevisionId"),
    }


class PutResourcePolicyReq(BaseModel):
    policy: str | dict[str, Any]


@router.put("/tables/{table_name}/policy")
async def put_table_policy(
    table_name: str, body: PutResourcePolicyReq, request: Request
) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    policy_str = _validate_policy_json(body.policy)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:PutResourcePolicy", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        resp = ddb.put_resource_policy(ResourceArn=arn, Policy=policy_str)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "PutResourcePolicy", arn, reg, tid, {"tableName": clean_name})
    return {
        "tableName": clean_name,
        "resourceArn": arn,
        "policy": policy_str,
        "revisionId": resp.get("RevisionId"),
    }


@router.delete("/tables/{table_name}/policy")
async def delete_table_policy(table_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:DeleteResourcePolicy", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        ddb.delete_resource_policy(ResourceArn=arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "DeleteResourcePolicy", arn, reg, tid, {"tableName": clean_name})
    return {"deleted": True, "tableName": clean_name, "resourceArn": arn}


class PartiqlReq(BaseModel):
    statement: str


@router.post("/partiql")
async def execute_partiql(body: PartiqlReq, request: Request) -> dict[str, Any]:
    try:
        iam_action, table_name = parse_partiql_statement(body.statement)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    reg = get_req_region(request)
    arn = _table_arn(reg, table_name)
    tid = _enforce_ddb(request, iam_action, arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        resp = ddb.execute_statement(Statement=body.statement.strip())
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    raw_items = resp.get("Items", [])
    _log_ddb(
        request,
        iam_action.split(":")[-1],
        arn,
        reg,
        tid,
        {"tableName": table_name, "count": len(raw_items)},
    )
    return {
        "items": raw_items,
        "unmarshalledItems": [ddb_to_item(it) for it in raw_items],
        "count": len(raw_items),
        "action": iam_action,
    }


@router.get("/tables/{table_name}/tags")
async def get_table_tags(table_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:ListTagsOfResource", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        tag_map, _ = _list_ddb_tags(ddb, arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "ListTagsOfResource", arn, reg, tid, {"tableName": clean_name})
    return {
        "tableName": clean_name,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(tag_map.items())],
    }


class SyncTableTagsReq(BaseModel):
    tags: list[DynamoTagItem] = Field(default_factory=list, max_length=50)


@router.put("/tables/{table_name}/tags")
async def sync_table_tags(table_name: str, body: SyncTableTagsReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    new_map = _validate_and_build_ddb_tag_map(body.tags)
    _enforce_ddb(request, "dynamodb:ListTagsOfResource", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        existing_map, existing_counts = _list_ddb_tags(ddb, arn)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    removed_keys = [k for k in existing_map if k not in new_map]
    to_put = {
        k: v
        for k, v in new_map.items()
        if existing_map.get(k) != v or existing_counts.get(k, 0) > 1
    }
    untag_tid: str | None = None
    tag_tid: str | None = None
    if removed_keys:
        untag_tid = _enforce_ddb(request, "dynamodb:UntagResource", arn, reg)
    if to_put:
        tag_tid = _enforce_ddb(request, "dynamodb:TagResource", arn, reg)
    # Moto 5.2.7 appends duplicate entries on tag_resource for existing keys instead of
    # overwriting them, so remove updated/duplicated keys before re-tagging.
    untag_keys = removed_keys + [k for k in to_put if k in existing_map]
    try:
        if untag_keys:
            ddb.untag_resource(ResourceArn=arn, TagKeys=untag_keys)
        if to_put:
            ddb.tag_resource(
                ResourceArn=arn,
                Tags=[{"Key": k, "Value": v} for k, v in to_put.items()],
            )
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    if removed_keys:
        _log_ddb(
            request,
            "UntagResource",
            arn,
            reg,
            untag_tid,
            {"tableName": clean_name, "tagKeys": removed_keys},
        )
    if to_put:
        _log_ddb(
            request,
            "TagResource",
            arn,
            reg,
            tag_tid,
            {"tableName": clean_name, "tagCount": len(to_put)},
        )
    return {
        "tableName": clean_name,
        "tags": [{"Key": k, "Value": v} for k, v in sorted(new_map.items())],
    }


@router.delete("/tables/{table_name}")
async def delete_table(table_name: str, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:DeleteTable", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        ddb.delete_table(TableName=clean_name)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "DeleteTable", arn, reg, tid, {"tableName": clean_name})
    return {"deleted": True, "tableName": clean_name}


class ScanReq(BaseModel):
    limit: int = 100
    filterExpression: str | None = None
    expressionAttributeNames: dict[str, str] | None = None
    expressionAttributeValues: dict[str, Any] | None = None
    isRaw: bool = False


@router.post("/tables/{table_name}/scan")
async def scan_table(table_name: str, body: ScanReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:Scan", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    kwargs: dict[str, Any] = {"TableName": clean_name, "Limit": max(1, min(body.limit, 500))}
    if body.filterExpression:
        kwargs["FilterExpression"] = body.filterExpression
    if body.expressionAttributeNames:
        kwargs["ExpressionAttributeNames"] = body.expressionAttributeNames
    if body.expressionAttributeValues:
        kwargs["ExpressionAttributeValues"] = item_to_ddb(body.expressionAttributeValues, is_raw=body.isRaw)
    try:
        resp = ddb.scan(**kwargs)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    raw_items = resp.get("Items", [])
    _log_ddb(request, "Scan", arn, reg, tid, {"tableName": clean_name, "count": len(raw_items)})
    return {
        "tableName": clean_name,
        "count": resp.get("Count", len(raw_items)),
        "scannedCount": resp.get("ScannedCount", len(raw_items)),
        "items": [ddb_to_item(it) for it in raw_items],
        "rawItems": raw_items,
    }


class QueryReq(BaseModel):
    partitionKeyName: str | None = None
    partitionKeyValue: Any = None
    sortKeyName: str | None = None
    sortKeyValue: Any = None
    keyConditionExpression: str | None = None
    expressionAttributeNames: dict[str, str] | None = None
    expressionAttributeValues: dict[str, Any] | None = None
    indexName: str | None = None
    limit: int = 100
    scanIndexForward: bool = True
    isRaw: bool = False


@router.post("/tables/{table_name}/query")
async def query_table(table_name: str, body: QueryReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:Query", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    kwargs: dict[str, Any] = {
        "TableName": clean_name,
        "Limit": max(1, min(body.limit, 500)),
        "ScanIndexForward": body.scanIndexForward,
    }
    if body.indexName:
        kwargs["IndexName"] = body.indexName

    if body.keyConditionExpression:
        kwargs["KeyConditionExpression"] = body.keyConditionExpression
        if body.expressionAttributeNames:
            kwargs["ExpressionAttributeNames"] = body.expressionAttributeNames
        if body.expressionAttributeValues:
            kwargs["ExpressionAttributeValues"] = item_to_ddb(body.expressionAttributeValues, is_raw=body.isRaw)
    elif body.partitionKeyName is not None and body.partitionKeyValue is not None:
        names = {"#pk": body.partitionKeyName}
        vals: dict[str, Any] = {":pk": python_to_ddb(body.partitionKeyValue)}
        expr = "#pk = :pk"
        if body.sortKeyName and body.sortKeyValue is not None:
            names["#sk"] = body.sortKeyName
            vals[":sk"] = python_to_ddb(body.sortKeyValue)
            expr += " AND #sk = :sk"
        kwargs["KeyConditionExpression"] = expr
        kwargs["ExpressionAttributeNames"] = names
        kwargs["ExpressionAttributeValues"] = vals
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'keyConditionExpression' or ('partitionKeyName' and 'partitionKeyValue').",
        )

    try:
        resp = ddb.query(**kwargs)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    raw_items = resp.get("Items", [])
    _log_ddb(request, "Query", arn, reg, tid, {"tableName": clean_name, "count": len(raw_items)})
    return {
        "tableName": clean_name,
        "count": resp.get("Count", len(raw_items)),
        "scannedCount": resp.get("ScannedCount", len(raw_items)),
        "items": [ddb_to_item(it) for it in raw_items],
        "rawItems": raw_items,
    }


class PutItemReq(BaseModel):
    item: dict[str, Any]
    isRaw: bool = False


@router.post("/tables/{table_name}/items")
async def put_item(table_name: str, body: PutItemReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:PutItem", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        ddb_item = item_to_ddb(body.item, is_raw=body.isRaw)
        ddb.put_item(TableName=clean_name, Item=ddb_item)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "PutItem", arn, reg, tid, {"tableName": clean_name})
    return {"put": True, "tableName": clean_name, "item": ddb_to_item(ddb_item)}


class DeleteItemReq(BaseModel):
    key: dict[str, Any]
    isRaw: bool = False


@router.post("/tables/{table_name}/items/delete")
async def delete_item(table_name: str, body: DeleteItemReq, request: Request) -> dict[str, Any]:
    clean_name = _validate_table_name(table_name)
    reg = get_req_region(request)
    arn = _table_arn(reg, clean_name)
    tid = _enforce_ddb(request, "dynamodb:DeleteItem", arn, reg)
    ddb = boto_client("dynamodb", region=reg)
    try:
        ddb_key = item_to_ddb(body.key, is_raw=body.isRaw)
        ddb.delete_item(TableName=clean_name, Key=ddb_key)
    except ClientError as e:
        raise HTTPException(status_code=_client_error_status(e), detail=_client_error_detail(e))
    _log_ddb(request, "DeleteItem", arn, reg, tid, {"tableName": clean_name})
    return {"deleted": True, "tableName": clean_name}
