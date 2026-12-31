"""Deterministic environment reset, baseline seeding, and portable JSON snapshot export/import."""
from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import io
import json
import math
import re
import uuid
import zipfile
from typing import Any

import httpx
from botocore.exceptions import ClientError

from .config import CURATED_AMIS, SUPPORTED_REGIONS, settings
from .db import (
    get_boundary_arn,
    get_conn,
    get_sim_meta,
    reset_runtime_tables,
    set_boundary_arn,
    set_sim_meta,
    utc_now_iso,
)
from .moto_client import boto_client

_VALID_REGIONS = {r["code"] for r in SUPPORTED_REGIONS}
_VALID_SCHEMA_VERSIONS = {"1.0", "1.5"}
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")
_ECR_REPO_RE = re.compile(r"^[a-z0-9]+(?:[._\-/][a-z0-9]+)*$")
_BPA_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
_SENSITIVE_KEY_RE = re.compile(r"(secret|password|passwd|token|api[_-]?key|private[_-]?key|credential)", re.IGNORECASE)

_MAX_SNAPSHOT_OBJECTS = 500
_MAX_SNAPSHOT_BYTES = 50 * 1024 * 1024
_MAX_IAM_GROUPS = 200
_MAX_S3_LIFECYCLES = 200
_MAX_SQS_QUEUES = 200
_MAX_SNS_TOPICS = 200
_MAX_LAMBDA_FUNCTIONS = 100
_MAX_LAMBDA_ZIP_BYTES = 5 * 1024 * 1024
_MAX_DYNAMO_TABLES = 100
_MAX_DYNAMO_ITEMS_PER_TABLE = 200
_MAX_CW_LOG_GROUPS = 200
_MAX_CW_ALARMS = 200
_MAX_SSM_PARAMETERS = 500
_MAX_ROUTE53_ZONES = 100
_MAX_ROUTE53_RECORDS_PER_ZONE = 500
_MAX_ECR_REPOS = 100
_MAX_ECR_IMAGES_PER_REPO = 100
_MAX_RDS_SUBNET_GROUPS = 100
_MAX_RDS_PARAMETER_GROUPS = 100
_MAX_RDS_INSTANCES = 100
_MAX_BILLING_BUDGETS = 100
_MAX_BILLING_NOTIFICATIONS = 20

_RDS_IDENT_RE = re.compile(r"\A[A-Za-z0-9._\-]{1,63}\Z")
_RDS_GROUP_NAME_RE = re.compile(r"\A[A-Za-z0-9._\-]{1,255}\Z")
_BUDGET_NAME_RE = re.compile(r"\A[A-Za-z0-9._\-]{1,100}\Z")
_BILLING_EMAIL_RE = re.compile(
    r"\A[^@\s<>\"'\\\x00-\x1f\x7f]+@[^@.\s<>\"'\\\x00-\x1f\x7f][^@\s<>\"'\\\x00-\x1f\x7f]*\.[^@\s<>\"'\\\x00-\x1f\x7f]+\Z"
)
_PREFS_META_KEY = "billing_preferences_json"
_PREFS_BOOL_KEYS = ("pdfInvoiceDelivery", "freeTierAlerts", "billingAlerts", "creditSharing")
_ALLOWED_PREF_KEYS = frozenset((*_PREFS_BOOL_KEYS, "alertEmail", "localOnly"))
_SYNTHETIC_SUBSCRIBER_EMAIL = "snapshot-restored@example.invalid"
_ALLOWED_BUDGET_TYPES = frozenset(
    {
        "COST",
        "USAGE",
        "RI_UTILIZATION",
        "RI_COVERAGE",
        "SAVINGS_PLANS_UTILIZATION",
        "SAVINGS_PLANS_COVERAGE",
    }
)
_ALLOWED_TIME_UNITS = frozenset({"DAILY", "MONTHLY", "QUARTERLY", "ANNUALLY"})
_ALLOWED_NOTIFICATION_TYPES = frozenset({"ACTUAL", "FORECASTED"})
_ALLOWED_COMPARISON_OPS = frozenset({"GREATER_THAN", "LESS_THAN", "EQUAL_TO"})
_ALLOWED_THRESHOLD_TYPES = frozenset({"PERCENTAGE", "ABSOLUTE_VALUE"})
_ALLOWED_COST_TYPE_KEYS = frozenset(
    {
        "IncludeTax",
        "IncludeSubscription",
        "UseBlended",
        "IncludeRefund",
        "IncludeCredit",
        "IncludeUpfront",
        "IncludeRecurring",
        "IncludeOtherSubscription",
        "IncludeSupport",
        "IncludeDiscount",
        "UseAmortized",
    }
)


def _is_valid_billing_email(email: str) -> bool:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in email):
        return False
    if email == "":
        return True
    if len(email) > 254 or any(ch.isspace() for ch in email):
        return False
    return bool(_BILLING_EMAIL_RE.fullmatch(email))


def _is_default_pg_name(name: str) -> bool:
    return name == "default" or name.startswith("default.")


def _validate_positive_number(raw: Any, ctx: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        raise ValueError(f"{ctx} must be a positive finite number.")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{ctx} must be a valid number.") from exc
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{ctx} must be finite and > 0.")
    return val


def _validate_region_field(reg: Any, ctx: str) -> str:
    if not isinstance(reg, str) or reg not in _VALID_REGIONS:
        raise ValueError(f"Unsupported region in {ctx}: {reg!r}")
    return reg


def _validate_list_cap(payload: dict[str, Any], field: str, cap: int) -> list[Any]:
    val = payload.get(field)
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValueError(f"Snapshot '{field}' field must be a list.")
    if len(val) > cap:
        raise ValueError(f"Snapshot '{field}' exceeds max cap ({cap}).")
    return val


def validate_snapshot_payload(payload: Any) -> None:
    """Validate snapshot schema (v1.0 & v1.5), regions, names, object keys, and strict caps."""
    if not isinstance(payload, dict):
        raise ValueError("Snapshot payload must be a JSON object.")

    schema_ver = payload.get("schemaVersion")
    if schema_ver is not None and (not isinstance(schema_ver, str) or schema_ver not in _VALID_SCHEMA_VERSIONS):
        raise ValueError(f"Unsupported snapshot schemaVersion: {schema_ver!r}")

    iam_data = payload.get("iam", {})
    if iam_data is not None:
        if not isinstance(iam_data, dict):
            raise ValueError("Snapshot 'iam' field must be an object.")
        for key in ("users", "groups", "roles", "localPolicies"):
            val = iam_data.get(key)
            if val is not None and not isinstance(val, list):
                raise ValueError(f"Snapshot 'iam.{key}' must be a list.")

    s3_data = payload.get("s3", [])
    if s3_data is not None:
        if not isinstance(s3_data, list):
            raise ValueError("Snapshot 's3' field must be a list.")
        total_objects = 0
        total_bytes = 0
        for b in s3_data:
            if not isinstance(b, dict):
                raise ValueError("Each S3 bucket entry must be an object.")
            bname = b.get("Name")
            if not isinstance(bname, str) or not _BUCKET_RE.match(bname):
                raise ValueError(f"Invalid S3 bucket name in snapshot: {bname!r}")
            _validate_region_field(b.get("Region", "us-east-1"), f"S3 snapshot bucket '{bname}'")
            objs = b.get("Objects", [])
            if not isinstance(objs, list):
                raise ValueError(f"Snapshot bucket '{bname}' Objects must be a list.")
            for obj in objs:
                if not isinstance(obj, dict):
                    raise ValueError(f"Object entry in bucket '{bname}' must be an object.")
                okey = obj.get("Key")
                if (
                    not isinstance(okey, str)
                    or not okey
                    or okey.startswith("/")
                    or "\\" in okey
                    or ".." in okey.split("/")
                ):
                    raise ValueError(f"Invalid object key in snapshot bucket '{bname}': {okey!r}")
                total_objects += 1
                if total_objects > _MAX_SNAPSHOT_OBJECTS:
                    raise ValueError(f"Snapshot exceeds max object cap ({_MAX_SNAPSHOT_OBJECTS}).")
                b64_body = obj.get("BodyBase64", "")
                if not isinstance(b64_body, str):
                    raise ValueError(f"Object '{okey}' BodyBase64 must be a string.")
                try:
                    raw = base64.b64decode(b64_body, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ValueError(f"Object '{okey}' has invalid base64 content.") from exc
                total_bytes += len(raw)
                if total_bytes > _MAX_SNAPSHOT_BYTES:
                    raise ValueError(f"Snapshot exceeds max total size cap ({_MAX_SNAPSHOT_BYTES} bytes).")

    kms_data = payload.get("kms", [])
    if kms_data is not None:
        if not isinstance(kms_data, list):
            raise ValueError("Snapshot 'kms' field must be a list.")
        for k in kms_data:
            if not isinstance(k, dict):
                raise ValueError("Each KMS entry must be an object.")
            _validate_region_field(k.get("Region", "us-east-1"), "KMS snapshot entry")

    nc_data = payload.get("networkCompute", {})
    if nc_data is not None:
        if not isinstance(nc_data, dict):
            raise ValueError("Snapshot 'networkCompute' field must be an object.")
        for list_key in ("vpcs", "instances"):
            items = nc_data.get(list_key, [])
            if not isinstance(items, list):
                raise ValueError(f"Snapshot 'networkCompute.{list_key}' must be a list.")
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError(f"Each entry in 'networkCompute.{list_key}' must be an object.")
                _validate_region_field(item.get("Region", "us-east-1"), f"networkCompute.{list_key}")

    # --- Optional v1.5 sections validation ---
    for g in _validate_list_cap(payload, "iamGroups", _MAX_IAM_GROUPS):
        if not isinstance(g, dict) or not isinstance(g.get("GroupName"), str) or not g["GroupName"].strip():
            raise ValueError("Each entry in 'iamGroups' must be an object with a valid GroupName.")

    acct_bpa = payload.get("s3AccountBpa")
    if acct_bpa is not None:
        if not isinstance(acct_bpa, dict):
            raise ValueError("Snapshot 's3AccountBpa' field must be an object.")
        for k, v in acct_bpa.items():
            if k not in _BPA_KEYS:
                raise ValueError(f"Unknown key in 's3AccountBpa': {k!r}")
            if not isinstance(v, bool):
                raise ValueError(f"Flag 's3AccountBpa.{k}' must be a boolean.")

    for lc in _validate_list_cap(payload, "s3Lifecycles", _MAX_S3_LIFECYCLES):
        if not isinstance(lc, dict):
            raise ValueError("Each entry in 's3Lifecycles' must be an object.")
        bname = lc.get("Bucket")
        if not isinstance(bname, str) or not _BUCKET_RE.match(bname):
            raise ValueError(f"Invalid bucket name in 's3Lifecycles': {bname!r}")
        _validate_region_field(lc.get("Region", "us-east-1"), f"s3Lifecycles '{bname}'")
        if not isinstance(lc.get("Rules"), list):
            raise ValueError(f"Lifecycle Rules for bucket '{bname}' must be a list.")

    for q in _validate_list_cap(payload, "sqsQueues", _MAX_SQS_QUEUES):
        if not isinstance(q, dict) or not isinstance(q.get("QueueName"), str) or not q["QueueName"].strip():
            raise ValueError("Each entry in 'sqsQueues' must be an object with QueueName.")
        _validate_region_field(q.get("Region", "us-east-1"), f"sqsQueues '{q['QueueName']}'")
        if q.get("Attributes") is not None and not isinstance(q["Attributes"], dict):
            raise ValueError(f"SQS queue '{q['QueueName']}' Attributes must be an object.")

    for t in _validate_list_cap(payload, "snsTopics", _MAX_SNS_TOPICS):
        if not isinstance(t, dict) or not isinstance(t.get("Name"), str) or not t["Name"].strip():
            raise ValueError("Each entry in 'snsTopics' must be an object with Name.")
        _validate_region_field(t.get("Region", "us-east-1"), f"snsTopics '{t['Name']}'")
        if t.get("Subscriptions") is not None and not isinstance(t["Subscriptions"], list):
            raise ValueError(f"SNS topic '{t['Name']}' Subscriptions must be a list.")

    for fn in _validate_list_cap(payload, "lambdaFunctions", _MAX_LAMBDA_FUNCTIONS):
        if not isinstance(fn, dict) or not isinstance(fn.get("FunctionName"), str) or not fn["FunctionName"].strip():
            raise ValueError("Each entry in 'lambdaFunctions' must be an object with FunctionName.")
        _validate_region_field(fn.get("Region", "us-east-1"), f"lambdaFunctions '{fn['FunctionName']}'")
        z64 = fn.get("CodeZipBase64")
        if z64 is not None:
            if not isinstance(z64, str):
                raise ValueError(f"Lambda '{fn['FunctionName']}' CodeZipBase64 must be a string.")
            try:
                raw_zip = base64.b64decode(z64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError(f"Lambda '{fn['FunctionName']}' has invalid base64 code zip.") from exc
            if len(raw_zip) > _MAX_LAMBDA_ZIP_BYTES:
                raise ValueError(f"Lambda '{fn['FunctionName']}' zip exceeds {_MAX_LAMBDA_ZIP_BYTES} bytes.")

    for tbl in _validate_list_cap(payload, "dynamoTables", _MAX_DYNAMO_TABLES):
        if not isinstance(tbl, dict) or not isinstance(tbl.get("TableName"), str) or not tbl["TableName"].strip():
            raise ValueError("Each entry in 'dynamoTables' must be an object with TableName.")
        _validate_region_field(tbl.get("Region", "us-east-1"), f"dynamoTables '{tbl['TableName']}'")
        if not isinstance(tbl.get("AttributeDefinitions"), list) or not isinstance(tbl.get("KeySchema"), list):
            raise ValueError(f"DynamoDB table '{tbl['TableName']}' requires AttributeDefinitions and KeySchema lists.")
        items = tbl.get("Items", [])
        if not isinstance(items, list) or len(items) > _MAX_DYNAMO_ITEMS_PER_TABLE:
            raise ValueError(
                f"DynamoDB table '{tbl['TableName']}' Items must be a list with <= {_MAX_DYNAMO_ITEMS_PER_TABLE} items."
            )

    for lg in _validate_list_cap(payload, "cwLogGroups", _MAX_CW_LOG_GROUPS):
        if not isinstance(lg, dict) or not isinstance(lg.get("LogGroupName"), str) or not lg["LogGroupName"].strip():
            raise ValueError("Each entry in 'cwLogGroups' must be an object with LogGroupName.")
        _validate_region_field(lg.get("Region", "us-east-1"), f"cwLogGroups '{lg['LogGroupName']}'")

    for al in _validate_list_cap(payload, "cwAlarms", _MAX_CW_ALARMS):
        if not isinstance(al, dict) or not isinstance(al.get("AlarmName"), str) or not al["AlarmName"].strip():
            raise ValueError("Each entry in 'cwAlarms' must be an object with AlarmName.")
        _validate_region_field(al.get("Region", "us-east-1"), f"cwAlarms '{al['AlarmName']}'")

    for param in _validate_list_cap(payload, "ssmParameters", _MAX_SSM_PARAMETERS):
        if not isinstance(param, dict) or not isinstance(param.get("Name"), str) or not param["Name"].strip():
            raise ValueError("Each entry in 'ssmParameters' must be an object with Name.")
        _validate_region_field(param.get("Region", "us-east-1"), f"ssmParameters '{param['Name']}'")
        ptype = param.get("Type", "String")
        if ptype not in ("String", "StringList", "SecureString"):
            raise ValueError(f"Unsupported SSM parameter Type: {ptype!r}")

    for hz in _validate_list_cap(payload, "route53Zones", _MAX_ROUTE53_ZONES):
        if not isinstance(hz, dict) or not isinstance(hz.get("Name"), str) or not hz["Name"].strip():
            raise ValueError("Each entry in 'route53Zones' must be an object with Name.")
        recs = hz.get("Records", [])
        if not isinstance(recs, list) or len(recs) > _MAX_ROUTE53_RECORDS_PER_ZONE:
            raise ValueError(
                f"Route 53 zone '{hz['Name']}' Records must be a list with <= {_MAX_ROUTE53_RECORDS_PER_ZONE} records."
            )

    for repo in _validate_list_cap(payload, "ecrRepositories", _MAX_ECR_REPOS):
        if not isinstance(repo, dict):
            raise ValueError("Each entry in 'ecrRepositories' must be an object.")
        rname = repo.get("RepositoryName")
        if not isinstance(rname, str) or not _ECR_REPO_RE.match(rname) or ".." in rname.split("/"):
            raise ValueError(f"Invalid ECR repository name in snapshot: {rname!r}")
        _validate_region_field(repo.get("Region", "us-east-1"), f"ecrRepositories '{rname}'")
        imgs = repo.get("Images", [])
        if not isinstance(imgs, list) or len(imgs) > _MAX_ECR_IMAGES_PER_REPO:
            raise ValueError(
                f"ECR repository '{rname}' Images must be a list with <= {_MAX_ECR_IMAGES_PER_REPO} images."
            )
        pol = repo.get("Policy")
        if pol is not None and not isinstance(pol, (dict, str)):
            raise ValueError(f"ECR repository '{rname}' Policy must be an object or JSON string.")
        if isinstance(pol, str):
            try:
                parsed = json.loads(pol)
                if not isinstance(parsed, dict):
                    raise ValueError("Policy JSON must be an object")
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"ECR repository '{rname}' Policy is not valid JSON object.") from exc

    # --- Optional RDS section validation ---
    rds_data = payload.get("rds")
    if rds_data is not None:
        if not isinstance(rds_data, dict):
            raise ValueError("Snapshot 'rds' field must be an object.")
        subgrps = rds_data.get("subnetGroups", [])
        if subgrps is not None:
            if not isinstance(subgrps, list) or len(subgrps) > _MAX_RDS_SUBNET_GROUPS:
                raise ValueError(f"Snapshot 'rds.subnetGroups' must be a list with <= {_MAX_RDS_SUBNET_GROUPS} entries.")
            for sg in subgrps:
                if not isinstance(sg, dict):
                    raise ValueError("Each entry in 'rds.subnetGroups' must be an object.")
                sg_name = sg.get("DBSubnetGroupName")
                if not isinstance(sg_name, str) or not _RDS_GROUP_NAME_RE.fullmatch(sg_name) or ".." in sg_name:
                    raise ValueError(f"Invalid DBSubnetGroupName in 'rds.subnetGroups': {sg_name!r}")
                _validate_region_field(sg.get("Region", "us-east-1"), f"rds.subnetGroups '{sg_name}'")
                if sg.get("DBSubnetGroupDescription") is not None and not isinstance(sg["DBSubnetGroupDescription"], str):
                    raise ValueError(f"RDS subnet group '{sg_name}' description must be a string.")
                subnets = sg.get("Subnets", [])
                if not isinstance(subnets, list):
                    raise ValueError(f"RDS subnet group '{sg_name}' Subnets must be a list.")
                for sref in subnets:
                    if not isinstance(sref, dict):
                        raise ValueError(f"RDS subnet group '{sg_name}' Subnets entries must be objects.")

        pgs = rds_data.get("parameterGroups", [])
        if pgs is not None:
            if not isinstance(pgs, list) or len(pgs) > _MAX_RDS_PARAMETER_GROUPS:
                raise ValueError(
                    f"Snapshot 'rds.parameterGroups' must be a list with <= {_MAX_RDS_PARAMETER_GROUPS} entries."
                )
            for pg in pgs:
                if not isinstance(pg, dict):
                    raise ValueError("Each entry in 'rds.parameterGroups' must be an object.")
                pg_name = pg.get("DBParameterGroupName")
                if not isinstance(pg_name, str) or not _RDS_GROUP_NAME_RE.fullmatch(pg_name) or ".." in pg_name:
                    raise ValueError(f"Invalid DBParameterGroupName in 'rds.parameterGroups': {pg_name!r}")
                pg_fam = pg.get("DBParameterGroupFamily")
                if (
                    not isinstance(pg_fam, str)
                    or not pg_fam.strip()
                    or ".." in pg_fam
                    or "/" in pg_fam
                    or "\\" in pg_fam
                ):
                    raise ValueError(f"Invalid DBParameterGroupFamily for '{pg_name}': {pg_fam!r}")
                _validate_region_field(pg.get("Region", "us-east-1"), f"rds.parameterGroups '{pg_name}'")
                if pg.get("Description") is not None and not isinstance(pg["Description"], str):
                    raise ValueError(f"RDS parameter group '{pg_name}' Description must be a string.")
                params = pg.get("Parameters", [])
                if not isinstance(params, list):
                    raise ValueError(f"RDS parameter group '{pg_name}' Parameters must be a list.")
                for p in params:
                    if not isinstance(p, dict) or not isinstance(p.get("ParameterName"), str) or not p["ParameterName"].strip():
                        raise ValueError(f"RDS parameter group '{pg_name}' Parameters entries require ParameterName.")

        insts = rds_data.get("instances", [])
        if insts is not None:
            if not isinstance(insts, list) or len(insts) > _MAX_RDS_INSTANCES:
                raise ValueError(f"Snapshot 'rds.instances' must be a list with <= {_MAX_RDS_INSTANCES} entries.")
            for inst in insts:
                if not isinstance(inst, dict):
                    raise ValueError("Each entry in 'rds.instances' must be an object.")
                db_id = inst.get("DBInstanceIdentifier")
                if not isinstance(db_id, str) or not _RDS_IDENT_RE.fullmatch(db_id) or ".." in db_id:
                    raise ValueError(f"Invalid DBInstanceIdentifier in 'rds.instances': {db_id!r}")
                _validate_region_field(inst.get("Region", "us-east-1"), f"rds.instances '{db_id}'")
                if not isinstance(inst.get("Engine"), str) or not inst["Engine"].strip():
                    raise ValueError(f"RDS instance '{db_id}' requires a valid Engine string.")
                if not isinstance(inst.get("DBInstanceClass"), str) or not inst["DBInstanceClass"].strip():
                    raise ValueError(f"RDS instance '{db_id}' requires a valid DBInstanceClass string.")
                if inst.get("AllocatedStorage") is not None:
                    alloc = inst["AllocatedStorage"]
                    if isinstance(alloc, bool) or not isinstance(alloc, int) or alloc < 1:
                        raise ValueError(f"RDS instance '{db_id}' AllocatedStorage must be an integer >= 1.")
                if inst.get("Port") is not None:
                    port = inst["Port"]
                    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
                        raise ValueError(f"RDS instance '{db_id}' Port must be an integer in 1..65535.")
                if inst.get("BackupRetentionPeriod") is not None:
                    ret = inst["BackupRetentionPeriod"]
                    if isinstance(ret, bool) or not isinstance(ret, int) or not (0 <= ret <= 35):
                        raise ValueError(f"RDS instance '{db_id}' BackupRetentionPeriod must be 0..35.")
                for bkey in (
                    "PubliclyAccessible",
                    "StorageEncrypted",
                    "MultiAZ",
                    "AutoMinorVersionUpgrade",
                    "DeletionProtection",
                    "CopyTagsToSnapshot",
                    "IAMDatabaseAuthenticationEnabled",
                ):
                    if inst.get(bkey) is not None and not isinstance(inst[bkey], bool):
                        raise ValueError(f"RDS instance '{db_id}' {bkey} must be a boolean.")
                if inst.get("VpcSecurityGroups") is not None:
                    if not isinstance(inst["VpcSecurityGroups"], list) or not all(
                        isinstance(x, dict) for x in inst["VpcSecurityGroups"]
                    ):
                        raise ValueError(f"RDS instance '{db_id}' VpcSecurityGroups must be a list of objects.")
                if inst.get("DBParameterGroupNames") is not None:
                    if not isinstance(inst["DBParameterGroupNames"], list) or not all(
                        isinstance(x, str) for x in inst["DBParameterGroupNames"]
                    ):
                        raise ValueError(f"RDS instance '{db_id}' DBParameterGroupNames must be a list of strings.")
                if inst.get("Tags") is not None:
                    if not isinstance(inst["Tags"], list) or not all(
                        isinstance(t, dict) and isinstance(t.get("Key"), str) and isinstance(t.get("Value"), str)
                        for t in inst["Tags"]
                    ):
                        raise ValueError(f"RDS instance '{db_id}' Tags must be a list of {{Key, Value}} objects.")

    # --- Optional Billing section validation ---
    billing_data = payload.get("billing")
    if billing_data is not None:
        if not isinstance(billing_data, dict):
            raise ValueError("Snapshot 'billing' field must be an object.")
        budgets = billing_data.get("budgets", [])
        if budgets is not None:
            if not isinstance(budgets, list) or len(budgets) > _MAX_BILLING_BUDGETS:
                raise ValueError(
                    f"Snapshot 'billing.budgets' must be a list with <= {_MAX_BILLING_BUDGETS} entries."
                )
            for b in budgets:
                if not isinstance(b, dict):
                    raise ValueError("Each entry in 'billing.budgets' must be an object.")
                bname = b.get("BudgetName")
                if not isinstance(bname, str) or not _BUDGET_NAME_RE.fullmatch(bname) or ".." in bname:
                    raise ValueError(f"Invalid BudgetName in 'billing.budgets': {bname!r}")
                btype = b.get("BudgetType", "COST")
                if not isinstance(btype, str) or btype not in _ALLOWED_BUDGET_TYPES:
                    raise ValueError(f"Invalid BudgetType for '{bname}': {btype!r}")
                tunit = b.get("TimeUnit", "MONTHLY")
                if not isinstance(tunit, str) or tunit not in _ALLOWED_TIME_UNITS:
                    raise ValueError(f"Invalid TimeUnit for '{bname}': {tunit!r}")
                lim = b.get("BudgetLimit")
                if not isinstance(lim, dict):
                    raise ValueError(f"Budget '{bname}' requires a BudgetLimit object.")
                _validate_positive_number(lim.get("Amount"), f"Budget '{bname}' BudgetLimit.Amount")
                if not isinstance(lim.get("Unit"), str) or not lim["Unit"].strip():
                    raise ValueError(f"Budget '{bname}' BudgetLimit.Unit must be a non-empty string.")
                ctypes = b.get("CostTypes")
                if ctypes is not None:
                    if not isinstance(ctypes, dict):
                        raise ValueError(f"Budget '{bname}' CostTypes must be an object.")
                    for ck, cv in ctypes.items():
                        if ck not in _ALLOWED_COST_TYPE_KEYS or not isinstance(cv, bool):
                            raise ValueError(f"Invalid CostTypes entry '{ck}' in budget '{bname}'.")
                tp = b.get("TimePeriod")
                if tp is not None:
                    if not isinstance(tp, dict):
                        raise ValueError(f"Budget '{bname}' TimePeriod must be an object.")
                    for tpk in ("Start", "End"):
                        if tp.get(tpk) is not None and not isinstance(tp[tpk], str):
                            raise ValueError(f"Budget '{bname}' TimePeriod.{tpk} must be a string.")
                notifs = b.get("Notifications", [])
                if not isinstance(notifs, list) or len(notifs) > _MAX_BILLING_NOTIFICATIONS:
                    raise ValueError(
                        f"Budget '{bname}' Notifications must be a list with <= {_MAX_BILLING_NOTIFICATIONS} entries."
                    )
                for n in notifs:
                    if not isinstance(n, dict):
                        raise ValueError(f"Notification entry in budget '{bname}' must be an object.")
                    if n.get("NotificationType") not in _ALLOWED_NOTIFICATION_TYPES:
                        raise ValueError(f"Invalid NotificationType in budget '{bname}': {n.get('NotificationType')!r}")
                    if n.get("ComparisonOperator") not in _ALLOWED_COMPARISON_OPS:
                        raise ValueError(
                            f"Invalid ComparisonOperator in budget '{bname}': {n.get('ComparisonOperator')!r}"
                        )
                    _validate_positive_number(n.get("Threshold"), f"Budget '{bname}' notification Threshold")
                    if n.get("ThresholdType") not in _ALLOWED_THRESHOLD_TYPES:
                        raise ValueError(f"Invalid ThresholdType in budget '{bname}': {n.get('ThresholdType')!r}")

        prefs = billing_data.get("preferences")
        if prefs is not None:
            if not isinstance(prefs, dict):
                raise ValueError("Snapshot 'billing.preferences' must be an object or null.")
            for pk, pv in prefs.items():
                if pk not in _ALLOWED_PREF_KEYS:
                    raise ValueError(f"Unknown key in 'billing.preferences': {pk!r}")
                if pk == "alertEmail":
                    if not isinstance(pv, str) or not _is_valid_billing_email(pv):
                        raise ValueError(f"Invalid alertEmail in 'billing.preferences': {pv!r}")
                elif not isinstance(pv, bool):
                    raise ValueError(f"Flag 'billing.preferences.{pk}' must be a boolean.")


def reset_moto() -> None:
    """Wipe all Moto server in-memory state cleanly."""
    with httpx.Client(timeout=10.0) as client:
        r = client.post(f"{settings.moto_url}/moto-api/reset")
        r.raise_for_status()


def seed_baseline() -> dict[str, Any]:
    """Seed a clean, realistic starter environment so the console feels alive on first open."""
    iam = boto_client("iam")
    s3 = boto_client("s3", region="us-east-1")
    ec2 = boto_client("ec2", region="us-east-1")
    kms = boto_client("kms", region="us-east-1")

    summary: dict[str, list[str]] = {
        "users": [],
        "roles": [],
        "policies": [],
        "buckets": [],
        "vpcs": [],
        "instances": [],
        "kmsKeys": [],
    }

    # IAM customer-managed policy + user + role
    try:
        pol = iam.create_policy(
            PolicyName="SimDeveloperReadOnly",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "ReadOnlyCore",
                            "Effect": "Allow",
                            "Action": [
                                "s3:List*",
                                "s3:Get*",
                                "ec2:Describe*",
                                "iam:List*",
                                "iam:Get*",
                                "kms:List*",
                                "kms:Describe*",
                            ],
                            "Resource": "*",
                        }
                    ],
                }
            ),
            Description="Starter read-only policy for simulated console exploration",
        )["Policy"]
        summary["policies"].append(pol["PolicyName"])

        iam.create_user(UserName="alice-dev")
        iam.attach_user_policy(UserName="alice-dev", PolicyArn=pol["Arn"])
        summary["users"].append("alice-dev")

        iam.create_role(
            RoleName="AppReadOnlyRole",
            AssumeRolePolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": settings.root_arn},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                }
            ),
            Description="Starter assumable role for Switch Role & CLI demos",
        )
        iam.attach_role_policy(RoleName="AppReadOnlyRole", PolicyArn=pol["Arn"])
        summary["roles"].append("AppReadOnlyRole")
    except ClientError:
        pass

    # S3 starter bucket with BPA enabled + sample objects
    bucket_name = "sim-welcome-assets-123456789012"
    try:
        s3.create_bucket(Bucket=bucket_name)
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        s3.put_object(
            Bucket=bucket_name,
            Key="README.txt",
            Body=b"Welcome to the local AWS Management Console Simulator!\nAccount: 123456789012\n",
            ContentType="text/plain",
        )
        s3.put_object(
            Bucket=bucket_name,
            Key="config/app.json",
            Body=json.dumps({"env": "local-sim", "accountId": settings.account_id}, indent=2).encode(),
            ContentType="application/json",
        )
        summary["buckets"].append(bucket_name)
    except ClientError:
        pass

    # VPC + Subnet + IGW + Route Table + SG + EC2 instance
    try:
        vpc = ec2.create_vpc(
            CidrBlock="10.0.0.0/16",
            TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": "sim-starter-vpc"}]}],
        )["Vpc"]
        vpc_id = vpc["VpcId"]
        summary["vpcs"].append(vpc_id)

        subnet = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock="10.0.1.0/24",
            AvailabilityZone="us-east-1a",
            TagSpecifications=[
                {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": "sim-public-subnet-1a"}]}
            ],
        )["Subnet"]

        igw = ec2.create_internet_gateway(
            TagSpecifications=[
                {"ResourceType": "internet-gateway", "Tags": [{"Key": "Name", "Value": "sim-starter-igw"}]}
            ]
        )["InternetGateway"]
        ec2.attach_internet_gateway(InternetGatewayId=igw["InternetGatewayId"], VpcId=vpc_id)

        rtb = ec2.create_route_table(
            VpcId=vpc_id,
            TagSpecifications=[
                {"ResourceType": "route-table", "Tags": [{"Key": "Name", "Value": "sim-public-rtb"}]}
            ],
        )["RouteTable"]
        ec2.create_route(
            RouteTableId=rtb["RouteTableId"],
            DestinationCidrBlock="0.0.0.0/0",
            GatewayId=igw["InternetGatewayId"],
        )
        ec2.associate_route_table(RouteTableId=rtb["RouteTableId"], SubnetId=subnet["SubnetId"])

        sg = ec2.create_security_group(
            GroupName="sim-web-sg",
            Description="Starter HTTP/HTTPS security group",
            VpcId=vpc_id,
            TagSpecifications=[
                {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": "sim-web-sg"}]}
            ],
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Allow HTTPS"}],
                }
            ],
        )

        inst = ec2.run_instances(
            ImageId=CURATED_AMIS[0]["imageId"],
            InstanceType="t3.micro",
            MinCount=1,
            MaxCount=1,
            SubnetId=subnet["SubnetId"],
            SecurityGroupIds=[sg["GroupId"]],
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "sim-web-01"}]}
            ],
        )["Instances"][0]
        summary["instances"].append(inst["InstanceId"])
    except ClientError:
        pass

    # Starter KMS key + alias
    try:
        key_meta = kms.create_key(
            Description="Starter local simulation CMK",
            KeyUsage="ENCRYPT_DECRYPT",
            Policy=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "EnableRootPermissions",
                            "Effect": "Allow",
                            "Principal": {"AWS": settings.root_arn},
                            "Action": "kms:*",
                            "Resource": "*",
                        }
                    ],
                }
            ),
        )["KeyMetadata"]
        kms.create_alias(AliasName="alias/sim-starter-key", TargetKeyId=key_meta["KeyId"])
        summary["kmsKeys"].append(key_meta["KeyId"])
    except ClientError:
        pass

    return summary


def full_reset(seed: bool = True, keep_snapshots: bool = True) -> dict[str, Any]:
    reset_moto()
    reset_runtime_tables(keep_snapshots=keep_snapshots)
    from .routers.ec2 import clear_instance_types_cache

    clear_instance_types_cache()
    seeded = seed_baseline() if seed else {}
    return {"reset": True, "seeded": seed, "summary": seeded, "timestamp": utc_now_iso()}


def _export_iam() -> dict[str, Any]:
    iam = boto_client("iam")
    users = []
    for u in iam.list_users().get("Users", []):
        uname = u["UserName"]
        attached = [p["PolicyArn"] for p in iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])]
        inline = {
            pn: iam.get_user_policy(UserName=uname, PolicyName=pn).get("PolicyDocument")
            for pn in iam.list_user_policies(UserName=uname).get("PolicyNames", [])
        }
        boundary = get_boundary_arn(u["Arn"]) or (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        users.append(
            {
                "UserName": uname,
                "Path": u.get("Path", "/"),
                "AttachedPolicies": attached,
                "InlinePolicies": inline,
                "PermissionsBoundaryArn": boundary,
            }
        )

    groups = []
    for g in iam.list_groups().get("Groups", []):
        gname = g["GroupName"]
        attached = [p["PolicyArn"] for p in iam.list_attached_group_policies(GroupName=gname).get("AttachedPolicies", [])]
        inline = {
            pn: iam.get_group_policy(GroupName=gname, PolicyName=pn).get("PolicyDocument")
            for pn in iam.list_group_policies(GroupName=gname).get("PolicyNames", [])
        }
        members = [u["UserName"] for u in iam.get_group(GroupName=gname).get("Users", [])]
        groups.append(
            {
                "GroupName": gname,
                "Path": g.get("Path", "/"),
                "AttachedPolicies": attached,
                "InlinePolicies": inline,
                "Members": members,
            }
        )

    roles = []
    for r in iam.list_roles().get("Roles", []):
        rname = r["RoleName"]
        attached = [p["PolicyArn"] for p in iam.list_attached_role_policies(RoleName=rname).get("AttachedPolicies", [])]
        inline = {
            pn: iam.get_role_policy(RoleName=rname, PolicyName=pn).get("PolicyDocument")
            for pn in iam.list_role_policies(RoleName=rname).get("PolicyNames", [])
        }
        boundary = get_boundary_arn(r["Arn"]) or (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        roles.append(
            {
                "RoleName": rname,
                "Path": r.get("Path", "/"),
                "Description": r.get("Description", ""),
                "AssumeRolePolicyDocument": r.get("AssumeRolePolicyDocument"),
                "AttachedPolicies": attached,
                "InlinePolicies": inline,
                "PermissionsBoundaryArn": boundary,
            }
        )

    local_policies = []
    for p in iam.list_policies(Scope="Local").get("Policies", []):
        ver = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]
        local_policies.append(
            {
                "PolicyName": p["PolicyName"],
                "Path": p.get("Path", "/"),
                "Description": p.get("Description", ""),
                "PolicyDocument": ver["Document"],
            }
        )

    return {"users": users, "groups": groups, "roles": roles, "localPolicies": local_policies}


def _export_s3() -> list[dict[str, Any]]:
    s3 = boto_client("s3", region="us-east-1")
    buckets_out = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
        except ClientError:
            loc = "us-east-1"
        bs3 = boto_client("s3", region=loc)
        policy = None
        try:
            policy = json.loads(bs3.get_bucket_policy(Bucket=name)["Policy"])
        except ClientError:
            pass
        bpa = None
        try:
            bpa = bs3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError:
            pass
        versioning = "Suspended"
        try:
            versioning = bs3.get_bucket_versioning(Bucket=name).get("Status", "Disabled")
        except ClientError:
            pass
        objects = []
        try:
            paginator = bs3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    resp = bs3.get_object(Bucket=name, Key=obj["Key"])
                    body = resp["Body"].read()
                    objects.append(
                        {
                            "Key": obj["Key"],
                            "ContentType": resp.get("ContentType", "application/octet-stream"),
                            "BodyBase64": base64.b64encode(body).decode("ascii"),
                        }
                    )
        except ClientError:
            pass
        buckets_out.append(
            {
                "Name": name,
                "Region": loc,
                "Policy": policy,
                "PublicAccessBlock": bpa,
                "Versioning": versioning,
                "Objects": objects,
            }
        )
    return buckets_out


def _export_kms(regions: list[str]) -> list[dict[str, Any]]:
    out = []
    for reg in regions:
        kms = boto_client("kms", region=reg)
        aliases_by_key: dict[str, list[str]] = {}
        try:
            for al in kms.list_aliases().get("Aliases", []):
                tid = al.get("TargetKeyId")
                if tid:
                    aliases_by_key.setdefault(tid, []).append(al["AliasName"])
        except ClientError:
            continue
        try:
            keys = kms.list_keys().get("Keys", [])
        except ClientError:
            continue
        for k in keys:
            kid = k["KeyId"]
            try:
                meta = kms.describe_key(KeyId=kid)["KeyMetadata"]
                if meta.get("KeyManager") == "AWS":
                    continue
                pol = None
                try:
                    pol = json.loads(kms.get_key_policy(KeyId=kid, PolicyName="default")["Policy"])
                except ClientError:
                    pass
                out.append(
                    {
                        "Region": reg,
                        "Description": meta.get("Description", ""),
                        "KeyUsage": meta.get("KeyUsage", "ENCRYPT_DECRYPT"),
                        "Enabled": meta.get("Enabled", True),
                        "Policy": pol,
                        "Aliases": aliases_by_key.get(kid, []),
                    }
                )
            except ClientError:
                pass
    return out


def _export_vpc_ec2(regions: list[str]) -> dict[str, Any]:
    vpcs_out = []
    instances_out = []
    for reg in regions:
        ec2 = boto_client("ec2", region=reg)
        try:
            vpcs = ec2.describe_vpcs().get("Vpcs", [])
        except ClientError:
            continue
        vpc_meta_by_id: dict[str, tuple[str, str]] = {}
        subnet_meta_by_id: dict[str, tuple[str, str]] = {}
        for v in vpcs:
            if v.get("IsDefault"):
                continue
            vid = v["VpcId"]
            name = next((t["Value"] for t in v.get("Tags", []) if t["Key"] == "Name"), "")
            vpc_meta_by_id[vid] = (v["CidrBlock"], name)
            raw_subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vid]}]).get("Subnets", [])
            subnets = []
            for s in raw_subnets:
                sname = next((t["Value"] for t in s.get("Tags", []) if t["Key"] == "Name"), "")
                subnet_meta_by_id[s["SubnetId"]] = (s["CidrBlock"], sname)
                subnets.append(
                    {
                        "CidrBlock": s["CidrBlock"],
                        "AvailabilityZone": s.get("AvailabilityZone"),
                        "Name": sname,
                    }
                )
            sgs = [
                {
                    "GroupName": g["GroupName"],
                    "Name": next((t["Value"] for t in g.get("Tags", []) if t["Key"] == "Name"), ""),
                    "Description": g.get("Description", ""),
                    "IpPermissions": g.get("IpPermissions", []),
                    "IpPermissionsEgress": g.get("IpPermissionsEgress", []),
                }
                for g in ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vid]}]).get(
                    "SecurityGroups", []
                )
                if g["GroupName"] != "default"
            ]
            igws = [
                next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), "")
                for i in ec2.describe_internet_gateways(
                    Filters=[{"Name": "attachment.vpc-id", "Values": [vid]}]
                ).get("InternetGateways", [])
            ]
            raw_rtbs = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vid]}]).get("RouteTables", [])
            route_tables = []
            for rt in raw_rtbs:
                rt_name = next((t["Value"] for t in rt.get("Tags", []) if t["Key"] == "Name"), "")
                assocs = rt.get("Associations", [])
                is_main = any(a.get("Main", False) for a in assocs)
                subnet_assocs = []
                for a in assocs:
                    sid = a.get("SubnetId")
                    if sid and sid in subnet_meta_by_id:
                        scidr, sname = subnet_meta_by_id[sid]
                        subnet_assocs.append({"CidrBlock": scidr, "Name": sname})
                routes = []
                for r in rt.get("Routes", []):
                    gw = r.get("GatewayId", "")
                    if gw == "local":
                        continue
                    dest = r.get("DestinationCidrBlock")
                    if dest and gw:
                        routes.append({"DestinationCidrBlock": dest, "GatewayId": gw})
                if not is_main or routes or rt_name:
                    route_tables.append(
                        {
                            "Name": rt_name,
                            "IsMain": is_main,
                            "Routes": routes,
                            "SubnetAssociations": subnet_assocs,
                        }
                    )
            vpcs_out.append(
                {
                    "Region": reg,
                    "Name": name,
                    "CidrBlock": v["CidrBlock"],
                    "Subnets": subnets,
                    "SecurityGroups": sgs,
                    "RouteTables": route_tables,
                    "HasIgw": len(igws) > 0,
                    "IgwName": igws[0] if igws else "",
                }
            )
        for res in ec2.describe_instances().get("Reservations", []):
            for inst in res.get("Instances", []):
                state = inst.get("State", {}).get("Name")
                if state == "terminated":
                    continue
                ivpc_id = inst.get("VpcId", "")
                isub_id = inst.get("SubnetId", "")
                vpc_cidr, vpc_name = vpc_meta_by_id.get(ivpc_id, ("", ""))
                sub_cidr, sub_name = subnet_meta_by_id.get(isub_id, ("", ""))
                sg_names = [
                    sg["GroupName"]
                    for sg in inst.get("SecurityGroups", [])
                    if sg.get("GroupName") and sg["GroupName"] != "default"
                ]
                instances_out.append(
                    {
                        "Region": reg,
                        "ImageId": inst.get("ImageId", CURATED_AMIS[0]["imageId"]),
                        "InstanceType": inst.get("InstanceType", "t3.micro"),
                        "Name": next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), ""),
                        "VpcCidr": vpc_cidr,
                        "VpcName": vpc_name,
                        "SubnetCidr": sub_cidr,
                        "SubnetName": sub_name,
                        "SecurityGroupNames": sg_names,
                    }
                )
    return {"vpcs": vpcs_out, "instances": instances_out}


def _serialize_dates(val: Any) -> Any:
    if hasattr(val, "isoformat"):
        return val.isoformat()
    if isinstance(val, dict):
        return {k: _serialize_dates(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_serialize_dates(x) for x in val]
    return val


def _build_lambda_stub_zip(handler: str) -> bytes:
    mod_name = (handler or "lambda_function.lambda_handler").rsplit(".", 1)[0].replace(".", "/")
    fn_name = (handler or "lambda_function.lambda_handler").rsplit(".", 1)[-1]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            f"{mod_name}.py",
            f"def {fn_name}(event, context):\n    return {{'statusCode': 200, 'body': 'snapshot-stub'}}\n".encode("utf-8"),
        )
    return buf.getvalue()


def _build_synthetic_ecr_manifest(repo_name: str, tag: str, media_type: str | None = None) -> tuple[str, str]:
    mt = media_type or "application/vnd.docker.distribution.manifest.v2+json"
    cfg_digest = "sha256:" + hashlib.sha256(f"{repo_name}:{tag}".encode("utf-8")).hexdigest()
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": mt,
            "config": {
                "mediaType": "application/vnd.docker.container.image.v1+json",
                "size": 128,
                "digest": cfg_digest,
            },
            "layers": [],
        }
    )
    return manifest, mt


def _export_s3_account_bpa() -> dict[str, bool]:
    s3c = boto_client("s3control", region="us-east-1")
    try:
        cfg = s3c.get_public_access_block(AccountId=settings.account_id).get(
            "PublicAccessBlockConfiguration", {}
        )
        return {k: bool(cfg.get(k, False)) for k in _BPA_KEYS}
    except ClientError:
        return {k: False for k in _BPA_KEYS}


def _export_s3_lifecycles(s3_buckets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for b in s3_buckets:
        name = b["Name"]
        reg = b.get("Region", "us-east-1")
        bs3 = boto_client("s3", region=reg)
        try:
            rules = bs3.get_bucket_lifecycle_configuration(Bucket=name).get("Rules", [])
            if rules:
                out.append({"Bucket": name, "Region": reg, "Rules": _serialize_dates(rules)})
        except ClientError:
            continue
    return out


def _export_sqs(regions: list[str]) -> list[dict[str, Any]]:
    out = []
    for reg in regions:
        sqs = boto_client("sqs", region=reg)
        try:
            qurls = sqs.list_queues().get("QueueUrls", [])
        except ClientError:
            continue
        for qurl in qurls:
            qname = qurl.rstrip("/").rsplit("/", 1)[-1]
            attrs: dict[str, str] = {}
            try:
                raw_attrs = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["All"]).get("Attributes", {})
                keep_keys = (
                    "DelaySeconds",
                    "MaximumMessageSize",
                    "MessageRetentionPeriod",
                    "ReceiveMessageWaitTimeSeconds",
                    "VisibilityTimeout",
                    "FifoQueue",
                    "ContentBasedDeduplication",
                    "Policy",
                )
                attrs = {k: str(raw_attrs[k]) for k in keep_keys if k in raw_attrs}
            except ClientError:
                pass
            out.append({"QueueName": qname, "Region": reg, "Attributes": attrs})
    return out


def _export_sns(regions: list[str]) -> list[dict[str, Any]]:
    out = []
    for reg in regions:
        sns = boto_client("sns", region=reg)
        try:
            topics = sns.list_topics().get("Topics", [])
        except ClientError:
            continue
        for t in topics:
            tarn = t["TopicArn"]
            tname = tarn.rsplit(":", 1)[-1]
            attrs: dict[str, str] = {}
            try:
                raw_attrs = sns.get_topic_attributes(TopicArn=tarn).get("Attributes", {})
                for k in ("DisplayName", "FifoTopic", "ContentBasedDeduplication", "Policy"):
                    if k in raw_attrs:
                        attrs[k] = str(raw_attrs[k])
            except ClientError:
                pass
            subs = []
            try:
                for s in sns.list_subscriptions_by_topic(TopicArn=tarn).get("Subscriptions", []):
                    subs.append(
                        {
                            "Protocol": s.get("Protocol", ""),
                            "Endpoint": s.get("Endpoint", ""),
                        }
                    )
            except ClientError:
                pass
            out.append({"Name": tname, "Region": reg, "Attributes": attrs, "Subscriptions": subs})
    return out


def _export_lambda(regions: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    out = []
    redacted_env: list[dict[str, Any]] = []
    for reg in regions:
        lam = boto_client("lambda", region=reg)
        try:
            fns = lam.list_functions().get("Functions", [])
        except ClientError:
            continue
        for fn in fns:
            fname = fn["FunctionName"]
            env_vars = (fn.get("Environment") or {}).get("Variables") or {}
            safe_env: dict[str, str] = {}
            redacted_keys: list[str] = []
            for k, v in env_vars.items():
                if _SENSITIVE_KEY_RE.search(k):
                    redacted_keys.append(k)
                else:
                    safe_env[k] = str(v)
            if redacted_keys:
                redacted_env.append({"functionName": fname, "region": reg, "keys": redacted_keys})
            out.append(
                {
                    "FunctionName": fname,
                    "Region": reg,
                    "Runtime": fn.get("Runtime", "python3.12"),
                    "Handler": fn.get("Handler", "lambda_function.lambda_handler"),
                    "Role": fn.get("Role", ""),
                    "Description": fn.get("Description", ""),
                    "Timeout": fn.get("Timeout", 3),
                    "MemorySize": fn.get("MemorySize", 128),
                    "Environment": safe_env,
                    "EnvironmentRedactedKeys": redacted_keys,
                    "CodeExported": False,
                }
            )
    return out, redacted_env


def _export_dynamodb(regions: list[str]) -> list[dict[str, Any]]:
    out = []
    for reg in regions:
        ddb = boto_client("dynamodb", region=reg)
        try:
            names = ddb.list_tables().get("TableNames", [])
        except ClientError:
            continue
        for tname in names:
            try:
                desc = ddb.describe_table(TableName=tname)["Table"]
            except ClientError:
                continue
            billing = (desc.get("BillingModeSummary") or {}).get("BillingMode", "PAY_PER_REQUEST")
            entry: dict[str, Any] = {
                "TableName": tname,
                "Region": reg,
                "AttributeDefinitions": desc.get("AttributeDefinitions", []),
                "KeySchema": desc.get("KeySchema", []),
                "BillingMode": billing,
            }
            if billing == "PROVISIONED":
                pt = desc.get("ProvisionedThroughput") or {}
                entry["ProvisionedThroughput"] = {
                    "ReadCapacityUnits": int(pt.get("ReadCapacityUnits", 5)),
                    "WriteCapacityUnits": int(pt.get("WriteCapacityUnits", 5)),
                }
            items = []
            try:
                resp = ddb.scan(TableName=tname, Limit=_MAX_DYNAMO_ITEMS_PER_TABLE)
                items = resp.get("Items", [])[:_MAX_DYNAMO_ITEMS_PER_TABLE]
            except ClientError:
                pass
            entry["Items"] = _serialize_dates(items)
            out.append(entry)
    return out


def _export_cloudwatch(regions: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    log_groups = []
    alarms = []
    for reg in regions:
        logs = boto_client("logs", region=reg)
        try:
            for lg in logs.describe_log_groups().get("logGroups", []):
                item: dict[str, Any] = {
                    "LogGroupName": lg["logGroupName"],
                    "Region": reg,
                }
                if lg.get("retentionInDays") is not None:
                    item["RetentionInDays"] = int(lg["retentionInDays"])
                log_groups.append(item)
        except ClientError:
            pass
        cw = boto_client("cloudwatch", region=reg)
        try:
            for al in cw.describe_alarms().get("MetricAlarms", []):
                entry: dict[str, Any] = {
                    "AlarmName": al["AlarmName"],
                    "Region": reg,
                    "AlarmDescription": al.get("AlarmDescription", ""),
                    "Namespace": al.get("Namespace", ""),
                    "MetricName": al.get("MetricName", ""),
                    "Statistic": al.get("Statistic", "Sum"),
                    "Period": int(al.get("Period", 60)),
                    "EvaluationPeriods": int(al.get("EvaluationPeriods", 1)),
                    "Threshold": float(al.get("Threshold", 0.0)),
                    "ComparisonOperator": al.get("ComparisonOperator", "GreaterThanOrEqualToThreshold"),
                    "ActionsEnabled": bool(al.get("ActionsEnabled", True)),
                }
                if al.get("Unit"):
                    entry["Unit"] = al["Unit"]
                if al.get("Dimensions"):
                    entry["Dimensions"] = al["Dimensions"]
                alarms.append(entry)
        except ClientError:
            pass
    return log_groups, alarms


def _export_ssm_parameters(regions: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Export non-secret SSM parameter values; SecureString entries are metadata-only (zero secret leakage)."""
    out = []
    excluded_secure: list[dict[str, str]] = []
    for reg in regions:
        ssm = boto_client("ssm", region=reg)
        try:
            params = ssm.describe_parameters().get("Parameters", [])
        except ClientError:
            continue
        for p in params:
            name = p["Name"]
            ptype = p.get("Type", "String")
            entry: dict[str, Any] = {
                "Name": name,
                "Region": reg,
                "Type": ptype,
                "Description": p.get("Description", ""),
                "DataType": p.get("DataType", "text"),
                "Tier": p.get("Tier", "Standard"),
            }
            if ptype == "SecureString":
                if p.get("KeyId"):
                    entry["KeyId"] = p["KeyId"]
                entry["valueExcluded"] = True
                entry["redactionReason"] = "SecureString parameter values are excluded from snapshots for security."
                excluded_secure.append({"name": name, "region": reg})
            else:
                try:
                    val = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"].get("Value", "")
                    entry["Value"] = val
                    entry["valueExcluded"] = False
                except ClientError:
                    entry["valueExcluded"] = True
            out.append(entry)
    return out, excluded_secure


def _export_route53() -> list[dict[str, Any]]:
    r53 = boto_client("route53", region="us-east-1")
    out = []
    try:
        zones = r53.list_hosted_zones().get("HostedZones", [])
    except ClientError:
        return out
    for hz in zones:
        hz_id = hz["Id"]
        hz_name = hz["Name"]
        cfg = hz.get("Config") or {}
        records = []
        try:
            for rrs in r53.list_resource_record_sets(HostedZoneId=hz_id).get("ResourceRecordSets", []):
                rtype = rrs.get("Type", "")
                rname = rrs.get("Name", "")
                # Skip Moto auto-generated apex NS/SOA records
                if rname == hz_name and rtype in ("NS", "SOA"):
                    continue
                rec: dict[str, Any] = {
                    "Name": rname,
                    "Type": rtype,
                }
                if rrs.get("TTL") is not None:
                    rec["TTL"] = int(rrs["TTL"])
                if rrs.get("ResourceRecords"):
                    rec["ResourceRecords"] = [{"Value": rr["Value"]} for rr in rrs["ResourceRecords"]]
                records.append(rec)
        except ClientError:
            pass
        out.append(
            {
                "Name": hz_name,
                "PrivateZone": bool(cfg.get("PrivateZone", False)),
                "Comment": cfg.get("Comment", ""),
                "Records": records,
            }
        )
    return out


def _export_ecr(regions: list[str]) -> list[dict[str, Any]]:
    out = []
    for reg in regions:
        ecr = boto_client("ecr", region=reg)
        try:
            repos = ecr.describe_repositories().get("repositories", [])
        except ClientError:
            continue
        for r in repos:
            rname = r["repositoryName"]
            pol = None
            try:
                pol_raw = ecr.get_repository_policy(repositoryName=rname).get("policyText")
                if pol_raw:
                    pol = json.loads(pol_raw) if isinstance(pol_raw, str) else pol_raw
            except ClientError:
                pass
            imgs = []
            try:
                for img in ecr.describe_images(repositoryName=rname).get("imageDetails", []):
                    tags = img.get("imageTags") or ["latest"]
                    for tag in tags:
                        imgs.append(
                            {
                                "ImageTag": tag,
                                "ImageManifestMediaType": img.get(
                                    "imageManifestMediaType",
                                    "application/vnd.docker.distribution.manifest.v2+json",
                                ),
                            }
                        )
            except ClientError:
                pass
            entry: dict[str, Any] = {
                "RepositoryName": rname,
                "Region": reg,
                "ImageTagMutability": r.get("imageTagMutability", "MUTABLE"),
                "Policy": pol,
                "Images": imgs,
            }
            if r.get("encryptionConfiguration"):
                entry["EncryptionConfiguration"] = r["encryptionConfiguration"]
            out.append(entry)
    return out


def _export_rds(regions: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Export RDS subnet groups, custom parameter groups, and DB instances (never passwords)."""
    subnet_groups_out: list[dict[str, Any]] = []
    param_groups_out: list[dict[str, Any]] = []
    instances_out: list[dict[str, Any]] = []

    for reg in regions:
        rds = boto_client("rds", region=reg)
        ec2 = boto_client("ec2", region=reg)

        vpc_by_id: dict[str, dict[str, str]] = {}
        subnet_by_id: dict[str, dict[str, str]] = {}
        sg_by_id: dict[str, dict[str, str]] = {}
        try:
            for v in ec2.describe_vpcs().get("Vpcs", []):
                vname = next((t["Value"] for t in v.get("Tags", []) if t["Key"] == "Name"), "")
                vpc_by_id[v["VpcId"]] = {"CidrBlock": v.get("CidrBlock", ""), "Name": vname}
            for s in ec2.describe_subnets().get("Subnets", []):
                vmeta = vpc_by_id.get(s.get("VpcId", ""), {})
                sname = next((t["Value"] for t in s.get("Tags", []) if t["Key"] == "Name"), "")
                subnet_by_id[s["SubnetId"]] = {
                    "CidrBlock": s.get("CidrBlock", ""),
                    "Name": sname,
                    "AvailabilityZone": s.get("AvailabilityZone", ""),
                    "VpcCidr": vmeta.get("CidrBlock", ""),
                    "VpcName": vmeta.get("Name", ""),
                }
            for g in ec2.describe_security_groups().get("SecurityGroups", []):
                vmeta = vpc_by_id.get(g.get("VpcId", ""), {})
                sg_by_id[g["GroupId"]] = {
                    "GroupName": g.get("GroupName", ""),
                    "VpcCidr": vmeta.get("CidrBlock", ""),
                    "VpcName": vmeta.get("Name", ""),
                }
        except ClientError:
            pass

        try:
            for sg in rds.describe_db_subnet_groups().get("DBSubnetGroups", []):
                sg_name = sg.get("DBSubnetGroupName", "")
                if not sg_name or sg_name == "default":
                    continue
                sub_refs = []
                for s in sg.get("Subnets", []):
                    sid = s.get("SubnetIdentifier", "")
                    smeta = subnet_by_id.get(sid, {})
                    sub_refs.append(
                        {
                            "SubnetIdentifier": sid,
                            "CidrBlock": smeta.get("CidrBlock", ""),
                            "Name": smeta.get("Name", ""),
                            "VpcCidr": smeta.get("VpcCidr", ""),
                            "VpcName": smeta.get("VpcName", ""),
                            "AvailabilityZone": (s.get("SubnetAvailabilityZone") or {}).get("Name")
                            or smeta.get("AvailabilityZone", ""),
                        }
                    )
                subnet_groups_out.append(
                    {
                        "Region": reg,
                        "DBSubnetGroupName": sg_name,
                        "DBSubnetGroupDescription": sg.get("DBSubnetGroupDescription", ""),
                        "Subnets": sub_refs,
                    }
                )
        except ClientError:
            pass

        try:
            for pg in rds.describe_db_parameter_groups().get("DBParameterGroups", []):
                pg_name = pg.get("DBParameterGroupName", "")
                if not pg_name or _is_default_pg_name(pg_name):
                    continue
                params_out: list[dict[str, Any]] = []
                try:
                    for p in rds.describe_db_parameters(DBParameterGroupName=pg_name).get("Parameters", []):
                        if p.get("ParameterName") and p.get("ParameterValue") is not None:
                            p_entry: dict[str, Any] = {
                                "ParameterName": str(p["ParameterName"]),
                                "ParameterValue": str(p["ParameterValue"]),
                            }
                            if p.get("ApplyMethod"):
                                p_entry["ApplyMethod"] = str(p["ApplyMethod"])
                            params_out.append(p_entry)
                except ClientError:
                    pass
                param_groups_out.append(
                    {
                        "Region": reg,
                        "DBParameterGroupName": pg_name,
                        "DBParameterGroupFamily": pg.get("DBParameterGroupFamily", ""),
                        "Description": pg.get("Description", ""),
                        "Parameters": params_out,
                    }
                )
        except ClientError:
            pass

        try:
            for inst in rds.describe_db_instances().get("DBInstances", []):
                db_id = inst.get("DBInstanceIdentifier", "")
                if not db_id:
                    continue
                sg_refs = []
                for vsg in inst.get("VpcSecurityGroups", []):
                    sgid = vsg.get("VpcSecurityGroupId", "")
                    gmeta = sg_by_id.get(sgid, {})
                    if gmeta.get("GroupName"):
                        sg_refs.append(
                            {
                                "GroupName": gmeta["GroupName"],
                                "VpcCidr": gmeta.get("VpcCidr", ""),
                                "VpcName": gmeta.get("VpcName", ""),
                            }
                        )
                pg_names = [
                    p["DBParameterGroupName"]
                    for p in inst.get("DBParameterGroups", [])
                    if p.get("DBParameterGroupName") and not _is_default_pg_name(p["DBParameterGroupName"])
                ]
                tags_out: list[dict[str, str]] = []
                try:
                    raw_tags = rds.list_tags_for_resource(ResourceName=inst["DBInstanceArn"]).get("TagList", [])
                except ClientError:
                    raw_tags = inst.get("TagList", [])
                for t in raw_tags or []:
                    if isinstance(t.get("Key"), str) and isinstance(t.get("Value"), str):
                        tags_out.append({"Key": t["Key"], "Value": t["Value"]})

                endpoint = inst.get("Endpoint") or {}
                port = endpoint.get("Port") or inst.get("DbInstancePort")
                entry: dict[str, Any] = {
                    "Region": reg,
                    "DBInstanceIdentifier": db_id,
                    "DBInstanceClass": inst.get("DBInstanceClass", "db.t3.micro"),
                    "Engine": inst.get("Engine", "postgres"),
                    "EngineVersion": inst.get("EngineVersion", ""),
                    "MasterUsername": inst.get("MasterUsername", "admin"),
                    "AllocatedStorage": int(inst.get("AllocatedStorage", 20)),
                    "StorageType": inst.get("StorageType", "gp2"),
                    "PubliclyAccessible": bool(inst.get("PubliclyAccessible", False)),
                    "StorageEncrypted": bool(inst.get("StorageEncrypted", False)),
                    "MultiAZ": bool(inst.get("MultiAZ", False)),
                    "BackupRetentionPeriod": int(inst.get("BackupRetentionPeriod", 0)),
                    "AutoMinorVersionUpgrade": bool(inst.get("AutoMinorVersionUpgrade", True)),
                    "DeletionProtection": bool(inst.get("DeletionProtection", False)),
                    "CopyTagsToSnapshot": bool(inst.get("CopyTagsToSnapshot", False)),
                    "IAMDatabaseAuthenticationEnabled": bool(inst.get("IAMDatabaseAuthenticationEnabled", False)),
                    "DBSubnetGroupName": (inst.get("DBSubnetGroup") or {}).get("DBSubnetGroupName") or "",
                    "DBParameterGroupNames": pg_names,
                    "VpcSecurityGroups": sg_refs,
                    "Tags": tags_out,
                    "passwordExcluded": True,
                }
                if inst.get("DBName"):
                    entry["DBName"] = inst["DBName"]
                if isinstance(port, int) and 1 <= port <= 65535:
                    entry["Port"] = port
                if inst.get("LicenseModel"):
                    entry["LicenseModel"] = inst["LicenseModel"]
                if inst.get("PreferredBackupWindow"):
                    entry["PreferredBackupWindow"] = inst["PreferredBackupWindow"]
                if inst.get("PreferredMaintenanceWindow"):
                    entry["PreferredMaintenanceWindow"] = inst["PreferredMaintenanceWindow"]
                instances_out.append(entry)
        except ClientError:
            pass

    return {
        "subnetGroups": subnet_groups_out[:_MAX_RDS_SUBNET_GROUPS],
        "parameterGroups": param_groups_out[:_MAX_RDS_PARAMETER_GROUPS],
        "instances": instances_out[:_MAX_RDS_INSTANCES],
    }


def _export_billing() -> dict[str, Any]:
    """Export Billing budgets (us-east-1) and local billing preferences from sim_meta.

    Note: Moto 5.2.7 does not implement budgets:DescribeSubscribersForNotification, so
    notification rules are exported without subscriber addresses.
    """
    bc = boto_client("budgets", region="us-east-1")
    budgets_out: list[dict[str, Any]] = []
    try:
        raw_budgets = bc.describe_budgets(AccountId=settings.account_id).get("Budgets", [])
    except ClientError:
        raw_budgets = []

    for b in raw_budgets[:_MAX_BILLING_BUDGETS]:
        bname = b.get("BudgetName", "")
        if not bname:
            continue
        lim = b.get("BudgetLimit") or {}
        entry: dict[str, Any] = {
            "BudgetName": bname,
            "BudgetType": b.get("BudgetType", "COST"),
            "TimeUnit": b.get("TimeUnit", "MONTHLY"),
            "BudgetLimit": {
                "Amount": str(lim.get("Amount", "0")),
                "Unit": str(lim.get("Unit", "USD")),
            },
            "subscribersExported": False,
        }
        if isinstance(b.get("CostTypes"), dict):
            entry["CostTypes"] = {
                k: bool(v) for k, v in b["CostTypes"].items() if k in _ALLOWED_COST_TYPE_KEYS
            }
        tp = b.get("TimePeriod")
        if isinstance(tp, dict):
            tp_out: dict[str, str] = {}
            if tp.get("Start") is not None:
                tp_out["Start"] = _serialize_dates(tp["Start"])
            if tp.get("End") is not None:
                tp_out["End"] = _serialize_dates(tp["End"])
            if tp_out:
                entry["TimePeriod"] = tp_out
        notifs_out: list[dict[str, Any]] = []
        try:
            raw_notifs = bc.describe_notifications_for_budget(
                AccountId=settings.account_id,
                BudgetName=bname,
            ).get("Notifications", [])
            for n in raw_notifs[:_MAX_BILLING_NOTIFICATIONS]:
                notifs_out.append(
                    {
                        "NotificationType": n.get("NotificationType", "ACTUAL"),
                        "ComparisonOperator": n.get("ComparisonOperator", "GREATER_THAN"),
                        "Threshold": float(n.get("Threshold", 80.0)),
                        "ThresholdType": n.get("ThresholdType", "PERCENTAGE"),
                    }
                )
        except ClientError:
            pass
        entry["Notifications"] = notifs_out
        budgets_out.append(entry)

    prefs_out: dict[str, Any] | None = None
    raw_prefs = get_sim_meta(_PREFS_META_KEY)
    if raw_prefs:
        try:
            loaded = json.loads(raw_prefs)
            if isinstance(loaded, dict):
                sanitized: dict[str, Any] = {}
                for k in _PREFS_BOOL_KEYS:
                    if isinstance(loaded.get(k), bool):
                        sanitized[k] = loaded[k]
                email = loaded.get("alertEmail", "")
                if isinstance(email, str) and _is_valid_billing_email(email):
                    sanitized["alertEmail"] = email
                else:
                    sanitized["alertEmail"] = ""
                sanitized["localOnly"] = True
                prefs_out = sanitized
        except (json.JSONDecodeError, ValueError):
            prefs_out = None

    return {"budgets": budgets_out, "preferences": prefs_out}


def _parse_iso_datetime_utc(raw: str) -> datetime.datetime | None:
    try:
        cleaned = raw.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def export_snapshot(name: str = "manual-snapshot", description: str = "", save: bool = True) -> dict[str, Any]:
    regions = [r["code"] for r in SUPPORTED_REGIONS]
    iam_data = _export_iam()
    s3_data = _export_s3()
    lam_data, lam_redacted = _export_lambda(regions)
    cw_logs, cw_alarms = _export_cloudwatch(regions)
    ssm_data, ssm_excluded = _export_ssm_parameters(regions)
    rds_data = _export_rds(regions)
    billing_data = _export_billing()
    security_metadata: dict[str, Any] = {
        "excludedServices": [
            "secretsmanager (secret values excluded for security)",
            "rds (master passwords excluded for security)",
            "cognito-idp (user passwords excluded for security)",
            "iam (access key secrets excluded for security)",
        ],
        "ssmSecureStringsExcluded": ssm_excluded,
        "lambdaEnvKeysRedacted": lam_redacted,
        "lambdaCodeExported": False,
        "billingSubscribersExported": False,
        "billingNotes": (
            "Moto 5.2.7 does not implement budgets:DescribeSubscribersForNotification; "
            f"restored budget notifications use synthetic subscriber {_SYNTHETIC_SUBSCRIBER_EMAIL}."
        ),
    }
    payload: dict[str, Any] = {
        "schemaVersion": "1.5",
        "accountId": settings.account_id,
        "exportedAt": utc_now_iso(),
        "name": name,
        "description": description,
        "iam": iam_data,
        "iamGroups": iam_data["groups"],
        "s3": s3_data,
        "s3AccountBpa": _export_s3_account_bpa(),
        "s3Lifecycles": _export_s3_lifecycles(s3_data),
        "kms": _export_kms(regions),
        "networkCompute": _export_vpc_ec2(regions),
        "sqsQueues": _export_sqs(regions),
        "snsTopics": _export_sns(regions),
        "lambdaFunctions": lam_data,
        "dynamoTables": _export_dynamodb(regions),
        "cwLogGroups": cw_logs,
        "cwAlarms": cw_alarms,
        "ssmParameters": ssm_data,
        "route53Zones": _export_route53(),
        "ecrRepositories": _export_ecr(regions),
        "rds": rds_data,
        "billing": billing_data,
        "securityMetadata": security_metadata,
    }
    snap_id = f"snap-{uuid.uuid4().hex[:10]}"
    if save:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO snapshots_meta (snapshot_id, name, description, created_at, payload_json) VALUES (?, ?, ?, ?, ?)",
                (snap_id, name, description, payload["exportedAt"], json.dumps(payload)),
            )
    return {
        "snapshotId": snap_id,
        "schemaVersion": "1.5",
        "securityMetadata": security_metadata,
        "snapshot": payload,
    }


def import_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate snapshot, then reset environment and deterministically restore IAM, S3, KMS, VPC/EC2."""
    # Validate strictly BEFORE wiping any existing Moto/SQLite state!
    validate_snapshot_payload(payload)

    reset_moto()
    reset_runtime_tables(keep_snapshots=True)

    iam = boto_client("iam")
    iam_data = payload.get("iam", {})
    policy_arn_map: dict[str, str] = {}

    for p in iam_data.get("localPolicies", []):
        doc = p["PolicyDocument"]
        doc_str = json.dumps(doc) if isinstance(doc, dict) else doc
        created = iam.create_policy(
            PolicyName=p["PolicyName"],
            Path=p.get("Path", "/"),
            Description=p.get("Description", ""),
            PolicyDocument=doc_str,
        )["Policy"]
        policy_arn_map[p["PolicyName"]] = created["Arn"]

    def _resolve_arn(arn: str) -> str:
        # Handle same-account custom policy ARN directly
        if arn.startswith(f"arn:aws:iam::{settings.account_id}:policy/"):
            pname = arn.split("/")[-1]
            return policy_arn_map.get(pname, arn)
        return arn

    # Merge iam.groups (v1.0) and top-level iamGroups (v1.5) cleanly without duplication
    merged_groups: list[dict[str, Any]] = []
    seen_group_names: set[str] = set()
    for g in list(iam_data.get("groups", [])) + list(payload.get("iamGroups") or []):
        gn = g["GroupName"]
        if gn not in seen_group_names:
            seen_group_names.add(gn)
            merged_groups.append(g)

    for g in merged_groups:
        iam.create_group(GroupName=g["GroupName"], Path=g.get("Path", "/"))
        for arn in g.get("AttachedPolicies", []):
            try:
                iam.attach_group_policy(GroupName=g["GroupName"], PolicyArn=_resolve_arn(arn))
            except ClientError:
                pass
        for pn, doc in g.get("InlinePolicies", {}).items():
            iam.put_group_policy(
                GroupName=g["GroupName"],
                PolicyName=pn,
                PolicyDocument=json.dumps(doc) if isinstance(doc, dict) else doc,
            )

    for u in iam_data.get("users", []):
        created_u = iam.create_user(UserName=u["UserName"], Path=u.get("Path", "/"))["User"]
        if u.get("PermissionsBoundaryArn"):
            set_boundary_arn(created_u["Arn"], _resolve_arn(u["PermissionsBoundaryArn"]))
        for arn in u.get("AttachedPolicies", []):
            try:
                iam.attach_user_policy(UserName=u["UserName"], PolicyArn=_resolve_arn(arn))
            except ClientError:
                pass
        for pn, doc in u.get("InlinePolicies", {}).items():
            iam.put_user_policy(
                UserName=u["UserName"],
                PolicyName=pn,
                PolicyDocument=json.dumps(doc) if isinstance(doc, dict) else doc,
            )

    for g in merged_groups:
        for member in g.get("Members", []):
            try:
                iam.add_user_to_group(GroupName=g["GroupName"], UserName=member)
            except ClientError:
                pass

    for r in iam_data.get("roles", []):
        trust = r.get("AssumeRolePolicyDocument") or {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": settings.root_arn}, "Action": "sts:AssumeRole"}],
        }
        created_r = iam.create_role(
            RoleName=r["RoleName"],
            Path=r.get("Path", "/"),
            Description=r.get("Description", ""),
            AssumeRolePolicyDocument=json.dumps(trust) if isinstance(trust, dict) else trust,
        )["Role"]
        if r.get("PermissionsBoundaryArn"):
            set_boundary_arn(created_r["Arn"], _resolve_arn(r["PermissionsBoundaryArn"]))
        for arn in r.get("AttachedPolicies", []):
            try:
                iam.attach_role_policy(RoleName=r["RoleName"], PolicyArn=_resolve_arn(arn))
            except ClientError:
                pass
        for pn, doc in r.get("InlinePolicies", {}).items():
            iam.put_role_policy(
                RoleName=r["RoleName"],
                PolicyName=pn,
                PolicyDocument=json.dumps(doc) if isinstance(doc, dict) else doc,
            )

    for b in payload.get("s3", []):
        reg = b.get("Region", "us-east-1")
        s3 = boto_client("s3", region=reg)
        ck: dict[str, Any] = {"Bucket": b["Name"]}
        if reg != "us-east-1":
            ck["CreateBucketConfiguration"] = {"LocationConstraint": reg}
        s3.create_bucket(**ck)
        if b.get("PublicAccessBlock"):
            s3.put_public_access_block(
                Bucket=b["Name"],
                PublicAccessBlockConfiguration=b["PublicAccessBlock"],
            )
        if b.get("Policy"):
            s3.put_bucket_policy(
                Bucket=b["Name"],
                Policy=json.dumps(b["Policy"]) if isinstance(b["Policy"], dict) else b["Policy"],
            )
        if b.get("Versioning") == "Enabled":
            s3.put_bucket_versioning(
                Bucket=b["Name"],
                VersioningConfiguration={"Status": "Enabled"},
            )
        for obj in b.get("Objects", []):
            s3.put_object(
                Bucket=b["Name"],
                Key=obj["Key"],
                Body=base64.b64decode(obj["BodyBase64"]),
                ContentType=obj.get("ContentType", "application/octet-stream"),
            )

    for k in payload.get("kms", []):
        reg = k.get("Region", "us-east-1")
        kms = boto_client("kms", region=reg)
        kw: dict[str, Any] = {
            "Description": k.get("Description", ""),
            "KeyUsage": k.get("KeyUsage", "ENCRYPT_DECRYPT"),
        }
        if k.get("Policy"):
            kw["Policy"] = json.dumps(k["Policy"]) if isinstance(k["Policy"], dict) else k["Policy"]
        meta = kms.create_key(**kw)["KeyMetadata"]
        if not k.get("Enabled", True):
            kms.disable_key(KeyId=meta["KeyId"])
        for al in k.get("Aliases", []):
            kms.create_alias(AliasName=al, TargetKeyId=meta["KeyId"])

    nc = payload.get("networkCompute", {})
    vpc_ctx_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    vpc_ctx_by_cidr: dict[tuple[str, str], dict[str, Any]] = {}

    for v in nc.get("vpcs", []):
        reg = v.get("Region", "us-east-1")
        ec2 = boto_client("ec2", region=reg)
        vname = v.get("Name", "")
        tags = [{"Key": "Name", "Value": vname}] if vname else []
        vpc = ec2.create_vpc(
            CidrBlock=v["CidrBlock"],
            TagSpecifications=[{"ResourceType": "vpc", "Tags": tags}] if tags else [],
        )["Vpc"]
        vid = vpc["VpcId"]
        igw_id: str | None = None
        if v.get("HasIgw"):
            itags = [{"Key": "Name", "Value": v["IgwName"]}] if v.get("IgwName") else []
            igw = ec2.create_internet_gateway(
                TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": itags}] if itags else []
            )["InternetGateway"]
            igw_id = igw["InternetGatewayId"]
            ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vid)

        subnet_by_cidr: dict[str, str] = {}
        subnet_by_name: dict[str, str] = {}
        for s in v.get("Subnets", []):
            sname = s.get("Name", "")
            stags = [{"Key": "Name", "Value": sname}] if sname else []
            created_sub = ec2.create_subnet(
                VpcId=vid,
                CidrBlock=s["CidrBlock"],
                AvailabilityZone=s.get("AvailabilityZone") or f"{reg}a",
                TagSpecifications=[{"ResourceType": "subnet", "Tags": stags}] if stags else [],
            )["Subnet"]
            subnet_by_cidr[s["CidrBlock"]] = created_sub["SubnetId"]
            if sname:
                subnet_by_name[sname] = created_sub["SubnetId"]

        sg_by_name: dict[str, str] = {}
        for g in v.get("SecurityGroups", []):
            sg_name_tag = g.get("Name", "")
            sg_tags = [{"Key": "Name", "Value": sg_name_tag}] if sg_name_tag else []
            sg_kw: dict[str, Any] = {
                "GroupName": g["GroupName"],
                "Description": g.get("Description", ""),
                "VpcId": vid,
            }
            if sg_tags:
                sg_kw["TagSpecifications"] = [{"ResourceType": "security-group", "Tags": sg_tags}]
            sg = ec2.create_security_group(**sg_kw)
            sg_id = sg["GroupId"]
            sg_by_name[g["GroupName"]] = sg_id
            if g.get("IpPermissions"):
                try:
                    ec2.authorize_security_group_ingress(
                        GroupId=sg_id, IpPermissions=g["IpPermissions"]
                    )
                except ClientError:
                    pass
            if "IpPermissionsEgress" in g and isinstance(g["IpPermissionsEgress"], list):
                try:
                    default_egress = [
                        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                    ]
                    ec2.revoke_security_group_egress(GroupId=sg_id, IpPermissions=default_egress)
                except ClientError:
                    pass
                if g["IpPermissionsEgress"]:
                    try:
                        ec2.authorize_security_group_egress(
                            GroupId=sg_id, IpPermissions=g["IpPermissionsEgress"]
                        )
                    except ClientError:
                        pass

        # Restore route tables (main custom routes & non-main route tables with subnet associations)
        for rt in v.get("RouteTables", []):
            rt_name = rt.get("Name", "")
            target_rt_id: str | None = None
            if rt.get("IsMain"):
                existing_rtbs = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vid]}]).get(
                    "RouteTables", []
                )
                main_rtb = next(
                    (r for r in existing_rtbs if any(a.get("Main", False) for a in r.get("Associations", []))),
                    None,
                )
                if main_rtb:
                    target_rt_id = main_rtb["RouteTableId"]
                    if rt_name:
                        try:
                            ec2.create_tags(Resources=[target_rt_id], Tags=[{"Key": "Name", "Value": rt_name}])
                        except ClientError:
                            pass
            else:
                rtags = [{"Key": "Name", "Value": rt_name}] if rt_name else []
                created_rt = ec2.create_route_table(
                    VpcId=vid,
                    TagSpecifications=[{"ResourceType": "route-table", "Tags": rtags}] if rtags else [],
                )["RouteTable"]
                target_rt_id = created_rt["RouteTableId"]

            if not target_rt_id:
                continue

            for route in rt.get("Routes", []):
                dest = route.get("DestinationCidrBlock")
                gw = route.get("GatewayId", "")
                if gw.startswith("igw-") and igw_id:
                    gw = igw_id
                if dest and gw:
                    try:
                        ec2.create_route(
                            RouteTableId=target_rt_id,
                            DestinationCidrBlock=dest,
                            GatewayId=gw,
                        )
                    except ClientError:
                        pass

            for assoc in rt.get("SubnetAssociations", []):
                sub_id = subnet_by_cidr.get(assoc.get("CidrBlock", "")) or subnet_by_name.get(
                    assoc.get("Name", "")
                )
                if sub_id:
                    try:
                        ec2.associate_route_table(RouteTableId=target_rt_id, SubnetId=sub_id)
                    except ClientError:
                        pass

        ctx = {
            "vpc_id": vid,
            "igw_id": igw_id,
            "subnet_by_cidr": subnet_by_cidr,
            "subnet_by_name": subnet_by_name,
            "sg_by_name": sg_by_name,
        }
        vpc_ctx_by_key[(reg, v["CidrBlock"], vname)] = ctx
        vpc_ctx_by_cidr[(reg, v["CidrBlock"])] = ctx

    for inst in nc.get("instances", []):
        reg = inst.get("Region", "us-east-1")
        ec2 = boto_client("ec2", region=reg)
        itags = [{"Key": "Name", "Value": inst["Name"]}] if inst.get("Name") else []
        run_kw: dict[str, Any] = {
            "ImageId": inst.get("ImageId", CURATED_AMIS[0]["imageId"]),
            "InstanceType": inst.get("InstanceType", "t3.micro"),
            "MinCount": 1,
            "MaxCount": 1,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": itags}] if itags else [],
        }
        vpc_ctx = (
            vpc_ctx_by_key.get((reg, inst.get("VpcCidr", ""), inst.get("VpcName", "")))
            or vpc_ctx_by_cidr.get((reg, inst.get("VpcCidr", "")))
        )
        if vpc_ctx:
            sub_id = vpc_ctx["subnet_by_cidr"].get(inst.get("SubnetCidr", "")) or vpc_ctx["subnet_by_name"].get(
                inst.get("SubnetName", "")
            )
            if sub_id:
                run_kw["SubnetId"] = sub_id
            sg_ids = [
                vpc_ctx["sg_by_name"][sn]
                for sn in inst.get("SecurityGroupNames", [])
                if sn in vpc_ctx["sg_by_name"]
            ]
            if sg_ids:
                run_kw["SecurityGroupIds"] = sg_ids
        ec2.run_instances(**run_kw)

    # --- Optional v1.5 sections restore ---
    excluded_sensitive_items: list[dict[str, Any]] = []

    if payload.get("s3AccountBpa"):
        abpa = payload["s3AccountBpa"]
        s3c = boto_client("s3control", region="us-east-1")
        s3c.put_public_access_block(
            AccountId=settings.account_id,
            PublicAccessBlockConfiguration={k: bool(abpa.get(k, False)) for k in _BPA_KEYS},
        )

    for lc in payload.get("s3Lifecycles") or []:
        reg = lc.get("Region", "us-east-1")
        s3 = boto_client("s3", region=reg)
        rules = lc.get("Rules", [])
        if rules:
            try:
                s3.put_bucket_lifecycle_configuration(
                    Bucket=lc["Bucket"],
                    LifecycleConfiguration={"Rules": rules},
                )
            except ClientError:
                pass

    for q in payload.get("sqsQueues") or []:
        reg = q.get("Region", "us-east-1")
        sqs = boto_client("sqs", region=reg)
        attrs = {k: str(v) for k, v in (q.get("Attributes") or {}).items()}
        if q["QueueName"].endswith(".fifo"):
            attrs.setdefault("FifoQueue", "true")
        cq_kw: dict[str, Any] = {"QueueName": q["QueueName"]}
        if attrs:
            cq_kw["Attributes"] = attrs
        sqs.create_queue(**cq_kw)

    for t in payload.get("snsTopics") or []:
        reg = t.get("Region", "us-east-1")
        sns = boto_client("sns", region=reg)
        ct_kw: dict[str, Any] = {"Name": t["Name"]}
        if t.get("Attributes"):
            ct_kw["Attributes"] = {k: str(v) for k, v in t["Attributes"].items()}
        tarn = sns.create_topic(**ct_kw)["TopicArn"]
        for sub in t.get("Subscriptions") or []:
            if sub.get("Endpoint"):
                try:
                    sns.subscribe(TopicArn=tarn, Protocol=sub.get("Protocol", "sqs"), Endpoint=sub["Endpoint"])
                except ClientError:
                    pass

    for fn in payload.get("lambdaFunctions") or []:
        reg = fn.get("Region", "us-east-1")
        lam = boto_client("lambda", region=reg)
        handler = fn.get("Handler", "lambda_function.lambda_handler")
        zip_bytes = (
            base64.b64decode(fn["CodeZipBase64"])
            if fn.get("CodeZipBase64")
            else _build_lambda_stub_zip(handler)
        )
        role_arn = fn.get("Role") or f"arn:aws:iam::{settings.account_id}:role/{fn['FunctionName']}-exec-role"
        lkw: dict[str, Any] = {
            "FunctionName": fn["FunctionName"],
            "Runtime": fn.get("Runtime", "python3.12"),
            "Role": role_arn,
            "Handler": handler,
            "Code": {"ZipFile": zip_bytes},
            "Description": fn.get("Description", ""),
            "Timeout": int(fn.get("Timeout", 3)),
            "MemorySize": int(fn.get("MemorySize", 128)),
        }
        if fn.get("Environment"):
            lkw["Environment"] = {"Variables": {k: str(v) for k, v in fn["Environment"].items()}}
        try:
            lam.create_function(**lkw)
        except ClientError:
            pass

    for tbl in payload.get("dynamoTables") or []:
        reg = tbl.get("Region", "us-east-1")
        ddb = boto_client("dynamodb", region=reg)
        tkw: dict[str, Any] = {
            "TableName": tbl["TableName"],
            "AttributeDefinitions": tbl["AttributeDefinitions"],
            "KeySchema": tbl["KeySchema"],
            "BillingMode": tbl.get("BillingMode", "PAY_PER_REQUEST"),
        }
        if tkw["BillingMode"] == "PROVISIONED" and tbl.get("ProvisionedThroughput"):
            tkw["ProvisionedThroughput"] = tbl["ProvisionedThroughput"]
        ddb.create_table(**tkw)
        for item in tbl.get("Items") or []:
            try:
                ddb.put_item(TableName=tbl["TableName"], Item=item)
            except ClientError:
                pass

    for lg in payload.get("cwLogGroups") or []:
        reg = lg.get("Region", "us-east-1")
        logs = boto_client("logs", region=reg)
        try:
            logs.create_log_group(logGroupName=lg["LogGroupName"])
            if lg.get("RetentionInDays") is not None:
                logs.put_retention_policy(
                    logGroupName=lg["LogGroupName"],
                    retentionInDays=int(lg["RetentionInDays"]),
                )
        except ClientError:
            pass

    for al in payload.get("cwAlarms") or []:
        reg = al.get("Region", "us-east-1")
        cw = boto_client("cloudwatch", region=reg)
        akw: dict[str, Any] = {
            "AlarmName": al["AlarmName"],
            "Namespace": al.get("Namespace", "Custom"),
            "MetricName": al.get("MetricName", "Metric"),
            "Statistic": al.get("Statistic", "Sum"),
            "Period": int(al.get("Period", 60)),
            "EvaluationPeriods": int(al.get("EvaluationPeriods", 1)),
            "Threshold": float(al.get("Threshold", 1.0)),
            "ComparisonOperator": al.get("ComparisonOperator", "GreaterThanOrEqualToThreshold"),
            "ActionsEnabled": bool(al.get("ActionsEnabled", True)),
        }
        if al.get("AlarmDescription"):
            akw["AlarmDescription"] = al["AlarmDescription"]
        if al.get("Unit"):
            akw["Unit"] = al["Unit"]
        if al.get("Dimensions"):
            akw["Dimensions"] = al["Dimensions"]
        cw.put_metric_alarm(**akw)

    for param in payload.get("ssmParameters") or []:
        reg = param.get("Region", "us-east-1")
        ptype = param.get("Type", "String")
        if ptype == "SecureString" or param.get("valueExcluded"):
            excluded_sensitive_items.append(
                {
                    "service": "ssm",
                    "name": param["Name"],
                    "region": reg,
                    "type": ptype,
                    "reason": "SecureString parameter values are not exported or restored by snapshots.",
                }
            )
            continue
        ssm = boto_client("ssm", region=reg)
        pkw: dict[str, Any] = {
            "Name": param["Name"],
            "Value": str(param.get("Value", "")),
            "Type": ptype,
            "Overwrite": True,
        }
        if param.get("Description"):
            pkw["Description"] = param["Description"]
        if param.get("DataType"):
            pkw["DataType"] = param["DataType"]
        ssm.put_parameter(**pkw)

    for hz in payload.get("route53Zones") or []:
        r53 = boto_client("route53", region="us-east-1")
        created_hz = r53.create_hosted_zone(
            Name=hz["Name"],
            CallerReference=f"snap-{uuid.uuid4().hex[:12]}",
            HostedZoneConfig={
                "Comment": hz.get("Comment", ""),
                "PrivateZone": bool(hz.get("PrivateZone", False)),
            },
        )["HostedZone"]
        hz_id = created_hz["Id"]
        changes = []
        for rec in hz.get("Records") or []:
            rrs: dict[str, Any] = {"Name": rec["Name"], "Type": rec["Type"]}
            if rec.get("TTL") is not None:
                rrs["TTL"] = int(rec["TTL"])
            if rec.get("ResourceRecords"):
                rrs["ResourceRecords"] = rec["ResourceRecords"]
            changes.append({"Action": "UPSERT", "ResourceRecordSet": rrs})
        if changes:
            r53.change_resource_record_sets(HostedZoneId=hz_id, ChangeBatch={"Changes": changes})

    for repo in payload.get("ecrRepositories") or []:
        reg = repo.get("Region", "us-east-1")
        ecr = boto_client("ecr", region=reg)
        rkw: dict[str, Any] = {
            "repositoryName": repo["RepositoryName"],
            "imageTagMutability": repo.get("ImageTagMutability", "MUTABLE"),
        }
        if repo.get("EncryptionConfiguration"):
            rkw["encryptionConfiguration"] = repo["EncryptionConfiguration"]
        ecr.create_repository(**rkw)
        for img in repo.get("Images") or []:
            tag = img.get("ImageTag", "latest")
            manifest = img.get("ImageManifest")
            mt = img.get("ImageManifestMediaType")
            if not manifest:
                manifest, mt = _build_synthetic_ecr_manifest(repo["RepositoryName"], tag, mt)
            try:
                ecr.put_image(
                    repositoryName=repo["RepositoryName"],
                    imageManifest=manifest,
                    imageManifestMediaType=mt or "application/vnd.docker.distribution.manifest.v2+json",
                    imageTag=tag,
                )
            except ClientError:
                pass
        if repo.get("Policy"):
            pol = repo["Policy"]
            ecr.set_repository_policy(
                repositoryName=repo["RepositoryName"],
                policyText=json.dumps(pol) if isinstance(pol, dict) else str(pol),
            )

    # --- Optional RDS restore ---
    rds_data = payload.get("rds") or {}
    restored_pg_names: set[tuple[str, str]] = set()
    for pg in rds_data.get("parameterGroups") or []:
        pg_name = pg["DBParameterGroupName"]
        if _is_default_pg_name(pg_name):
            continue
        reg = pg.get("Region", "us-east-1")
        rds = boto_client("rds", region=reg)
        try:
            rds.create_db_parameter_group(
                DBParameterGroupName=pg_name,
                DBParameterGroupFamily=pg["DBParameterGroupFamily"],
                Description=pg.get("Description", ""),
            )
            restored_pg_names.add((reg, pg_name))
        except ClientError:
            pass
        custom_params = [
            {
                "ParameterName": p["ParameterName"],
                "ParameterValue": str(p.get("ParameterValue", "")),
                "ApplyMethod": p.get("ApplyMethod", "pending-reboot"),
            }
            for p in (pg.get("Parameters") or [])
            if p.get("ParameterName") and p.get("ParameterValue") is not None
        ]
        if custom_params:
            try:
                rds.modify_db_parameter_group(
                    DBParameterGroupName=pg_name,
                    Parameters=custom_params,
                )
            except ClientError:
                pass

    def _resolve_subnet_id(reg: str, sref: dict[str, Any]) -> str | None:
        v_ctx = (
            vpc_ctx_by_key.get((reg, sref.get("VpcCidr", ""), sref.get("VpcName", "")))
            or vpc_ctx_by_cidr.get((reg, sref.get("VpcCidr", "")))
        )
        if v_ctx:
            sid = v_ctx["subnet_by_cidr"].get(sref.get("CidrBlock", "")) or v_ctx["subnet_by_name"].get(
                sref.get("Name", "")
            )
            if sid:
                return sid
        for (creg, _cidr, _name), ctx in vpc_ctx_by_key.items():
            if creg != reg:
                continue
            sid = ctx["subnet_by_cidr"].get(sref.get("CidrBlock", "")) or ctx["subnet_by_name"].get(
                sref.get("Name", "")
            )
            if sid:
                return sid
        return None

    def _resolve_sg_id(reg: str, gref: dict[str, Any]) -> str | None:
        gname = gref.get("GroupName", "")
        if not gname:
            return None
        v_ctx = (
            vpc_ctx_by_key.get((reg, gref.get("VpcCidr", ""), gref.get("VpcName", "")))
            or vpc_ctx_by_cidr.get((reg, gref.get("VpcCidr", "")))
        )
        if v_ctx and gname in v_ctx["sg_by_name"]:
            return v_ctx["sg_by_name"][gname]
        for (creg, _cidr, _name), ctx in vpc_ctx_by_key.items():
            if creg == reg and gname in ctx["sg_by_name"]:
                return ctx["sg_by_name"][gname]
        return None

    restored_subgrp_names: set[tuple[str, str]] = set()
    for sg in rds_data.get("subnetGroups") or []:
        sg_name = sg["DBSubnetGroupName"]
        if sg_name == "default":
            continue
        reg = sg.get("Region", "us-east-1")
        resolved_sids: list[str] = []
        for sref in sg.get("Subnets") or []:
            sid = _resolve_subnet_id(reg, sref)
            if sid and sid not in resolved_sids:
                resolved_sids.append(sid)
        if not resolved_sids:
            continue
        rds = boto_client("rds", region=reg)
        try:
            rds.create_db_subnet_group(
                DBSubnetGroupName=sg_name,
                DBSubnetGroupDescription=sg.get("DBSubnetGroupDescription", "") or sg_name,
                SubnetIds=resolved_sids,
            )
            restored_subgrp_names.add((reg, sg_name))
        except ClientError:
            pass

    for inst in rds_data.get("instances") or []:
        reg = inst.get("Region", "us-east-1")
        rds = boto_client("rds", region=reg)
        # Never persist or log real passwords; Moto does not expose master passwords.
        placeholder_pw = f"SimSnap-{uuid.uuid4().hex[:12]}!"
        db_kw: dict[str, Any] = {
            "DBInstanceIdentifier": inst["DBInstanceIdentifier"],
            "DBInstanceClass": inst["DBInstanceClass"],
            "Engine": inst["Engine"],
            "MasterUsername": inst.get("MasterUsername") or "admin",
            "MasterUserPassword": placeholder_pw,
            "AllocatedStorage": int(inst.get("AllocatedStorage", 20)),
        }
        if inst.get("EngineVersion"):
            db_kw["EngineVersion"] = inst["EngineVersion"]
        if inst.get("DBName"):
            db_kw["DBName"] = inst["DBName"]
        if inst.get("StorageType"):
            db_kw["StorageType"] = inst["StorageType"]
        if inst.get("Port") is not None:
            db_kw["Port"] = int(inst["Port"])
        if inst.get("PubliclyAccessible") is not None:
            db_kw["PubliclyAccessible"] = bool(inst["PubliclyAccessible"])
        if inst.get("StorageEncrypted") is not None:
            db_kw["StorageEncrypted"] = bool(inst["StorageEncrypted"])
        if inst.get("MultiAZ") is not None:
            db_kw["MultiAZ"] = bool(inst["MultiAZ"])
        if inst.get("BackupRetentionPeriod") is not None:
            db_kw["BackupRetentionPeriod"] = int(inst["BackupRetentionPeriod"])
        if inst.get("AutoMinorVersionUpgrade") is not None:
            db_kw["AutoMinorVersionUpgrade"] = bool(inst["AutoMinorVersionUpgrade"])
        if inst.get("DeletionProtection") is not None:
            db_kw["DeletionProtection"] = bool(inst["DeletionProtection"])
        if inst.get("CopyTagsToSnapshot") is not None:
            db_kw["CopyTagsToSnapshot"] = bool(inst["CopyTagsToSnapshot"])
        if inst.get("IAMDatabaseAuthenticationEnabled") is not None:
            db_kw["EnableIAMDatabaseAuthentication"] = bool(inst["IAMDatabaseAuthenticationEnabled"])
        if inst.get("LicenseModel"):
            db_kw["LicenseModel"] = inst["LicenseModel"]
        if inst.get("PreferredBackupWindow"):
            db_kw["PreferredBackupWindow"] = inst["PreferredBackupWindow"]
        if inst.get("PreferredMaintenanceWindow"):
            db_kw["PreferredMaintenanceWindow"] = inst["PreferredMaintenanceWindow"]
        subgrp_name = inst.get("DBSubnetGroupName")
        if subgrp_name and (reg, subgrp_name) in restored_subgrp_names:
            db_kw["DBSubnetGroupName"] = subgrp_name
        pg_names = [
            pn
            for pn in (inst.get("DBParameterGroupNames") or [])
            if not _is_default_pg_name(pn) and (reg, pn) in restored_pg_names
        ]
        if pg_names:
            db_kw["DBParameterGroupName"] = pg_names[0]
        sg_ids: list[str] = []
        for gref in inst.get("VpcSecurityGroups") or []:
            gid = _resolve_sg_id(reg, gref)
            if gid and gid not in sg_ids:
                sg_ids.append(gid)
        if sg_ids:
            db_kw["VpcSecurityGroupIds"] = sg_ids
        if inst.get("Tags"):
            db_kw["Tags"] = [{"Key": t["Key"], "Value": t["Value"]} for t in inst["Tags"]]
        try:
            rds.create_db_instance(**db_kw)
        except ClientError:
            pass

    # --- Optional Billing restore ---
    billing_data = payload.get("billing") or {}
    if billing_data.get("budgets"):
        bc = boto_client("budgets", region="us-east-1")
        for b in billing_data["budgets"]:
            lim = b["BudgetLimit"]
            budget_spec: dict[str, Any] = {
                "BudgetName": b["BudgetName"],
                "BudgetType": b.get("BudgetType", "COST"),
                "TimeUnit": b.get("TimeUnit", "MONTHLY"),
                "BudgetLimit": {"Amount": str(lim["Amount"]), "Unit": str(lim["Unit"])},
            }
            if isinstance(b.get("CostTypes"), dict):
                budget_spec["CostTypes"] = {k: bool(v) for k, v in b["CostTypes"].items()}
            tp = b.get("TimePeriod")
            if isinstance(tp, dict):
                tp_spec: dict[str, datetime.datetime] = {}
                if tp.get("Start"):
                    dt_s = _parse_iso_datetime_utc(tp["Start"])
                    if dt_s:
                        tp_spec["Start"] = dt_s
                if tp.get("End"):
                    dt_e = _parse_iso_datetime_utc(tp["End"])
                    if dt_e:
                        tp_spec["End"] = dt_e
                if "Start" in tp_spec and "End" in tp_spec:
                    budget_spec["TimePeriod"] = tp_spec

            notifs_with_subs: list[dict[str, Any]] = []
            for n in b.get("Notifications") or []:
                # Moto lacks describe_subscribers_for_notification and botocore requires >=1 subscriber.
                notifs_with_subs.append(
                    {
                        "Notification": {
                            "NotificationType": n["NotificationType"],
                            "ComparisonOperator": n["ComparisonOperator"],
                            "Threshold": float(n["Threshold"]),
                            "ThresholdType": n["ThresholdType"],
                        },
                        "Subscribers": [
                            {"SubscriptionType": "EMAIL", "Address": _SYNTHETIC_SUBSCRIBER_EMAIL}
                        ],
                    }
                )
            create_kw: dict[str, Any] = {
                "AccountId": settings.account_id,
                "Budget": budget_spec,
            }
            if notifs_with_subs:
                create_kw["NotificationsWithSubscribers"] = notifs_with_subs
            try:
                bc.create_budget(**create_kw)
            except ClientError:
                pass

    prefs = billing_data.get("preferences")
    if isinstance(prefs, dict):
        sanitized_prefs: dict[str, Any] = {
            k: bool(prefs[k]) for k in _PREFS_BOOL_KEYS if k in prefs
        }
        if "alertEmail" in prefs:
            sanitized_prefs["alertEmail"] = prefs["alertEmail"]
        sanitized_prefs["localOnly"] = True
        set_sim_meta(_PREFS_META_KEY, json.dumps(sanitized_prefs))

    return {
        "imported": True,
        "schemaVersion": payload.get("schemaVersion", "1.0"),
        "name": payload.get("name", "imported"),
        "excludedSensitiveItems": excluded_sensitive_items,
        "timestamp": utc_now_iso(),
    }


def list_saved_snapshots() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT snapshot_id, name, description, created_at FROM snapshots_meta ORDER BY created_at DESC"
        ).fetchall()
    return [
        {
            "snapshotId": r["snapshot_id"],
            "name": r["name"],
            "description": r["description"],
            "createdAt": r["created_at"],
        }
        for r in rows
    ]


def get_saved_snapshot(snapshot_id: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        r = conn.execute(
            "SELECT snapshot_id, name, description, created_at, payload_json FROM snapshots_meta WHERE snapshot_id = ?",
            (snapshot_id,),
        ).fetchone()
    if not r:
        return None
    return {
        "snapshotId": r["snapshot_id"],
        "name": r["name"],
        "description": r["description"],
        "createdAt": r["created_at"],
        "snapshot": json.loads(r["payload_json"]),
    }


def delete_saved_snapshot(snapshot_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM snapshots_meta WHERE snapshot_id = ?", (snapshot_id,))
        return cur.rowcount > 0
