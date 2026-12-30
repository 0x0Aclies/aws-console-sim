from __future__ import annotations

import datetime
import json
import math
import re
from decimal import Decimal, InvalidOperation
from typing import Any

from botocore.exceptions import ClientError, ParamValidationError
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..cloudtrail import record_event
from ..config import SUPPORTED_REGIONS, settings
from ..db import get_sim_meta, set_sim_meta
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import _can_access, get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/billing", tags=["billing"])

_BUDGETS_GLOBAL_REGION = "us-east-1"
_CE_REGION = "us-east-1"
_PORTAL_REGION = "us-east-1"
_MAX_LIMIT_AMOUNT = Decimal("1000000000000")
_MAX_DATE_SPAN_DAYS = 731  # ~2 years (accounts for leap year)
_PREFS_META_KEY = "billing_preferences_json"

_VALID_REGIONS = {r["code"] for r in SUPPORTED_REGIONS}

# Single path-segment safe budget name (no '/' or ':' so /{budget_name} never collides with /notifications)
_BUDGET_NAME_RE = re.compile(r"\A[A-Za-z0-9._-]{1,100}\Z")
_LIMIT_AMOUNT_RE = re.compile(r"\A\d{1,13}(?:\.\d{1,10})?\Z")
_LIMIT_UNIT_RE = re.compile(r"\A[A-Za-z0-9_/-]{1,20}\Z")
_ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_EMAIL_RE = re.compile(
    r"\A[^@\s<>\"'\\\x00-\x1f\x7f]+@[^@.\s<>\"'\\\x00-\x1f\x7f][^@\s<>\"'\\\x00-\x1f\x7f]*\.[^@\s<>\"'\\\x00-\x1f\x7f]+\Z"
)
_SNS_TOPIC_ARN_RE = re.compile(
    rf"\Aarn:aws:sns:([a-z0-9-]+):{re.escape(settings.account_id)}:([A-Za-z0-9._-]{{1,256}}(?:\.fifo)?)\Z"
)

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
_ALLOWED_NOTIFICATION_TYPES = frozenset({"ACTUAL", "FORECASTED"})
_ALLOWED_COMPARISON_OPS = frozenset({"GREATER_THAN", "LESS_THAN", "EQUAL_TO"})
_ALLOWED_THRESHOLD_TYPES = frozenset({"PERCENTAGE", "ABSOLUTE_VALUE"})
_ALLOWED_SUBSCRIPTION_TYPES = frozenset({"EMAIL", "SNS"})
_ALLOWED_CE_GRANULARITIES = frozenset({"DAILY", "MONTHLY", "HOURLY"})
_ALLOWED_CE_METRICS = frozenset(
    {
        "UnblendedCost",
        "BlendedCost",
        "AmortizedCost",
        "NetAmortizedCost",
        "NetUnblendedCost",
        "NormalizedUsageAmount",
        "UsageQuantity",
    }
)
_ALLOWED_CE_DIMENSIONS = frozenset(
    {
        "SERVICE",
        "REGION",
        "USAGE_TYPE",
        "LINKED_ACCOUNT",
        "OPERATION",
        "INSTANCE_TYPE",
        "RECORD_TYPE",
        "AVAILABILITY_ZONE",
        "PLATFORM",
        "TENANCY",
        "PURCHASE_TYPE",
        "CHARGE_TYPE",
    }
)

_DEFAULT_PREFERENCES: dict[str, Any] = {
    "pdfInvoiceDelivery": False,
    "freeTierAlerts": True,
    "billingAlerts": True,
    "alertEmail": "",
    "creditSharing": True,
}

_SERVICE_SUPPORT_MATRIX: list[dict[str, str]] = [
    {
        "feature": "AWS Budgets",
        "status": "live",
        "api": "budgets:CreateBudget / DescribeBudgets / DescribeBudget / DeleteBudget / CreateNotification / DescribeNotificationsForBudget / DeleteNotification",
        "notes": "Persisted live in Moto 5.2.7 with per-budget IAM enforcement and CloudTrail logging.",
    },
    {
        "feature": "Cost Explorer GetCostAndUsage",
        "status": "modeled",
        "api": "ce:GetCostAndUsage",
        "notes": "Routed to Moto 5.2.7; returns $0.00 simulated spend rows for requested date ranges and dimensions.",
    },
    {
        "feature": "CloudTrail & IAM wire proxy",
        "status": "live",
        "api": "budgets:* / ce:* (SigV4 JSON 1.1)",
        "notes": "Enforces SigV4 auth, fail-closed IAM evaluation, explicit deny precedence, and CloudTrail event capture.",
    },
    {
        "feature": "Bills / Credits / Payments",
        "status": "modeled",
        "api": "aws-portal:ViewBilling",
        "notes": "Local $0.00 monthly bills view paired with IAM-gated active resource counts; no real payment methods.",
    },
    {
        "feature": "Billing Preferences",
        "status": "modeled",
        "api": "aws-portal:ViewAccount / ModifyAccount",
        "notes": "Stored locally in SQLite sim_meta; cleared cleanly on runtime simulator reset.",
    },
    {
        "feature": "Cost Anomaly Detection",
        "status": "preview",
        "api": "ce:GetAnomalies",
        "notes": "Not implemented in Moto 5.2.7.",
    },
    {
        "feature": "Data Exports / CUR",
        "status": "preview",
        "api": "bcm-data-exports:* / cur:*",
        "notes": "Not implemented in Moto 5.2.7.",
    },
    {
        "feature": "Cost Categories",
        "status": "preview",
        "api": "ce:ListCostCategoryDefinitions",
        "notes": "Not implemented in Moto 5.2.7.",
    },
    {
        "feature": "Savings Plans & Reservations",
        "status": "preview",
        "api": "savingsplans:* / ce:GetReservationUtilization",
        "notes": "Not implemented in Moto 5.2.7.",
    },
    {
        "feature": "Pricing Calculator",
        "status": "preview",
        "api": "pricing:GetProducts",
        "notes": "Not implemented in Moto 5.2.7.",
    },
]


def _budget_arn(budget_name: str) -> str:
    return f"arn:aws:budgets::{settings.account_id}:budget/{budget_name}"


def _enforce_billing(
    request: Request,
    event_source: str,
    action: str,
    resource_arn: str,
    region: str = "us-east-1",
) -> str:
    principal = get_req_principal(request)
    res = evaluate_live_access(
        principal_arn=principal,
        action=action,
        resource_arn=resource_arn,
        region=region,
        source="console",
        allow_root_implicit=(principal == settings.root_arn),
    )
    if res.decision != "ALLOWED":
        record_event(
            event_source=event_source,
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


def _log_billing(
    request: Request,
    event_source: str,
    event_name: str,
    resource_arn: str,
    *,
    region: str = "us-east-1",
    trace_id: str | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    request_params: dict[str, Any] | None = None,
) -> None:
    record_event(
        event_source=event_source,
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        error_code=error_code,
        error_message=error_message,
        request_source="console",
        request_params=request_params,
        trace_id=trace_id,
    )


def _validate_budget_name(name: str) -> str:
    if not isinstance(name, str) or not _BUDGET_NAME_RE.fullmatch(name) or ".." in name:
        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid budgetName: must be 1-100 characters matching "
                "^[A-Za-z0-9._-]+$ without '..'."
            ),
        )
    return name


def _validate_limit_amount(raw: Any) -> str:
    if raw is None or isinstance(raw, bool):
        raise HTTPException(status_code=400, detail="limitAmount must be a positive finite number.")
    try:
        s = str(raw).strip()
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="limitAmount must be a plain decimal number (up to 13 integer digits and 10 decimal places).",
        )
    if not s:
        raise HTTPException(status_code=400, detail="limitAmount must not be empty.")
    if len(s) > 40 or not _LIMIT_AMOUNT_RE.fullmatch(s):
        raise HTTPException(
            status_code=400,
            detail="limitAmount must be a plain decimal number (up to 13 integer digits and 10 decimal places).",
        )
    try:
        dec = Decimal(s)
    except (InvalidOperation, ValueError):
        raise HTTPException(status_code=400, detail="limitAmount must be a valid decimal number.")
    if not dec.is_finite() or dec <= 0 or dec > _MAX_LIMIT_AMOUNT:
        raise HTTPException(
            status_code=400,
            detail=f"limitAmount must be finite, > 0, and <= {_MAX_LIMIT_AMOUNT}.",
        )
    # Normalize without scientific notation
    return format(dec.normalize(), "f")


def _validate_limit_unit(unit: str) -> str:
    if not isinstance(unit, str) or not _LIMIT_UNIT_RE.fullmatch(unit):
        raise HTTPException(
            status_code=400,
            detail="limitUnit must be 1-20 characters matching ^[A-Za-z0-9_/-]+$.",
        )
    return unit


def _parse_iso_date(value: str, field_name: str) -> datetime.date:
    if not isinstance(value, str) or not _ISO_DATE_RE.fullmatch(value):
        raise HTTPException(
            status_code=400,
            detail=f"{field_name} must be a strict YYYY-MM-DD date string.",
        )
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"{field_name} is not a valid calendar date.")


def _validate_date_range(start_str: str, end_str: str) -> tuple[datetime.date, datetime.date]:
    start_d = _parse_iso_date(start_str, "startDate")
    end_d = _parse_iso_date(end_str, "endDate")
    if start_d >= end_d:
        raise HTTPException(status_code=400, detail="startDate must be strictly earlier than endDate.")
    if (end_d - start_d).days > _MAX_DATE_SPAN_DAYS:
        raise HTTPException(status_code=400, detail="Date range must not exceed 2 years.")
    return start_d, end_d


def _validate_email(email: str, *, allow_empty: bool = False) -> str:
    if not isinstance(email, str):
        raise HTTPException(status_code=400, detail="Email address must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in email):
        raise HTTPException(status_code=400, detail="Email address contains invalid control characters.")
    cleaned = email.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise HTTPException(status_code=400, detail="Email address must not be empty.")
    if len(cleaned) > 254 or any(ch.isspace() for ch in cleaned) or not _EMAIL_RE.fullmatch(cleaned):
        raise HTTPException(status_code=400, detail="Invalid email address format.")
    return cleaned


def _validate_cost_types(raw: dict[str, Any] | None) -> dict[str, bool] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise HTTPException(status_code=400, detail="costTypes must be a JSON object.")
    cleaned: dict[str, bool] = {}
    for k, v in raw.items():
        if k not in _ALLOWED_COST_TYPE_KEYS:
            raise HTTPException(status_code=400, detail=f"Unsupported costTypes key: '{k}'.")
        if not isinstance(v, bool):
            raise HTTPException(status_code=400, detail=f"costTypes['{k}'] must be a boolean.")
        cleaned[k] = v
    return cleaned


def _validate_threshold(raw: Any) -> float:
    if raw is None or isinstance(raw, bool):
        raise HTTPException(status_code=400, detail="threshold must be a finite positive number.")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="threshold must be a numeric value.")
    if not math.isfinite(val) or val <= 0 or val > float(_MAX_LIMIT_AMOUNT):
        raise HTTPException(
            status_code=400,
            detail=f"threshold must be finite, > 0, and <= {_MAX_LIMIT_AMOUNT}.",
        )
    return val


def _format_dt_iso(val: Any) -> str | None:
    if isinstance(val, datetime.datetime):
        return val.astimezone(datetime.timezone.utc).isoformat()
    if isinstance(val, datetime.date):
        return val.isoformat()
    if isinstance(val, str):
        return val
    return None


def _format_dt_date(val: Any) -> str | None:
    if isinstance(val, datetime.datetime):
        return val.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d")
    if isinstance(val, datetime.date):
        return val.isoformat()
    if isinstance(val, str):
        return val
    return None


def _serialize_notification(n: dict[str, Any]) -> dict[str, Any]:
    return {
        "notificationType": n.get("NotificationType", "ACTUAL"),
        "comparisonOperator": n.get("ComparisonOperator", "GREATER_THAN"),
        "threshold": float(n.get("Threshold", 0.0)),
        "thresholdType": n.get("ThresholdType", "PERCENTAGE"),
        "notificationState": n.get("NotificationState"),
    }


def _fetch_notifications(budgets_client: Any, acct: str, budget_name: str) -> list[dict[str, Any]]:
    try:
        resp = budgets_client.describe_notifications_for_budget(
            AccountId=acct,
            BudgetName=budget_name,
        )
        return [_serialize_notification(n) for n in resp.get("Notifications", [])]
    except (ClientError, KeyError):
        return []


def _serialize_budget(raw: dict[str, Any], notifications: list[dict[str, Any]]) -> dict[str, Any]:
    name = raw.get("BudgetName", "")
    lim = raw.get("BudgetLimit") or {}
    calc = raw.get("CalculatedSpend") or {}
    actual = calc.get("ActualSpend") or {}
    forecast = calc.get("ForecastedSpend") or {}
    tp = raw.get("TimePeriod") or {}
    time_period = None
    if tp:
        time_period = {
            "start": _format_dt_date(tp.get("Start")),
            "end": _format_dt_date(tp.get("End")),
        }
    return {
        "budgetName": name,
        "budgetType": raw.get("BudgetType", "COST"),
        "timeUnit": raw.get("TimeUnit", "MONTHLY"),
        "limitAmount": str(lim.get("Amount", "0")),
        "limitUnit": str(lim.get("Unit", "USD")),
        "actualSpend": str(actual.get("Amount", "0")),
        "forecastedSpend": str(forecast.get("Amount", "0")),
        "costTypes": raw.get("CostTypes") or {},
        "notifications": notifications,
        "arn": _budget_arn(name),
        "lastUpdatedTime": _format_dt_iso(raw.get("LastUpdatedTime")),
        "timePeriod": time_period,
    }


def _is_budget_alarmed(b: dict[str, Any]) -> bool:
    try:
        actual = Decimal(str(b.get("actualSpend", "0")))
        limit = Decimal(str(b.get("limitAmount", "0")))
    except (InvalidOperation, ValueError):
        return False
    if limit > 0 and actual > limit:
        return True
    for n in b.get("notifications") or []:
        if n.get("notificationState") == "ALARM":
            return True
    return False


def _load_preferences() -> dict[str, Any]:
    raw = get_sim_meta(_PREFS_META_KEY)
    prefs = dict(_DEFAULT_PREFERENCES)
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                for key in _DEFAULT_PREFERENCES:
                    if key in loaded:
                        if key == "alertEmail" and isinstance(loaded[key], str):
                            try:
                                prefs[key] = _validate_email(loaded[key], allow_empty=True)
                            except HTTPException:
                                prefs[key] = ""
                        elif key != "alertEmail" and isinstance(loaded[key], bool):
                            prefs[key] = loaded[key]
        except Exception:
            pass
    prefs["localOnly"] = True
    return prefs


def _current_month_bounds() -> tuple[str, str]:
    today = datetime.datetime.now(datetime.timezone.utc).date()
    start = today.replace(day=1)
    if today.month == 12:
        next_month = datetime.date(today.year + 1, 1, 1)
    else:
        next_month = datetime.date(today.year, today.month + 1, 1)
    return start.isoformat(), next_month.isoformat()


def _recent_months(count: int = 4) -> list[dict[str, Any]]:
    today = datetime.datetime.now(datetime.timezone.utc).date()
    year, month = today.year, today.month
    months: list[dict[str, Any]] = []
    for idx in range(count):
        months.append(
            {
                "month": f"{year:04d}-{month:02d}",
                "status": "OPEN" if idx == 0 else "CLOSED",
                "totalUsd": 0.0,
                "charges": [],
            }
        )
        month -= 1
        if month == 0:
            month = 12
            year -= 1
    return months


class SubscriberModel(BaseModel):
    subscriptionType: str = "EMAIL"
    address: str


class NotificationModel(BaseModel):
    notificationType: str = "ACTUAL"
    comparisonOperator: str = "GREATER_THAN"
    threshold: float
    thresholdType: str = "PERCENTAGE"
    subscribers: list[SubscriberModel] = Field(default_factory=list)


class DeleteNotificationReq(BaseModel):
    notificationType: str
    comparisonOperator: str
    threshold: float
    thresholdType: str


class CreateBudgetReq(BaseModel):
    budgetName: str
    budgetType: str = "COST"
    timeUnit: str = "MONTHLY"
    limitAmount: str | float | int
    limitUnit: str = "USD"
    startDate: str | None = None
    endDate: str | None = None
    costTypes: dict[str, Any] | None = None
    notifications: list[NotificationModel] = Field(default_factory=list, max_length=20)


class CostExplorerQueryReq(BaseModel):
    startDate: str
    endDate: str
    granularity: str = "MONTHLY"
    metrics: list[str] = Field(default_factory=lambda: ["UnblendedCost"], max_length=16)
    groupByDimension: str | None = None


class BillingPreferencesReq(BaseModel):
    pdfInvoiceDelivery: bool = False
    freeTierAlerts: bool = True
    billingAlerts: bool = True
    alertEmail: str = ""
    creditSharing: bool = True


def _validate_notification_payload(
    notification_type: str,
    comparison_operator: str,
    threshold: Any,
    threshold_type: str,
) -> dict[str, Any]:
    nt = str(notification_type).strip().upper()
    op = str(comparison_operator).strip().upper()
    tt = str(threshold_type).strip().upper()
    if nt not in _ALLOWED_NOTIFICATION_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid notificationType '{notification_type}'; must be ACTUAL or FORECASTED.",
        )
    if op not in _ALLOWED_COMPARISON_OPS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid comparisonOperator '{comparison_operator}'; "
                "must be GREATER_THAN, LESS_THAN, or EQUAL_TO."
            ),
        )
    if tt not in _ALLOWED_THRESHOLD_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid thresholdType '{threshold_type}'; must be PERCENTAGE or ABSOLUTE_VALUE.",
        )
    thr = _validate_threshold(threshold)
    return {
        "NotificationType": nt,
        "ComparisonOperator": op,
        "Threshold": thr,
        "ThresholdType": tt,
    }


def _validate_subscribers(subs: list[SubscriberModel], *, require_non_empty: bool = False) -> list[dict[str, str]]:
    if require_non_empty and not subs:
        raise HTTPException(status_code=400, detail="At least one notification subscriber is required")
    if len(subs) > 10:
        raise HTTPException(status_code=400, detail="A maximum of 10 subscribers is supported per notification.")
    out: list[dict[str, str]] = []
    for sub in subs:
        stype = str(sub.subscriptionType).strip().upper()
        if stype not in _ALLOWED_SUBSCRIPTION_TYPES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid subscriptionType '{sub.subscriptionType}'; must be EMAIL or SNS.",
            )
        if stype == "EMAIL":
            addr = _validate_email(sub.address, allow_empty=False)
        else:
            raw_addr = sub.address
            if (
                not isinstance(raw_addr, str)
                or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_addr)
            ):
                raise HTTPException(status_code=400, detail="Invalid SNS topic ARN for subscriber.")
            m = _SNS_TOPIC_ARN_RE.fullmatch(raw_addr)
            if not m or m.group(1) not in _VALID_REGIONS or ".." in m.group(2):
                raise HTTPException(status_code=400, detail="Invalid SNS topic ARN for subscriber.")
            addr = raw_addr
        out.append({"SubscriptionType": stype, "Address": addr})
    return out


@router.get("/overview")
async def get_billing_overview(request: Request) -> dict[str, Any]:
    principal = get_req_principal(request)
    acct = settings.account_id

    budgets_allowed = _can_access(
        principal, "budgets:ViewBudget", f"arn:aws:budgets::{acct}:*", _BUDGETS_GLOBAL_REGION
    )
    ce_allowed = _can_access(
        principal, "ce:GetCostAndUsage", f"arn:aws:ce:{_CE_REGION}:{acct}:*", _CE_REGION
    )

    budgets_out: list[dict[str, Any]] | None = None
    budgets_count = 0
    budgets_alarmed = 0
    if budgets_allowed:
        try:
            bc = boto_client("budgets", region=_BUDGETS_GLOBAL_REGION)
            raw_budgets = bc.describe_budgets(AccountId=acct).get("Budgets", [])
            budgets_out = [
                _serialize_budget(b, _fetch_notifications(bc, acct, b["BudgetName"]))
                for b in raw_budgets
                if isinstance(b.get("BudgetName"), str)
                and b["BudgetName"]
                and _can_access(principal, "budgets:ViewBudget", _budget_arn(b["BudgetName"]), _BUDGETS_GLOBAL_REGION)
            ]
            budgets_count = len(budgets_out)
            budgets_alarmed = sum(1 for b in budgets_out if _is_budget_alarmed(b))
        except Exception:
            budgets_out = []

    ce_results: list[dict[str, Any]] | None = None
    if ce_allowed:
        try:
            start_s, end_s = _current_month_bounds()
            ce = boto_client("ce", region=_CE_REGION)
            resp = ce.get_cost_and_usage(
                TimePeriod={"Start": start_s, "End": end_s},
                Granularity="MONTHLY",
                Metrics=["UnblendedCost"],
            )
            ce_results = resp.get("ResultsByTime", [])
        except Exception:
            ce_results = []

    return {
        "accountId": acct,
        "currency": "USD",
        "mode": "local-simulator",
        "monthToDateCost": 0.0,
        "forecastedMonthEndCost": 0.0,
        "creditsRemaining": 0.0,
        "budgetsDenied": not budgets_allowed,
        "budgetsCount": budgets_count,
        "budgetsAlarmedCount": budgets_alarmed,
        "budgets": budgets_out,
        "costExplorerDenied": not ce_allowed,
        "costExplorerResults": ce_results,
        "serviceSupportMatrix": _SERVICE_SUPPORT_MATRIX,
    }


@router.get("/budgets")
async def list_budgets(request: Request) -> dict[str, Any]:
    acct = settings.account_id
    res_arn = f"arn:aws:budgets::{acct}:*"
    trace_id = _enforce_billing(
        request, "budgets.amazonaws.com", "budgets:ViewBudget", res_arn, region=_BUDGETS_GLOBAL_REGION
    )
    bc = boto_client("budgets", region=_BUDGETS_GLOBAL_REGION)
    try:
        raw_budgets = bc.describe_budgets(AccountId=acct).get("Budgets", [])
    except ClientError as exc:
        err = exc.response.get("Error", {})
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "DescribeBudgets",
            res_arn,
            trace_id=trace_id,
            error_code=err.get("Code", "ClientError"),
            error_message=err.get("Message", str(exc)),
        )
        raise HTTPException(status_code=400, detail=err.get("Message", str(exc)))

    principal = get_req_principal(request)
    out = [
        _serialize_budget(b, _fetch_notifications(bc, acct, b["BudgetName"]))
        for b in raw_budgets
        if isinstance(b.get("BudgetName"), str)
        and b["BudgetName"]
        and _can_access(principal, "budgets:ViewBudget", _budget_arn(b["BudgetName"]), _BUDGETS_GLOBAL_REGION)
    ]
    _log_billing(request, "budgets.amazonaws.com", "DescribeBudgets", res_arn, trace_id=trace_id)
    return {"accountId": acct, "budgets": out}


@router.get("/budgets/{budget_name}")
async def get_budget(budget_name: str, request: Request) -> dict[str, Any]:
    name = _validate_budget_name(budget_name)
    acct = settings.account_id
    res_arn = _budget_arn(name)
    trace_id = _enforce_billing(
        request, "budgets.amazonaws.com", "budgets:ViewBudget", res_arn, region=_BUDGETS_GLOBAL_REGION
    )
    bc = boto_client("budgets", region=_BUDGETS_GLOBAL_REGION)
    try:
        raw = bc.describe_budget(AccountId=acct, BudgetName=name)["Budget"]
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code = err.get("Code", "ClientError")
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "DescribeBudget",
            res_arn,
            trace_id=trace_id,
            error_code=code,
            error_message=err.get("Message", str(exc)),
        )
        if code == "NotFoundException":
            raise HTTPException(status_code=404, detail=err.get("Message", f"Budget '{name}' not found."))
        raise HTTPException(status_code=400, detail=err.get("Message", str(exc)))

    notifications = _fetch_notifications(bc, acct, name)
    _log_billing(request, "budgets.amazonaws.com", "DescribeBudget", res_arn, trace_id=trace_id)
    return _serialize_budget(raw, notifications)


@router.post("/budgets")
async def create_budget(body: CreateBudgetReq, request: Request) -> dict[str, Any]:
    name = _validate_budget_name(body.budgetName)
    acct = settings.account_id
    res_arn = _budget_arn(name)
    trace_id = _enforce_billing(
        request, "budgets.amazonaws.com", "budgets:ModifyBudget", res_arn, region=_BUDGETS_GLOBAL_REGION
    )

    btype = body.budgetType.strip().upper()
    if btype not in _ALLOWED_BUDGET_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid budgetType '{body.budgetType}'.",
        )
    tunit = body.timeUnit.strip().upper()
    if tunit not in _ALLOWED_TIME_UNITS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid timeUnit '{body.timeUnit}'; must be DAILY, MONTHLY, QUARTERLY, or ANNUALLY.",
        )
    amount = _validate_limit_amount(body.limitAmount)
    unit = _validate_limit_unit(body.limitUnit.strip())
    cost_types = _validate_cost_types(body.costTypes)

    time_period: dict[str, datetime.datetime] | None = None
    if body.startDate is not None or body.endDate is not None:
        if not body.startDate or not body.endDate:
            raise HTTPException(
                status_code=400,
                detail="Both startDate and endDate must be provided together.",
            )
        start_d, end_d = _validate_date_range(body.startDate, body.endDate)
        time_period = {
            "Start": datetime.datetime(start_d.year, start_d.month, start_d.day, tzinfo=datetime.timezone.utc),
            "End": datetime.datetime(end_d.year, end_d.month, end_d.day, tzinfo=datetime.timezone.utc),
        }

    budget_spec: dict[str, Any] = {
        "BudgetName": name,
        "BudgetType": btype,
        "TimeUnit": tunit,
        "BudgetLimit": {"Amount": amount, "Unit": unit},
    }
    if cost_types is not None:
        budget_spec["CostTypes"] = cost_types
    if time_period is not None:
        budget_spec["TimePeriod"] = time_period

    notifications_payload: list[dict[str, Any]] = []
    for n in body.notifications:
        n_dict = _validate_notification_payload(
            n.notificationType, n.comparisonOperator, n.threshold, n.thresholdType
        )
        subs = _validate_subscribers(n.subscribers, require_non_empty=True)
        entry: dict[str, Any] = {"Notification": n_dict, "Subscribers": subs}
        notifications_payload.append(entry)

    bc = boto_client("budgets", region=_BUDGETS_GLOBAL_REGION)
    try:
        kwargs: dict[str, Any] = {"AccountId": acct, "Budget": budget_spec}
        if notifications_payload:
            kwargs["NotificationsWithSubscribers"] = notifications_payload
        bc.create_budget(**kwargs)
    except ParamValidationError as exc:
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "CreateBudget",
            res_arn,
            trace_id=trace_id,
            error_code="ParamValidationError",
            error_message=str(exc),
            request_params={"budgetName": name},
        )
        raise HTTPException(status_code=400, detail=str(exc))
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code = err.get("Code", "ClientError")
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "CreateBudget",
            res_arn,
            trace_id=trace_id,
            error_code=code,
            error_message=err.get("Message", str(exc)),
            request_params={"budgetName": name},
        )
        if code == "DuplicateRecordException":
            raise HTTPException(status_code=409, detail=err.get("Message", f"Budget '{name}' already exists."))
        raise HTTPException(status_code=400, detail=err.get("Message", str(exc)))

    try:
        raw = bc.describe_budget(AccountId=acct, BudgetName=name)["Budget"]
    except (ClientError, KeyError):
        raw = budget_spec
    notifications = _fetch_notifications(bc, acct, name)
    _log_billing(
        request,
        "budgets.amazonaws.com",
        "CreateBudget",
        res_arn,
        trace_id=trace_id,
        request_params={"budgetName": name, "limitAmount": amount, "limitUnit": unit},
    )
    return _serialize_budget(raw, notifications)


@router.delete("/budgets/{budget_name}")
async def delete_budget(budget_name: str, request: Request) -> dict[str, Any]:
    name = _validate_budget_name(budget_name)
    acct = settings.account_id
    res_arn = _budget_arn(name)
    trace_id = _enforce_billing(
        request, "budgets.amazonaws.com", "budgets:ModifyBudget", res_arn, region=_BUDGETS_GLOBAL_REGION
    )
    bc = boto_client("budgets", region=_BUDGETS_GLOBAL_REGION)
    try:
        bc.delete_budget(AccountId=acct, BudgetName=name)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code = err.get("Code", "ClientError")
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "DeleteBudget",
            res_arn,
            trace_id=trace_id,
            error_code=code,
            error_message=err.get("Message", str(exc)),
        )
        if code == "NotFoundException":
            raise HTTPException(status_code=404, detail=err.get("Message", f"Budget '{name}' not found."))
        raise HTTPException(status_code=400, detail=err.get("Message", str(exc)))

    _log_billing(request, "budgets.amazonaws.com", "DeleteBudget", res_arn, trace_id=trace_id)
    return {"deleted": True, "budgetName": name}


@router.post("/budgets/{budget_name}/notifications")
async def create_budget_notification(
    budget_name: str, body: NotificationModel, request: Request
) -> dict[str, Any]:
    name = _validate_budget_name(budget_name)
    acct = settings.account_id
    res_arn = _budget_arn(name)
    trace_id = _enforce_billing(
        request, "budgets.amazonaws.com", "budgets:ModifyBudget", res_arn, region=_BUDGETS_GLOBAL_REGION
    )
    n_dict = _validate_notification_payload(
        body.notificationType, body.comparisonOperator, body.threshold, body.thresholdType
    )
    subs = _validate_subscribers(body.subscribers, require_non_empty=True)

    bc = boto_client("budgets", region=_BUDGETS_GLOBAL_REGION)
    try:
        bc.create_notification(
            AccountId=acct,
            BudgetName=name,
            Notification=n_dict,
            Subscribers=subs,
        )
    except ParamValidationError as exc:
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "CreateNotification",
            res_arn,
            trace_id=trace_id,
            error_code="ParamValidationError",
            error_message=str(exc),
        )
        raise HTTPException(status_code=400, detail=str(exc))
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code = err.get("Code", "ClientError")
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "CreateNotification",
            res_arn,
            trace_id=trace_id,
            error_code=code,
            error_message=err.get("Message", str(exc)),
        )
        if code == "NotFoundException":
            raise HTTPException(status_code=404, detail=err.get("Message", f"Budget '{name}' not found."))
        if code == "DuplicateRecordException":
            raise HTTPException(status_code=409, detail=err.get("Message", "Notification already exists."))
        raise HTTPException(status_code=400, detail=err.get("Message", str(exc)))

    notifications = _fetch_notifications(bc, acct, name)
    _log_billing(
        request,
        "budgets.amazonaws.com",
        "CreateNotification",
        res_arn,
        trace_id=trace_id,
        request_params={"budgetName": name, "notificationType": n_dict["NotificationType"]},
    )
    return {"budgetName": name, "notifications": notifications}


@router.delete("/budgets/{budget_name}/notifications")
async def delete_budget_notification(
    budget_name: str, body: DeleteNotificationReq, request: Request
) -> dict[str, Any]:
    name = _validate_budget_name(budget_name)
    acct = settings.account_id
    res_arn = _budget_arn(name)
    trace_id = _enforce_billing(
        request, "budgets.amazonaws.com", "budgets:ModifyBudget", res_arn, region=_BUDGETS_GLOBAL_REGION
    )
    n_dict = _validate_notification_payload(
        body.notificationType, body.comparisonOperator, body.threshold, body.thresholdType
    )

    bc = boto_client("budgets", region=_BUDGETS_GLOBAL_REGION)
    try:
        bc.delete_notification(
            AccountId=acct,
            BudgetName=name,
            Notification=n_dict,
        )
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code = err.get("Code", "ClientError")
        _log_billing(
            request,
            "budgets.amazonaws.com",
            "DeleteNotification",
            res_arn,
            trace_id=trace_id,
            error_code=code,
            error_message=err.get("Message", str(exc)),
        )
        if code == "NotFoundException":
            raise HTTPException(status_code=404, detail=err.get("Message", f"Budget '{name}' not found."))
        raise HTTPException(status_code=400, detail=err.get("Message", str(exc)))

    notifications = _fetch_notifications(bc, acct, name)
    _log_billing(
        request,
        "budgets.amazonaws.com",
        "DeleteNotification",
        res_arn,
        trace_id=trace_id,
        request_params={"budgetName": name, "notificationType": n_dict["NotificationType"]},
    )
    return {"deleted": True, "budgetName": name, "notifications": notifications}


@router.post("/cost-explorer/query")
async def query_cost_explorer(body: CostExplorerQueryReq, request: Request) -> dict[str, Any]:
    acct = settings.account_id
    res_arn = f"arn:aws:ce:{_CE_REGION}:{acct}:*"
    trace_id = _enforce_billing(
        request, "ce.amazonaws.com", "ce:GetCostAndUsage", res_arn, region=_CE_REGION
    )

    _validate_date_range(body.startDate, body.endDate)
    granularity = body.granularity.strip().upper()
    if granularity not in _ALLOWED_CE_GRANULARITIES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid granularity '{body.granularity}'; must be DAILY, MONTHLY, or HOURLY.",
        )
    if not body.metrics:
        raise HTTPException(status_code=400, detail="At least one metric is required.")
    metrics: list[str] = []
    for m in body.metrics:
        if m not in _ALLOWED_CE_METRICS:
            raise HTTPException(status_code=400, detail=f"Unsupported Cost Explorer metric: '{m}'.")
        if m not in metrics:
            metrics.append(m)

    group_dim: str | None = None
    if body.groupByDimension is not None and body.groupByDimension.strip() != "":
        group_dim = body.groupByDimension.strip().upper()
        if group_dim not in _ALLOWED_CE_DIMENSIONS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported groupByDimension: '{body.groupByDimension}'.",
            )

    kwargs: dict[str, Any] = {
        "TimePeriod": {"Start": body.startDate, "End": body.endDate},
        "Granularity": granularity,
        "Metrics": metrics,
    }
    if group_dim:
        kwargs["GroupBy"] = [{"Type": "DIMENSION", "Key": group_dim}]

    ce = boto_client("ce", region=_CE_REGION)
    try:
        resp = ce.get_cost_and_usage(**kwargs)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        _log_billing(
            request,
            "ce.amazonaws.com",
            "GetCostAndUsage",
            res_arn,
            region=_CE_REGION,
            trace_id=trace_id,
            error_code=err.get("Code", "ClientError"),
            error_message=err.get("Message", str(exc)),
        )
        raise HTTPException(status_code=400, detail=err.get("Message", str(exc)))

    _log_billing(
        request,
        "ce.amazonaws.com",
        "GetCostAndUsage",
        res_arn,
        region=_CE_REGION,
        trace_id=trace_id,
        request_params={"startDate": body.startDate, "endDate": body.endDate, "granularity": granularity},
    )
    return {
        "timePeriod": {"start": body.startDate, "end": body.endDate},
        "granularity": granularity,
        "metrics": metrics,
        "groupByDimension": group_dim,
        "resultsByTime": resp.get("ResultsByTime", []),
        "totalCostUsd": 0.0,
        "simulatedZeroCost": True,
        "motoBackend": True,
    }


@router.get("/bills")
async def get_bills(request: Request) -> dict[str, Any]:
    acct = settings.account_id
    res_arn = f"arn:aws:aws-portal::{acct}:*"
    region = get_req_region(request)
    principal = get_req_principal(request)
    trace_id = _enforce_billing(
        request, "aws-portal.amazonaws.com", "aws-portal:ViewBilling", res_arn, region=_PORTAL_REGION
    )

    summary: dict[str, int | None] = {
        "s3Buckets": None,
        "ec2Instances": None,
        "rdsInstances": None,
        "dynamoTables": None,
        "sqsQueues": None,
        "snsTopics": None,
        "lambdaFunctions": None,
    }
    if _can_access(principal, "s3:ListAllMyBuckets", "arn:aws:s3:::*", region):
        try:
            summary["s3Buckets"] = len(boto_client("s3", region=region).list_buckets().get("Buckets", []))
        except Exception:
            summary["s3Buckets"] = 0
    if _can_access(principal, "ec2:DescribeInstances", f"arn:aws:ec2:{region}:{acct}:*", region):
        try:
            cnt = 0
            for res in boto_client("ec2", region=region).describe_instances().get("Reservations", []):
                for inst in res.get("Instances", []):
                    if inst.get("State", {}).get("Name") != "terminated":
                        cnt += 1
            summary["ec2Instances"] = cnt
        except Exception:
            summary["ec2Instances"] = 0
    if _can_access(principal, "rds:DescribeDBInstances", f"arn:aws:rds:{region}:{acct}:db:*", region):
        try:
            summary["rdsInstances"] = len(
                boto_client("rds", region=region).describe_db_instances().get("DBInstances", [])
            )
        except Exception:
            summary["rdsInstances"] = 0
    if _can_access(principal, "dynamodb:ListTables", f"arn:aws:dynamodb:{region}:{acct}:table/*", region):
        try:
            summary["dynamoTables"] = len(
                boto_client("dynamodb", region=region).list_tables().get("TableNames", [])
            )
        except Exception:
            summary["dynamoTables"] = 0
    if _can_access(principal, "sqs:ListQueues", f"arn:aws:sqs:{region}:{acct}:*", region):
        try:
            summary["sqsQueues"] = len(
                boto_client("sqs", region=region).list_queues().get("QueueUrls", [])
            )
        except Exception:
            summary["sqsQueues"] = 0
    if _can_access(principal, "sns:ListTopics", f"arn:aws:sns:{region}:{acct}:*", region):
        try:
            summary["snsTopics"] = len(
                boto_client("sns", region=region).list_topics().get("Topics", [])
            )
        except Exception:
            summary["snsTopics"] = 0
    if _can_access(principal, "lambda:ListFunctions", f"arn:aws:lambda:{region}:{acct}:function:*", region):
        try:
            summary["lambdaFunctions"] = len(
                boto_client("lambda", region=region).list_functions().get("Functions", [])
            )
        except Exception:
            summary["lambdaFunctions"] = 0

    _log_billing(request, "aws-portal.amazonaws.com", "ViewBilling", res_arn, trace_id=trace_id)
    return {
        "accountId": acct,
        "region": region,
        "currency": "USD",
        "mode": "local-simulator",
        "simulatedZeroCost": True,
        "months": _recent_months(4),
        "activeResourcesSummary": summary,
    }


@router.get("/preferences")
async def get_preferences(request: Request) -> dict[str, Any]:
    acct = settings.account_id
    res_arn = f"arn:aws:aws-portal::{acct}:*"
    trace_id = _enforce_billing(
        request, "aws-portal.amazonaws.com", "aws-portal:ViewAccount", res_arn, region=_PORTAL_REGION
    )
    prefs = _load_preferences()
    _log_billing(request, "aws-portal.amazonaws.com", "ViewAccount", res_arn, trace_id=trace_id)
    return prefs


@router.put("/preferences")
async def put_preferences(body: BillingPreferencesReq, request: Request) -> dict[str, Any]:
    acct = settings.account_id
    res_arn = f"arn:aws:aws-portal::{acct}:*"
    trace_id = _enforce_billing(
        request, "aws-portal.amazonaws.com", "aws-portal:ModifyAccount", res_arn, region=_PORTAL_REGION
    )
    cleaned_email = _validate_email(body.alertEmail, allow_empty=True)
    prefs = {
        "pdfInvoiceDelivery": bool(body.pdfInvoiceDelivery),
        "freeTierAlerts": bool(body.freeTierAlerts),
        "billingAlerts": bool(body.billingAlerts),
        "alertEmail": cleaned_email,
        "creditSharing": bool(body.creditSharing),
    }
    set_sim_meta(_PREFS_META_KEY, json.dumps(prefs))
    _log_billing(
        request,
        "aws-portal.amazonaws.com",
        "ModifyAccount",
        res_arn,
        trace_id=trace_id,
        request_params={"billingAlerts": prefs["billingAlerts"], "freeTierAlerts": prefs["freeTierAlerts"]},
    )
    return {**prefs, "localOnly": True}
