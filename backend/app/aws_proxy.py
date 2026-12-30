"""AWS Wire-Protocol Proxy forwarding aws CLI / boto3 traffic to Moto with IAM enforcement.

Parses SigV4 Authorization headers, X-Amz-Security-Token, X-Amz-Target, query/form Actions,
and S3 REST paths to determine (principal, service, iam_action, resource_arn), enforces the
local IAM Policy Engine (fail-closed), records every Allow/Deny in CloudTrail, and forwards
allowed calls to the internal Moto server.
"""
from __future__ import annotations

import json
import posixpath
import re
import urllib.parse
import xml.etree.ElementTree as ET
import xml.sax.saxutils as saxutils
from typing import Any

import defusedxml.ElementTree as DefusedET
import httpx
from botocore.exceptions import ClientError
from fastapi import HTTPException, Request, Response

from .cloudtrail import record_event
from .config import SUPPORTED_REGIONS, settings
from .db import (
    create_placement_group as db_create_placement_group,
    delete_placement_group as db_delete_placement_group,
    delete_s3_request_payment,
    get_cw_insights_query,
    get_s3_request_payment,
    list_placement_groups as db_list_placement_groups,
    save_cw_insights_query,
    set_s3_request_payment,
)
from .iam_collector import (
    check_s3_public_policy_blocked,
    evaluate_live_access,
    evaluate_live_assume_role,
    resolve_principal_from_access_key,
)
from .moto_client import boto_client
from .routers.billing import _BUDGET_NAME_RE
from .routers.cloudformation import _safe_parse_template
from .routers.dynamodb import (
    is_valid_ddb_name,
    is_valid_ddb_resource_arn,
    parse_partiql_statement,
)
from .routers.lambda_svc import (
    _LAMBDA_FN_NAME_RE,
    _ROLE_ARN_RE,
    invoke_lambda_simulated,
)
from .routers.sns import ALLOWED_SNS_PLATFORMS, ALLOWED_SNS_PROTOCOLS

_VALID_REGIONS = {r["code"] for r in SUPPORTED_REGIONS}

_RESOURCE_EXACT_KEYS = frozenset(
    {
        "rolename",
        "username",
        "groupname",
        "policyarn",
        "rolearn",
        "accountalias",
        "openidconnectproviderarn",
        "samlproviderarn",
        "instanceprofilename",
        "virtualmfadevicename",
        "serialnumber",
        "topicarn",
        "targetarn",
        "endpointarn",
        "subscriptionarn",
        "platformapplicationarn",
        "name",
        "alarmname",
        "dashboardname",
        "loggroupname",
        "resourcearn",
        "stackname",
        "stacksetname",
        "changesetname",
        "volumeid",
        "snapshotid",
        "sourcesnapshotid",
        "sourceregion",
        "dbsnapshotidentifier",
        "targetdbsnapshotidentifier",
        "sourcedbsnapshotidentifier",
        "dbinstanceidentifier",
        "dbclusteridentifier",
        "dbsubnetgroupname",
        "dbparametergroupname",
        "dbproxyname",
        "subscriptionname",
        "resourcename",
        "loadbalancerarn",
        "targetgrouparn",
        "listenerarn",
        "autoscalinggroupname",
        "launchtemplatename",
        "launchtemplateid",
        "queueurl",
        "queuename",
        "protocol",
        "templatebody",
        "externalid",
        "path",
        "version",
        "vpcid",
        "subnetid",
        "routetableid",
        "internetgatewayid",
        "egressonlyinternetgatewayid",
        "networkaclid",
        "dhcpoptionsid",
        "prefixlistid",
        "vpcendpointid",
        "transitgatewayid",
        "customergatewayid",
        "vpngatewayid",
        "vpnconnectionid",
        "flowlogid",
    }
)
_RESOURCE_KEY_PREFIXES = (
    "loadbalancerarns.member.",
    "targetgrouparns.member.",
    "listenerarns.member.",
    "names.member.",
    "targets.member.",
    "autoscalinggroupnames.member.",
    "alarmnames.member.",
    "dashboardnames.member.",
    "loggroupnames.member.",
    "groupname.",
    "groupnames.member.",
    "groupids.member.",
    "groupid.",
    "instanceids.member.",
    "volumeid.",
    "snapshotid.",
    "sourcesnapshotid.",
    "vpcid.",
    "subnetid.",
    "routetableid.",
    "internetgatewayid.",
    "egressonlyinternetgatewayid.",
    "networkaclid.",
    "dhcpoptionsid.",
    "prefixlistid.",
    "vpcendpointid.",
    "transitgatewayid.",
    "customergatewayid.",
    "vpngatewayid.",
    "vpnconnectionid.",
    "flowlogid.",
)
_EC2_VPC_RESOURCE_MAP: tuple[tuple[str, str], ...] = (
    ("vpcid", "vpc"),
    ("subnetid", "subnet"),
    ("routetableid", "route-table"),
    ("internetgatewayid", "internet-gateway"),
    ("egressonlyinternetgatewayid", "egress-only-internet-gateway"),
    ("networkaclid", "network-acl"),
    ("dhcpoptionsid", "dhcp-options"),
    ("prefixlistid", "prefix-list"),
    ("vpcendpointid", "vpc-endpoint"),
    ("transitgatewayid", "transit-gateway"),
    ("customergatewayid", "customer-gateway"),
    ("vpngatewayid", "vpn-gateway"),
    ("vpnconnectionid", "vpn-connection"),
    ("flowlogid", "vpc-flow-log"),
    ("groupid", "security-group"),
    ("volumeid", "volume"),
    ("snapshotid", "snapshot"),
    ("sourcesnapshotid", "snapshot"),
)
_EC2_ACCOUNT_LEVEL_ACTIONS = frozenset(
    {
        "enableebsencryptionbydefault",
        "disableebsencryptionbydefault",
        "getebsencryptionbydefault",
    }
)
_EC2_RESOURCE_ACTION_ALLOWLIST: dict[str, frozenset[str]] = {
    "vpcid": frozenset(
        {
            "deletevpc",
            "describevpcs",
            "modifyvpcattribute",
            "describevpcattribute",
            "createsubnet",
            "createroutetable",
            "createsecuritygroup",
            "createvpcendpoint",
            "attachinternetgateway",
            "detachinternetgateway",
            "attachvpngateway",
            "detachvpngateway",
            "associatedhcpoptions",
            "createnetworkacl",
            "createvpcpeeringconnection",
        }
    ),
    "subnetid": frozenset(
        {
            "deletesubnet",
            "describesubnets",
            "modifysubnetattribute",
            "associateroutetable",
            "runinstances",
            "createnetworkinterface",
            "createnatgateway",
        }
    ),
    "routetableid": frozenset(
        {
            "deleteroutetable",
            "describeroutetables",
            "createroute",
            "replaceroute",
            "deleteroute",
            "associateroutetable",
            "disassociateroutetable",
            "replaceroutetableassociation",
        }
    ),
    "internetgatewayid": frozenset(
        {
            "deleteinternetgateway",
            "describeinternetgateways",
            "attachinternetgateway",
            "detachinternetgateway",
        }
    ),
    "egressonlyinternetgatewayid": frozenset(
        {
            "deleteegressonlyinternetgateway",
            "describeegressonlyinternetgateways",
        }
    ),
    "networkaclid": frozenset(
        {
            "deletenetworkacl",
            "describenetworkacls",
            "createnetworkaclentry",
            "replacenetworkaclentry",
            "deletenetworkaclentry",
            "replacenaclentry",
            "replacenaclassociation",
        }
    ),
    "dhcpoptionsid": frozenset(
        {
            "deletedhcpoptions",
            "describedhcpoptions",
            "associatedhcpoptions",
        }
    ),
    "prefixlistid": frozenset(
        {
            "deletemanagedprefixlist",
            "modifymanagedprefixlist",
            "describemanagedprefixlists",
            "getmanagedprefixlistentries",
            "getmanagedprefixlistassociations",
        }
    ),
    "vpcendpointid": frozenset(
        {
            "deletevpcendpoints",
            "modifyvpcendpoint",
            "describevpcendpoints",
        }
    ),
    "transitgatewayid": frozenset(
        {
            "deletetransitgateway",
            "modifytransitgateway",
            "describetransitgateways",
            "createtransitgatewayvpcattachment",
        }
    ),
    "customergatewayid": frozenset(
        {
            "deletecustomergateway",
            "describecustomergateways",
        }
    ),
    "vpngatewayid": frozenset(
        {
            "deletevpngateway",
            "describevpngateways",
            "attachvpngateway",
            "detachvpngateway",
            "createvpnconnection",
        }
    ),
    "vpnconnectionid": frozenset(
        {
            "deletevpnconnection",
            "describevpnconnections",
            "modifyvpnconnection",
        }
    ),
    "flowlogid": frozenset(
        {
            "deleteflowlogs",
            "describeflowlogs",
        }
    ),
    "groupid": frozenset(
        {
            "deletesecuritygroup",
            "describesecuritygroups",
            "authorizesecuritygroupingress",
            "authorizesecuritygroupegress",
            "revokesecuritygroupingress",
            "revokesecuritygroupegress",
            "updatesecuritygroupruledescriptionsingress",
            "updatesecuritygroupruledescriptionsegress",
            "modifysecuritygroup",
        }
    ),
    "volumeid": frozenset(
        {
            "modifyvolume",
            "deletevolume",
            "attachvolume",
            "detachvolume",
            "describevolumes",
            "describevolumeattribute",
            "modifyvolumeattribute",
            "describevolumestatus",
            "createsnapshot",
        }
    ),
    "snapshotid": frozenset(
        {
            "deletesnapshot",
            "describesnapshots",
            "describesnapshotattribute",
            "modifysnapshotattribute",
            "resetsnapshotattribute",
        }
    ),
    "sourcesnapshotid": frozenset({"copysnapshot"}),
}
_CFN_STACK_NAME_IGNORED_ACTIONS = frozenset(
    {"liststacks", "listexports", "validatetemplate", "gettemplatesummary"}
)
_CFN_STACK_SET_NAME_IGNORED_ACTIONS = frozenset({"liststacksets"})
_CFN_CHANGESET_ACTIONS = frozenset(
    {"createchangeset", "describechangeset", "executechangeset", "deletechangeset"}
)


def _is_valid_cfn_arn(val: str, region: str, allowed_types: tuple[str, ...]) -> bool:
    if (
        not val
        or "*" in val
        or ".." in val.split("/")
        or "\\" in val
        or any(ch.isspace() for ch in val)
    ):
        return False
    types_pat = "|".join(re.escape(t) for t in allowed_types)
    return bool(
        re.fullmatch(
            rf"\Aarn:aws:cloudformation:{re.escape(region)}:{re.escape(settings.account_id)}:(?:{types_pat})/.+\Z",
            val,
        )
    )
_VALID_PG_STRATEGIES = frozenset({"cluster", "spread", "partition"})
_MRAP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$")
_VALID_REQUEST_PAYMENT_PAYERS = frozenset({"BucketOwner", "Requester"})
_CW_DASHBOARD_OPS = frozenset({"getdashboard", "putdashboard", "deletedashboards"})
_RDS_SNAPSHOT_ARN_RE = re.compile(
    rf"\Aarn:aws:rds:(?P<reg>[a-z0-9-]+):{re.escape(settings.account_id)}:snapshot:(?!.*\.\.)[^\s*?]+\Z"
)


def _normalize_snapshot_arn(val: str, default_region: str) -> tuple[str, str]:
    clean = val.strip()
    if clean.startswith("arn:"):
        m = _RDS_SNAPSHOT_ARN_RE.fullmatch(clean)
        if not m or m.group("reg") not in _VALID_REGIONS:
            raise ValueError(
                f"Invalid DB snapshot ARN: '{clean}'; must match "
                f"arn:aws:rds:<region>:{settings.account_id}:snapshot:<id>"
            )
        return clean, m.group("reg")
    return f"arn:aws:rds:{default_region}:{settings.account_id}:snapshot:{clean}", default_region


_RDS_TAG_OPS = frozenset(
    {"addtagstoresource", "removetagsfromresource", "listtagsforresource"}
)
_RDS_SNAPSHOT_OPS = frozenset(
    {
        "createdbsnapshot",
        "deletedbsnapshot",
        "describedbsnapshots",
        "copydbsnapshot",
        "restoredbinstancefromdbsnapshot",
        "describedbsnapshotattributes",
        "modifydbsnapshotattribute",
    }
)
_RDS_CLUSTER_OPS = frozenset(
    {
        "createdbcluster",
        "deletedbcluster",
        "describedbclusters",
        "modifydbcluster",
        "startdbcluster",
        "stopdbcluster",
        "rebootdbcluster",
        "failoverdbcluster",
    }
)
_RDS_SUBNET_GROUP_OPS = frozenset(
    {
        "createdbsubnetgroup",
        "deletedbsubnetgroup",
        "describedbsubnetgroups",
        "modifydbsubnetgroup",
    }
)
_RDS_PARAM_GROUP_OPS = frozenset(
    {
        "createdbparametergroup",
        "deletedbparametergroup",
        "describedbparametergroups",
        "modifydbparametergroup",
        "resetdbparametergroup",
        "describedbparameters",
    }
)
_RDS_PROXY_OPS = frozenset(
    {
        "createdbproxy",
        "deletedbproxy",
        "describedbproxies",
        "modifydbproxy",
    }
)
_RDS_EVENT_SUB_OPS = frozenset(
    {
        "createeventsubscription",
        "deleteeventsubscription",
        "describeeventsubscriptions",
        "modifyeventsubscription",
    }
)
_CW_TAG_OPS = frozenset({"tagresource", "untagresource", "listtagsforresource"})
_CW_ALARM_OPS = frozenset(
    {
        "putmetricalarm",
        "deletealarms",
        "setalarmstate",
        "enablealarmactions",
        "disablealarmactions",
        "describealarms",
        "describealarmhistory",
        "describealarmsformetric",
        "putcompositealarm",
    }
)


def _normalize_log_group_arn(entry: str, region: str) -> str:
    clean = entry.strip()
    if clean.startswith("arn:"):
        return clean[:-2] if clean.endswith(":*") else clean
    return f"arn:aws:logs:{region}:{settings.account_id}:log-group:{clean}"


def _is_resource_identifying_key(kl: str) -> bool:
    return kl in _RESOURCE_EXACT_KEYS or kl.startswith(_RESOURCE_KEY_PREFIXES)


def _valid_pg_name(name: str) -> bool:
    clean = name.strip()
    return bool(clean) and len(clean) <= 255 and "/" not in clean and ".." not in clean and "*" not in clean


def _ec2_pg_xml_item(pg: dict[str, Any]) -> str:
    return (
        "<item>"
        f"<groupName>{saxutils.escape(str(pg['groupName']))}</groupName>"
        f"<strategy>{saxutils.escape(str(pg['strategy']))}</strategy>"
        f"<state>{saxutils.escape(str(pg['state']))}</state>"
        f"<groupId>{saxutils.escape(str(pg['groupId']))}</groupId>"
        "</item>"
    )

_DDB_MULTI_TABLE_OPS = frozenset(
    {
        "batchgetitem",
        "batchwriteitem",
        "transactgetitems",
        "transactwriteitems",
    }
)
_DDB_BACKUP_ARN_OPS = frozenset(
    {
        "describebackup",
        "deletebackup",
        "restoretablefrombackup",
    }
)
_DDB_RESOURCE_ARN_OPS = frozenset(
    {
        "putresourcepolicy",
        "getresourcepolicy",
        "deleteresourcepolicy",
        "tagresource",
        "untagresource",
        "listtagsofresource",
    }
)
_DDB_TABLE_NAME_OPS = frozenset(
    {
        "createtable",
        "describetable",
        "updatetable",
        "deletetable",
        "getitem",
        "putitem",
        "updateitem",
        "deleteitem",
        "query",
        "scan",
        "describetimetolive",
        "updatetimetolive",
        "describecontinuousbackups",
        "updatecontinuousbackups",
        "createbackup",
        "listbackups",
        "describetablereplicaautoscaling",
        "updatetablereplicaautoscaling",
        "updatecontributorinsights",
        "describecontributorinsights",
    }
)
_DDB_ACCOUNT_LIST_OPS = frozenset(
    {
        "listtables",
        "listglobaltables",
        "listexports",
        "listimports",
        "listcontributorinsights",
    }
)
_DDB_TRANSACT_ACTION_KEYS = ("Get", "Put", "Delete", "Update", "ConditionCheck")

_SIGV4_CRED_RE = re.compile(
    r"Credential=([^/]+)/([0-9]{8})/([^/]+)/([^/]+)/aws4_request"
)

_HOP_BY_HOP_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "upgrade",
    "x-sim-principal-arn",
    "x-sim-region",
}

_ACTIVE_MIME_TYPES = {
    "text/html",
    "image/svg+xml",
    "application/xhtml+xml",
    "application/javascript",
    "text/javascript",
    "text/xml",
    "application/xml",
    "text/xsl",
}


def parse_sigv4(auth_header: str) -> dict[str, str] | None:
    if not auth_header:
        return None
    m = _SIGV4_CRED_RE.search(auth_header)
    if not m:
        return None
    return {
        "access_key_id": m.group(1),
        "date": m.group(2),
        "region": m.group(3),
        "service": m.group(4),
    }


def _iterative_unquote(value: str, max_passes: int = 10) -> str:
    cur = value
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _normalize_rest_path(raw_path: str) -> str | None:
    """Iteratively unquote, reject traversal/backslashes, collapse slashes, normalize."""
    decoded = _iterative_unquote(raw_path)
    if "\\" in decoded:
        return None
    collapsed = re.sub(r"/+", "/", decoded)
    if ".." in collapsed.split("/"):
        return None
    norm = posixpath.normpath(collapsed)
    if not norm.startswith("/"):
        norm = f"/{norm}"
    return norm


def _detect_rest_path_service(path: str, raw_scope_path: str) -> tuple[str, str | None, bool]:
    """Detect Lambda/APIGW/Route53/S3-Control REST service from path and flag invalid traversal/encoding.

    Returns (path_service, normalized_path, is_malformed).
    """
    raw_to_check = raw_scope_path or path
    decoded_raw = _iterative_unquote(raw_to_check)
    decoded_path = _iterative_unquote(path)
    collapsed_check = re.sub(r"/+", "/", decoded_raw.replace("\\", "/"))
    collapsed_path = re.sub(r"/+", "/", decoded_path.replace("\\", "/"))

    def _matches_prefix(p: str, prefix: str) -> bool:
        return p == prefix or p.startswith(f"{prefix}/")

    is_lambda_hint = (
        _matches_prefix(collapsed_check, "/2015-03-31")
        or _matches_prefix(collapsed_path, "/2015-03-31")
        or _matches_prefix(collapsed_check, "/2017-03-31/tags")
        or _matches_prefix(collapsed_path, "/2017-03-31/tags")
        or _matches_prefix(collapsed_check, "/2017-10-31/functions")
        or _matches_prefix(collapsed_path, "/2017-10-31/functions")
        or _matches_prefix(collapsed_check, "/2018-10-31/layers")
        or _matches_prefix(collapsed_path, "/2018-10-31/layers")
        or _matches_prefix(collapsed_check, "/2019-09-30/functions")
        or _matches_prefix(collapsed_path, "/2019-09-30/functions")
        or _matches_prefix(collapsed_check, "/2021-10-31/functions")
        or _matches_prefix(collapsed_path, "/2021-10-31/functions")
    )
    is_apigw_hint = _matches_prefix(collapsed_check, "/restapis") or _matches_prefix(collapsed_path, "/restapis")
    is_route53_hint = _matches_prefix(collapsed_check, "/2013-04-01") or _matches_prefix(collapsed_path, "/2013-04-01")
    is_s3control_hint = _matches_prefix(collapsed_check, "/v20180820") or _matches_prefix(collapsed_path, "/v20180820")
    mentions_rest = (
        is_lambda_hint
        or is_apigw_hint
        or is_route53_hint
        or is_s3control_hint
        or "/2015-03-31" in collapsed_check
        or "/2017-03-31/tags" in collapsed_check
        or "/2017-10-31/functions" in collapsed_check
        or "/2018-10-31/layers" in collapsed_check
        or "/2019-09-30/functions" in collapsed_check
        or "/2021-10-31/functions" in collapsed_check
        or "/restapis" in collapsed_check
        or "/2013-04-01" in collapsed_check
        or "/v20180820" in collapsed_check
        or "/2015-03-31" in collapsed_path
        or "/2017-03-31/tags" in collapsed_path
        or "/2017-10-31/functions" in collapsed_path
        or "/2018-10-31/layers" in collapsed_path
        or "/2019-09-30/functions" in collapsed_path
        or "/2021-10-31/functions" in collapsed_path
        or "/restapis" in collapsed_path
        or "/2013-04-01" in collapsed_path
        or "/v20180820" in collapsed_path
    )

    if not mentions_rest:
        return "", path, False

    if is_s3control_hint or "/v20180820" in collapsed_check or "/v20180820" in collapsed_path:
        raw_segs = raw_to_check.split("/")
        path_segs = path.split("/")
        if (
            "%" in raw_to_check
            or "%" in path
            or "//" in raw_to_check
            or "//" in path
            or "\\" in raw_to_check
            or "\\" in path
            or "." in raw_segs
            or ".." in raw_segs
            or "." in path_segs
            or ".." in path_segs
        ):
            return "s3-control", None, True

    norm_raw = _normalize_rest_path(raw_to_check)
    norm_path = _normalize_rest_path(path)
    if norm_raw is None or norm_path is None:
        if is_s3control_hint or "/v20180820" in collapsed_check:
            svc = "s3-control"
        elif is_route53_hint or "/2013-04-01" in collapsed_check:
            svc = "route53"
        elif is_lambda_hint or "/2015-03-31" in collapsed_check:
            svc = "lambda"
        else:
            svc = "apigateway"
        return svc, None, True

    if _matches_prefix(norm_path, "/v20180820") or _matches_prefix(norm_raw, "/v20180820"):
        return "s3-control", norm_path, False
    if _matches_prefix(norm_path, "/2013-04-01") or _matches_prefix(norm_raw, "/2013-04-01"):
        return "route53", norm_path, False
    _lambda_prefixes = (
        "/2015-03-31",
        "/2017-03-31/tags",
        "/2017-10-31/functions",
        "/2018-10-31/layers",
        "/2019-09-30/functions",
        "/2021-10-31/functions",
    )
    if any(_matches_prefix(norm_path, lp) or _matches_prefix(norm_raw, lp) for lp in _lambda_prefixes):
        return "lambda", norm_path, False
    if _matches_prefix(norm_path, "/restapis") or _matches_prefix(norm_raw, "/restapis"):
        return "apigateway", norm_path, False
    return "", norm_path, False


def _service_from_target(target: str) -> str:
    if not target or "." not in target:
        return ""
    prefix = target.rsplit(".", 1)[0]
    if prefix == "TrentService":
        return "kms"
    if prefix.startswith("DynamoDB_"):
        return "dynamodb"
    if prefix == "AmazonSQS":
        return "sqs"
    if prefix == "AWSEvents":
        return "events"
    if prefix == "Logs_20140328":
        return "logs"
    if prefix == "GraniteServiceVersion20100801":
        return "monitoring"
    if prefix == "secretsmanager":
        return "secretsmanager"
    if prefix == "AmazonSSM":
        return "ssm"
    if prefix == "AmazonEC2ContainerRegistry_V20150921":
        return "ecr"
    if prefix == "AmazonEC2ContainerServiceV20141113":
        return "ecs"
    if prefix == "AWSCognitoIdentityProviderService":
        return "cognito-idp"
    if prefix == "AWSBudgetServiceGateway":
        return "budgets"
    if prefix == "AWSInsightsIndexService":
        return "ce"
    if "CloudTrail" in prefix:
        return "cloudtrail"
    return ""


def _service_from_query_version(ver: str) -> str:
    if ver == "2010-05-08":
        return "iam"
    if ver == "2011-06-15":
        return "sts"
    if ver in ("2016-11-15", "2015-10-01"):
        return "ec2"
    if ver == "2012-11-05":
        return "sqs"
    if ver == "2010-03-31":
        return "sns"
    if ver == "2010-08-01":
        return "monitoring"
    if ver == "2010-05-15":
        return "cloudformation"
    if ver == "2014-10-31":
        return "rds"
    if ver == "2015-12-01":
        return "elasticloadbalancing"
    if ver == "2011-01-01":
        return "autoscaling"
    return ""


def _extract_dynamodb_tables(op: str, body: bytes) -> tuple[list[str], bool]:
    """Extract all referenced DynamoDB table names for IAM enforcement (fail closed on bad JSON)."""
    try:
        jbody = json.loads(body.decode("utf-8"))
    except Exception:
        return [], False
    if not isinstance(jbody, dict):
        return [], False

    op_l = op.lower()
    if op_l in ("batchgetitem", "batchwriteitem"):
        req_items = jbody.get("RequestItems")
        if not isinstance(req_items, dict) or not req_items:
            return [], False
        tables: list[str] = []
        for tname in req_items.keys():
            if not isinstance(tname, str) or not is_valid_ddb_name(tname.strip()):
                return [], False
            tables.append(tname.strip())
        return sorted(set(tables)), True

    if op_l in ("transactgetitems", "transactwriteitems"):
        tx_items = jbody.get("TransactItems")
        if not isinstance(tx_items, list) or not tx_items:
            return [], False
        tables = []
        for entry in tx_items:
            if not isinstance(entry, dict):
                return [], False
            found = False
            for key in _DDB_TRANSACT_ACTION_KEYS:
                if key in entry:
                    sub = entry[key]
                    if not isinstance(sub, dict):
                        return [], False
                    tname = sub.get("TableName")
                    if not isinstance(tname, str) or not is_valid_ddb_name(tname.strip()):
                        return [], False
                    tables.append(tname.strip())
                    found = True
            if not found:
                return [], False
        return (sorted(set(tables)), True) if tables else ([], False)

    tname = jbody.get("TableName")
    if not isinstance(tname, str) or not is_valid_ddb_name(tname.strip()):
        return [], False
    return [tname.strip()], True


def _invalid_request(message: str, request_id: str = "sim-invalid-req", protocol: str = "xml") -> Response:
    if protocol == "json":
        return Response(
            content=json.dumps({"__type": "InvalidRequest", "message": message, "Message": message}),
            status_code=400,
            media_type="application/x-amz-json-1.1",
            headers={"x-amzn-errortype": "InvalidRequest"},
        )
    return _xml_error("InvalidRequest", message, request_id, status_code=400)


def _is_blocked_control_path(raw_path: str) -> bool:
    """Iteratively decode and normalize path; block /moto-api and traversal targeting it."""
    decoded = _iterative_unquote(raw_path).replace("\\", "/")
    collapsed = re.sub(r"/+", "/", decoded)
    has_dotdot = ".." in collapsed.split("/")
    norm = posixpath.normpath(collapsed)
    if not norm.startswith("/"):
        norm = f"/{norm}"
    norm_lower = norm.lower()
    if norm_lower == "/moto-api" or norm_lower.startswith("/moto-api/"):
        return True
    if has_dotdot and "moto-api" in collapsed.lower():
        return True
    return False


def _xml_error(code: str, message: str, request_id: str, status_code: int = 400) -> Response:
    esc_code = saxutils.escape(str(code))
    esc_msg = saxutils.escape(str(message))
    esc_rid = saxutils.escape(str(request_id))
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<ErrorResponse><Error>"
        "<Type>Sender</Type>"
        f"<Code>{esc_code}</Code>"
        f"<Message>{esc_msg}</Message>"
        "</Error>"
        f"<RequestId>{esc_rid}</RequestId>"
        "</ErrorResponse>"
    )
    return Response(content=body, status_code=status_code, media_type="application/xml")


def _xml_access_denied(action: str, resource: str, principal: str, message: str, request_id: str) -> Response:
    return _xml_error("AccessDenied", message, request_id, status_code=403)


def _s3_xml_error(code: str, message: str, request_id: str, status_code: int = 400) -> Response:
    esc_code = saxutils.escape(str(code))
    esc_msg = saxutils.escape(str(message))
    esc_rid = saxutils.escape(str(request_id))
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<Error>"
        f"<Code>{esc_code}</Code>"
        f"<Message>{esc_msg}</Message>"
        f"<RequestId>{esc_rid}</RequestId>"
        "</Error>"
    )
    return Response(content=body, status_code=status_code, media_type="application/xml")


def _s3_xml_access_denied(message: str, request_id: str) -> Response:
    return _s3_xml_error("AccessDenied", message, request_id, status_code=403)


def _safe_parse_xml(body: bytes) -> Any | None:
    """Safely parse XML with defusedxml after rejecting DOCTYPE/ENTITY declarations."""
    if not body:
        return None
    raw_lower = body.lower()
    if b"<!doctype" in raw_lower or b"<!entity" in raw_lower:
        return None
    try:
        return DefusedET.fromstring(body)
    except Exception:
        return None


def _xml_local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _extract_xml_field(body: bytes, field_name: str, prefer_parent: str | None = None) -> str | None:
    root = _safe_parse_xml(body)
    if root is None:
        return None
    if prefer_parent:
        for elem in root.iter():
            if _xml_local_tag(elem.tag) == prefer_parent:
                for child in elem:
                    if _xml_local_tag(child.tag) == field_name and child.text is not None:
                        return child.text.strip()
    for elem in root.iter():
        if _xml_local_tag(elem.tag) == field_name and elem.text is not None:
            return elem.text.strip()
    return None


def _validate_and_normalize_s3_path(path: str, raw_scope_path: str) -> str | None:
    """Reject encoded slashes/backslashes, literal backslashes, and '..' segments; collapse '//'."""
    for candidate in (raw_scope_path, path):
        if not candidate:
            continue
        cand_l = candidate.lower()
        if "%2f" in cand_l or "%5c" in cand_l or "\\" in candidate:
            return None
        cur = candidate
        for _ in range(10):
            nxt = urllib.parse.unquote(cur)
            if nxt == cur:
                break
            nxt_l = nxt.lower()
            if "%2f" in nxt_l or "%5c" in nxt_l or "\\" in nxt:
                return None
            cur = nxt
        if ".." in candidate.split("/") or ".." in cur.split("/"):
            return None
    collapsed = re.sub(r"/+", "/", path)
    if not collapsed.startswith("/"):
        collapsed = f"/{collapsed}"
    return collapsed


def _parse_s3_copy_source(raw_value: str) -> tuple[str, str] | None:
    """Parse x-amz-copy-source safely, rejecting ambiguous encodings or traversal."""
    val = raw_value.strip()
    if not val:
        return None
    path_part = val.split("?", 1)[0]
    lower_raw = path_part.lower()
    if "%2f" in lower_raw or "%5c" in lower_raw or "\\" in path_part:
        return None
    cur = path_part
    for _ in range(10):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        nxt_l = nxt.lower()
        if "%2f" in nxt_l or "%5c" in nxt_l or "\\" in nxt:
            return None
        cur = nxt
    if cur.startswith("//"):
        return None
    if cur.startswith("/"):
        cur = cur[1:]
    if not cur or "/" not in cur:
        return None
    if any(seg in ("", ".", "..") for seg in cur.split("/")):
        return None
    src_bucket, src_key = cur.split("/", 1)
    if not src_bucket or not src_key:
        return None
    return src_bucket, src_key


_MAX_BILLING_BODY_BYTES = 256 * 1024
_BUDGETS_SCOPED_OPS = frozenset(
    {
        "createbudget",
        "updatebudget",
        "deletebudget",
        "describebudget",
        "createnotification",
        "deletenotification",
        "updatenotification",
        "createsubscriber",
        "deletesubscriber",
        "updatesubscriber",
        "describenotificationsforbudget",
        "describesubscribersfornotification",
        "describebudgetperformancehistory",
        "createbudgetaction",
        "deletebudgetaction",
        "updatebudgetaction",
        "executebudgetaction",
        "describebudgetaction",
        "describebudgetactionsforbudget",
        "describebudgetactionhistories",
    }
)
_BUDGETS_TAG_OPS = frozenset({"listtagsforresource", "tagresource", "untagresource"})
_BUDGETS_ACCOUNT_OPS = frozenset({"describebudgets", "describebudgetactionsforaccount"})


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {val}")


def _json_access_denied(message: str, target_prefix: str = "", status_code: int = 400) -> Response:
    tp_l = target_prefix.lower()
    is_exc = tp_l == "ce" or any(
        k in target_prefix or k in tp_l
        for k in (
            "TrentService",
            "kms",
            "DynamoDB",
            "AWSEvents",
            "lambda",
            "apigateway",
            "Logs_20140328",
            "GraniteServiceVersion20100801",
            "secretsmanager",
            "AmazonSSM",
            "AmazonEC2ContainerRegistry",
            "AmazonEC2ContainerService",
            "AWSCognitoIdentityProviderService",
            "AWSBudgetServiceGateway",
            "awsinsightsindexservice",
            "logs",
            "monitoring",
            "ssm",
            "ecr",
            "ecs",
            "cognito-idp",
            "budgets",
        )
    )
    code = "AccessDeniedException" if is_exc else "AccessDenied"
    if "DynamoDB" in target_prefix:
        code = "com.amazon.coral.service#AccessDeniedException"
    return Response(
        content=json.dumps({"__type": code, "message": message, "Message": message}),
        status_code=status_code,
        media_type="application/x-amz-json-1.1",
        headers={"x-amzn-errortype": code.split("#")[-1]},
    )


def _infer_lambda_operation(method: str, path: str, body: bytes, region: str) -> tuple[str, str, str, bool, str]:
    """Return (iam_action, event_name, resource_arn, is_invoke, function_name) for Lambda REST."""
    parts = [p for p in path.split("/") if p]
    acct = settings.account_id

    # Tags: /2017-03-31/tags/{Resource}
    if len(parts) >= 2 and parts[0] == "2017-03-31" and parts[1] == "tags":
        res_arn = urllib.parse.unquote("/".join(parts[2:])) if len(parts) >= 3 else ""
        tag_arn_re = re.compile(
            rf"\Aarn:aws:lambda:{re.escape(region)}:{re.escape(acct)}:function:.+\Z"
        )
        if len(parts) < 3 or not tag_arn_re.fullmatch(res_arn):
            return "", "", res_arn, False, ""
        if method == "GET":
            return "lambda:ListTags", "ListTags", res_arn, False, ""
        if method == "POST":
            return "lambda:TagResource", "TagResource", res_arn, False, ""
        if method == "DELETE":
            return "lambda:UntagResource", "UntagResource", res_arn, False, ""
        return "", "", res_arn, False, ""

    # Layers: /2018-10-31/layers...
    if len(parts) >= 2 and parts[0] == "2018-10-31" and parts[1] == "layers":
        tail = parts[2:]
        if not tail:
            if method == "GET":
                return "lambda:ListLayers", "ListLayers", f"arn:aws:lambda:{region}:{acct}:layer:*", False, ""
            return "", "", f"arn:aws:lambda:{region}:{acct}:layer:*", False, ""
        layer_name = urllib.parse.unquote(tail[0])
        if len(tail) >= 2 and tail[1] == "versions":
            if len(tail) == 2:
                l_arn = f"arn:aws:lambda:{region}:{acct}:layer:{layer_name}"
                if method == "GET":
                    return "lambda:ListLayerVersions", "ListLayerVersions", l_arn, False, ""
                if method == "POST":
                    return "lambda:PublishLayerVersion", "PublishLayerVersion", l_arn, False, ""
            elif len(tail) == 3:
                ver = urllib.parse.unquote(tail[2])
                lv_arn = f"arn:aws:lambda:{region}:{acct}:layer:{layer_name}:{ver}"
                if method == "GET":
                    return "lambda:GetLayerVersion", "GetLayerVersion", lv_arn, False, ""
                if method == "DELETE":
                    return "lambda:DeleteLayerVersion", "DeleteLayerVersion", lv_arn, False, ""
        return "", "", f"arn:aws:lambda:{region}:{acct}:layer:{layer_name}", False, ""

    # Event Source Mappings: /2015-03-31/event-source-mappings...
    if len(parts) >= 2 and parts[0] == "2015-03-31" and parts[1] == "event-source-mappings":
        tail = parts[2:]
        if not tail:
            esm_arn = f"arn:aws:lambda:{region}:{acct}:event-source-mapping:*"
            if method == "GET":
                return "lambda:ListEventSourceMappings", "ListEventSourceMappings", esm_arn, False, ""
            if method == "POST":
                return "lambda:CreateEventSourceMapping", "CreateEventSourceMapping", esm_arn, False, ""
            return "", "", esm_arn, False, ""
        esm_uuid = urllib.parse.unquote(tail[0])
        esm_arn = f"arn:aws:lambda:{region}:{acct}:event-source-mapping:{esm_uuid}"
        if method == "GET":
            return "lambda:GetEventSourceMapping", "GetEventSourceMapping", esm_arn, False, ""
        if method == "PUT":
            return "lambda:UpdateEventSourceMapping", "UpdateEventSourceMapping", esm_arn, False, ""
        if method == "DELETE":
            return "lambda:DeleteEventSourceMapping", "DeleteEventSourceMapping", esm_arn, False, ""
        return "", "", esm_arn, False, ""

    # Standard functions prefix: /{version}/functions...
    fn_idx = -1
    for i, seg in enumerate(parts):
        if seg == "functions":
            fn_idx = i
            break
    if fn_idx == -1:
        return "", "", f"arn:aws:lambda:{region}:{acct}:function:*", False, ""

    tail = parts[fn_idx + 1 :]
    if not tail:
        if method == "GET":
            return "lambda:ListFunctions", "ListFunctions", "function:*", False, ""
        if method == "POST":
            fname = ""
            try:
                parsed = json.loads(body.decode("utf-8")) if body else None
                if isinstance(parsed, dict) and isinstance(parsed.get("FunctionName"), str):
                    fname = parsed["FunctionName"]
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                fname = ""
            return "lambda:CreateFunction", "CreateFunction", f"function:{fname}" if fname else "function:", False, fname
        return "", "", "function:*", False, ""

    raw_fn = urllib.parse.unquote(tail[0])
    fname = raw_fn.split(":function:", 1)[1].split(":", 1)[0] if ":function:" in raw_fn else raw_fn.split(":", 1)[0]
    sub = tail[1] if len(tail) > 1 else ""
    if not sub:
        if method == "GET":
            return "lambda:GetFunction", "GetFunction", f"function:{fname}", False, fname
        if method == "DELETE":
            return "lambda:DeleteFunction", "DeleteFunction", f"function:{fname}", False, fname
    elif sub == "configuration" and len(tail) == 2:
        if method == "GET":
            return "lambda:GetFunctionConfiguration", "GetFunctionConfiguration", f"function:{fname}", False, fname
        if method == "PUT":
            return "lambda:UpdateFunctionConfiguration", "UpdateFunctionConfiguration", f"function:{fname}", False, fname
    elif sub == "code" and len(tail) == 2:
        if method == "PUT":
            return "lambda:UpdateFunctionCode", "UpdateFunctionCode", f"function:{fname}", False, fname
    elif sub == "invocations" and len(tail) == 2 and method == "POST":
        return "lambda:InvokeFunction", "Invoke", f"function:{fname}", True, fname
    elif sub == "versions" and len(tail) == 2:
        if method == "GET":
            return "lambda:ListVersionsByFunction", "ListVersionsByFunction", f"function:{fname}", False, fname
        if method == "POST":
            return "lambda:PublishVersion", "PublishVersion", f"function:{fname}", False, fname
    elif sub == "aliases":
        if len(tail) == 2:
            if method == "GET":
                return "lambda:ListAliases", "ListAliases", f"function:{fname}", False, fname
            if method == "POST":
                return "lambda:CreateAlias", "CreateAlias", f"function:{fname}", False, fname
        elif len(tail) == 3:
            if method == "GET":
                return "lambda:GetAlias", "GetAlias", f"function:{fname}", False, fname
            if method == "PUT":
                return "lambda:UpdateAlias", "UpdateAlias", f"function:{fname}", False, fname
            if method == "DELETE":
                return "lambda:DeleteAlias", "DeleteAlias", f"function:{fname}", False, fname
    elif sub == "url" and len(tail) == 2:
        if method == "GET":
            return "lambda:GetFunctionUrlConfig", "GetFunctionUrlConfig", f"function:{fname}", False, fname
        if method == "POST":
            return "lambda:CreateFunctionUrlConfig", "CreateFunctionUrlConfig", f"function:{fname}", False, fname
        if method == "PUT":
            return "lambda:UpdateFunctionUrlConfig", "UpdateFunctionUrlConfig", f"function:{fname}", False, fname
        if method == "DELETE":
            return "lambda:DeleteFunctionUrlConfig", "DeleteFunctionUrlConfig", f"function:{fname}", False, fname
    elif sub == "concurrency" and len(tail) == 2:
        if method == "GET":
            return "lambda:GetFunctionConcurrency", "GetFunctionConcurrency", f"function:{fname}", False, fname
        if method == "PUT":
            return "lambda:PutFunctionConcurrency", "PutFunctionConcurrency", f"function:{fname}", False, fname
        if method == "DELETE":
            return "lambda:DeleteFunctionConcurrency", "DeleteFunctionConcurrency", f"function:{fname}", False, fname
    elif sub == "policy":
        if method == "GET" and len(tail) == 2:
            return "lambda:GetPolicy", "GetPolicy", f"function:{fname}", False, fname
        if method == "POST" and len(tail) == 2:
            return "lambda:AddPermission", "AddPermission", f"function:{fname}", False, fname
        if method == "DELETE" and len(tail) in (2, 3):
            return "lambda:RemovePermission", "RemovePermission", f"function:{fname}", False, fname
    return "", "", f"function:{fname}", False, fname


def _infer_route53_operation(method: str, path: str) -> tuple[str, str, str]:
    """Return (iam_action, event_name, resource_arn) for Route 53 REST XML (/2013-04-01/...)."""
    norm = _normalize_rest_path(path)
    if not norm or not norm.startswith("/2013-04-01/"):
        return "", "", "arn:aws:route53:::hostedzone/*"
    parts = [p for p in norm.split("/") if p]
    # Expected: ['2013-04-01', 'hostedzone', ...]
    if len(parts) < 2 or parts[1] != "hostedzone":
        return "", "", "arn:aws:route53:::hostedzone/*"
    tail = parts[2:]
    if not tail:
        if method == "GET":
            return "route53:ListHostedZones", "ListHostedZones", "arn:aws:route53:::hostedzone/*"
        if method == "POST":
            return "route53:CreateHostedZone", "CreateHostedZone", "arn:aws:route53:::hostedzone/*"
        return "", "", "arn:aws:route53:::hostedzone/*"
    zone_id = urllib.parse.unquote(tail[0])
    zone_arn = f"arn:aws:route53:::hostedzone/{zone_id}"
    if len(tail) == 1:
        if method == "GET":
            return "route53:GetHostedZone", "GetHostedZone", zone_arn
        if method == "DELETE":
            return "route53:DeleteHostedZone", "DeleteHostedZone", zone_arn
        return "", "", zone_arn
    if len(tail) == 2 and tail[1] == "rrset":
        if method == "GET":
            return "route53:ListResourceRecordSets", "ListResourceRecordSets", zone_arn
        if method == "POST":
            return "route53:ChangeResourceRecordSets", "ChangeResourceRecordSets", zone_arn
    return "", "", zone_arn


def _infer_apigw_operation(method: str, path: str, region: str) -> tuple[str, str, str]:
    """Return (iam_action, event_name, resource_arn) for API Gateway REST."""
    norm = _normalize_rest_path(path)
    if not norm or not (norm == "/restapis" or norm.startswith("/restapis/")):
        return "", "", f"arn:aws:apigateway:{region}::/restapis"
    iam_action = f"apigateway:{method}" if method in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD") else ""
    event_map = {
        "GET": "GetRestApi" if norm.count("/") >= 2 else "GetRestApis",
        "POST": "CreateRestApi" if norm.rstrip("/") == "/restapis" else "PostResource",
        "PUT": "PutMethod",
        "DELETE": "DeleteRestApi",
        "PATCH": "UpdateRestApi",
        "HEAD": "HeadRestApi",
    }
    return iam_action, event_map.get(method, f"{method}RestApi"), f"arn:aws:apigateway:{region}::{norm}"


def _is_valid_sns_arn(val: str, region: str, kind: str) -> bool:
    if (
        not val
        or "*" in val
        or ".." in val
        or "\\" in val
        or any(ch.isspace() for ch in val)
    ):
        return False
    acct = re.escape(settings.account_id)
    reg = re.escape(region)
    if kind == "topic":
        return bool(re.fullmatch(rf"\Aarn:aws:sns:{reg}:{acct}:[^:/\s*?]+\Z", val))
    if kind == "subscription":
        return bool(re.fullmatch(rf"\Aarn:aws:sns:{reg}:{acct}:[^:/\s*?]+:[^:/\s*?]+\Z", val))
    plats = "|".join(re.escape(p) for p in ALLOWED_SNS_PLATFORMS)
    if kind == "platform_app":
        return bool(re.fullmatch(rf"\Aarn:aws:sns:{reg}:{acct}:app/(?:{plats})/[^:/\s*?]+\Z", val))
    if kind == "target":
        return bool(
            re.fullmatch(
                rf"\Aarn:aws:sns:{reg}:{acct}:(?:[^:/\s*?]+|endpoint/(?:{plats})/[^:/\s*?]+/[^:/\s*?]+)\Z",
                val,
            )
        )
    if kind == "endpoint":
        return bool(
            re.fullmatch(
                rf"\Aarn:aws:sns:{reg}:{acct}:endpoint/(?:{plats})/[^:/\s*?]+/[^:/\s*?]+\Z",
                val,
            )
        )
    return False


_SNS_TOPIC_SCOPED_ACTIONS = frozenset(
    {
        "gettopicattributes",
        "settopicattributes",
        "deletetopic",
        "listsubscriptionsbytopic",
        "subscribe",
        "addpermission",
        "removepermission",
        "confirmsubscription",
        "publishbatch",
        "getdataprotectionpolicy",
        "putdataprotectionpolicy",
    }
)
_SNS_SENSITIVE_PLATFORM_ATTRS = frozenset({"PlatformCredential", "PlatformPrincipal"})
_SNS_REDACT_OPS = frozenset({"listplatformapplications", "getplatformapplicationattributes"})


def _redact_sns_platform_app_xml(content: bytes) -> bytes | None:
    """Strip PlatformCredential and PlatformPrincipal <entry> elements from SNS XML responses."""
    try:
        root = DefusedET.fromstring(content)
    except Exception:
        return None
    ns = root.tag[1:].split("}", 1)[0] if root.tag.startswith("{") else ""

    def _local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    for parent in root.iter():
        for child in list(parent):
            if _local(child.tag) == "entry":
                key_el = next((c for c in child if _local(c.tag) == "key"), None)
                if key_el is not None and (key_el.text or "").strip() in _SNS_SENSITIVE_PLATFORM_ATTRS:
                    parent.remove(child)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True, default_namespace=ns or None)


def _extract_sqs_resource(
    jbody: dict[str, Any],
    form_ci: dict[str, str],
    region: str,
    action: str = "",
) -> str:
    act_l = action.lower()
    if act_l == "listqueues":
        return f"arn:aws:sqs:{region}:{settings.account_id}:*"

    if "QueueUrl" in jbody and not isinstance(jbody["QueueUrl"], str):
        raise ValueError("QueueUrl must be a string.")
    if "QueueName" in jbody and not isinstance(jbody["QueueName"], str):
        raise ValueError("QueueName must be a string.")

    has_qurl = ("QueueUrl" in jbody) or ("queueurl" in form_ci)
    has_qname = ("QueueName" in jbody) or ("queuename" in form_ci)

    if act_l in ("createqueue", "getqueueurl"):
        if has_qurl:
            raise ValueError(f"QueueUrl is not allowed for SQS {action}; specify QueueName only.")
        raw_qname = jbody["QueueName"] if "QueueName" in jbody else form_ci.get("queuename", "")
        qname = _iterative_unquote(raw_qname.strip().split("?", 1)[0])
        if (
            not qname
            or "*" in qname
            or ".." in qname
            or "/" in qname
            or "\\" in qname
            or any(ch.isspace() for ch in qname)
        ):
            raise ValueError(f"Invalid or missing SQS QueueName: '{raw_qname}'.")
        return f"arn:aws:sqs:{region}:{settings.account_id}:{qname}"

    if has_qname:
        raise ValueError(f"QueueName is not allowed for SQS {action or 'operation'}; specify QueueUrl only.")
    raw_qurl = jbody["QueueUrl"] if "QueueUrl" in jbody else form_ci.get("queueurl", "")
    qurl = raw_qurl.strip()
    if not qurl:
        raise ValueError(f"Missing QueueUrl for SQS {action or 'operation'}.")
    if any(ch.isspace() for ch in qurl) or "\\" in qurl or "*" in qurl:
        raise ValueError(f"Invalid SQS QueueUrl: '{qurl}'.")
    parsed = urllib.parse.urlsplit(qurl)
    segs = [_iterative_unquote(s) for s in parsed.path.split("/") if s]
    if not segs or any(
        s in ("", ".", "..") or "/" in s or "\\" in s or "*" in s or any(ch.isspace() for ch in s)
        for s in segs
    ):
        raise ValueError(f"Invalid SQS QueueUrl: '{qurl}'.")
    if len(segs) >= 2 and segs[-2] != settings.account_id:
        raise ValueError(
            f"Cross-account SQS QueueUrl is not allowed: expected account {settings.account_id}."
        )
    qname = segs[-1]
    if (
        not qname
        or "*" in qname
        or ".." in qname
        or "/" in qname
        or "\\" in qname
        or any(ch.isspace() for ch in qname)
    ):
        raise ValueError(f"Invalid SQS queue name in QueueUrl: '{qname}'.")
    return f"arn:aws:sqs:{region}:{settings.account_id}:{qname}"


def _infer_s3_operation(method: str, path: str, query_params: dict[str, str]) -> tuple[str, str, str, bool]:
    """Return (iam_action, event_name, resource_arn, has_object_key) for path-style S3 request."""
    norm_path = re.sub(r"/+", "/", path)
    clean = norm_path.lstrip("/")
    if not clean:
        return "s3:ListAllMyBuckets", "ListBuckets", "arn:aws:s3:::*", False

    parts = clean.split("/", 1)
    bucket = urllib.parse.unquote(parts[0])
    key = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
    qkeys_lower = {k.lower() for k in query_params.keys()}

    if not key:
        bucket_arn = f"arn:aws:s3:::{bucket}"
        if method == "POST" and "delete" in qkeys_lower:
            return "s3:DeleteObject", "DeleteObjects", f"{bucket_arn}/*", False
        if "policy" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketPolicy", "GetBucketPolicy", bucket_arn, False
            if method == "PUT":
                return "s3:PutBucketPolicy", "PutBucketPolicy", bucket_arn, False
            if method == "DELETE":
                return "s3:DeleteBucketPolicy", "DeleteBucketPolicy", bucket_arn, False
        if "publicaccessblock" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketPublicAccessBlock", "GetPublicAccessBlock", bucket_arn, False
            if method == "PUT":
                return "s3:PutBucketPublicAccessBlock", "PutBucketPublicAccessBlock", bucket_arn, False
            if method == "DELETE":
                return "s3:DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock", bucket_arn, False
        if "versioning" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketVersioning", "GetBucketVersioning", bucket_arn, False
            if method == "PUT":
                return "s3:PutBucketVersioning", "PutBucketVersioning", bucket_arn, False
        if "acl" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketAcl", "GetBucketAcl", bucket_arn, False
            if method == "PUT":
                return "s3:PutBucketAcl", "PutBucketAcl", bucket_arn, False
        if "lifecycle" in qkeys_lower:
            if method == "GET":
                return "s3:GetLifecycleConfiguration", "GetBucketLifecycle", bucket_arn, False
            if method == "PUT":
                return "s3:PutLifecycleConfiguration", "PutBucketLifecycle", bucket_arn, False
            if method == "DELETE":
                return "s3:PutLifecycleConfiguration", "DeleteBucketLifecycle", bucket_arn, False
        if "website" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketWebsite", "GetBucketWebsite", bucket_arn, False
            if method == "PUT":
                return "s3:PutBucketWebsite", "PutBucketWebsite", bucket_arn, False
            if method == "DELETE":
                return "s3:DeleteBucketWebsite", "DeleteBucketWebsite", bucket_arn, False
        if "encryption" in qkeys_lower:
            if method == "GET":
                return "s3:GetEncryptionConfiguration", "GetBucketEncryption", bucket_arn, False
            if method == "PUT":
                return "s3:PutEncryptionConfiguration", "PutBucketEncryption", bucket_arn, False
            if method == "DELETE":
                return "s3:PutEncryptionConfiguration", "DeleteBucketEncryption", bucket_arn, False
        if "tagging" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketTagging", "GetBucketTagging", bucket_arn, False
            if method in ("PUT", "DELETE"):
                return "s3:PutBucketTagging", "PutBucketTagging" if method == "PUT" else "DeleteBucketTagging", bucket_arn, False
        if "logging" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketLogging", "GetBucketLogging", bucket_arn, False
            if method == "PUT":
                return "s3:PutBucketLogging", "PutBucketLogging", bucket_arn, False
        if "accelerate" in qkeys_lower:
            if method == "GET":
                return "s3:GetAccelerateConfiguration", "GetBucketAccelerateConfiguration", bucket_arn, False
            if method == "PUT":
                return "s3:PutAccelerateConfiguration", "PutBucketAccelerateConfiguration", bucket_arn, False
        if "requestpayment" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketRequestPayment", "GetBucketRequestPayment", bucket_arn, False
            if method == "PUT":
                return "s3:PutBucketRequestPayment", "PutBucketRequestPayment", bucket_arn, False
        if "cors" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketCORS", "GetBucketCors", bucket_arn, False
            if method in ("PUT", "DELETE"):
                return "s3:PutBucketCORS", "PutBucketCors" if method == "PUT" else "DeleteBucketCors", bucket_arn, False
        if "ownershipcontrols" in qkeys_lower:
            if method == "GET":
                return "s3:GetBucketOwnershipControls", "GetBucketOwnershipControls", bucket_arn, False
            if method in ("PUT", "DELETE"):
                return "s3:PutBucketOwnershipControls", "PutBucketOwnershipControls" if method == "PUT" else "DeleteBucketOwnershipControls", bucket_arn, False
        if "versions" in qkeys_lower and method == "GET":
            return "s3:ListBucketVersions", "ListObjectVersions", bucket_arn, False
        if "uploads" in qkeys_lower and method == "GET":
            return "s3:ListBucketMultipartUploads", "ListMultipartUploads", bucket_arn, False
        if method == "PUT":
            return "s3:CreateBucket", "CreateBucket", bucket_arn, False
        if method == "DELETE":
            return "s3:DeleteBucket", "DeleteBucket", bucket_arn, False
        if method == "HEAD":
            return "s3:ListBucket", "HeadBucket", bucket_arn, False
        if method == "GET":
            return "s3:ListBucket", "ListObjectsV2" if "list-type" in qkeys_lower else "ListObjects", bucket_arn, False
        return "", "", bucket_arn, False

    obj_arn = f"arn:aws:s3:::{bucket}/{key}"
    if "tagging" in qkeys_lower:
        if method == "GET":
            return "s3:GetObjectTagging", "GetObjectTagging", obj_arn, True
        if method in ("PUT", "DELETE"):
            return "s3:PutObjectTagging", "PutObjectTagging" if method == "PUT" else "DeleteObjectTagging", obj_arn, True
    if method == "GET":
        return "s3:GetObject", "GetObject", obj_arn, True
    if method == "HEAD":
        return "s3:GetObject", "HeadObject", obj_arn, True
    if method == "PUT":
        return "s3:PutObject", "PutObject", obj_arn, True
    if method == "DELETE":
        return "s3:DeleteObject", "DeleteObject", obj_arn, True
    return "", "", obj_arn, True


def _infer_s3control_operation(
    method: str, path: str, region: str, body: bytes = b""
) -> tuple[str, str, str]:
    """Return (iam_action, event_name, resource_arn) for S3Control REST paths (/v20180820/...)."""
    acct = settings.account_id
    if path == "/v20180820/configuration/publicAccessBlock":
        if method == "GET":
            return "s3:GetAccountPublicAccessBlock", "GetAccountPublicAccessBlock", "*"
        if method == "PUT":
            return "s3:PutAccountPublicAccessBlock", "PutAccountPublicAccessBlock", "*"
        if method == "DELETE":
            return "s3:PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock", "*"
        return "", "", "*"

    parts = [p for p in path.split("/") if p]
    if len(parts) < 2 or parts[0] != "v20180820":
        return "", "", "*"
    head = parts[1]
    tail = parts[2:]

    if head == "accesspoint":
        if not tail:
            if method == "GET":
                return "s3:ListAccessPoints", "ListAccessPoints", f"arn:aws:s3:{region}:{acct}:accesspoint/*"
            return "", "", f"arn:aws:s3:{region}:{acct}:accesspoint/*"
        ap_name = tail[0]
        ap_arn = f"arn:aws:s3:{region}:{acct}:accesspoint/{ap_name}"
        if len(tail) == 1:
            if method == "GET":
                return "s3:GetAccessPoint", "GetAccessPoint", ap_arn
            if method == "PUT":
                return "s3:CreateAccessPoint", "CreateAccessPoint", ap_arn
            if method == "DELETE":
                return "s3:DeleteAccessPoint", "DeleteAccessPoint", ap_arn
        elif len(tail) == 2 and tail[1] == "policy":
            if method == "GET":
                return "s3:GetAccessPointPolicy", "GetAccessPointPolicy", ap_arn
            if method == "PUT":
                return "s3:PutAccessPointPolicy", "PutAccessPointPolicy", ap_arn
            if method == "DELETE":
                return "s3:DeleteAccessPointPolicy", "DeleteAccessPointPolicy", ap_arn
        elif len(tail) == 2 and tail[1] == "policyStatus" and method == "GET":
            return "s3:GetAccessPointPolicyStatus", "GetAccessPointPolicyStatus", ap_arn
        return "", "", ap_arn

    if head == "storagelens":
        if not tail:
            if method == "GET":
                return (
                    "s3:ListStorageLensConfigurations",
                    "ListStorageLensConfigurations",
                    f"arn:aws:s3:{region}:{acct}:storage-lens/*",
                )
            return "", "", f"arn:aws:s3:{region}:{acct}:storage-lens/*"
        cfg_id = tail[0]
        cfg_arn = f"arn:aws:s3:{region}:{acct}:storage-lens/{cfg_id}"
        if len(tail) == 1:
            if method == "GET":
                return "s3:GetStorageLensConfiguration", "GetStorageLensConfiguration", cfg_arn
            if method == "PUT":
                return "s3:PutStorageLensConfiguration", "PutStorageLensConfiguration", cfg_arn
            if method == "DELETE":
                return "s3:DeleteStorageLensConfiguration", "DeleteStorageLensConfiguration", cfg_arn
        elif len(tail) == 2 and tail[1] == "tagging":
            if method == "GET":
                return "s3:GetStorageLensConfigurationTagging", "GetStorageLensConfigurationTagging", cfg_arn
            if method in ("PUT", "DELETE"):
                return (
                    "s3:PutStorageLensConfigurationTagging",
                    "PutStorageLensConfigurationTagging" if method == "PUT" else "DeleteStorageLensConfigurationTagging",
                    cfg_arn,
                )
        return "", "", cfg_arn

    if head == "mrap" and len(tail) >= 1 and tail[0] == "instances":
        mrap_tail = tail[1:]
        if not mrap_tail:
            if method == "GET":
                return (
                    "s3:ListMultiRegionAccessPoints",
                    "ListMultiRegionAccessPoints",
                    f"arn:aws:s3::{acct}:accesspoint/*",
                )
            return "", "", f"arn:aws:s3::{acct}:accesspoint/*"
        mrap_name = mrap_tail[0]
        mrap_arn = f"arn:aws:s3::{acct}:accesspoint/{mrap_name}"
        if len(mrap_tail) == 1 and method == "GET":
            return "s3:GetMultiRegionAccessPoint", "GetMultiRegionAccessPoint", mrap_arn
        if len(mrap_tail) == 2 and mrap_tail[1] == "policy" and method == "GET":
            return "s3:GetMultiRegionAccessPointPolicy", "GetMultiRegionAccessPointPolicy", mrap_arn
        if len(mrap_tail) == 2 and mrap_tail[1].lower() == "policystatus" and method == "GET":
            return "s3:GetMultiRegionAccessPointPolicyStatus", "GetMultiRegionAccessPointPolicyStatus", mrap_arn
        return "", "", mrap_arn

    if head == "async-requests" and len(tail) >= 2 and tail[0] == "mrap":
        mrap_op = tail[1]
        mrap_wild = f"arn:aws:s3::{acct}:accesspoint/*"
        if method == "POST" and len(tail) == 2 and mrap_op in ("create", "delete", "put-policy"):
            mrap_name = _extract_xml_field(body, "Name", prefer_parent="Details")
            if mrap_name and _MRAP_NAME_RE.match(mrap_name):
                mrap_res = f"arn:aws:s3::{acct}:accesspoint/{mrap_name}"
            else:
                mrap_res = mrap_wild
            if mrap_op == "create":
                return "s3:CreateMultiRegionAccessPoint", "CreateMultiRegionAccessPoint", mrap_res
            if mrap_op == "delete":
                return "s3:DeleteMultiRegionAccessPoint", "DeleteMultiRegionAccessPoint", mrap_res
            return "s3:PutMultiRegionAccessPointPolicy", "PutMultiRegionAccessPointPolicy", mrap_res
        if method == "GET" and len(tail) >= 2 and mrap_op not in ("create", "delete", "put-policy"):
            return (
                "s3:DescribeMultiRegionAccessPointOperation",
                "DescribeMultiRegionAccessPointOperation",
                mrap_wild,
            )
        return "", "", mrap_wild

    return "", "", "*"


def _resolve_elbv2_name_arn(name: str, is_tg: bool, region: str) -> str:
    """Resolve an ELBv2 load balancer or target group name to its canonical Moto ARN.

    Falls back to a synthetic wildcard ARN only when Moto reports the resource does not exist
    (e.g. CreateLoadBalancer/CreateTargetGroup or unknown lookup). Unexpected Moto errors
    propagate so callers fail closed.
    """
    clean = name.strip()
    if not clean:
        return f"arn:aws:elasticloadbalancing:{region}:{settings.account_id}:*"
    elbv2 = boto_client("elbv2", region=region)
    try:
        if is_tg:
            tgs = elbv2.describe_target_groups(Names=[clean]).get("TargetGroups", [])
            if tgs and tgs[0].get("TargetGroupArn"):
                return str(tgs[0]["TargetGroupArn"])
        else:
            lbs = elbv2.describe_load_balancers(Names=[clean]).get("LoadBalancers", [])
            if lbs and lbs[0].get("LoadBalancerArn"):
                return str(lbs[0]["LoadBalancerArn"])
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code not in ("LoadBalancerNotFound", "TargetGroupNotFound"):
            raise
    if is_tg:
        return f"arn:aws:elasticloadbalancing:{region}:{settings.account_id}:targetgroup/{clean}/*"
    return f"arn:aws:elasticloadbalancing:{region}:{settings.account_id}:loadbalancer/*/{clean}/*"


def _is_valid_iam_path(val: str) -> bool:
    if (
        not val
        or not val.startswith("/")
        or ".." in val
        or "//" in val
        or "\\" in val
        or "*" in val
        or "?" in val
    ):
        return False
    return all(33 <= ord(c) <= 126 for c in val)


def _is_valid_iam_prefixed_arn(val: str, expected_prefix: str) -> bool:
    if not val or not val.startswith(expected_prefix) or len(val) <= len(expected_prefix):
        return False
    if ".." in val or "//" in val or "\\" in val or "*" in val or "?" in val:
        return False
    return all(33 <= ord(c) <= 126 for c in val)


def _validate_iam_wire_params(
    action: str, form_ci: dict[str, str], form_all: dict[str, list[str]]
) -> str | None:
    """Validate IAM wire-proxy path/ARN/serial/URL parameters (fail closed with 400)."""
    acct = settings.account_id
    act_l = action.lower()

    if "path" in form_ci and not _is_valid_iam_path(form_ci["path"]):
        return (
            "Invalid IAM Path parameter: must start with '/', contain only printable "
            "non-space ASCII, and must not contain '..', '//', '\\', '*', or '?'."
        )
    if "openidconnectproviderarn" in form_ci and not _is_valid_iam_prefixed_arn(
        form_ci["openidconnectproviderarn"], f"arn:aws:iam::{acct}:oidc-provider/"
    ):
        return (
            f"Invalid OpenIDConnectProviderArn: must belong to account {acct} "
            "with prefix oidc-provider/."
        )
    if "samlproviderarn" in form_ci and not _is_valid_iam_prefixed_arn(
        form_ci["samlproviderarn"], f"arn:aws:iam::{acct}:saml-provider/"
    ):
        return (
            f"Invalid SAMLProviderArn: must belong to account {acct} "
            "with prefix saml-provider/."
        )
    if "serialnumber" in form_ci and not _is_valid_iam_prefixed_arn(
        form_ci["serialnumber"], f"arn:aws:iam::{acct}:mfa/"
    ):
        return (
            f"Invalid SerialNumber: must belong to account {acct} "
            "with prefix mfa/."
        )
    for dup_key in ("url", "policyname"):
        vals = form_all.get(dup_key)
        if vals:
            if len(vals) > 1:
                return f"Duplicate parameter '{dup_key}' is not allowed."
            if any(not v.strip() for v in vals):
                return f"Parameter '{dup_key}' must not be blank."
    if act_l == "createopenidconnectprovider" and "url" in form_ci:
        raw_url = form_ci["url"].strip()
        parsed = urllib.parse.urlsplit(raw_url)
        if (
            not raw_url.startswith("https://")
            or parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or "?" in raw_url
            or "#" in raw_url
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw_url)
        ):
            return "Invalid OIDC provider Url parameter."
    return None


def _extract_resource_from_query_form(service: str, action: str, form_ci: dict[str, str], region: str) -> str:
    if service == "iam":
        act_l = action.lower()
        acct = settings.account_id
        # Strictly gate each parameter lookup by action name so decoy params cannot hijack authz.
        if "samlprovider" in act_l:
            if "samlproviderarn" in form_ci:
                return form_ci["samlproviderarn"]
            if act_l == "createsamlprovider" and "name" in form_ci:
                return f"arn:aws:iam::{acct}:saml-provider/{form_ci['name']}"
            return f"arn:aws:iam::{acct}:*"
        if "openidconnectprovider" in act_l:
            if "openidconnectproviderarn" in form_ci:
                return form_ci["openidconnectproviderarn"]
            if act_l == "createopenidconnectprovider" and "url" in form_ci:
                parsed = urllib.parse.urlsplit(form_ci["url"].strip())
                if parsed.hostname:
                    return f"arn:aws:iam::{acct}:oidc-provider/{parsed.hostname}{parsed.path}"
            return f"arn:aws:iam::{acct}:*"
        if "virtualmfadevice" in act_l or "mfadevice" in act_l:
            if "serialnumber" in form_ci:
                return form_ci["serialnumber"]
            if "virtualmfadevicename" in form_ci:
                mpath = form_ci.get("path", "/")
                if not mpath.endswith("/"):
                    mpath = f"{mpath}/"
                return f"arn:aws:iam::{acct}:mfa{mpath}{form_ci['virtualmfadevicename']}"
            if (
                act_l in ("listmfadevices", "enablemfadevice", "deactivatemfadevice", "resyncmfadevice")
                and "username" in form_ci
            ):
                return f"arn:aws:iam::{acct}:user/{form_ci['username']}"
            return f"arn:aws:iam::{acct}:mfa/*" if "virtualmfadevice" in act_l else f"arn:aws:iam::{acct}:*"
        if "instanceprofile" in act_l:
            if "instanceprofilename" in form_ci:
                ip_name = form_ci["instanceprofilename"]
                if act_l != "createinstanceprofile":
                    try:
                        return boto_client("iam").get_instance_profile(InstanceProfileName=ip_name)["InstanceProfile"]["Arn"]
                    except ClientError as exc:
                        if exc.response.get("Error", {}).get("Code", "") != "NoSuchEntity":
                            raise
                ip_path = form_ci.get("path", "/")
                if not ip_path.endswith("/"):
                    ip_path = f"{ip_path}/"
                return f"arn:aws:iam::{acct}:instance-profile{ip_path}{ip_name}"
            if act_l == "listinstanceprofilesforrole" and "rolename" in form_ci:
                return f"arn:aws:iam::{acct}:role/{form_ci['rolename']}"
            return f"arn:aws:iam::{acct}:instance-profile/*"
        if (
            "accountalias" in act_l
            or act_l in (
                "getaccountsummary",
                "getaccountpasswordpolicy",
                "updateaccountpasswordpolicy",
                "deleteaccountpasswordpolicy",
                "generatecredentialreport",
                "getcredentialreport",
            )
        ):
            return f"arn:aws:iam::{acct}:*"
        if "policy" in act_l and not any(x in act_l for x in ("user", "role", "group", "accountpassword")):
            if "policyarn" in form_ci:
                return form_ci["policyarn"]
            if act_l == "createpolicy" and "policyname" in form_ci:
                ppath = form_ci.get("path", "/")
                if not ppath.endswith("/"):
                    ppath = f"{ppath}/"
                return f"arn:aws:iam::{acct}:policy{ppath}{form_ci['policyname']}"
            return f"arn:aws:iam::{acct}:*"
        if "group" in act_l and "groupname" in form_ci:
            gname = form_ci["groupname"]
            if act_l != "creategroup":
                try:
                    return boto_client("iam").get_group(GroupName=gname)["Group"]["Arn"]
                except ClientError as exc:
                    if exc.response.get("Error", {}).get("Code", "") != "NoSuchEntity":
                        raise
            gpath = form_ci.get("path", "/")
            if not gpath.endswith("/"):
                gpath = f"{gpath}/"
            return f"arn:aws:iam::{acct}:group{gpath}{gname}"
        if "role" in act_l and "rolename" in form_ci:
            return f"arn:aws:iam::{acct}:role/{form_ci['rolename']}"
        if "user" in act_l and "username" in form_ci:
            return f"arn:aws:iam::{acct}:user/{form_ci['username']}"
        if ("accesskey" in act_l or "loginprofile" in act_l) and "username" in form_ci:
            return f"arn:aws:iam::{acct}:user/{form_ci['username']}"
        return f"arn:aws:iam::{acct}:*"
    if service == "sts":
        if action.lower() == "assumerole" and "rolearn" in form_ci:
            return form_ci["rolearn"]
        return "*"
    if service == "ec2":
        act_l = action.lower()
        if act_l in ("createplacementgroup", "deleteplacementgroup"):
            gname = form_ci.get("groupname", "").strip()
            if gname:
                return f"arn:aws:ec2:{region}:{settings.account_id}:placement-group/{gname}"
            return f"arn:aws:ec2:{region}:{settings.account_id}:placement-group/*"
        if act_l == "describeplacementgroups":
            gname = form_ci.get("groupname.1", "").strip() or form_ci.get("groupnames.member.1", "").strip() or form_ci.get("groupname", "").strip()
            if gname:
                return f"arn:aws:ec2:{region}:{settings.account_id}:placement-group/{gname}"
            return f"arn:aws:ec2:{region}:{settings.account_id}:*"
        if act_l in _EC2_ACCOUNT_LEVEL_ACTIONS:
            return f"arn:aws:ec2:{region}:{settings.account_id}:*"
        if act_l == "createvolume":
            return f"arn:aws:ec2:{region}:{settings.account_id}:volume/*"
        if act_l == "copysnapshot":
            src_reg = form_ci.get("sourceregion", "").strip() or region
            src_id = form_ci.get("sourcesnapshotid", "").strip()
            if src_id:
                return f"arn:aws:ec2:{src_reg}:{settings.account_id}:snapshot/{src_id}"
            return f"arn:aws:ec2:{src_reg}:{settings.account_id}:snapshot/*"
        for form_key, arn_type in _EC2_VPC_RESOURCE_MAP:
            allowed_acts = _EC2_RESOURCE_ACTION_ALLOWLIST.get(form_key)
            if allowed_acts is not None and act_l not in allowed_acts:
                continue
            val = form_ci.get(form_key, "").strip()
            if val:
                return f"arn:aws:ec2:{region}:{settings.account_id}:{arn_type}/{val}"
        return f"arn:aws:ec2:{region}:{settings.account_id}:*"
    if service == "sqs":
        return _extract_sqs_resource({}, form_ci, region, action=action)
    if service == "sns":
        act_l = action.lower()
        acct = settings.account_id
        if act_l in ("tagresource", "untagresource", "listtagsforresource"):
            rarn = form_ci.get("resourcearn", "").strip()
            if not rarn or not _is_valid_sns_arn(rarn, region, "topic"):
                raise ValueError(
                    f"Invalid or missing ResourceArn for SNS {action}; must match "
                    f"arn:aws:sns:{region}:{acct}:<topicName>."
                )
            return rarn
        if act_l in ("getsubscriptionattributes", "setsubscriptionattributes", "unsubscribe"):
            sarn = form_ci.get("subscriptionarn", "").strip()
            if not sarn or not _is_valid_sns_arn(sarn, region, "subscription"):
                raise ValueError(
                    f"Invalid or missing SubscriptionArn for SNS {action}; must match "
                    f"arn:aws:sns:{region}:{acct}:<topic>:<subscriptionId>."
                )
            return sarn
        if act_l in (
            "deleteplatformapplication",
            "getplatformapplicationattributes",
            "setplatformapplicationattributes",
            "createplatformendpoint",
            "listendpointsbyplatformapplication",
        ):
            parn = form_ci.get("platformapplicationarn", "").strip()
            if not parn or not _is_valid_sns_arn(parn, region, "platform_app"):
                raise ValueError(
                    f"Invalid or missing PlatformApplicationArn for SNS {action}; must match "
                    f"arn:aws:sns:{region}:{acct}:app/<PLATFORM>/<name>."
                )
            return parn
        if act_l == "listplatformapplications":
            return f"arn:aws:sns:{region}:{acct}:app/*"
        if act_l == "createplatformapplication":
            plat = form_ci.get("platform", "").strip()
            pname = form_ci.get("name", "").strip()
            if plat and plat not in ALLOWED_SNS_PLATFORMS:
                raise ValueError(f"Invalid SNS platform '{plat}'.")
            if pname and (
                "*" in pname
                or ".." in pname
                or "/" in pname
                or "\\" in pname
                or ":" in pname
                or any(ch.isspace() for ch in pname)
            ):
                raise ValueError(f"Invalid SNS platform application name '{pname}'.")
            if plat and pname:
                return f"arn:aws:sns:{region}:{acct}:app/{plat}/{pname}"
            return f"arn:aws:sns:{region}:{acct}:app/*"
        if act_l in ("listtopics", "listsubscriptions"):
            return f"arn:aws:sns:{region}:{acct}:*"
        if act_l == "createtopic":
            tname = form_ci.get("name", "").strip()
            if not tname:
                return f"arn:aws:sns:{region}:{acct}:*"
            if (
                "*" in tname
                or ".." in tname
                or "/" in tname
                or "\\" in tname
                or ":" in tname
                or any(ch.isspace() for ch in tname)
            ):
                raise ValueError(f"Invalid SNS topic name '{tname}'.")
            return f"arn:aws:sns:{region}:{acct}:{tname}"
        if act_l in ("getendpointattributes", "setendpointattributes", "deleteendpoint"):
            earn = form_ci.get("endpointarn", "").strip()
            if not earn or not _is_valid_sns_arn(earn, region, "endpoint"):
                raise ValueError(
                    f"Invalid or missing EndpointArn for SNS {action}; must match "
                    f"arn:aws:sns:{region}:{acct}:endpoint/<PLATFORM>/<appName>/<endpointId>."
                )
            return earn
        if act_l == "publish":
            if ("targetarn" in form_ci) and ("topicarn" in form_ci):
                raise ValueError("SNS Publish cannot specify both TargetArn and TopicArn.")
            target_arn = form_ci.get("targetarn", "").strip()
            topic_arn = form_ci.get("topicarn", "").strip()
            if target_arn:
                if not _is_valid_sns_arn(target_arn, region, "target"):
                    raise ValueError(f"Invalid TargetArn for SNS Publish: '{target_arn}'.")
                return target_arn
            if topic_arn:
                if not _is_valid_sns_arn(topic_arn, region, "topic"):
                    raise ValueError(f"Invalid TopicArn for SNS Publish: '{topic_arn}'.")
                return topic_arn
            return f"arn:aws:sns:{region}:{acct}:*"
        if act_l in _SNS_TOPIC_SCOPED_ACTIONS:
            tarn = form_ci.get("topicarn", "").strip()
            if not tarn or not _is_valid_sns_arn(tarn, region, "topic"):
                raise ValueError(
                    f"Invalid or missing TopicArn for SNS {action}; must match "
                    f"arn:aws:sns:{region}:{acct}:<topicName>."
                )
            return tarn
        return f"arn:aws:sns:{region}:{acct}:*"
    if service == "monitoring":
        act_l = action.lower()
        if act_l in _CW_TAG_OPS:
            rarn = form_ci.get("resourcearn", "").strip()
            return rarn if rarn else "*"
        if act_l in _CW_DASHBOARD_OPS or ("dashboard" in act_l and act_l != "listdashboards"):
            dname = form_ci.get("dashboardname", "").strip() or form_ci.get("dashboardnames.member.1", "").strip()
            if dname:
                return f"arn:aws:cloudwatch::{settings.account_id}:dashboard/{dname}"
            return f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*"
        if act_l == "listdashboards":
            return f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*"
        if act_l in _CW_ALARM_OPS or "alarm" in act_l:
            aname = form_ci.get("alarmname", "").strip() or form_ci.get("alarmnames.member.1", "").strip()
            if aname:
                return f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:{aname}"
            return f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*"
        return "*"
    if service == "cloudformation":
        act_l = action.lower()
        acct = settings.account_id
        ssname = form_ci.get("stacksetname", "").strip()
        csname = form_ci.get("changesetname", "").strip()
        sname = form_ci.get("stackname", "").strip()
        if act_l in _CFN_STACK_SET_NAME_IGNORED_ACTIONS:
            return f"arn:aws:cloudformation:{region}:{acct}:stackset/*"
        if "stackset" in act_l:
            if ssname:
                if ssname.startswith("arn:"):
                    return ssname
                return f"arn:aws:cloudformation:{region}:{acct}:stackset/{ssname}:*"
            return f"arn:aws:cloudformation:{region}:{acct}:stackset/*"
        if act_l in ("listexports", "validatetemplate", "gettemplatesummary"):
            return f"arn:aws:cloudformation:{region}:{acct}:*"
        if act_l == "liststacks":
            return f"arn:aws:cloudformation:{region}:{acct}:stack/*"
        if act_l in _CFN_CHANGESET_ACTIONS:
            if sname:
                if sname.startswith("arn:"):
                    return sname
                return f"arn:aws:cloudformation:{region}:{acct}:stack/{sname}/*"
            if csname:
                if csname.startswith("arn:"):
                    return csname
                return f"arn:aws:cloudformation:{region}:{acct}:changeSet/{csname}/*"
            return f"arn:aws:cloudformation:{region}:{acct}:changeSet/*"
        if sname and act_l not in _CFN_STACK_NAME_IGNORED_ACTIONS:
            if sname.startswith("arn:"):
                return sname
            return f"arn:aws:cloudformation:{region}:{acct}:stack/{sname}/*"
        if "changeset" in act_l:
            return f"arn:aws:cloudformation:{region}:{acct}:changeSet/*"
        return f"arn:aws:cloudformation:{region}:{acct}:stack/*"
    if service == "rds":
        act_l = action.lower()
        acct = settings.account_id
        if act_l in _RDS_TAG_OPS:
            rname = form_ci.get("resourcename", "").strip()
            return rname if rname else f"arn:aws:rds:{region}:{acct}:*"
        if act_l in _RDS_SNAPSHOT_OPS or ("snapshot" in act_l and "clustersnapshot" not in act_l):
            if act_l == "copydbsnapshot":
                target_id = form_ci.get("targetdbsnapshotidentifier", "").strip()
                source_id = form_ci.get("sourcedbsnapshotidentifier", "").strip()
                snap_id = form_ci.get("dbsnapshotidentifier", "").strip()
                if target_id:
                    return _normalize_snapshot_arn(target_id, region)[0]
                if source_id:
                    return _normalize_snapshot_arn(source_id, region)[0]
                if snap_id:
                    return _normalize_snapshot_arn(snap_id, region)[0]
                return f"arn:aws:rds:{region}:{acct}:snapshot:*"
            snap_id = form_ci.get("dbsnapshotidentifier", "").strip()
            if snap_id:
                return _normalize_snapshot_arn(snap_id, region)[0]
            return f"arn:aws:rds:{region}:{acct}:snapshot:*"
        if act_l in _RDS_CLUSTER_OPS or ("dbcluster" in act_l and "clustersnapshot" not in act_l):
            cluster_id = form_ci.get("dbclusteridentifier", "").strip()
            if cluster_id:
                return f"arn:aws:rds:{region}:{acct}:cluster:{cluster_id}"
            return f"arn:aws:rds:{region}:{acct}:cluster:*"
        if act_l in _RDS_SUBNET_GROUP_OPS or "dbsubnetgroup" in act_l:
            sg_name = form_ci.get("dbsubnetgroupname", "").strip()
            if sg_name:
                return f"arn:aws:rds:{region}:{acct}:subgrp:{sg_name}"
            return f"arn:aws:rds:{region}:{acct}:subgrp:*"
        if act_l in _RDS_PARAM_GROUP_OPS or "dbparametergroup" in act_l or act_l == "describedbparameters":
            pg_name = form_ci.get("dbparametergroupname", "").strip()
            if pg_name:
                return f"arn:aws:rds:{region}:{acct}:pg:{pg_name}"
            return f"arn:aws:rds:{region}:{acct}:pg:*"
        if act_l in _RDS_PROXY_OPS or "dbproxy" in act_l:
            px_name = form_ci.get("dbproxyname", "").strip()
            if px_name:
                return f"arn:aws:rds:{region}:{acct}:db-proxy:{px_name}"
            return f"arn:aws:rds:{region}:{acct}:db-proxy:*"
        if act_l in _RDS_EVENT_SUB_OPS or "eventsubscription" in act_l:
            sub_name = form_ci.get("subscriptionname", "").strip()
            if sub_name:
                return f"arn:aws:rds:{region}:{acct}:es:{sub_name}"
            return f"arn:aws:rds:{region}:{acct}:es:*"
        if act_l == "describeevents":
            return f"arn:aws:rds:{region}:{acct}:*"
        db_id = form_ci.get("dbinstanceidentifier", "").strip()
        if db_id:
            return f"arn:aws:rds:{region}:{acct}:db:{db_id}"
        return f"arn:aws:rds:{region}:{acct}:db:*"
    if service == "elasticloadbalancing":
        if "loadbalancerarn" in form_ci:
            return form_ci["loadbalancerarn"].strip()
        if "targetgrouparn" in form_ci:
            return form_ci["targetgrouparn"].strip()
        if "listenerarn" in form_ci:
            return form_ci["listenerarn"].strip()
        for key in ("loadbalancerarns.member.1", "targetgrouparns.member.1", "listenerarns.member.1"):
            if key in form_ci:
                return form_ci[key].strip()
        is_tg = "targetgroup" in action.lower()
        if "name" in form_ci:
            return _resolve_elbv2_name_arn(form_ci["name"], is_tg, region)
        for k, v in form_ci.items():
            if k.startswith("names.member.") and v.strip():
                return _resolve_elbv2_name_arn(v, is_tg, region)
        return f"arn:aws:elasticloadbalancing:{region}:{settings.account_id}:*"
    if service == "autoscaling":
        if "autoscalinggroupname" in form_ci:
            return f"arn:aws:autoscaling:{region}:{settings.account_id}:autoScalingGroup:*:autoScalingGroupName/{form_ci['autoscalinggroupname']}"
        if "autoscalinggroupnames.member.1" in form_ci:
            return f"arn:aws:autoscaling:{region}:{settings.account_id}:autoScalingGroup:*:autoScalingGroupName/{form_ci['autoscalinggroupnames.member.1']}"
        return f"arn:aws:autoscaling:{region}:{settings.account_id}:autoScalingGroup:*"
    return "*"


def _resolve_secret_arn_proxy(secret_id: str, region: str) -> str:
    if not secret_id:
        return f"arn:aws:secretsmanager:{region}:{settings.account_id}:secret:*"
    if secret_id.startswith("arn:"):
        return secret_id
    try:
        return boto_client("secretsmanager", region=region).describe_secret(SecretId=secret_id)["ARN"]
    except ClientError:
        return f"arn:aws:secretsmanager:{region}:{settings.account_id}:secret:{secret_id}*"


def _ssm_param_arn(name: str, region: str) -> str:
    clean = str(name or "").strip().lstrip("/")
    if not clean:
        return f"arn:aws:ssm:{region}:{settings.account_id}:parameter/*"
    return f"arn:aws:ssm:{region}:{settings.account_id}:parameter/{clean}"


_SSM_READ_OPS = frozenset(
    {"GetParameter", "GetParameters", "GetParametersByPath", "GetParameterHistory"}
)
_SSM_REDACTED_VALUE = "[encrypted]"


def _is_cmk_kms_key_id(kid: str | None, default_alias: str) -> bool:
    if not kid:
        return False
    s = str(kid).strip()
    return bool(s) and s != default_alias and not s.endswith(f":{default_alias}")


def _paginate_describe_parameters(ssm: Any, **kwargs: Any) -> list[dict[str, Any]]:
    paginator = ssm.get_paginator("describe_parameters")
    items: list[dict[str, Any]] = []
    for page in paginator.paginate(**kwargs):
        items.extend(page.get("Parameters", []))
    return items


def _resolve_kms_arn_strict(kid: str, region: str) -> str:
    """Resolve KMS key/alias to canonical key ARN; raises ClientError (fail closed) on lookup failure."""
    if kid.startswith("arn:aws:kms:") and ":key/" in kid:
        return kid
    kms = boto_client("kms", region=region)
    return kms.describe_key(KeyId=kid)["KeyMetadata"]["Arn"]


def _redact_ssm_response(op: str, content: bytes) -> bytes:
    """Replace SecureString Value with '[encrypted]' in SSM read responses when WithDecryption is not True."""
    try:
        data = json.loads(content.decode("utf-8"))
    except Exception:
        return content
    if not isinstance(data, dict):
        return content
    changed = False
    if op == "GetParameter":
        param = data.get("Parameter")
        if isinstance(param, dict) and param.get("Type") == "SecureString":
            param["Value"] = _SSM_REDACTED_VALUE
            changed = True
    else:
        params = data.get("Parameters")
        if isinstance(params, list):
            for entry in params:
                if isinstance(entry, dict) and entry.get("Type") == "SecureString":
                    entry["Value"] = _SSM_REDACTED_VALUE
                    changed = True
    if not changed:
        return content
    return json.dumps(data).encode("utf-8")


def _ssm_cmk_keys_for_decrypt(op: str, jbody: dict[str, Any], region: str) -> list[str]:
    """Return resolved KMS key ARNs when SSM decrypt targets CMK-backed SecureString params.

    Paginates describe_parameters() and propagates ClientError so callers fail closed.
    """
    if op not in _SSM_READ_OPS:
        return []
    if jbody.get("WithDecryption") is not True:
        return []
    ssm = boto_client("ssm", region=region)
    key_arns: list[str] = []
    if op in ("GetParameter", "GetParameterHistory") and jbody.get("Name"):
        name = str(jbody["Name"])
        items = _paginate_describe_parameters(
            ssm, ParameterFilters=[{"Key": "Name", "Values": [name]}]
        )
        for it in items:
            kid = it.get("KeyId")
            if it.get("Type") == "SecureString" and _is_cmk_kms_key_id(kid, "alias/aws/ssm"):
                key_arns.append(_resolve_kms_arn_strict(str(kid), region))
    elif op == "GetParameters" and isinstance(jbody.get("Names"), list):
        target_names = {str(n) for n in jbody["Names"]}
        for it in _paginate_describe_parameters(ssm):
            kid = it.get("KeyId")
            if (
                it.get("Name") in target_names
                and it.get("Type") == "SecureString"
                and _is_cmk_kms_key_id(kid, "alias/aws/ssm")
            ):
                key_arns.append(_resolve_kms_arn_strict(str(kid), region))
    elif op == "GetParametersByPath" and jbody.get("Path"):
        path_prefix = str(jbody["Path"])
        if not path_prefix.startswith("/"):
            path_prefix = f"/{path_prefix}"
        clean_prefix = path_prefix.rstrip("/")
        recursive = bool(jbody.get("Recursive", False))
        for it in _paginate_describe_parameters(ssm):
            pname = str(it.get("Name", ""))
            if not clean_prefix:
                in_path = recursive or pname.count("/") <= 1
            elif pname == clean_prefix:
                in_path = False
            elif pname.startswith(f"{clean_prefix}/"):
                rel = pname[len(clean_prefix) + 1 :]
                in_path = recursive or ("/" not in rel)
            else:
                in_path = False
            kid = it.get("KeyId")
            if (
                in_path
                and it.get("Type") == "SecureString"
                and _is_cmk_kms_key_id(kid, "alias/aws/ssm")
            ):
                key_arns.append(_resolve_kms_arn_strict(str(kid), region))
    return sorted(set(key_arns))


def _resolve_kms_resource_arn(kid: str, region: str) -> str:
    if not kid:
        return f"arn:aws:kms:{region}:{settings.account_id}:*"
    if kid.startswith("arn:"):
        return kid
    if kid.startswith("alias/"):
        kms = boto_client("kms", region=region)
        try:
            meta = kms.describe_key(KeyId=kid)["KeyMetadata"]
            return meta["Arn"]
        except ClientError:
            try:
                for al in kms.list_aliases().get("Aliases", []):
                    if al.get("AliasName") == kid and al.get("TargetKeyId"):
                        tid = al["TargetKeyId"]
                        try:
                            return kms.describe_key(KeyId=tid)["KeyMetadata"]["Arn"]
                        except ClientError:
                            return f"arn:aws:kms:{region}:{settings.account_id}:key/{tid}"
            except ClientError:
                pass
        return f"arn:aws:kms:{region}:{settings.account_id}:{kid}"
    return f"arn:aws:kms:{region}:{settings.account_id}:key/{kid}"


def _should_enforce_strict_root_deny(service: str, action: str) -> bool:
    """Allow root recovery actions on policies/BPA even if denied, while honoring explicit data denials."""
    recovery = {
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketPublicAccessBlock",
        "kms:PutKeyPolicy",
        "kms:EnableKey",
    }
    return f"{service}:{action}" not in recovery


def _set_header_ci(headers: dict[str, str], name: str, value: str) -> None:
    target = name.lower()
    for existing in [k for k in headers if k.lower() == target]:
        del headers[existing]
    headers[name] = value


async def proxy_aws_request(request: Request, full_path: str) -> Response:
    """Handle any AWS wire-protocol request directed at FastAPI (AWS_ENDPOINT_URL)."""
    path = f"/{full_path}" if not full_path.startswith("/") else full_path
    raw_scope_path = request.scope.get("raw_path", b"").decode("latin-1", errors="ignore")

    # Block direct external access to /moto-api and traversal targeting it
    if _is_blocked_control_path(path) or (raw_scope_path and _is_blocked_control_path(raw_scope_path)):
        return Response(content="Forbidden: use /api/reset", status_code=403)

    method = request.method.upper()
    body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}
    query_params = {k: v for k, v in request.query_params.items()}

    auth_info = parse_sigv4(headers.get("authorization", ""))
    access_key = auth_info["access_key_id"] if auth_info else None
    session_token = headers.get("x-amz-security-token")
    target = headers.get("x-amz-target", "")

    # Derive region strictly from validated SigV4 Credential (never X-Sim-Region on wire proxy)
    raw_region = auth_info["region"] if auth_info else None
    region = raw_region if (raw_region and raw_region in _VALID_REGIONS) else settings.default_region

    sigv4_service = auth_info["service"] if auth_info else ""
    target_service = _service_from_target(target)
    path_service, norm_rest_path, rest_path_malformed = _detect_rest_path_service(path, raw_scope_path)

    # Reject malformed/traversal REST paths immediately (API Gateway / Lambda / S3 Control)
    if rest_path_malformed or (path_service == "apigateway" and norm_rest_path is None):
        return _invalid_request(
            "InvalidRequest: malformed REST path containing traversal, encoding, or backslash characters.",
            protocol="json",
        )

    # Reject duplicate or mismatched x-amz-account-id header
    acct_id_headers = request.headers.getlist("x-amz-account-id")
    if len(acct_id_headers) > 1 or any(v.strip() != settings.account_id for v in acct_id_headers):
        err_msg = "Access Denied: invalid or duplicate x-amz-account-id header."
        if path_service == "s3-control" or sigv4_service in ("s3", "s3-control"):
            return _s3_xml_access_denied(err_msg, "sim-bad-account-id")
        return _xml_access_denied("", "*", "anonymous", err_msg, "sim-bad-account-id")

    # Reject cross-service routing confusion (SigV4 vs X-Amz-Target vs REST path prefix)
    if path_service and target:
        return _invalid_request(
            "InvalidRequest: REST path prefix conflicts with X-Amz-Target header.",
            protocol="json",
        )
    if sigv4_service and path_service and sigv4_service != path_service:
        if not (path_service == "s3-control" and sigv4_service == "s3"):
            return _invalid_request(
                f"InvalidRequest: SigV4 service '{sigv4_service}' conflicts with REST path service '{path_service}'.",
                protocol="json",
            )
    if sigv4_service and target_service and sigv4_service != target_service:
        return _invalid_request(
            f"InvalidRequest: SigV4 service '{sigv4_service}' conflicts with X-Amz-Target service '{target_service}'.",
            protocol="json",
        )
    if sigv4_service in ("s3", "s3-control", "lambda", "apigateway", "route53") and target:
        return _invalid_request(
            f"InvalidRequest: SigV4 service '{sigv4_service}' cannot be used with X-Amz-Target.",
            protocol="json",
        )

    # Determine service FIRST (REST path prefix, SigV4 Authorization, X-Amz-Target, or S3 fallback)
    # Never let is_s3 process /2015-03-31/ (Lambda) or /restapis (API Gateway) paths.
    if path_service:
        service = path_service
    elif sigv4_service:
        service = sigv4_service
    elif target_service:
        service = target_service
    elif path != "/" and not target:
        service = "s3"
    else:
        service = ""

    # Require x-amz-account-id presence on s3-control requests
    if (path_service == "s3-control" or service == "s3-control") and not acct_id_headers:
        return _s3_xml_access_denied(
            "Access Denied: missing required x-amz-account-id header for s3-control.",
            "sim-missing-account-id",
        )

    # Never honor X-Sim-Principal-Arn on the wire proxy (C-1)
    principal_arn, session_record = resolve_principal_from_access_key(
        access_key_id=access_key,
        session_token=session_token,
    )

    content_type = headers.get("content-type", "")
    qs_pairs: list[tuple[str, str]] = []
    body_pairs: list[tuple[str, str]] = []
    action_values: list[str] = []
    form_ci: dict[str, str] = {}
    form_all: dict[str, list[str]] = {}
    has_query_action = False

    # For S3 requests, NEVER parse query/body Action= parameters — except reject Action+non-S3 Version on '/'
    if service == "s3" and path == "/":
        s3_check_pairs = urllib.parse.parse_qsl(request.url.query, keep_blank_values=True)
        if "x-www-form-urlencoded" in content_type.lower():
            s3_check_pairs += urllib.parse.parse_qsl(
                body.decode("utf-8", errors="ignore"), keep_blank_values=True
            )
        s3_has_action = any(k.lower() == "action" and v for k, v in s3_check_pairs)
        if s3_has_action:
            for k, v in s3_check_pairs:
                if k.lower() == "version" and _service_from_query_version(v):
                    return _invalid_request(
                        f"InvalidRequest: S3 request to '/' cannot contain query Action with non-S3 Version '{v}'.",
                        protocol="xml",
                    )
    elif service != "s3":
        qs_pairs = urllib.parse.parse_qsl(request.url.query, keep_blank_values=True)
        if "x-www-form-urlencoded" in content_type.lower():
            body_pairs = urllib.parse.parse_qsl(body.decode("utf-8", errors="ignore"), keep_blank_values=True)

        all_pairs = qs_pairs + body_pairs
        action_values = [v for k, v in all_pairs if k.lower() == "action"]
        if len(action_values) > 1:
            return _xml_error(
                "InvalidParameterValue",
                "Duplicate Action parameter is not allowed.",
                "sim-dup-action",
                status_code=400,
            )

        for k, v in all_pairs:
            kl = k.lower()
            form_all.setdefault(kl, []).append(v)
            if kl not in form_ci:
                form_ci[kl] = v

        has_query_action = len(action_values) == 1
        if has_query_action:
            if not action_values[0].strip():
                return _xml_error(
                    "InvalidParameterValue",
                    "Action parameter must not be blank.",
                    "sim-blank-action",
                    status_code=400,
                )
            for kl, vals in form_all.items():
                if not _is_resource_identifying_key(kl):
                    continue
                if len(vals) > 1:
                    return _xml_error(
                        "InvalidParameterValue",
                        f"Duplicate parameter '{kl}' is not allowed.",
                        "sim-dup-param",
                        status_code=400,
                    )
                if any(not v.strip() for v in vals):
                    return _xml_error(
                        "InvalidParameterValue",
                        f"Parameter '{kl}' must not be blank.",
                        "sim-blank-param",
                        status_code=400,
                    )
            if path_service or target:
                return _invalid_request(
                    "InvalidRequest: query Action parameter conflicts with REST path or X-Amz-Target.",
                    protocol="json",
                )
            ver_service = _service_from_query_version(form_ci.get("version", ""))
            if sigv4_service and ver_service and sigv4_service != ver_service:
                return _invalid_request(
                    f"InvalidRequest: SigV4 service '{sigv4_service}' conflicts with query Version service '{ver_service}'.",
                    protocol="xml",
                )
        if not service and not has_query_action and not target:
            service = "s3"

    iam_action = ""
    event_name = ""
    event_source = f"{service or 'aws'}.amazonaws.com"
    resource_arn = "*"
    extra_resource_arns: list[str] = []
    region_eval_targets: list[tuple[str, str]] = []
    protocol = "xml"
    is_s3 = service == "s3" and not path_service
    s3_has_key = False
    s3_norm_path: str | None = None
    s3c_path = ""
    copy_source_arn = ""
    copy_source_trace_id: str | None = None
    req_payment_payer: str | None = None
    is_lambda_invoke = False
    lambda_fn_name = ""
    is_assume_role = False
    assume_external_id: str | None = None
    extra_iam_checks: list[tuple[str, str, str]] = []
    ssm_op = ""
    ssm_with_decryption = False
    logs_op = ""
    budgets_op = ""
    logs_start_query_groups: list[str] = []
    logs_gqr_query_id = ""
    logs_gqr_record: dict[str, Any] | None = None
    source_ip = request.client.host if request.client else "127.0.0.1"
    user_agent = headers.get("user-agent", "aws-cli-proxy")

    # Classify Route 53/Lambda/API Gateway REST paths strictly BEFORE elif target:
    if path_service == "route53" or (service == "route53" and not target):
        protocol = "xml"
        region = "us-east-1"
        event_source = "route53.amazonaws.com"
        r53_path = norm_rest_path if norm_rest_path is not None else path
        iam_action, event_name, resource_arn = _infer_route53_operation(method, r53_path)
    elif path_service == "lambda" or (service == "lambda" and not target):
        protocol = "json"
        event_source = "lambda.amazonaws.com"
        lambda_path = norm_rest_path if norm_rest_path is not None else path
        iam_action, event_name, fn_res, is_lambda_invoke, lambda_fn_name = _infer_lambda_operation(
            method, lambda_path, body, region
        )
        resource_arn = (
            fn_res
            if fn_res.startswith("arn:")
            else f"arn:aws:lambda:{region}:{settings.account_id}:{fn_res}"
        )
        if iam_action in ("lambda:CreateFunction", "lambda:UpdateFunctionConfiguration"):
            if iam_action == "lambda:CreateFunction" and not body:
                err_msg = "Invalid Lambda CreateFunction request body: JSON object required."
                record_event(
                    event_source=event_source,
                    event_name=event_name,
                    aws_region=region,
                    principal_arn=principal_arn,
                    resource_arn=f"arn:aws:lambda:{region}:{settings.account_id}:function:",
                    decision="IMPLICIT_DENY",
                    source_ip=source_ip,
                    user_agent=user_agent,
                    request_source="cli",
                    error_code="InvalidRequest",
                    error_message=err_msg,
                )
                return _invalid_request(err_msg, protocol="json")
            j_lam: dict[str, Any] = {}
            if body:
                try:
                    parsed_lam = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    err_msg = f"Invalid Lambda {event_name} request body: must be valid UTF-8 JSON."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidRequest",
                        error_message=err_msg,
                    )
                    return _invalid_request(err_msg, protocol="json")
                if not isinstance(parsed_lam, dict):
                    err_msg = f"Invalid Lambda {event_name} request body: JSON body must be an object."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidRequest",
                        error_message=err_msg,
                    )
                    return _invalid_request(err_msg, protocol="json")
                j_lam = parsed_lam

            if iam_action == "lambda:CreateFunction":
                raw_fn = j_lam.get("FunctionName")
                if not isinstance(raw_fn, str) or not _LAMBDA_FN_NAME_RE.fullmatch(raw_fn):
                    err_msg = "Invalid Lambda CreateFunction request: valid non-empty FunctionName string is required."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=f"arn:aws:lambda:{region}:{settings.account_id}:function:",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidRequest",
                        error_message=err_msg,
                    )
                    return _invalid_request(err_msg, protocol="json")
                lambda_fn_name = raw_fn
                resource_arn = f"arn:aws:lambda:{region}:{settings.account_id}:function:{raw_fn}"

                role_arn = j_lam.get("Role")
                if not isinstance(role_arn, str) or not _ROLE_ARN_RE.fullmatch(role_arn):
                    err_msg = (
                        f"Invalid Lambda CreateFunction Role ARN; must match "
                        f"arn:aws:iam::{settings.account_id}:role/<name>."
                    )
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidRequest",
                        error_message=err_msg,
                    )
                    return _invalid_request(err_msg, protocol="json")
                extra_iam_checks.append(("iam:PassRole", role_arn, "iam.amazonaws.com"))
            elif "Role" in j_lam and j_lam["Role"] is not None:
                role_arn = j_lam.get("Role")
                if not isinstance(role_arn, str) or not _ROLE_ARN_RE.fullmatch(role_arn):
                    err_msg = (
                        f"Invalid Lambda UpdateFunctionConfiguration Role ARN; must match "
                        f"arn:aws:iam::{settings.account_id}:role/<name>."
                    )
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidRequest",
                        error_message=err_msg,
                    )
                    return _invalid_request(err_msg, protocol="json")
                extra_iam_checks.append(("iam:PassRole", role_arn, "iam.amazonaws.com"))
    elif path_service == "apigateway" or (service == "apigateway" and not target):
        protocol = "json"
        event_source = "apigateway.amazonaws.com"
        apigw_path = norm_rest_path if norm_rest_path is not None else path
        iam_action, event_name, resource_arn = _infer_apigw_operation(method, apigw_path, region)
    elif path_service == "s3-control" or (service == "s3-control" and not target):
        protocol = "s3"
        event_source = "s3.amazonaws.com"
        is_s3 = False
        s3_has_key = False
        s3c_path = norm_rest_path if norm_rest_path is not None else path
        if method == "POST" and s3c_path in (
            "/v20180820/async-requests/mrap/create",
            "/v20180820/async-requests/mrap/delete",
            "/v20180820/async-requests/mrap/put-policy",
        ):
            raw_body_l = body.lower()
            if b"<!doctype" in raw_body_l or b"<!entity" in raw_body_l:
                record_event(
                    event_source=event_source,
                    event_name="MalformedXML",
                    aws_region=region,
                    principal_arn=principal_arn,
                    resource_arn=f"arn:aws:s3::{settings.account_id}:accesspoint/*",
                    decision="EXPLICIT_DENY",
                    source_ip=source_ip,
                    user_agent=user_agent,
                    request_source="cli",
                    error_code="MalformedXML",
                    error_message="DOCTYPE/ENTITY declarations are forbidden in MRAP XML body.",
                )
                return _s3_xml_error(
                    "MalformedXML",
                    "Invalid XML body: DOCTYPE and ENTITY declarations are not allowed.",
                    "sim-mrap-xxe",
                    status_code=400,
                )
        if sigv4_service in ("", "s3", "s3-control"):
            iam_action, event_name, resource_arn = _infer_s3control_operation(
                method, s3c_path, region, body
            )
        else:
            iam_action, event_name, resource_arn = "", "", "*"
    elif is_s3:
        protocol = "s3"
        event_source = "s3.amazonaws.com"
        s3_norm_path = _validate_and_normalize_s3_path(path, raw_scope_path)
        if s3_norm_path is None:
            record_event(
                event_source=event_source,
                event_name="InvalidURI",
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn="arn:aws:s3:::*",
                decision="EXPLICIT_DENY",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="InvalidURI",
                error_message="Ambiguous encoding or traversal in S3 path; failing closed.",
            )
            return _s3_xml_error(
                "InvalidURI",
                "Invalid S3 request path: encoded slashes, backslashes, and '..' segments are not allowed.",
                "sim-bad-s3-path",
                status_code=400,
            )
        iam_action, event_name, resource_arn, s3_has_key = _infer_s3_operation(
            method, s3_norm_path, query_params
        )
        if method == "PUT" and s3_has_key:
            copy_src_headers = request.headers.getlist("x-amz-copy-source")
            if copy_src_headers:
                if len(copy_src_headers) > 1:
                    return _s3_xml_error(
                        "InvalidArgument",
                        "Duplicate x-amz-copy-source header is not allowed.",
                        "sim-dup-copy-source",
                        status_code=400,
                    )
                parsed_copy = _parse_s3_copy_source(copy_src_headers[0])
                if parsed_copy is None:
                    record_event(
                        event_source=event_source,
                        event_name="CopyObject",
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="EXPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidArgument",
                        error_message="Malformed or ambiguous x-amz-copy-source header; failing closed.",
                    )
                    return _s3_xml_error(
                        "InvalidArgument",
                        "Invalid or ambiguous x-amz-copy-source header.",
                        "sim-bad-copy-source",
                        status_code=400,
                    )
                src_bucket, src_key = parsed_copy
                copy_source_arn = f"arn:aws:s3:::{src_bucket}/{src_key}"
                extra_iam_checks.append(("s3:GetObject", copy_source_arn, "s3.amazonaws.com"))
    elif target:
        protocol = "json"
        if "." in target:
            prefix, op = target.rsplit(".", 1)
            event_name = op
            if prefix == "TrentService":
                service = "kms"
                iam_action = f"kms:{op}"
                event_source = "kms.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if op in ("CreateAlias", "UpdateAlias"):
                        kid = jbody.get("TargetKeyId", "")
                    else:
                        kid = jbody.get("KeyId", "")
                    resource_arn = _resolve_kms_resource_arn(kid, region)
                except Exception:
                    resource_arn = f"arn:aws:kms:{region}:{settings.account_id}:*"
            elif prefix.startswith("DynamoDB_"):
                service = "dynamodb"
                iam_action = f"dynamodb:{op}"
                event_source = "dynamodb.amazonaws.com"
                op_l = op.lower()

                def _ddb_bad_req(msg: str, res_arn: str | None = None) -> Response:
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=res_arn or f"arn:aws:dynamodb:{region}:{settings.account_id}:table/*",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=msg,
                    )
                    return _json_access_denied(msg, target, status_code=400)

                if op_l in _DDB_MULTI_TABLE_OPS:
                    tables, valid_ddb = _extract_dynamodb_tables(op, body)
                    if not valid_ddb or not tables:
                        return _ddb_bad_req(
                            f"Invalid or empty DynamoDB {op} request body; failing closed."
                        )
                    extra_resource_arns = [
                        f"arn:aws:dynamodb:{region}:{settings.account_id}:table/{t}" for t in tables
                    ]
                    resource_arn = extra_resource_arns[0]
                else:
                    try:
                        raw_text = body.decode("utf-8").strip()
                        jbody = json.loads(raw_text) if raw_text else {}
                    except Exception:
                        return _ddb_bad_req(
                            f"Malformed JSON in DynamoDB {op} request body; failing closed."
                        )
                    if not isinstance(jbody, dict):
                        return _ddb_bad_req(
                            f"DynamoDB {op} request body must be a JSON object; failing closed."
                        )

                    if op_l == "executestatement":
                        stmt = jbody.get("Statement")
                        if not isinstance(stmt, str):
                            return _ddb_bad_req(
                                "DynamoDB ExecuteStatement requires a string 'Statement'."
                            )
                        try:
                            p_action, p_table = parse_partiql_statement(stmt)
                        except ValueError as exc:
                            return _ddb_bad_req(f"Invalid PartiQL statement: {exc}")
                        iam_action = p_action
                        resource_arn = (
                            f"arn:aws:dynamodb:{region}:{settings.account_id}:table/{p_table}"
                        )
                    elif op_l in ("batchexecutestatement", "executetransaction"):
                        list_key = (
                            "Statements"
                            if op_l == "batchexecutestatement"
                            else "TransactStatements"
                        )
                        entries = jbody.get(list_key)
                        if not isinstance(entries, list) or not entries:
                            return _ddb_bad_req(
                                f"DynamoDB {op} requires a non-empty list '{list_key}'."
                            )
                        parsed_checks: list[tuple[str, str]] = []
                        seen_checks: set[tuple[str, str]] = set()
                        for idx, entry in enumerate(entries):
                            if not isinstance(entry, dict) or not isinstance(
                                entry.get("Statement"), str
                            ):
                                return _ddb_bad_req(
                                    f"DynamoDB {op} entry {idx} in '{list_key}' must be an object with a string 'Statement'."
                                )
                            try:
                                p_action, p_table = parse_partiql_statement(entry["Statement"])
                            except ValueError as exc:
                                return _ddb_bad_req(
                                    f"Invalid PartiQL statement at index {idx}: {exc}"
                                )
                            pair = (
                                p_action,
                                f"arn:aws:dynamodb:{region}:{settings.account_id}:table/{p_table}",
                            )
                            if pair not in seen_checks:
                                seen_checks.add(pair)
                                parsed_checks.append(pair)
                        iam_action, resource_arn = parsed_checks[0]
                        for p_action, p_arn in parsed_checks[1:]:
                            extra_iam_checks.append((p_action, p_arn, "dynamodb.amazonaws.com"))
                    elif op_l == "restoretabletopointintime":
                        target_tname = jbody.get("TargetTableName")
                        if not isinstance(target_tname, str) or not is_valid_ddb_name(
                            target_tname.strip()
                        ):
                            return _ddb_bad_req(
                                "Invalid or missing TargetTableName for RestoreTableToPointInTime."
                            )
                        target_arn = (
                            f"arn:aws:dynamodb:{region}:{settings.account_id}"
                            f":table/{target_tname.strip()}"
                        )
                        src_name_raw = jbody.get("SourceTableName")
                        src_arn_raw = jbody.get("SourceTableArn")
                        has_src_name = src_name_raw is not None and src_name_raw != ""
                        has_src_arn = src_arn_raw is not None and src_arn_raw != ""
                        if has_src_name == has_src_arn:
                            return _ddb_bad_req(
                                "RestoreTableToPointInTime requires exactly one of SourceTableName or SourceTableArn."
                            )
                        if has_src_name:
                            if not isinstance(src_name_raw, str) or not is_valid_ddb_name(
                                src_name_raw.strip()
                            ):
                                return _ddb_bad_req(
                                    "Invalid SourceTableName for RestoreTableToPointInTime."
                                )
                            source_arn = (
                                f"arn:aws:dynamodb:{region}:{settings.account_id}"
                                f":table/{src_name_raw.strip()}"
                            )
                        else:
                            if not isinstance(src_arn_raw, str):
                                return _ddb_bad_req(
                                    "Invalid SourceTableArn for RestoreTableToPointInTime."
                                )
                            src_arn_clean = src_arn_raw.strip()
                            if (
                                not is_valid_ddb_resource_arn(
                                    src_arn_clean, region, require_backup=False
                                )
                                or "/" in src_arn_clean.split(":table/", 1)[1]
                            ):
                                return _ddb_bad_req(
                                    "Invalid SourceTableArn for RestoreTableToPointInTime; must be a table ARN in the active account and region."
                                )
                            source_arn = src_arn_clean
                        resource_arn = source_arn
                        extra_resource_arns = [source_arn, target_arn]
                    elif op_l in _DDB_BACKUP_ARN_OPS:
                        bk_arn = jbody.get("BackupArn")
                        if not isinstance(bk_arn, str) or not is_valid_ddb_resource_arn(
                            bk_arn.strip(), region, require_backup=True
                        ):
                            return _ddb_bad_req(
                                f"Invalid or missing BackupArn for DynamoDB {op}."
                            )
                        bk_arn = bk_arn.strip()
                        resource_arn = bk_arn
                        if op_l == "restoretablefrombackup":
                            target_tname = jbody.get("TargetTableName")
                            if not isinstance(target_tname, str) or not is_valid_ddb_name(
                                target_tname.strip()
                            ):
                                return _ddb_bad_req(
                                    "Invalid or missing TargetTableName for RestoreTableFromBackup."
                                )
                            target_arn = (
                                f"arn:aws:dynamodb:{region}:{settings.account_id}"
                                f":table/{target_tname.strip()}"
                            )
                            extra_resource_arns = [bk_arn, target_arn]
                    elif op_l in _DDB_RESOURCE_ARN_OPS:
                        res_arn = jbody.get("ResourceArn")
                        if not isinstance(res_arn, str) or not is_valid_ddb_resource_arn(
                            res_arn.strip(), region, require_backup=False
                        ):
                            return _ddb_bad_req(
                                f"Invalid or missing ResourceArn for DynamoDB {op}."
                            )
                        resource_arn = res_arn.strip()
                    elif op_l in _DDB_TABLE_NAME_OPS:
                        tname_raw = jbody.get("TableName")
                        if op_l == "listbackups" and (tname_raw is None or tname_raw == ""):
                            resource_arn = (
                                f"arn:aws:dynamodb:{region}:{settings.account_id}:table/*"
                            )
                        elif not isinstance(tname_raw, str) or not is_valid_ddb_name(
                            tname_raw.strip()
                        ):
                            return _ddb_bad_req(
                                f"Invalid or missing TableName for DynamoDB {op}."
                            )
                        else:
                            resource_arn = (
                                f"arn:aws:dynamodb:{region}:{settings.account_id}"
                                f":table/{tname_raw.strip()}"
                            )
                        if (
                            op_l == "createtable"
                            and isinstance(jbody.get("Tags"), list)
                            and len(jbody["Tags"]) > 0
                        ):
                            extra_iam_checks.append(
                                ("dynamodb:TagResource", resource_arn, "dynamodb.amazonaws.com")
                            )
                    elif op_l in _DDB_ACCOUNT_LIST_OPS:
                        resource_arn = (
                            f"arn:aws:dynamodb:{region}:{settings.account_id}:table/*"
                        )
                    else:
                        tname_raw = jbody.get("TableName")
                        if tname_raw is not None and tname_raw != "":
                            if not isinstance(tname_raw, str) or not is_valid_ddb_name(
                                tname_raw.strip()
                            ):
                                return _ddb_bad_req(
                                    f"Invalid TableName for DynamoDB {op}."
                                )
                            resource_arn = (
                                f"arn:aws:dynamodb:{region}:{settings.account_id}"
                                f":table/{tname_raw.strip()}"
                            )
                        else:
                            resource_arn = (
                                f"arn:aws:dynamodb:{region}:{settings.account_id}:table/*"
                            )
            elif prefix == "AmazonSQS":
                service = "sqs"
                iam_action = f"sqs:{op}"
                event_source = "sqs.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                    resource_arn = _extract_sqs_resource(jbody, form_ci, region, action=op)
                except ValueError as exc:
                    return _invalid_request(str(exc), protocol="json")
                except Exception:
                    return _invalid_request("Invalid SQS JSON request body.", protocol="json")
                if op == "CreateQueue" and isinstance(jbody.get("tags"), dict) and len(jbody["tags"]) > 0:
                    extra_iam_checks.append(("sqs:TagQueue", resource_arn, "sqs.amazonaws.com"))
            elif prefix == "AWSEvents":
                service = "events"
                iam_action = f"events:{op}"
                event_source = "events.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if op == "PutEvents":
                        entries = jbody.get("Entries") or []
                        buses = sorted(
                            {
                                str(e.get("EventBusName") or "default").split(":event-bus/")[-1]
                                for e in entries
                                if isinstance(e, dict)
                            }
                        ) or ["default"]
                        extra_resource_arns = [
                            f"arn:aws:events:{region}:{settings.account_id}:event-bus/{b}" for b in buses
                        ]
                        resource_arn = extra_resource_arns[0]
                    else:
                        rname = jbody.get("Name") or jbody.get("Rule")
                        if rname:
                            resource_arn = f"arn:aws:events:{region}:{settings.account_id}:rule/{rname}"
                        else:
                            resource_arn = f"arn:aws:events:{region}:{settings.account_id}:*"
                except Exception:
                    resource_arn = (
                        f"arn:aws:events:{region}:{settings.account_id}:event-bus/default"
                        if op == "PutEvents"
                        else f"arn:aws:events:{region}:{settings.account_id}:*"
                    )
            elif prefix == "Logs_20140328":
                service = "logs"
                iam_action = f"logs:{op}"
                event_source = "logs.amazonaws.com"
                logs_op = op
                op_l = op.lower()
                def _logs_bad_req(msg: str, res_arn: str | None = None) -> Response:
                    err_msg = f"InvalidRequest: {msg}"
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=res_arn or f"arn:aws:logs:{region}:{settings.account_id}:*",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidRequest",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    return _logs_bad_req(f"Invalid CloudWatch Logs {op} request body; failing closed.")

                if op_l == "startquery":
                    has_single = "logGroupName" in jbody and jbody["logGroupName"] is not None
                    has_names = "logGroupNames" in jbody and jbody["logGroupNames"] is not None
                    has_ids = "logGroupIdentifiers" in jbody and jbody["logGroupIdentifiers"] is not None
                    if has_single and (has_names or has_ids):
                        return _logs_bad_req(
                            f"Cannot combine logGroupName with logGroupNames or logGroupIdentifiers on {op}."
                        )
                    collected_groups: list[str] = []
                    if has_single:
                        val = jbody["logGroupName"]
                        if not isinstance(val, str) or not val.strip():
                            return _logs_bad_req("logGroupName must be a non-empty string.")
                        collected_groups.append(val.strip())
                    if has_names:
                        lgs = jbody["logGroupNames"]
                        if not isinstance(lgs, list) or not lgs:
                            return _logs_bad_req("logGroupNames must be a non-empty array of strings.")
                        for g in lgs:
                            if not isinstance(g, str) or not g.strip():
                                return _logs_bad_req("logGroupNames entries must be non-empty strings.")
                            collected_groups.append(g.strip())
                    if has_ids:
                        lg_ids = jbody["logGroupIdentifiers"]
                        if not isinstance(lg_ids, list) or not lg_ids:
                            return _logs_bad_req("logGroupIdentifiers must be a non-empty array of strings.")
                        for gid in lg_ids:
                            if not isinstance(gid, str) or not gid.strip():
                                return _logs_bad_req("logGroupIdentifiers entries must be non-empty strings.")
                            collected_groups.append(gid.strip())
                    if not collected_groups:
                        return _logs_bad_req(
                            f"At least one logGroupName, logGroupNames, or logGroupIdentifiers entry is required for {op}."
                        )
                    logs_start_query_groups = list(dict.fromkeys(collected_groups))
                    extra_resource_arns = [
                        _normalize_log_group_arn(g, region) for g in logs_start_query_groups
                    ]
                    resource_arn = extra_resource_arns[0]
                elif op_l == "getqueryresults":
                    qid = jbody.get("queryId")
                    if qid is not None:
                        if not isinstance(qid, str) or not qid.strip():
                            return _logs_bad_req("queryId must be a non-empty string.")
                        logs_gqr_query_id = qid.strip()
                        logs_gqr_record = get_cw_insights_query(logs_gqr_query_id, region=region)
                    resource_arn = f"arn:aws:logs:{region}:{settings.account_id}:*"
                elif op_l in _CW_TAG_OPS:
                    rarn = jbody.get("resourceArn")
                    if not isinstance(rarn, str) or not rarn.strip():
                        return _logs_bad_req(f"resourceArn must be a non-empty string for {op}.")
                    resource_arn = rarn.strip()
                else:
                    lg_raw = jbody.get("logGroupName")
                    ls_raw = jbody.get("logStreamName")
                    lgs_raw = jbody.get("logGroupNames")
                    if lg_raw is not None and (not isinstance(lg_raw, str) or not lg_raw.strip()):
                        return _logs_bad_req("logGroupName must be a non-empty string.")
                    if ls_raw is not None and (not isinstance(ls_raw, str) or not ls_raw.strip()):
                        return _logs_bad_req("logStreamName must be a non-empty string.")
                    if lgs_raw is not None:
                        if not isinstance(lgs_raw, list) or any(
                            not isinstance(g, str) or not g.strip() for g in lgs_raw
                        ):
                            return _logs_bad_req("logGroupNames must be an array of non-empty strings.")
                    lg = lg_raw.strip() if isinstance(lg_raw, str) else ""
                    ls = ls_raw.strip() if isinstance(ls_raw, str) else ""
                    if lg and ls:
                        resource_arn = f"arn:aws:logs:{region}:{settings.account_id}:log-group:{lg}:log-stream:{ls}"
                    elif lg:
                        resource_arn = f"arn:aws:logs:{region}:{settings.account_id}:log-group:{lg}"
                    elif isinstance(lgs_raw, list) and lgs_raw:
                        extra_resource_arns = [
                            _normalize_log_group_arn(g, region) for g in lgs_raw
                        ]
                        resource_arn = extra_resource_arns[0]
                    else:
                        resource_arn = f"arn:aws:logs:{region}:{settings.account_id}:*"
            elif prefix == "GraniteServiceVersion20100801":
                service = "monitoring"
                iam_action = f"cloudwatch:{op}"
                event_source = "monitoring.amazonaws.com"
                op_l = op.lower()
                def _cw_bad_req(msg: str, res_arn: str = "*") -> Response:
                    err_msg = f"InvalidRequest: {msg}"
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=res_arn,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidRequest",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    return _cw_bad_req(f"Invalid CloudWatch {op} request body; failing closed.")

                if op_l in _CW_TAG_OPS:
                    rarn = jbody.get("ResourceARN")
                    if not isinstance(rarn, str) or not rarn.strip():
                        return _cw_bad_req(f"ResourceARN must be a non-empty string for {op}.")
                    resource_arn = rarn.strip()
                elif op_l in _CW_DASHBOARD_OPS or ("dashboard" in op_l and op_l != "listdashboards"):
                    has_single_d = "DashboardName" in jbody and jbody["DashboardName"] is not None
                    has_plural_d = "DashboardNames" in jbody and jbody["DashboardNames"] is not None
                    if has_single_d and has_plural_d:
                        return _cw_bad_req(
                            f"Cannot combine DashboardName and DashboardNames on {op}.",
                            f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*",
                        )
                    if has_single_d:
                        dname = jbody["DashboardName"]
                        if not isinstance(dname, str) or not dname.strip():
                            return _cw_bad_req(
                                "DashboardName must be a non-empty string.",
                                f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*",
                            )
                        resource_arn = f"arn:aws:cloudwatch::{settings.account_id}:dashboard/{dname.strip()}"
                    elif has_plural_d:
                        dnames = jbody["DashboardNames"]
                        if not isinstance(dnames, list) or not dnames:
                            return _cw_bad_req(
                                "DashboardNames must be a non-empty array of strings.",
                                f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*",
                            )
                        if any(not isinstance(n, str) or not n.strip() for n in dnames):
                            return _cw_bad_req(
                                "DashboardNames entries must be non-empty strings.",
                                f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*",
                            )
                        extra_resource_arns = [
                            f"arn:aws:cloudwatch::{settings.account_id}:dashboard/{n.strip()}"
                            for n in dnames
                        ]
                        resource_arn = extra_resource_arns[0]
                    else:
                        resource_arn = f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*"
                elif op_l == "listdashboards":
                    resource_arn = f"arn:aws:cloudwatch::{settings.account_id}:dashboard/*"
                elif op_l in _CW_ALARM_OPS or "alarm" in op_l:
                    has_single_a = "AlarmName" in jbody and jbody["AlarmName"] is not None
                    has_plural_a = "AlarmNames" in jbody and jbody["AlarmNames"] is not None
                    if has_single_a and has_plural_a:
                        return _cw_bad_req(
                            f"Cannot combine AlarmName and AlarmNames on {op}.",
                            f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*",
                        )
                    if has_single_a:
                        aname = jbody["AlarmName"]
                        if not isinstance(aname, str) or not aname.strip():
                            return _cw_bad_req(
                                "AlarmName must be a non-empty string.",
                                f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*",
                            )
                        resource_arn = f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:{aname.strip()}"
                    elif has_plural_a:
                        anames = jbody["AlarmNames"]
                        if not isinstance(anames, list):
                            return _cw_bad_req(
                                "AlarmNames must be an array of strings.",
                                f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*",
                            )
                        if any(not isinstance(n, str) or not n.strip() for n in anames):
                            return _cw_bad_req(
                                "AlarmNames entries must be non-empty strings.",
                                f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*",
                            )
                        if anames:
                            extra_resource_arns = [
                                f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:{n.strip()}"
                                for n in anames
                            ]
                            resource_arn = extra_resource_arns[0]
                        elif op_l == "deletealarms":
                            return _cw_bad_req(
                                "AlarmNames must not be empty for DeleteAlarms.",
                                f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*",
                            )
                        else:
                            resource_arn = f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*"
                    else:
                        resource_arn = f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:*"
                else:
                    resource_arn = "*"
            elif prefix == "secretsmanager":
                service = "secretsmanager"
                iam_action = f"secretsmanager:{op}"
                event_source = "secretsmanager.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    if op == "GetSecretValue":
                        err_msg = "Invalid Secrets Manager GetSecretValue request body; failing closed."
                        record_event(
                            event_source=event_source,
                            event_name=event_name,
                            aws_region=region,
                            principal_arn=principal_arn,
                            resource_arn=f"arn:aws:secretsmanager:{region}:{settings.account_id}:secret:*",
                            decision="IMPLICIT_DENY",
                            source_ip=source_ip,
                            user_agent=user_agent,
                            request_source="cli",
                            error_code="AccessDeniedException",
                            error_message=err_msg,
                        )
                        return _json_access_denied(err_msg, target, status_code=400)
                    jbody = {}
                sid = jbody.get("SecretId") or jbody.get("Name") or ""
                resource_arn = _resolve_secret_arn_proxy(str(sid), region)
                if op == "GetSecretValue" and sid:
                    try:
                        meta = boto_client("secretsmanager", region=region).describe_secret(
                            SecretId=str(sid)
                        )
                        kid = meta.get("KmsKeyId")
                        if _is_cmk_kms_key_id(kid, "alias/aws/secretsmanager"):
                            kms_arn = _resolve_kms_arn_strict(str(kid), region)
                            extra_iam_checks.append(("kms:Decrypt", kms_arn, "kms.amazonaws.com"))
                    except ClientError as exc:
                        code = exc.response.get("Error", {}).get("Code", "")
                        if "ResourceNotFound" not in code:
                            err_msg = f"Failed to verify KMS key metadata for secret '{sid}'; failing closed ({code})."
                            record_event(
                                event_source="kms.amazonaws.com",
                                event_name="Decrypt",
                                aws_region=region,
                                principal_arn=principal_arn,
                                resource_arn=resource_arn,
                                decision="IMPLICIT_DENY",
                                source_ip=source_ip,
                                user_agent=user_agent,
                                request_source="cli",
                                error_code="AccessDeniedException",
                                error_message=err_msg,
                            )
                            return _json_access_denied(err_msg, target, status_code=403)
            elif prefix == "AmazonSSM":
                service = "ssm"
                ssm_op = op
                iam_action = f"ssm:{op}"
                event_source = "ssm.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    if op in _SSM_READ_OPS:
                        err_msg = f"Invalid SSM {op} request body; failing closed."
                        record_event(
                            event_source=event_source,
                            event_name=event_name,
                            aws_region=region,
                            principal_arn=principal_arn,
                            resource_arn=_ssm_param_arn("*", region),
                            decision="IMPLICIT_DENY",
                            source_ip=source_ip,
                            user_agent=user_agent,
                            request_source="cli",
                            error_code="AccessDeniedException",
                            error_message=err_msg,
                        )
                        return _json_access_denied(err_msg, target, status_code=400)
                    jbody = {}
                ssm_with_decryption = jbody.get("WithDecryption") is True
                if op == "GetParameters" and isinstance(jbody.get("Names"), list) and jbody["Names"]:
                    extra_resource_arns = [_ssm_param_arn(str(n), region) for n in jbody["Names"] if n]
                    resource_arn = extra_resource_arns[0] if extra_resource_arns else _ssm_param_arn("*", region)
                elif op == "GetParametersByPath" and jbody.get("Path"):
                    resource_arn = _ssm_param_arn(str(jbody["Path"]), region)
                elif jbody.get("Name"):
                    resource_arn = _ssm_param_arn(str(jbody["Name"]), region)
                else:
                    resource_arn = _ssm_param_arn("*", region)
                try:
                    for kms_arn in _ssm_cmk_keys_for_decrypt(op, jbody, region):
                        extra_iam_checks.append(("kms:Decrypt", kms_arn, "kms.amazonaws.com"))
                except ClientError as exc:
                    code = exc.response.get("Error", {}).get("Code", "ClientError")
                    err_msg = f"Failed to resolve SSM KMS key metadata for {op}; failing closed ({code})."
                    record_event(
                        event_source="kms.amazonaws.com",
                        event_name="Decrypt",
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=403)
            elif prefix == "AmazonEC2ContainerRegistry_V20150921":
                service = "ecr"
                iam_action = f"ecr:{op}"
                event_source = "ecr.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    err_msg = f"Invalid ECR {op} request body; failing closed."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=f"arn:aws:ecr:{region}:{settings.account_id}:repository/*",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
                rname = jbody.get("repositoryName") or ""
                rnames = jbody.get("repositoryNames")
                if rname:
                    resource_arn = f"arn:aws:ecr:{region}:{settings.account_id}:repository/{rname}"
                elif isinstance(rnames, list) and rnames:
                    valid_rnames = [str(n) for n in rnames if isinstance(n, str) and n]
                    if valid_rnames:
                        extra_resource_arns = [
                            f"arn:aws:ecr:{region}:{settings.account_id}:repository/{n}"
                            for n in valid_rnames
                        ]
                        resource_arn = extra_resource_arns[0]
                    else:
                        resource_arn = f"arn:aws:ecr:{region}:{settings.account_id}:repository/*"
                else:
                    resource_arn = f"arn:aws:ecr:{region}:{settings.account_id}:repository/*"
            elif prefix == "AmazonEC2ContainerServiceV20141113":
                service = "ecs"
                iam_action = f"ecs:{op}"
                event_source = "ecs.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    err_msg = f"Invalid ECS {op} request body; failing closed."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=f"arn:aws:ecs:{region}:{settings.account_id}:*",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
                cname = jbody.get("cluster") or jbody.get("clusterName") or ""
                cpart = str(cname).rsplit("/", 1)[-1] if cname else ""
                td = jbody.get("taskDefinition") or jbody.get("family") or ""
                sname = jbody.get("serviceName") or jbody.get("service") or ""
                task = jbody.get("task") or ""
                clusters_list = jbody.get("clusters")
                services_list = jbody.get("services")
                tasks_list = jbody.get("tasks")
                if isinstance(tasks_list, list) and tasks_list:
                    arns = [
                        str(t)
                        if str(t).startswith("arn:")
                        else f"arn:aws:ecs:{region}:{settings.account_id}:task/{cpart or '*'}/{t}"
                        for t in tasks_list
                        if isinstance(t, str) and t
                    ]
                    if arns:
                        extra_resource_arns = arns
                        resource_arn = arns[0]
                    else:
                        resource_arn = f"arn:aws:ecs:{region}:{settings.account_id}:*"
                elif isinstance(services_list, list) and services_list:
                    arns = [
                        str(s)
                        if str(s).startswith("arn:")
                        else f"arn:aws:ecs:{region}:{settings.account_id}:service/{cpart or '*'}/{s}"
                        for s in services_list
                        if isinstance(s, str) and s
                    ]
                    if arns:
                        extra_resource_arns = arns
                        resource_arn = arns[0]
                    else:
                        resource_arn = f"arn:aws:ecs:{region}:{settings.account_id}:*"
                elif isinstance(clusters_list, list) and clusters_list:
                    arns = [
                        str(c)
                        if str(c).startswith("arn:")
                        else f"arn:aws:ecs:{region}:{settings.account_id}:cluster/{c}"
                        for c in clusters_list
                        if isinstance(c, str) and c
                    ]
                    if arns:
                        extra_resource_arns = arns
                        resource_arn = arns[0]
                    else:
                        resource_arn = f"arn:aws:ecs:{region}:{settings.account_id}:*"
                elif task and op == "StopTask":
                    if str(task).startswith("arn:"):
                        resource_arn = str(task)
                    else:
                        resource_arn = f"arn:aws:ecs:{region}:{settings.account_id}:task/{cpart or '*'}/{task}"
                elif sname and str(sname).startswith("arn:"):
                    resource_arn = str(sname)
                elif sname and cname:
                    resource_arn = f"arn:aws:ecs:{region}:{settings.account_id}:service/{cpart}/{sname}"
                elif td and op in ("RegisterTaskDefinition", "DescribeTaskDefinition", "DeregisterTaskDefinition", "RunTask"):
                    resource_arn = (
                        str(td)
                        if str(td).startswith("arn:")
                        else f"arn:aws:ecs:{region}:{settings.account_id}:task-definition/{td}"
                    )
                elif cname:
                    resource_arn = (
                        str(cname)
                        if str(cname).startswith("arn:")
                        else f"arn:aws:ecs:{region}:{settings.account_id}:cluster/{cname}"
                    )
                else:
                    resource_arn = f"arn:aws:ecs:{region}:{settings.account_id}:*"
            elif prefix == "AWSCognitoIdentityProviderService":
                service = "cognito-idp"
                iam_action = f"cognito-idp:{op}"
                event_source = "cognito-idp.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    err_msg = f"Invalid Cognito {op} request body; failing closed."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=f"arn:aws:cognito-idp:{region}:{settings.account_id}:userpool/*",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
                pid = jbody.get("UserPoolId") or ""
                if pid:
                    resource_arn = f"arn:aws:cognito-idp:{region}:{settings.account_id}:userpool/{pid}"
                else:
                    resource_arn = f"arn:aws:cognito-idp:{region}:{settings.account_id}:userpool/*"
            elif prefix == "AWSBudgetServiceGateway":
                service = "budgets"
                event_source = "budgets.amazonaws.com"
                region = "us-east-1"
                op_l = op.lower()
                budgets_op = op_l
                _budgets_write_ops = frozenset(
                    {
                        "createbudget",
                        "updatebudget",
                        "deletebudget",
                        "createnotification",
                        "deletenotification",
                        "createsubscriber",
                        "deletesubscriber",
                        "updatenotification",
                        "updatesubscriber",
                        "createbudgetaction",
                        "deletebudgetaction",
                        "updatebudgetaction",
                        "executebudgetaction",
                    }
                )
                _budgets_read_ops = frozenset(
                    {
                        "describebudgets",
                        "describebudget",
                        "describenotificationsforbudget",
                        "describesubscribersfornotification",
                        "describebudgetperformancehistory",
                        "describebudgetaction",
                        "describebudgetactionsforbudget",
                        "describebudgetactionsforaccount",
                        "describebudgetactionhistories",
                    }
                )
                if op_l in _budgets_write_ops:
                    iam_action = "budgets:ModifyBudget"
                elif op_l in _budgets_read_ops:
                    iam_action = "budgets:ViewBudget"
                else:
                    iam_action = f"budgets:{op}"
                acct_wildcard = f"arn:aws:budgets::{settings.account_id}:*"
                try:
                    if len(body) > _MAX_BILLING_BODY_BYTES:
                        raise ValueError("Request body exceeds 256 KB limit")
                    raw_text = body.decode("utf-8").strip()
                    jbody = (
                        json.loads(raw_text, parse_constant=_reject_json_constant)
                        if raw_text
                        else {}
                    )
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    err_msg = f"Invalid Budgets {op} request body; failing closed."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=acct_wildcard,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
                if op_l not in _BUDGETS_TAG_OPS or "AccountId" in jbody:
                    req_acct = jbody.get("AccountId")
                    if not isinstance(req_acct, str) or req_acct != settings.account_id:
                        err_msg = (
                            f"Invalid or cross-account AccountId in Budgets {op}; "
                            f"expected {settings.account_id}."
                        )
                        record_event(
                            event_source=event_source,
                            event_name=event_name,
                            aws_region=region,
                            principal_arn=principal_arn,
                            resource_arn=acct_wildcard,
                            decision="IMPLICIT_DENY",
                            source_ip=source_ip,
                            user_agent=user_agent,
                            request_source="cli",
                            error_code="AccessDeniedException",
                            error_message=err_msg,
                        )
                        return _json_access_denied(err_msg, target, status_code=400)
                if op_l in _BUDGETS_SCOPED_OPS:
                    if op_l == "createbudget":
                        budget_obj = jbody.get("Budget")
                        raw_bname = budget_obj.get("BudgetName") if isinstance(budget_obj, dict) else None
                    elif op_l == "updatebudget":
                        budget_obj = jbody.get("NewBudget")
                        raw_bname = budget_obj.get("BudgetName") if isinstance(budget_obj, dict) else None
                    else:
                        raw_bname = jbody.get("BudgetName")
                    if (
                        not isinstance(raw_bname, str)
                        or not _BUDGET_NAME_RE.fullmatch(raw_bname)
                        or ".." in raw_bname
                    ):
                        err_msg = f"Missing or invalid BudgetName for Budgets {op}; failing closed."
                        record_event(
                            event_source=event_source,
                            event_name=event_name,
                            aws_region=region,
                            principal_arn=principal_arn,
                            resource_arn=acct_wildcard,
                            decision="IMPLICIT_DENY",
                            source_ip=source_ip,
                            user_agent=user_agent,
                            request_source="cli",
                            error_code="AccessDeniedException",
                            error_message=err_msg,
                        )
                        return _json_access_denied(err_msg, target, status_code=400)
                    resource_arn = f"arn:aws:budgets::{settings.account_id}:budget/{raw_bname}"
                elif op_l in _BUDGETS_TAG_OPS:
                    res_arn_val = jbody.get("ResourceARN")
                    budget_arn_prefix = f"arn:aws:budgets::{settings.account_id}:budget/"
                    if (
                        not isinstance(res_arn_val, str)
                        or not res_arn_val.startswith(budget_arn_prefix)
                        or not _BUDGET_NAME_RE.fullmatch(res_arn_val[len(budget_arn_prefix):])
                        or ".." in res_arn_val[len(budget_arn_prefix):]
                    ):
                        err_msg = f"Missing or invalid ResourceARN for Budgets {op}; failing closed."
                        record_event(
                            event_source=event_source,
                            event_name=event_name,
                            aws_region=region,
                            principal_arn=principal_arn,
                            resource_arn=acct_wildcard,
                            decision="IMPLICIT_DENY",
                            source_ip=source_ip,
                            user_agent=user_agent,
                            request_source="cli",
                            error_code="AccessDeniedException",
                            error_message=err_msg,
                        )
                        return _json_access_denied(err_msg, target, status_code=400)
                    resource_arn = res_arn_val
                elif op_l in _BUDGETS_ACCOUNT_OPS:
                    resource_arn = acct_wildcard
                else:
                    err_msg = f"Unsupported Budgets operation '{op}'; failing closed."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=acct_wildcard,
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
            elif prefix == "AWSInsightsIndexService":
                service = "ce"
                iam_action = f"ce:{op}"
                event_source = "ce.amazonaws.com"
                region = "us-east-1"
                try:
                    if len(body) > _MAX_BILLING_BODY_BYTES:
                        raise ValueError("Request body exceeds 256 KB limit")
                    raw_text = body.decode("utf-8").strip()
                    jbody = (
                        json.loads(raw_text, parse_constant=_reject_json_constant)
                        if raw_text
                        else {}
                    )
                    if not isinstance(jbody, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    err_msg = f"Invalid Cost Explorer {op} request body; failing closed."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=f"arn:aws:ce:us-east-1:{settings.account_id}:*",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                    )
                    return _json_access_denied(err_msg, target, status_code=400)
                resource_arn = f"arn:aws:ce:us-east-1:{settings.account_id}:*"
            elif "CloudTrail" in prefix:
                service = "cloudtrail"
                iam_action = f"cloudtrail:{op}"
                event_source = "cloudtrail.amazonaws.com"
                try:
                    jbody = json.loads(body.decode("utf-8") or "{}")
                    tname = jbody.get("Name") or ""
                    if tname:
                        resource_arn = f"arn:aws:cloudtrail:{region}:{settings.account_id}:trail/{tname}"
                    else:
                        resource_arn = f"arn:aws:cloudtrail:{region}:{settings.account_id}:trail/*"
                except Exception:
                    resource_arn = f"arn:aws:cloudtrail:{region}:{settings.account_id}:trail/*"
            else:
                svc_guess = service or prefix.lower()
                iam_action = f"{svc_guess}:{op}"
                event_source = f"{svc_guess}.amazonaws.com"
    elif has_query_action:
        protocol = "xml"
        action_name = action_values[0]
        event_name = action_name
        if not service:
            service = _service_from_query_version(form_ci.get("version", ""))
        if service:
            event_source = f"{service}.amazonaws.com"
            iam_prefix = "cloudwatch" if service == "monitoring" else service
            iam_action = f"{iam_prefix}:{action_name}" if action_name else ""
            if service == "iam":
                iam_param_err = _validate_iam_wire_params(action_name, form_ci, form_all)
                if iam_param_err:
                    return _xml_error(
                        "InvalidParameterValue",
                        iam_param_err,
                        "sim-invalid-iam-param",
                        status_code=400,
                    )
            if service == "cloudformation":
                for param_key, allowed_types in (
                    ("stackname", ("stack",)),
                    ("stacksetname", ("stackset",)),
                    ("changesetname", ("changeSet",)),
                ):
                    raw_val = form_ci.get(param_key, "").strip()
                    if raw_val.startswith("arn:") and not _is_valid_cfn_arn(raw_val, region, allowed_types):
                        return _xml_error(
                            "ValidationError",
                            f"Invalid CloudFormation ARN for {param_key}: '{raw_val}'.",
                            "sim-invalid-cfn-arn",
                            status_code=400,
                        )
            try:
                resource_arn = _extract_resource_from_query_form(service, action_name, form_ci, region)
            except ValueError as exc:
                return _xml_error(
                    "InvalidParameterValue",
                    str(exc),
                    "sim-invalid-rds-param",
                    status_code=400,
                )
            except ClientError as exc:
                err_code = exc.response.get("Error", {}).get("Code", "ClientError")
                err_msg = f"Failed to resolve resource ARN for {service}:{action_name}; failing closed ({err_code})."
                record_event(
                    event_source=event_source,
                    event_name=event_name,
                    aws_region=region,
                    principal_arn=principal_arn,
                    resource_arn=f"arn:aws:{service}::{settings.account_id}:*",
                    decision="IMPLICIT_DENY",
                    source_ip=source_ip,
                    user_agent=user_agent,
                    request_source="cli",
                    error_code="AccessDenied",
                    error_message=err_msg,
                )
                return _xml_access_denied(iam_action, "*", principal_arn, err_msg, "sim-arn-lookup-err")
            if service == "monitoring":
                act_l = action_name.lower()
                is_cw_tag_op = act_l in _CW_TAG_OPS
                is_cw_dash_op = act_l in _CW_DASHBOARD_OPS or ("dashboard" in act_l and act_l != "listdashboards")
                is_cw_alarm_op = act_l in _CW_ALARM_OPS or (
                    "alarm" in act_l and not is_cw_dash_op and not is_cw_tag_op
                )
                if is_cw_tag_op:
                    rarn_raw = form_ci.get("resourcearn", "").strip()
                    if not rarn_raw:
                        return _xml_error(
                            "InvalidParameterValue",
                            f"ResourceARN is required for {action_name}.",
                            "sim-invalid-cw-param",
                            status_code=400,
                        )
                    resource_arn = rarn_raw
                elif is_cw_dash_op:
                    has_single_d = "dashboardname" in form_ci
                    dash_member_vals = [
                        v
                        for k, vals in form_all.items()
                        if k.startswith("dashboardnames.member.")
                        for v in vals
                    ]
                    if has_single_d and not form_ci["dashboardname"].strip():
                        return _xml_error(
                            "InvalidParameterValue",
                            f"DashboardName must not be blank on {action_name}.",
                            "sim-invalid-cw-param",
                            status_code=400,
                        )
                    if any(not v.strip() for v in dash_member_vals):
                        return _xml_error(
                            "InvalidParameterValue",
                            f"DashboardNames entries must not be blank on {action_name}.",
                            "sim-invalid-cw-param",
                            status_code=400,
                        )
                    dash_members = [
                        f"arn:aws:cloudwatch::{settings.account_id}:dashboard/{v.strip()}"
                        for v in dash_member_vals
                    ]
                    if dash_members:
                        merged = sorted(set(dash_members))
                        if resource_arn and not resource_arn.endswith("/*") and resource_arn != "*" and resource_arn not in merged:
                            merged = [resource_arn] + merged
                        extra_resource_arns = merged
                        resource_arn = extra_resource_arns[0]
                elif is_cw_alarm_op:
                    has_single_a = "alarmname" in form_ci
                    alarm_member_vals = [
                        v
                        for k, vals in form_all.items()
                        if k.startswith("alarmnames.member.")
                        for v in vals
                    ]
                    if has_single_a and not form_ci["alarmname"].strip():
                        return _xml_error(
                            "InvalidParameterValue",
                            f"AlarmName must not be blank on {action_name}.",
                            "sim-invalid-cw-param",
                            status_code=400,
                        )
                    if any(not v.strip() for v in alarm_member_vals):
                        return _xml_error(
                            "InvalidParameterValue",
                            f"AlarmNames entries must not be blank on {action_name}.",
                            "sim-invalid-cw-param",
                            status_code=400,
                        )
                    alarm_members = [
                        f"arn:aws:cloudwatch:{region}:{settings.account_id}:alarm:{v.strip()}"
                        for v in alarm_member_vals
                    ]
                    if alarm_members:
                        merged = sorted(set(alarm_members))
                        if resource_arn and not resource_arn.endswith(":*") and resource_arn != "*" and resource_arn not in merged:
                            merged = [resource_arn] + merged
                        extra_resource_arns = merged
                        resource_arn = extra_resource_arns[0]
            elif service == "elasticloadbalancing":
                is_tg = "targetgroup" in action_name.lower()
                elb_members: list[str] = []
                try:
                    for k, vals in form_all.items():
                        if k.startswith(("loadbalancerarns.member.", "targetgrouparns.member.", "listenerarns.member.")):
                            for v in vals:
                                clean = v.strip()
                                if clean:
                                    elb_members.append(clean)
                        elif k.startswith("names.member."):
                            for v in vals:
                                clean = v.strip()
                                if clean:
                                    elb_members.append(_resolve_elbv2_name_arn(clean, is_tg, region))
                except ClientError as exc:
                    err_code = exc.response.get("Error", {}).get("Code", "ClientError")
                    err_msg = f"Failed to resolve resource ARN for {service}:{action_name}; failing closed ({err_code})."
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=f"arn:aws:{service}:{region}:{settings.account_id}:*",
                        decision="IMPLICIT_DENY",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDenied",
                        error_message=err_msg,
                    )
                    return _xml_access_denied(iam_action, "*", principal_arn, err_msg, "sim-arn-lookup-err")
                if elb_members:
                    merged = sorted(set(elb_members))
                    if resource_arn and not resource_arn.endswith(":*") and resource_arn != "*" and resource_arn not in merged:
                        merged = [resource_arn] + merged
                    extra_resource_arns = merged
                    resource_arn = extra_resource_arns[0]
            elif service == "autoscaling":
                asg_members = [
                    f"arn:aws:autoscaling:{region}:{settings.account_id}:autoScalingGroup:*:autoScalingGroupName/{v.strip()}"
                    for k, vals in form_all.items()
                    if k.startswith("autoscalinggroupnames.member.")
                    for v in vals
                    if v.strip()
                ]
                if asg_members:
                    merged = sorted(set(asg_members))
                    if resource_arn and not resource_arn.endswith(":*") and resource_arn != "*" and resource_arn not in merged:
                        merged = [resource_arn] + merged
                    extra_resource_arns = merged
                    resource_arn = extra_resource_arns[0]
            elif service == "ec2" and action_name.lower() == "describeplacementgroups":
                pg_members = [
                    f"arn:aws:ec2:{region}:{settings.account_id}:placement-group/{v.strip()}"
                    for k, vals in form_all.items()
                    if (k.startswith("groupname.") or k.startswith("groupnames.member.") or k == "groupname")
                    for v in vals
                    if v.strip()
                ]
                if pg_members:
                    extra_resource_arns = sorted(set(pg_members))
                    resource_arn = extra_resource_arns[0]
            elif service == "cloudformation":
                act_l = action_name.lower()
                csname = form_ci.get("changesetname", "").strip()
                sname = form_ci.get("stackname", "").strip()
                if act_l in _CFN_CHANGESET_ACTIONS and csname and sname:
                    cs_arn = (
                        csname
                        if csname.startswith("arn:")
                        else f"arn:aws:cloudformation:{region}:{settings.account_id}:changeSet/{csname}/*"
                    )
                    extra_resource_arns = [resource_arn, cs_arn]
            elif service == "ec2":
                act_l = action_name.lower()
                if act_l == "copysnapshot":
                    raw_src_reg = form_ci.get("sourceregion", "").strip()
                    src_reg = raw_src_reg or region
                    if src_reg not in _VALID_REGIONS:
                        return _xml_error(
                            "InvalidParameterValue",
                            f"Unsupported SourceRegion '{src_reg}'.",
                            "sim-invalid-src-region",
                            status_code=400,
                        )
                    src_snap_id = form_ci.get("sourcesnapshotid", "").strip()
                    src_arn = (
                        f"arn:aws:ec2:{src_reg}:{settings.account_id}:snapshot/{src_snap_id}"
                        if src_snap_id
                        else f"arn:aws:ec2:{src_reg}:{settings.account_id}:snapshot/*"
                    )
                    dst_arn = f"arn:aws:ec2:{region}:{settings.account_id}:snapshot/*"
                    resource_arn = src_arn
                    region_eval_targets = [(src_arn, src_reg), (dst_arn, region)]
                elif act_l not in _EC2_ACCOUNT_LEVEL_ACTIONS and act_l != "createvolume":
                    ec2_members: list[str] = []
                    for form_key, arn_type in _EC2_VPC_RESOURCE_MAP:
                        allowed_acts = _EC2_RESOURCE_ACTION_ALLOWLIST.get(form_key)
                        if allowed_acts is not None and act_l not in allowed_acts:
                            continue
                        prefix = f"{form_key}."
                        for k, vals in form_all.items():
                            if k == form_key or k.startswith(prefix):
                                for v in vals:
                                    clean = v.strip()
                                    if clean:
                                        ec2_members.append(
                                            f"arn:aws:ec2:{region}:{settings.account_id}:{arn_type}/{clean}"
                                        )
                    if ec2_members:
                        merged = sorted(set(ec2_members))
                        if resource_arn and not resource_arn.endswith(":*") and resource_arn != "*" and resource_arn not in merged:
                            merged = [resource_arn] + merged
                        extra_resource_arns = merged
                        resource_arn = extra_resource_arns[0]
            elif service == "rds":
                act_l = action_name.lower()
                if act_l in _RDS_TAG_OPS:
                    rname_raw = form_ci.get("resourcename", "").strip()
                    if not rname_raw:
                        return _xml_error(
                            "InvalidParameterValue",
                            f"ResourceName is required for {action_name}.",
                            "sim-invalid-rds-param",
                            status_code=400,
                        )
                    rds_tag_re = re.compile(
                        rf"\Aarn:aws:rds:{re.escape(region)}:{re.escape(settings.account_id)}:[a-z-]+:(?!.*\.\.)[^\s*?]+\Z"
                    )
                    if not rds_tag_re.fullmatch(rname_raw):
                        return _xml_error(
                            "InvalidParameterValue",
                            (
                                f"Invalid ResourceName for {action_name}; must match "
                                f"arn:aws:rds:{region}:{settings.account_id}:<resource-type>:<id>."
                            ),
                            "sim-invalid-rds-param",
                            status_code=400,
                        )
                    resource_arn = rname_raw
                elif act_l == "copydbsnapshot":
                    src_snap_raw = form_ci.get("sourcedbsnapshotidentifier", "").strip()
                    tgt_snap_raw = form_ci.get("targetdbsnapshotidentifier", "").strip()
                    try:
                        if src_snap_raw:
                            src_arn, src_reg = _normalize_snapshot_arn(src_snap_raw, region)
                        else:
                            src_arn, src_reg = (
                                f"arn:aws:rds:{region}:{settings.account_id}:snapshot:*",
                                region,
                            )
                        if tgt_snap_raw:
                            tgt_arn, _ = _normalize_snapshot_arn(tgt_snap_raw, region)
                        else:
                            tgt_arn = f"arn:aws:rds:{region}:{settings.account_id}:snapshot:*"
                    except ValueError as exc:
                        return _xml_error(
                            "InvalidParameterValue",
                            str(exc),
                            "sim-invalid-rds-param",
                            status_code=400,
                        )
                    if src_arn == tgt_arn and src_reg == region:
                        region_eval_targets = [(tgt_arn, region)]
                    else:
                        region_eval_targets = [(src_arn, src_reg), (tgt_arn, region)]
                    resource_arn = tgt_arn
                elif act_l == "createdbsnapshot":
                    snap_raw = form_ci.get("dbsnapshotidentifier", "").strip()
                    db_id = form_ci.get("dbinstanceidentifier", "").strip()
                    try:
                        snap_arn, snap_reg = (
                            _normalize_snapshot_arn(snap_raw, region)
                            if snap_raw
                            else (f"arn:aws:rds:{region}:{settings.account_id}:snapshot:*", region)
                        )
                    except ValueError as exc:
                        return _xml_error(
                            "InvalidParameterValue",
                            str(exc),
                            "sim-invalid-rds-param",
                            status_code=400,
                        )
                    db_arn = (
                        f"arn:aws:rds:{region}:{settings.account_id}:db:{db_id}"
                        if db_id
                        else f"arn:aws:rds:{region}:{settings.account_id}:db:*"
                    )
                    region_eval_targets = [(db_arn, region), (snap_arn, snap_reg)]
                    resource_arn = snap_arn
                elif act_l == "restoredbinstancefromdbsnapshot":
                    snap_raw = form_ci.get("dbsnapshotidentifier", "").strip()
                    db_id = form_ci.get("dbinstanceidentifier", "").strip()
                    try:
                        snap_arn, snap_reg = (
                            _normalize_snapshot_arn(snap_raw, region)
                            if snap_raw
                            else (f"arn:aws:rds:{region}:{settings.account_id}:snapshot:*", region)
                        )
                    except ValueError as exc:
                        return _xml_error(
                            "InvalidParameterValue",
                            str(exc),
                            "sim-invalid-rds-param",
                            status_code=400,
                        )
                    db_arn = (
                        f"arn:aws:rds:{region}:{settings.account_id}:db:{db_id}"
                        if db_id
                        else f"arn:aws:rds:{region}:{settings.account_id}:db:*"
                    )
                    region_eval_targets = [(snap_arn, snap_reg), (db_arn, region)]
                    resource_arn = db_arn
                elif act_l in _RDS_SNAPSHOT_OPS:
                    snap_raw = form_ci.get("dbsnapshotidentifier", "").strip()
                    if snap_raw:
                        try:
                            snap_arn, snap_reg = _normalize_snapshot_arn(snap_raw, region)
                        except ValueError as exc:
                            return _xml_error(
                                "InvalidParameterValue",
                                str(exc),
                                "sim-invalid-rds-param",
                                status_code=400,
                            )
                        resource_arn = snap_arn
                        region_eval_targets = [(snap_arn, snap_reg)]
                elif act_l == "createdbproxy":
                    proxy_role = form_ci.get("rolearn", "").strip()
                    if not proxy_role or not _ROLE_ARN_RE.fullmatch(proxy_role):
                        return _xml_error(
                            "InvalidParameterValue",
                            (
                                f"Invalid CreateDBProxy RoleArn; must match "
                                f"arn:aws:iam::{settings.account_id}:role/<name>."
                            ),
                            "sim-invalid-rds-param",
                            status_code=400,
                        )
                    extra_iam_checks.append(("iam:PassRole", proxy_role, "iam.amazonaws.com"))
                if act_l in ("createdbinstance", "createdbcluster", "createdbsnapshot", "copydbsnapshot"):
                    if any(k.startswith(("tags.tag.", "tags.member.")) for k in form_all):
                        extra_iam_checks.append(("rds:AddTagsToResource", resource_arn, "rds.amazonaws.com"))
            elif service == "sns" and action_name.lower() == "createtopic":
                if any(k.startswith("tags.member.") and k.endswith(".key") for k in form_all):
                    extra_iam_checks.append(("sns:TagResource", resource_arn, "sns.amazonaws.com"))
            elif service == "sqs" and action_name.lower() == "createqueue":
                if any(
                    (k.startswith("tags.") or k.startswith("tag.")) and k.endswith(".key")
                    for k in form_all
                ):
                    extra_iam_checks.append(("sqs:TagQueue", resource_arn, "sqs.amazonaws.com"))
            elif service == "sts" and action_name.lower() == "assumerole":
                is_assume_role = True
                assume_external_id = form_ci.get("externalid")

    # Fail closed if the request cannot be mapped to an IAM action
    if not iam_action:
        err_msg = "Access Denied: request could not be mapped to an authorized AWS action."
        record_event(
            event_source=event_source,
            event_name=event_name or "UnmappedAction",
            aws_region=region,
            principal_arn=principal_arn,
            resource_arn=resource_arn,
            decision="IMPLICIT_DENY",
            source_ip=source_ip,
            user_agent=user_agent,
            request_source="cli",
            error_code="AccessDenied" if protocol != "json" else "AccessDeniedException",
            error_message=err_msg,
        )
        if protocol == "s3":
            return _s3_xml_access_denied(err_msg, "sim-unmapped")
        if protocol == "json":
            err_sc = 403 if service in ("lambda", "apigateway") else 400
            return _json_access_denied(err_msg, target or service, status_code=err_sc)
        return _xml_access_denied("", resource_arn, principal_arn, err_msg, "sim-unmapped")

    # Enforce IAM Policy Engine (GetCallerIdentity still requires a valid non-anonymous caller)
    trace_id: str | None = None
    decision = "ALLOWED"
    if iam_action == "sts:GetCallerIdentity" and principal_arn == "anonymous":
        err_msg = "Access Denied: missing or invalid credentials for sts:GetCallerIdentity."
        record_event(
            event_source="sts.amazonaws.com",
            event_name="GetCallerIdentity",
            aws_region=region,
            principal_arn=principal_arn,
            resource_arn="*",
            decision="IMPLICIT_DENY",
            source_ip=source_ip,
            user_agent=user_agent,
            request_source="cli",
            error_code="AccessDenied",
            error_message=err_msg,
        )
        return _xml_access_denied(iam_action, "*", principal_arn, err_msg, "sim-anon-caller")

    should_check_iam = iam_action != "sts:GetCallerIdentity"

    if should_check_iam:
        if is_assume_role and resource_arn.startswith("arn:aws:iam::"):
            try:
                eval_res = evaluate_live_assume_role(
                    caller_arn=principal_arn,
                    role_name_or_arn=resource_arn,
                    external_id=assume_external_id,
                    context={"aws:SourceIp": source_ip},
                    source="cli",
                )
            except ClientError as exc:
                err_code = exc.response.get("Error", {}).get("Code", "ClientError")
                err_msg = exc.response.get("Error", {}).get("Message", str(exc))
                status = 404 if err_code == "NoSuchEntity" else 400
                return _xml_error(err_code, err_msg, "sim-assume-err", status_code=status)
            trace_id = eval_res.trace_id
            decision = eval_res.decision
        else:
            eval_pairs = (
                region_eval_targets
                if region_eval_targets
                else [(t, region) for t in (extra_resource_arns if extra_resource_arns else [resource_arn])]
            )
            for target_res_arn, target_reg in eval_pairs:
                eval_res = evaluate_live_access(
                    principal_arn=principal_arn,
                    action=iam_action,
                    resource_arn=target_res_arn,
                    region=target_reg,
                    context={"aws:SourceIp": source_ip},
                    source="cli",
                    session_record=session_record,
                    allow_root_implicit=True,
                    is_anonymous_or_external=(principal_arn == "anonymous"),
                )
                trace_id = eval_res.trace_id
                decision = eval_res.decision
                if decision != "ALLOWED":
                    resource_arn = target_res_arn
                    break
            if decision == "ALLOWED" and extra_iam_checks:
                for extra_action, extra_res_arn, extra_source in extra_iam_checks:
                    extra_eval = evaluate_live_access(
                        principal_arn=principal_arn,
                        action=extra_action,
                        resource_arn=extra_res_arn,
                        region=region,
                        context={"aws:SourceIp": source_ip},
                        source="cli",
                        session_record=session_record,
                        allow_root_implicit=True,
                        is_anonymous_or_external=(principal_arn == "anonymous"),
                    )
                    if extra_action == "s3:GetObject" and extra_res_arn == copy_source_arn:
                        copy_source_trace_id = extra_eval.trace_id
                    if extra_eval.decision != "ALLOWED":
                        trace_id = extra_eval.trace_id
                        decision = extra_eval.decision
                        iam_action = extra_action
                        event_name = extra_action.split(":")[-1]
                        resource_arn = extra_res_arn
                        event_source = extra_source
                        break

        if decision != "ALLOWED" and (
            principal_arn != settings.root_arn
            or _should_enforce_strict_root_deny(service, event_name)
        ):
            err_msg = (
                f"User: {principal_arn} is not authorized to perform: {iam_action} "
                f"on resource: {resource_arn} because "
                + (
                    "an explicit deny was matched in an applicable policy"
                    if decision == "EXPLICIT_DENY"
                    else "no identity-based policy allows the action"
                )
            )
            record_event(
                event_source=event_source,
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision=decision,
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="AccessDenied" if protocol != "json" else "AccessDeniedException",
                error_message=err_msg,
                trace_id=trace_id,
            )
            if protocol == "s3":
                return _s3_xml_access_denied(err_msg, trace_id or "sim-denied")
            if protocol == "json":
                err_sc = (
                    403
                    if (
                        service in ("lambda", "apigateway")
                        or (service == "logs" and logs_op.lower() == "getqueryresults" and logs_gqr_record is not None)
                    )
                    else 400
                )
                return _json_access_denied(err_msg, target or service, status_code=err_sc)
            return _xml_access_denied(iam_action, resource_arn, principal_arn, err_msg, trace_id or "sim-denied")

    # Cross-principal Logs Insights isolation: require logs:StartQuery on every stored log group
    if service == "logs" and logs_op.lower() == "getqueryresults":
        if logs_gqr_record is not None:
            for stored_lg in logs_gqr_record.get("logGroups", []):
                stored_arn = _normalize_log_group_arn(str(stored_lg), region)
                gqr_eval = evaluate_live_access(
                    principal_arn=principal_arn,
                    action="logs:StartQuery",
                    resource_arn=stored_arn,
                    region=region,
                    context={"aws:SourceIp": source_ip},
                    source="cli",
                    session_record=session_record,
                    allow_root_implicit=True,
                    is_anonymous_or_external=(principal_arn == "anonymous"),
                )
                if gqr_eval.decision != "ALLOWED":
                    err_msg = (
                        f"User: {principal_arn} is not authorized to perform: logs:GetQueryResults "
                        f"on query {logs_gqr_query_id} (requires logs:StartQuery on resource: {stored_arn})"
                    )
                    record_event(
                        event_source=event_source,
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=stored_arn,
                        decision=gqr_eval.decision,
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="AccessDeniedException",
                        error_message=err_msg,
                        trace_id=gqr_eval.trace_id,
                    )
                    return _json_access_denied(err_msg, target or service, status_code=403)
        elif principal_arn != settings.root_arn:
            fallback_arn = f"arn:aws:logs:{region}:{settings.account_id}:*"
            fb_eval = evaluate_live_access(
                principal_arn=principal_arn,
                action="logs:StartQuery",
                resource_arn=fallback_arn,
                region=region,
                context={"aws:SourceIp": source_ip},
                source="cli",
                session_record=session_record,
                allow_root_implicit=False,
                is_anonymous_or_external=(principal_arn == "anonymous"),
            )
            if fb_eval.decision != "ALLOWED":
                err_msg = (
                    f"User: {principal_arn} is not authorized to perform: logs:GetQueryResults "
                    f"on untracked query {logs_gqr_query_id} (requires logs:StartQuery on resource: {fallback_arn})"
                )
                record_event(
                    event_source=event_source,
                    event_name=event_name,
                    aws_region=region,
                    principal_arn=principal_arn,
                    resource_arn=fallback_arn,
                    decision=fb_eval.decision,
                    source_ip=source_ip,
                    user_agent=user_agent,
                    request_source="cli",
                    error_code="AccessDeniedException",
                    error_message=err_msg,
                    trace_id=fb_eval.trace_id,
                )
                return _json_access_denied(err_msg, target or service, status_code=403)

    # S3 / S3Control Block Public Access enforcement (fail closed on parse or lookup errors)
    if iam_action in (
        "s3:PutBucketPolicy",
        "s3:PutAccessPointPolicy",
        "s3:PutMultiRegionAccessPointPolicy",
    ) and method in ("PUT", "POST"):
        pol_doc: Any = None
        if iam_action == "s3:PutBucketPolicy":
            try:
                pol_doc = json.loads(body.decode("utf-8"))
            except Exception:
                pol_doc = None
        else:
            raw_pol_str = _extract_xml_field(body, "Policy", prefer_parent="Details")
            if raw_pol_str:
                try:
                    pol_doc = json.loads(raw_pol_str)
                except Exception:
                    pol_doc = None
        if not isinstance(pol_doc, dict):
            record_event(
                event_source=event_source,
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="EXPLICIT_DENY",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="AccessDenied",
                error_message="Invalid policy document; failing closed",
            )
            return _s3_xml_access_denied(
                "Access Denied: invalid policy document.", "sim-bpa-parse"
            )
        if iam_action == "s3:PutBucketPolicy":
            bname = urllib.parse.unquote((s3_norm_path or path).lstrip("/").split("/", 1)[0])
            bpa_blocked, bpa_msg = check_s3_public_policy_blocked(
                pol_doc, bucket=bname, region=region
            )
        elif iam_action == "s3:PutAccessPointPolicy":
            s3c_parts = [p for p in s3c_path.split("/") if p]
            ap_name = s3c_parts[2] if len(s3c_parts) >= 3 else ""
            bpa_blocked, bpa_msg = check_s3_public_policy_blocked(
                pol_doc, access_point_name=ap_name, region=region
            )
        else:
            bpa_blocked, bpa_msg = check_s3_public_policy_blocked(
                pol_doc, is_mrap=True, region="us-east-1"
            )
        if bpa_blocked:
            record_event(
                event_source=event_source,
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="EXPLICIT_DENY",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="AccessDenied",
                error_message=bpa_msg,
            )
            return _s3_xml_access_denied(f"Access Denied: {bpa_msg}", "sim-bpa-block")

    # Validate PutBucketRequestPayment XML safely before forwarding to Moto
    if is_s3 and event_name == "PutBucketRequestPayment" and method == "PUT":
        rp_root = _safe_parse_xml(body)
        parsed_payer = _extract_xml_field(body, "Payer") if rp_root is not None else None
        if rp_root is None or parsed_payer not in _VALID_REQUEST_PAYMENT_PAYERS:
            return _s3_xml_error(
                "MalformedXML",
                "Invalid RequestPaymentConfiguration XML; Payer must be BucketOwner or Requester.",
                trace_id or "sim-bad-payer",
                status_code=400,
            )
        req_payment_payer = parsed_payer

    # Block SSRF-capable SNS subscription protocols on the wire proxy
    if service == "sns" and event_name.lower() == "subscribe":
        sns_proto = form_ci.get("protocol", "").strip().lower()
        if sns_proto not in ALLOWED_SNS_PROTOCOLS:
            err_msg = (
                f"Unsupported SNS subscription protocol '{form_ci.get('protocol', '')}'. "
                f"Allowed protocols: {', '.join(sorted(ALLOWED_SNS_PROTOCOLS))}."
            )
            record_event(
                event_source="sns.amazonaws.com",
                event_name="Subscribe",
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="EXPLICIT_DENY",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="InvalidParameter",
                error_message=err_msg,
                trace_id=trace_id,
            )
            return _xml_error("InvalidParameter", err_msg, "sim-sns-proto", status_code=400)

    # Intercept Lambda invocations so aws lambda invoke / boto3 never hangs on Docker
    if is_lambda_invoke and lambda_fn_name:
        try:
            payload_obj = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            payload_obj = {"raw": body.decode("utf-8", errors="replace")}
        inv_type = headers.get("x-amz-invocation-type", "RequestResponse")
        if inv_type not in ("RequestResponse", "Event", "DryRun"):
            return _invalid_request(
                f"Invalid X-Amz-Invocation-Type '{inv_type}'. Must be RequestResponse, Event, or DryRun.",
                protocol="json",
            )
        try:
            sim_res = invoke_lambda_simulated(
                region=region,
                function_name=lambda_fn_name,
                payload=payload_obj,
                invocation_type=inv_type,
            )
        except ClientError as exc:
            err_code = exc.response.get("Error", {}).get("Code", "ResourceNotFoundException")
            err_msg = exc.response.get("Error", {}).get("Message", str(exc))
            status = 404 if "NotFound" in err_code else 400
            record_event(
                event_source="lambda.amazonaws.com",
                event_name="Invoke",
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="ALLOWED",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code=err_code,
                error_message=err_msg,
                trace_id=trace_id,
            )
            return Response(
                content=json.dumps({"message": err_msg}),
                status_code=status,
                media_type="application/json",
                headers={"x-amzn-errortype": err_code},
            )
        record_event(
            event_source="lambda.amazonaws.com",
            event_name="Invoke",
            aws_region=region,
            principal_arn=principal_arn,
            resource_arn=resource_arn,
            decision="ALLOWED",
            source_ip=source_ip,
            user_agent=user_agent,
            request_source="cli",
            trace_id=trace_id,
        )
        inv_headers = {
            "x-amzn-requestid": sim_res["requestId"],
            "x-amz-executed-version": "$LATEST",
            "X-Sim-Trace-Id": trace_id or "",
            "X-Sim-Decision": decision,
        }
        if sim_res.get("functionError"):
            inv_headers["x-amz-function-error"] = sim_res["functionError"]
        if sim_res["statusCode"] == 204:
            return Response(content=b"", status_code=204, headers=inv_headers)
        return Response(
            content=json.dumps(sim_res["payload"]),
            status_code=sim_res["statusCode"],
            media_type="application/json",
            headers=inv_headers,
        )

    # Intercept EC2 Placement Groups (Moto 5.2.7 raises NotImplementedError)
    if service == "ec2" and event_name.lower() in (
        "createplacementgroup",
        "describeplacementgroups",
        "deleteplacementgroup",
    ):
        act_l = event_name.lower()
        rid = trace_id or f"sim-ec2-pg-{act_l}"
        esc_rid = saxutils.escape(rid)
        pg_headers = {"X-Sim-Trace-Id": trace_id or "", "X-Sim-Decision": decision}
        if act_l == "createplacementgroup":
            gname = form_ci.get("groupname", "").strip()
            strategy = (form_ci.get("strategy") or "cluster").strip()
            if not _valid_pg_name(gname):
                msg = "Invalid GroupName for CreatePlacementGroup."
                record_event(
                    event_source="ec2.amazonaws.com",
                    event_name=event_name,
                    aws_region=region,
                    principal_arn=principal_arn,
                    resource_arn=resource_arn,
                    decision="ALLOWED",
                    source_ip=source_ip,
                    user_agent=user_agent,
                    request_source="cli",
                    error_code="InvalidParameterValue",
                    error_message=msg,
                    trace_id=trace_id,
                )
                return _xml_error("InvalidParameterValue", msg, rid, status_code=400)
            if strategy not in _VALID_PG_STRATEGIES:
                msg = f"Invalid placement group strategy '{strategy}'. Must be one of: cluster, spread, partition."
                record_event(
                    event_source="ec2.amazonaws.com",
                    event_name=event_name,
                    aws_region=region,
                    principal_arn=principal_arn,
                    resource_arn=resource_arn,
                    decision="ALLOWED",
                    source_ip=source_ip,
                    user_agent=user_agent,
                    request_source="cli",
                    error_code="InvalidParameterValue",
                    error_message=msg,
                    trace_id=trace_id,
                )
                return _xml_error("InvalidParameterValue", msg, rid, status_code=400)
            pg = db_create_placement_group(region, gname, strategy)
            if pg is None:
                msg = f"The placement group '{gname}' already exists."
                record_event(
                    event_source="ec2.amazonaws.com",
                    event_name=event_name,
                    aws_region=region,
                    principal_arn=principal_arn,
                    resource_arn=resource_arn,
                    decision="ALLOWED",
                    source_ip=source_ip,
                    user_agent=user_agent,
                    request_source="cli",
                    error_code="InvalidPlacementGroup.Duplicate",
                    error_message=msg,
                    trace_id=trace_id,
                )
                return _xml_error("InvalidPlacementGroup.Duplicate", msg, rid, status_code=400)
            record_event(
                event_source="ec2.amazonaws.com",
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=pg["arn"],
                decision="ALLOWED",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                request_params={"groupName": gname, "strategy": strategy},
                trace_id=trace_id,
            )
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<CreatePlacementGroupResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">'
                f"<requestId>{esc_rid}</requestId>"
                "<placementGroup>"
                f"<groupName>{saxutils.escape(pg['groupName'])}</groupName>"
                f"<strategy>{saxutils.escape(pg['strategy'])}</strategy>"
                f"<state>{saxutils.escape(pg['state'])}</state>"
                f"<groupId>{saxutils.escape(pg['groupId'])}</groupId>"
                "</placementGroup>"
                "</CreatePlacementGroupResponse>"
            )
            return Response(content=xml_body, status_code=200, media_type="application/xml", headers=pg_headers)

        if act_l == "describeplacementgroups":
            req_names = [
                v.strip()
                for k, vals in form_all.items()
                if (k.startswith("groupname.") or k.startswith("groupnames.member.") or k == "groupname")
                for v in vals
                if v.strip()
            ]
            req_ids = [
                v.strip()
                for k, vals in form_all.items()
                if (k.startswith("groupid.") or k.startswith("groupids.member."))
                for v in vals
                if v.strip()
            ]
            all_pgs = db_list_placement_groups(region)
            if req_names:
                by_name = {pg["groupName"]: pg for pg in all_pgs}
                missing = [n for n in req_names if n not in by_name]
                if missing:
                    msg = f"The placement group '{missing[0]}' is unknown."
                    record_event(
                        event_source="ec2.amazonaws.com",
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="ALLOWED",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidPlacementGroup.Unknown",
                        error_message=msg,
                        trace_id=trace_id,
                    )
                    return _xml_error("InvalidPlacementGroup.Unknown", msg, rid, status_code=400)
                matched = [by_name[n] for n in req_names]
            elif req_ids:
                by_id = {pg["groupId"]: pg for pg in all_pgs}
                missing = [gid for gid in req_ids if gid not in by_id]
                if missing:
                    msg = f"The placement group '{missing[0]}' is unknown."
                    record_event(
                        event_source="ec2.amazonaws.com",
                        event_name=event_name,
                        aws_region=region,
                        principal_arn=principal_arn,
                        resource_arn=resource_arn,
                        decision="ALLOWED",
                        source_ip=source_ip,
                        user_agent=user_agent,
                        request_source="cli",
                        error_code="InvalidPlacementGroup.Unknown",
                        error_message=msg,
                        trace_id=trace_id,
                    )
                    return _xml_error("InvalidPlacementGroup.Unknown", msg, rid, status_code=400)
                matched = [by_id[gid] for gid in req_ids]
                for pg in matched:
                    id_eval = evaluate_live_access(
                        principal_arn=principal_arn,
                        action="ec2:DescribePlacementGroups",
                        resource_arn=pg["arn"],
                        region=region,
                        context={"aws:SourceIp": source_ip},
                        source="cli",
                        session_record=session_record,
                        allow_root_implicit=True,
                        is_anonymous_or_external=(principal_arn == "anonymous"),
                    )
                    if id_eval.decision != "ALLOWED":
                        err_msg = (
                            f"User: {principal_arn} is not authorized to perform: ec2:DescribePlacementGroups "
                            f"on resource: {pg['arn']} because "
                            + (
                                "an explicit deny was matched in an applicable policy"
                                if id_eval.decision == "EXPLICIT_DENY"
                                else "no identity-based policy allows the action"
                            )
                        )
                        record_event(
                            event_source="ec2.amazonaws.com",
                            event_name=event_name,
                            aws_region=region,
                            principal_arn=principal_arn,
                            resource_arn=pg["arn"],
                            decision=id_eval.decision,
                            source_ip=source_ip,
                            user_agent=user_agent,
                            request_source="cli",
                            error_code="AccessDenied",
                            error_message=err_msg,
                            trace_id=id_eval.trace_id,
                        )
                        return _xml_access_denied(
                            "ec2:DescribePlacementGroups", pg["arn"], principal_arn, err_msg, id_eval.trace_id or rid
                        )
            else:
                matched = [
                    pg
                    for pg in all_pgs
                    if evaluate_live_access(
                        principal_arn=principal_arn,
                        action="ec2:DescribePlacementGroups",
                        resource_arn=pg["arn"],
                        region=region,
                        context={"aws:SourceIp": source_ip},
                        source="cli",
                        session_record=session_record,
                        record_trace=False,
                        allow_root_implicit=True,
                        is_anonymous_or_external=(principal_arn == "anonymous"),
                    ).decision
                    == "ALLOWED"
                ]
            record_event(
                event_source="ec2.amazonaws.com",
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="ALLOWED",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                trace_id=trace_id,
            )
            items_xml = "".join(_ec2_pg_xml_item(pg) for pg in matched)
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<DescribePlacementGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">'
                f"<requestId>{esc_rid}</requestId>"
                f"<placementGroupSet>{items_xml}</placementGroupSet>"
                "</DescribePlacementGroupsResponse>"
            )
            return Response(content=xml_body, status_code=200, media_type="application/xml", headers=pg_headers)

        # DeletePlacementGroup
        gname = form_ci.get("groupname", "").strip()
        if not _valid_pg_name(gname):
            msg = "Invalid GroupName for DeletePlacementGroup."
            record_event(
                event_source="ec2.amazonaws.com",
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="ALLOWED",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="InvalidParameterValue",
                error_message=msg,
                trace_id=trace_id,
            )
            return _xml_error("InvalidParameterValue", msg, rid, status_code=400)
        if not db_delete_placement_group(region, gname):
            msg = f"The placement group '{gname}' is unknown."
            record_event(
                event_source="ec2.amazonaws.com",
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="ALLOWED",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="InvalidPlacementGroup.Unknown",
                error_message=msg,
                trace_id=trace_id,
            )
            return _xml_error("InvalidPlacementGroup.Unknown", msg, rid, status_code=400)
        record_event(
            event_source="ec2.amazonaws.com",
            event_name=event_name,
            aws_region=region,
            principal_arn=principal_arn,
            resource_arn=resource_arn,
            decision="ALLOWED",
            source_ip=source_ip,
            user_agent=user_agent,
            request_source="cli",
            request_params={"groupName": gname},
            trace_id=trace_id,
        )
        xml_body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<DeletePlacementGroupResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">'
            f"<requestId>{esc_rid}</requestId>"
            "<return>true</return>"
            "</DeletePlacementGroupResponse>"
        )
        return Response(content=xml_body, status_code=200, media_type="application/xml", headers=pg_headers)

    # Reject unsupported TemplateURL on CloudFormation wire proxy
    if service == "cloudformation" and "templateurl" in form_ci:
        err_msg = "TemplateURL is not supported in this local simulator; pass TemplateBody instead."
        record_event(
            event_source="cloudformation.amazonaws.com",
            event_name=event_name,
            aws_region=region,
            principal_arn=principal_arn,
            resource_arn=resource_arn,
            decision="ALLOWED",
            source_ip=source_ip,
            user_agent=user_agent,
            request_source="cli",
            error_code="ValidationError",
            error_message=err_msg,
            trace_id=trace_id,
        )
        return _xml_error("ValidationError", err_msg, trace_id or "sim-cfn-tpl-url", status_code=400)

    # Validate CloudFormation TemplateBody strictly before forwarding to Moto
    if (
        service == "cloudformation"
        and event_name.lower()
        in (
            "validatetemplate",
            "createstack",
            "updatestack",
            "createchangeset",
            "createstackset",
            "updatestackset",
        )
        and "templatebody" in form_ci
    ):
        try:
            parsed_tpl, tpl_err = _safe_parse_template(form_ci["templatebody"])
        except HTTPException as exc:
            parsed_tpl, tpl_err = None, str(exc.detail)
        if tpl_err or parsed_tpl is None:
            err_msg = tpl_err or "Invalid CloudFormation template"
            record_event(
                event_source="cloudformation.amazonaws.com",
                event_name=event_name,
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=resource_arn,
                decision="ALLOWED",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code="ValidationError",
                error_message=err_msg,
                trace_id=trace_id,
            )
            return _xml_error("ValidationError", err_msg, trace_id or "sim-cfn-val", status_code=400)

    # Forward request to internal Moto Server
    fwd_headers = {
        k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP_HEADERS
    }
    fwd_headers["host"] = settings.moto_url.replace("http://", "").replace("https://", "")

    qs = request.url.query
    if is_s3 and s3_norm_path is not None:
        fwd_path = s3_norm_path
    elif service == "lambda" and norm_rest_path is not None:
        fwd_path = norm_rest_path
    else:
        fwd_path = path
    moto_target_url = f"{settings.moto_url}{fwd_path}" + (f"?{qs}" if qs else "")

    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.request(
            method=method,
            url=moto_target_url,
            headers=fwd_headers,
            content=body,
        )

    if event_name:
        err_code = f"HTTP_{resp.status_code}" if resp.status_code >= 400 else None
        if copy_source_arn:
            record_event(
                event_source="s3.amazonaws.com",
                event_name="GetObject",
                aws_region=region,
                principal_arn=principal_arn,
                resource_arn=copy_source_arn,
                decision="ALLOWED",
                source_ip=source_ip,
                user_agent=user_agent,
                request_source="cli",
                error_code=err_code,
                trace_id=copy_source_trace_id,
            )
        record_event(
            event_source=event_source,
            event_name=event_name,
            aws_region=region,
            principal_arn=principal_arn,
            resource_arn=resource_arn,
            decision="ALLOWED",
            source_ip=source_ip,
            user_agent=user_agent,
            request_source="cli",
            error_code=err_code,
            trace_id=trace_id,
        )

    resp_headers = {
        k: v
        for k, v in resp.headers.items()
        if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")
    }

    # Harden S3 object GET responses against content-sniffing / active MIME XSS
    if is_s3 and method == "GET" and s3_has_key:
        _set_header_ci(resp_headers, "X-Content-Type-Options", "nosniff")
        raw_ct = next((v for k, v in resp_headers.items() if k.lower() == "content-type"), "")
        base_ct = raw_ct.split(";", 1)[0].strip().lower()
        if base_ct in _ACTIVE_MIME_TYPES:
            _set_header_ci(resp_headers, "Content-Disposition", "attachment")

    resp_content = resp.content
    # Mirror S3 request payment state on wire proxy (Moto 5.2.7 omits Payer XML)
    if is_s3 and 200 <= resp.status_code < 300:
        s3_bucket_name = urllib.parse.unquote(fwd_path.lstrip("/").split("/", 1)[0])
        if event_name == "GetBucketRequestPayment" and method == "GET" and s3_bucket_name:
            payer = get_s3_request_payment(s3_bucket_name)
            if payer not in _VALID_REQUEST_PAYMENT_PAYERS:
                payer = "BucketOwner"
            resp_content = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<RequestPaymentConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                f"<Payer>{payer}</Payer>"
                "</RequestPaymentConfiguration>"
            ).encode("utf-8")
            _set_header_ci(resp_headers, "Content-Type", "application/xml")
        elif (
            event_name == "PutBucketRequestPayment"
            and method == "PUT"
            and s3_bucket_name
            and req_payment_payer in _VALID_REQUEST_PAYMENT_PAYERS
        ):
            set_s3_request_payment(s3_bucket_name, req_payment_payer)
        elif event_name == "DeleteBucket" and method == "DELETE" and s3_bucket_name:
            delete_s3_request_payment(s3_bucket_name)
    if (
        service == "logs"
        and logs_op.lower() == "startquery"
        and 200 <= resp.status_code < 300
        and logs_start_query_groups
    ):
        try:
            sq_data = json.loads(resp_content.decode("utf-8"))
            sq_id = sq_data.get("queryId") if isinstance(sq_data, dict) else None
            if not isinstance(sq_id, str) or not sq_id.strip():
                raise ValueError("Missing queryId in Logs StartQuery response")
            save_cw_insights_query(sq_id.strip(), region, principal_arn, logs_start_query_groups)
        except Exception as exc:
            return _json_access_denied(
                f"Failed to persist Logs Insights query ownership metadata; failing closed ({type(exc).__name__}).",
                target or service,
                status_code=500,
            )

    if (
        service == "ssm"
        and ssm_op in _SSM_READ_OPS
        and not ssm_with_decryption
        and 200 <= resp.status_code < 300
    ):
        resp_content = _redact_ssm_response(ssm_op, resp_content)

    if (
        service == "sns"
        and event_name.lower() in _SNS_REDACT_OPS
        and 200 <= resp.status_code < 300
    ):
        sanitized_sns = _redact_sns_platform_app_xml(resp_content)
        if sanitized_sns is None:
            return _xml_error(
                "InternalFailure",
                "Failed to sanitize SNS platform application response.",
                trace_id or "sim-sns-redact",
                status_code=500,
            )
        resp_content = sanitized_sns

    if (
        service == "budgets"
        and budgets_op == "describebudgets"
        and 200 <= resp.status_code < 300
    ):
        try:
            db_data = json.loads(
                resp_content.decode("utf-8"), parse_constant=_reject_json_constant
            )
            if not isinstance(db_data, dict):
                raise ValueError("DescribeBudgets response must be an object")
            raw_list = db_data.get("Budgets", [])
            if not isinstance(raw_list, list):
                raise ValueError("DescribeBudgets Budgets must be a list")
        except Exception:
            fail_headers = {
                "x-amzn-errortype": "InternalFailure",
                "X-Sim-Trace-Id": trace_id or "",
                "X-Sim-Decision": decision,
            }
            return Response(
                content=json.dumps({"Budgets": []}),
                status_code=502,
                media_type="application/x-amz-json-1.1",
                headers=fail_headers,
            )
        filtered_budgets: list[dict[str, Any]] = []
        for b in raw_list:
            if not isinstance(b, dict):
                continue
            bname = b.get("BudgetName")
            if (
                not isinstance(bname, str)
                or not _BUDGET_NAME_RE.fullmatch(bname)
                or ".." in bname
            ):
                continue
            item_arn = f"arn:aws:budgets::{settings.account_id}:budget/{bname}"
            item_eval = evaluate_live_access(
                principal_arn=principal_arn,
                action="budgets:ViewBudget",
                resource_arn=item_arn,
                region="us-east-1",
                context={"aws:SourceIp": source_ip},
                source="cli",
                session_record=session_record,
                record_trace=False,
                allow_root_implicit=True,
                is_anonymous_or_external=(principal_arn == "anonymous"),
            )
            if item_eval.decision == "ALLOWED":
                filtered_budgets.append(b)
        out_payload: dict[str, Any] = {"Budgets": filtered_budgets}
        if "NextToken" in db_data and db_data["NextToken"] is not None:
            out_payload["NextToken"] = db_data["NextToken"]
        resp_content = json.dumps(out_payload).encode("utf-8")

    resp_headers["X-Sim-Trace-Id"] = trace_id or ""
    resp_headers["X-Sim-Decision"] = decision
    return Response(content=resp_content, status_code=resp.status_code, headers=resp_headers)
