from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ..config import CURATED_AMIS, INSTANCE_TYPES, SUPPORTED_REGIONS, settings
from ..db import check_sqlite_ok, get_conn, list_placement_groups as db_list_placement_groups, list_traces
from ..iam_collector import evaluate_live_access, parse_principal
from ..moto_client import boto_client
from ..scenarios import get_active_scenario_state
from ..snapshots import (
    delete_saved_snapshot,
    export_snapshot,
    full_reset,
    get_saved_snapshot,
    import_snapshot,
    list_saved_snapshots,
)
from ..cloudtrail import get_event_stats, record_event
import httpx

router = APIRouter(prefix="/api", tags=["system"])


def get_req_principal(request: Request) -> str:
    return request.headers.get("x-sim-principal-arn") or settings.root_arn


def get_req_region(request: Request) -> str:
    reg = request.headers.get("x-sim-region") or settings.default_region
    valid = {r["code"] for r in SUPPORTED_REGIONS}
    return reg if reg in valid else settings.default_region


def _can_access(principal: str, action: str, resource_arn: str, region: str) -> bool:
    """Fail-closed IAM check for read-only dashboard/search aggregation (no trace spam)."""
    try:
        res = evaluate_live_access(
            principal_arn=principal,
            action=action,
            resource_arn=resource_arn,
            region=region,
            source="console",
            record_trace=False,
            allow_root_implicit=(principal == settings.root_arn),
        )
        return res.decision == "ALLOWED"
    except Exception:
        return False


@router.get("/health")
async def health(request: Request) -> dict[str, Any]:
    moto_ok = False
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            r = await client.get(f"{settings.moto_url}/moto-api/")
            moto_ok = r.status_code < 500
    except Exception:
        moto_ok = False
    sqlite_ok = check_sqlite_ok()
    return {
        "status": "ok" if (moto_ok and sqlite_ok) else "degraded",
        "version": request.app.version,
        "motoReachable": moto_ok,
        "sqliteOk": sqlite_ok,
        "accountId": settings.account_id,
        "defaultRegion": settings.default_region,
        "endpointUrl": settings.public_endpoint_url,
        "services": [
            "iam",
            "sts",
            "s3",
            "vpc",
            "ec2",
            "elbv2",
            "autoscaling",
            "kms",
            "lambda",
            "dynamodb",
            "apigateway",
            "sqs",
            "sns",
            "events",
            "cloudwatch",
            "secretsmanager",
            "ssm",
            "cloudformation",
            "route53",
            "rds",
            "ecr",
            "ecs",
            "cognito-idp",
            "budgets",
            "ce",
            "cloudtrail",
        ],
    }


@router.get("/meta")
async def meta(request: Request) -> dict[str, Any]:
    region = get_req_region(request)
    principal = get_req_principal(request)
    p_type, p_name = parse_principal(principal)
    return {
        "accountId": settings.account_id,
        "rootArn": settings.root_arn,
        "defaultRegion": settings.default_region,
        "regions": SUPPORTED_REGIONS,
        "amis": CURATED_AMIS,
        "instanceTypes": INSTANCE_TYPES,
        "endpointUrl": settings.public_endpoint_url,
        "activePrincipal": {"arn": principal, "type": p_type, "name": p_name},
        "activeRegion": region,
        "cliSnippet": (
            f"export AWS_ENDPOINT_URL={settings.public_endpoint_url}\n"
            f"export AWS_ACCESS_KEY_ID={settings.access_key}\n"
            f"export AWS_SECRET_ACCESS_KEY={settings.secret_key}\n"
            f"export AWS_DEFAULT_REGION={region}\n"
            f"export AWS_CONFIG_FILE=/dev/null\n"
            f"export AWS_SHARED_CREDENTIALS_FILE=/dev/null"
        ),
        "activeScenario": get_active_scenario_state(),
        "cloudtrailStats": get_event_stats(),
    }


@router.get("/dashboard")
async def dashboard(request: Request) -> dict[str, Any]:
    region = get_req_region(request)
    principal = get_req_principal(request)
    acct = settings.account_id
    counts = {
        "iamUsers": 0,
        "iamGroups": 0,
        "iamRoles": 0,
        "iamPolicies": 0,
        "iamIdentityProviders": 0,
        "iamInstanceProfiles": 0,
        "s3Buckets": 0,
        "s3AccessPoints": 0,
        "s3StorageLens": 0,
        "vpcs": 0,
        "ec2Instances": 0,
        "ec2Running": 0,
        "securityGroups": 0,
        "egressOnlyIgws": 0,
        "dhcpOptions": 0,
        "prefixLists": 0,
        "vpcEndpoints": 0,
        "transitGateways": 0,
        "vpnConnections": 0,
        "flowLogs": 0,
        "launchTemplates": 0,
        "amis": 0,
        "placementGroups": 0,
        "networkInterfaces": 0,
        "loadBalancers": 0,
        "targetGroups": 0,
        "autoScalingGroups": 0,
        "kmsKeys": 0,
        "lambdaFunctions": 0,
        "lambdaLayers": 0,
        "lambdaEventSourceMappings": 0,
        "dynamoTables": 0,
        "apiGateways": 0,
        "sqsQueues": 0,
        "snsTopics": 0,
        "eventRules": 0,
        "logGroups": 0,
        "cwAlarms": 0,
        "cwDashboards": 0,
        "secrets": 0,
        "ssmParameters": 0,
        "cfnStacks": 0,
        "cfnStackSets": 0,
        "cfnExports": 0,
        "hostedZones": 0,
        "rdsInstances": 0,
        "rdsClusters": 0,
        "rdsSubnetGroups": 0,
        "ecrRepos": 0,
        "ecsClusters": 0,
        "cognitoPools": 0,
    }
    try:
        iam_res = f"arn:aws:iam::{acct}:*"
        iam = boto_client("iam")
        if _can_access(principal, "iam:ListUsers", iam_res, region):
            counts["iamUsers"] = len(iam.list_users().get("Users", []))
        if _can_access(principal, "iam:ListGroups", iam_res, region):
            counts["iamGroups"] = len(iam.list_groups().get("Groups", []))
        if _can_access(principal, "iam:ListRoles", iam_res, region):
            counts["iamRoles"] = len(iam.list_roles().get("Roles", []))
        if _can_access(principal, "iam:ListPolicies", iam_res, region):
            counts["iamPolicies"] = len(iam.list_policies(Scope="Local").get("Policies", []))
        if _can_access(principal, "iam:ListOpenIDConnectProviders", iam_res, region):
            counts["iamIdentityProviders"] += len(
                iam.list_open_id_connect_providers().get("OpenIDConnectProviderList", [])
            )
        if _can_access(principal, "iam:ListSAMLProviders", iam_res, region):
            counts["iamIdentityProviders"] += len(
                iam.list_saml_providers().get("SAMLProviderList", [])
            )
        if _can_access(principal, "iam:ListInstanceProfiles", iam_res, region):
            counts["iamInstanceProfiles"] = len(
                iam.list_instance_profiles().get("InstanceProfiles", [])
            )
    except Exception:
        pass
    try:
        if _can_access(principal, "s3:ListAllMyBuckets", "arn:aws:s3:::*", region):
            s3 = boto_client("s3", region=region)
            counts["s3Buckets"] = len(s3.list_buckets().get("Buckets", []))
    except Exception:
        pass
    try:
        s3c_reg = boto_client("s3control", region=region)
        if _can_access(principal, "s3:ListAccessPoints", f"arn:aws:s3:{region}:{acct}:accesspoint/*", region):
            counts["s3AccessPoints"] = len(s3c_reg.list_access_points(AccountId=acct).get("AccessPointList", []))
    except Exception:
        pass
    try:
        s3c_global = boto_client("s3control", region="us-east-1")
        if _can_access(principal, "s3:ListStorageLensConfigurations", f"arn:aws:s3:us-east-1:{acct}:storage-lens/*", "us-east-1"):
            counts["s3StorageLens"] = len(
                s3c_global.list_storage_lens_configurations(AccountId=acct).get("StorageLensConfigurationList", [])
            )
    except Exception:
        pass
    try:
        ec2_res = f"arn:aws:ec2:{region}:{acct}:*"
        ec2 = boto_client("ec2", region=region)
        if _can_access(principal, "ec2:DescribeVpcs", ec2_res, region):
            counts["vpcs"] = len(ec2.describe_vpcs().get("Vpcs", []))
        if _can_access(principal, "ec2:DescribeSecurityGroups", ec2_res, region):
            counts["securityGroups"] = len(ec2.describe_security_groups().get("SecurityGroups", []))
        if _can_access(principal, "ec2:DescribeInstances", ec2_res, region):
            for res in ec2.describe_instances().get("Reservations", []):
                for inst in res.get("Instances", []):
                    state = inst.get("State", {}).get("Name")
                    if state != "terminated":
                        counts["ec2Instances"] += 1
                        if state == "running":
                            counts["ec2Running"] += 1
        if _can_access(principal, "ec2:DescribeLaunchTemplates", ec2_res, region):
            counts["launchTemplates"] = len(ec2.describe_launch_templates().get("LaunchTemplates", []))
        if _can_access(principal, "ec2:DescribeImages", ec2_res, region):
            imgs = ec2.describe_images(Owners=["self"]).get("Images", [])
            counts["amis"] = sum(1 for img in imgs if img.get("OwnerId") == acct)
        if _can_access(principal, "ec2:DescribePlacementGroups", ec2_res, region):
            counts["placementGroups"] = sum(
                1
                for pg in db_list_placement_groups(region)
                if _can_access(principal, "ec2:DescribePlacementGroups", pg["arn"], region)
            )
        if _can_access(principal, "ec2:DescribeNetworkInterfaces", ec2_res, region):
            counts["networkInterfaces"] = len(ec2.describe_network_interfaces().get("NetworkInterfaces", []))
        if _can_access(principal, "ec2:DescribeEgressOnlyInternetGateways", ec2_res, region):
            counts["egressOnlyIgws"] = len(ec2.describe_egress_only_internet_gateways().get("EgressOnlyInternetGateways", []))
        if _can_access(principal, "ec2:DescribeDhcpOptions", ec2_res, region):
            counts["dhcpOptions"] = len(ec2.describe_dhcp_options().get("DhcpOptions", []))
        if _can_access(principal, "ec2:DescribeManagedPrefixLists", ec2_res, region):
            pls = ec2.describe_managed_prefix_lists().get("PrefixLists", [])
            counts["prefixLists"] = sum(
                1 for p in pls if p.get("OwnerId") == acct and p.get("State") != "delete-complete"
            )
        if _can_access(principal, "ec2:DescribeVpcEndpoints", ec2_res, region):
            counts["vpcEndpoints"] = sum(
                1 for e in ec2.describe_vpc_endpoints().get("VpcEndpoints", []) if e.get("State") != "deleted"
            )
        if _can_access(principal, "ec2:DescribeTransitGateways", ec2_res, region):
            counts["transitGateways"] = sum(
                1 for t in ec2.describe_transit_gateways().get("TransitGateways", []) if t.get("State") != "deleted"
            )
        if _can_access(principal, "ec2:DescribeVpnConnections", ec2_res, region):
            counts["vpnConnections"] = sum(
                1 for v in ec2.describe_vpn_connections().get("VpnConnections", []) if v.get("State") != "deleted"
            )
        if _can_access(principal, "ec2:DescribeFlowLogs", ec2_res, region):
            counts["flowLogs"] = len(ec2.describe_flow_logs().get("FlowLogs", []))
    except Exception:
        pass
    try:
        elb_res = f"arn:aws:elasticloadbalancing:{region}:{acct}:*"
        elbv2 = boto_client("elbv2", region=region)
        if _can_access(principal, "elasticloadbalancing:DescribeLoadBalancers", elb_res, region):
            counts["loadBalancers"] = len(elbv2.describe_load_balancers().get("LoadBalancers", []))
        if _can_access(principal, "elasticloadbalancing:DescribeTargetGroups", elb_res, region):
            counts["targetGroups"] = len(elbv2.describe_target_groups().get("TargetGroups", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "autoscaling:DescribeAutoScalingGroups", f"arn:aws:autoscaling:{region}:{acct}:autoScalingGroup:*", region):
            asg = boto_client("autoscaling", region=region)
            counts["autoScalingGroups"] = len(asg.describe_auto_scaling_groups().get("AutoScalingGroups", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "kms:ListKeys", f"arn:aws:kms:{region}:{acct}:*", region):
            kms = boto_client("kms", region=region)
            counts["kmsKeys"] = len(kms.list_keys().get("Keys", []))
    except Exception:
        pass
    try:
        lam = boto_client("lambda", region=region)
        if _can_access(principal, "lambda:ListFunctions", f"arn:aws:lambda:{region}:{acct}:function:*", region):
            counts["lambdaFunctions"] = len(lam.list_functions().get("Functions", []))
        if _can_access(principal, "lambda:ListLayers", f"arn:aws:lambda:{region}:{acct}:layer:*", region):
            counts["lambdaLayers"] = len(lam.list_layers().get("Layers", []))
        if _can_access(principal, "lambda:ListEventSourceMappings", f"arn:aws:lambda:{region}:{acct}:event-source-mapping:*", region):
            counts["lambdaEventSourceMappings"] = len(lam.list_event_source_mappings().get("EventSourceMappings", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "dynamodb:ListTables", f"arn:aws:dynamodb:{region}:{acct}:table/*", region):
            ddb = boto_client("dynamodb", region=region)
            counts["dynamoTables"] = len(ddb.list_tables().get("TableNames", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "apigateway:GET", f"arn:aws:apigateway:{region}::/restapis", region):
            apigw = boto_client("apigateway", region=region)
            counts["apiGateways"] = len(apigw.get_rest_apis().get("items", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "sqs:ListQueues", f"arn:aws:sqs:{region}:{acct}:*", region):
            sqs = boto_client("sqs", region=region)
            counts["sqsQueues"] = len(sqs.list_queues().get("QueueUrls", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "sns:ListTopics", f"arn:aws:sns:{region}:{acct}:*", region):
            sns = boto_client("sns", region=region)
            counts["snsTopics"] = len(sns.list_topics().get("Topics", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "events:ListRules", f"arn:aws:events:{region}:{acct}:*", region):
            eb = boto_client("events", region=region)
            counts["eventRules"] = len(eb.list_rules(EventBusName="default").get("Rules", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "logs:DescribeLogGroups", f"arn:aws:logs:{region}:{acct}:*", region):
            logs = boto_client("logs", region=region)
            counts["logGroups"] = len(logs.describe_log_groups().get("logGroups", []))
    except Exception:
        pass
    try:
        cw = boto_client("cloudwatch", region=region)
        if _can_access(principal, "cloudwatch:DescribeAlarms", f"arn:aws:cloudwatch:{region}:{acct}:alarm:*", region):
            counts["cwAlarms"] = len(cw.describe_alarms().get("MetricAlarms", []))
        if _can_access(principal, "cloudwatch:ListDashboards", f"arn:aws:cloudwatch::{acct}:dashboard/*", region):
            counts["cwDashboards"] = len(cw.list_dashboards().get("DashboardEntries", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "secretsmanager:ListSecrets", f"arn:aws:secretsmanager:{region}:{acct}:secret:*", region):
            sm = boto_client("secretsmanager", region=region)
            counts["secrets"] = len(sm.list_secrets().get("SecretList", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "ssm:DescribeParameters", f"arn:aws:ssm:{region}:{acct}:parameter/*", region):
            ssm = boto_client("ssm", region=region)
            counts["ssmParameters"] = len(ssm.describe_parameters().get("Parameters", []))
    except Exception:
        pass
    try:
        cfn = boto_client("cloudformation", region=region)
        if _can_access(principal, "cloudformation:ListStacks", f"arn:aws:cloudformation:{region}:{acct}:stack/*", region):
            counts["cfnStacks"] = len(
                [
                    s
                    for s in cfn.list_stacks().get("StackSummaries", [])
                    if s.get("StackStatus") != "DELETE_COMPLETE"
                ]
            )
        if _can_access(principal, "cloudformation:ListStackSets", f"arn:aws:cloudformation:{region}:{acct}:stackset/*", region):
            counts["cfnStackSets"] = len(
                cfn.list_stack_sets(Status="ACTIVE").get("Summaries", [])
            )
        if _can_access(principal, "cloudformation:ListExports", f"arn:aws:cloudformation:{region}:{acct}:*", region):
            counts["cfnExports"] = len(
                cfn.list_exports().get("Exports", [])
            )
    except Exception:
        pass
    try:
        if _can_access(principal, "route53:ListHostedZones", "arn:aws:route53:::hostedzone/*", "us-east-1"):
            r53 = boto_client("route53", region="us-east-1")
            counts["hostedZones"] = len(r53.list_hosted_zones().get("HostedZones", []))
    except Exception:
        pass
    try:
        rds = boto_client("rds", region=region)
        if _can_access(principal, "rds:DescribeDBInstances", f"arn:aws:rds:{region}:{acct}:db:*", region):
            counts["rdsInstances"] = len(rds.describe_db_instances().get("DBInstances", []))
        if _can_access(principal, "rds:DescribeDBClusters", f"arn:aws:rds:{region}:{acct}:cluster:*", region):
            counts["rdsClusters"] = len(rds.describe_db_clusters().get("DBClusters", []))
        if _can_access(principal, "rds:DescribeDBSubnetGroups", f"arn:aws:rds:{region}:{acct}:subgrp:*", region):
            counts["rdsSubnetGroups"] = len(rds.describe_db_subnet_groups().get("DBSubnetGroups", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "ecr:DescribeRepositories", f"arn:aws:ecr:{region}:{acct}:repository/*", region):
            ecr = boto_client("ecr", region=region)
            counts["ecrRepos"] = len(ecr.describe_repositories().get("repositories", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "ecs:ListClusters", f"arn:aws:ecs:{region}:{acct}:*", region):
            ecs = boto_client("ecs", region=region)
            counts["ecsClusters"] = len(ecs.list_clusters().get("clusterArns", []))
    except Exception:
        pass
    try:
        if _can_access(principal, "cognito-idp:ListUserPools", f"arn:aws:cognito-idp:{region}:{acct}:userpool/*", region):
            cog = boto_client("cognito-idp", region=region)
            counts["cognitoPools"] = len(cog.list_user_pools(MaxResults=60).get("UserPools", []))
    except Exception:
        pass

    return {
        "region": region,
        "accountId": settings.account_id,
        "counts": counts,
        "cloudtrailStats": get_event_stats(),
        "recentTraces": list_traces(limit=5),
        "activeScenario": get_active_scenario_state(),
    }


@router.get("/search")
async def unified_search(q: str = Query("", max_length=128), request: Request = None) -> dict[str, Any]:
    query = q.strip().lower()
    region = get_req_region(request) if request else settings.default_region
    principal = get_req_principal(request) if request else settings.root_arn
    acct = settings.account_id
    allow_kw = len(query) >= 3
    resources: list[dict[str, str]] = []
    if len(query) >= 1:
        try:
            iam_res = f"arn:aws:iam::{acct}:*"
            iam = boto_client("iam")
            if _can_access(principal, "iam:ListUsers", iam_res, region):
                for u in iam.list_users().get("Users", []):
                    if query in u["UserName"].lower() or (allow_kw and query in "user"):
                        resources.append({"type": "IAM User", "name": u["UserName"], "arn": u["Arn"], "href": f"/iam/users/{u['UserName']}"})
            if _can_access(principal, "iam:ListGroups", iam_res, region):
                for g in iam.list_groups().get("Groups", []):
                    if query in g["GroupName"].lower() or (allow_kw and query in "group"):
                        resources.append({"type": "IAM Group", "name": g["GroupName"], "arn": g["Arn"], "href": f"/iam/groups/{g['GroupName']}"})
            if _can_access(principal, "iam:ListRoles", iam_res, region):
                for r in iam.list_roles().get("Roles", []):
                    if query in r["RoleName"].lower() or (allow_kw and query in "role"):
                        resources.append({"type": "IAM Role", "name": r["RoleName"], "arn": r["Arn"], "href": f"/iam/roles/{r['RoleName']}"})
            if _can_access(principal, "iam:ListPolicies", iam_res, region):
                for p in iam.list_policies(Scope="Local").get("Policies", []):
                    if query in p["PolicyName"].lower():
                        resources.append({"type": "IAM Policy", "name": p["PolicyName"], "arn": p["Arn"], "href": "/iam/policies"})
            if _can_access(principal, "iam:ListOpenIDConnectProviders", iam_res, region):
                for p in iam.list_open_id_connect_providers().get("OpenIDConnectProviderList", []):
                    parn = p["Arn"]
                    pname = parn.split(":oidc-provider/", 1)[-1]
                    if query in pname.lower() or query in parn.lower() or (allow_kw and query in "iam identity provider oidc"):
                        resources.append({
                            "type": "IAM Identity Provider",
                            "name": pname,
                            "arn": parn,
                            "href": "/iam/identity-providers",
                        })
            if _can_access(principal, "iam:ListSAMLProviders", iam_res, region):
                for p in iam.list_saml_providers().get("SAMLProviderList", []):
                    parn = p["Arn"]
                    pname = parn.split(":saml-provider/", 1)[-1]
                    if query in pname.lower() or query in parn.lower() or (allow_kw and query in "iam identity provider saml"):
                        resources.append({
                            "type": "IAM Identity Provider",
                            "name": pname,
                            "arn": parn,
                            "href": "/iam/identity-providers",
                        })
            if _can_access(principal, "iam:ListInstanceProfiles", iam_res, region):
                for ip in iam.list_instance_profiles().get("InstanceProfiles", []):
                    ipname = ip.get("InstanceProfileName", "")
                    if query in ipname.lower() or (allow_kw and query in "iam instance profile"):
                        resources.append({
                            "type": "IAM Instance Profile",
                            "name": ipname,
                            "arn": ip["Arn"],
                            "href": "/iam/instance-profiles",
                        })
        except Exception:
            pass
        try:
            if _can_access(principal, "s3:ListAllMyBuckets", "arn:aws:s3:::*", region):
                s3 = boto_client("s3", region=region)
                for b in s3.list_buckets().get("Buckets", []):
                    if query in b["Name"].lower():
                        resources.append({"type": "S3 Bucket", "name": b["Name"], "arn": f"arn:aws:s3:::{b['Name']}", "href": f"/s3/buckets/{b['Name']}"})
        except Exception:
            pass
        try:
            if _can_access(principal, "s3:ListAccessPoints", f"arn:aws:s3:{region}:{acct}:accesspoint/*", region):
                s3c = boto_client("s3control", region=region)
                for ap in s3c.list_access_points(AccountId=acct).get("AccessPointList", []):
                    ap_name = ap.get("Name", "")
                    ap_bucket = ap.get("Bucket", "")
                    if query in ap_name.lower() or query in ap_bucket.lower() or (allow_kw and query in "s3 access point"):
                        resources.append({
                            "type": "S3 Access Point",
                            "name": ap_name,
                            "arn": ap.get("AccessPointArn") or f"arn:aws:s3:{region}:{acct}:accesspoint/{ap_name}",
                            "href": "/s3/access-points",
                        })
        except Exception:
            pass
        try:
            ec2_res = f"arn:aws:ec2:{region}:{acct}:*"
            ec2 = boto_client("ec2", region=region)
            if _can_access(principal, "ec2:DescribeVpcs", ec2_res, region):
                for v in ec2.describe_vpcs().get("Vpcs", []):
                    vname = next((t["Value"] for t in v.get("Tags", []) if t["Key"] == "Name"), v["VpcId"])
                    if query in v["VpcId"].lower() or query in vname.lower():
                        resources.append({"type": "VPC", "name": f"{vname} ({v['VpcId']})", "arn": f"arn:aws:ec2:{region}:{acct}:vpc/{v['VpcId']}", "href": "/vpc/vpcs"})
            if _can_access(principal, "ec2:DescribeInstances", ec2_res, region):
                for res in ec2.describe_instances().get("Reservations", []):
                    for inst in res.get("Instances", []):
                        iname = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), inst["InstanceId"])
                        if query in inst["InstanceId"].lower() or query in iname.lower():
                            resources.append({"type": "EC2 Instance", "name": f"{iname} ({inst['InstanceId']})", "arn": f"arn:aws:ec2:{region}:{acct}:instance/{inst['InstanceId']}", "href": "/ec2/instances"})
            if _can_access(principal, "ec2:DescribeLaunchTemplates", ec2_res, region):
                for lt in ec2.describe_launch_templates().get("LaunchTemplates", []):
                    lt_name = lt.get("LaunchTemplateName", "")
                    lt_id = lt.get("LaunchTemplateId", "")
                    if query in lt_name.lower() or query in lt_id.lower() or (allow_kw and query in "launch template"):
                        resources.append({"type": "EC2 Launch Template", "name": f"{lt_name} ({lt_id})", "arn": f"arn:aws:ec2:{region}:{acct}:launch-template/{lt_id}", "href": "/ec2/launch-templates"})
            if _can_access(principal, "ec2:DescribeImages", ec2_res, region):
                for img in ec2.describe_images(Owners=["self"]).get("Images", []):
                    if img.get("OwnerId") != acct:
                        continue
                    img_name = img.get("Name", "")
                    img_id = img.get("ImageId", "")
                    if query in img_name.lower() or query in img_id.lower() or (allow_kw and query in "ami image"):
                        resources.append({"type": "EC2 AMI", "name": f"{img_name} ({img_id})", "arn": f"arn:aws:ec2:{region}:{acct}:image/{img_id}", "href": "/ec2/amis"})
            if _can_access(principal, "ec2:DescribePlacementGroups", ec2_res, region):
                for pg in db_list_placement_groups(region):
                    if not _can_access(principal, "ec2:DescribePlacementGroups", pg["arn"], region):
                        continue
                    pg_name = pg["groupName"]
                    if query in pg_name.lower() or query in pg["groupId"].lower() or (allow_kw and query in "placement group"):
                        resources.append({"type": "EC2 Placement Group", "name": pg_name, "arn": pg["arn"], "href": "/ec2/placement-groups"})
            if _can_access(principal, "ec2:DescribeNetworkInterfaces", ec2_res, region):
                for eni in ec2.describe_network_interfaces().get("NetworkInterfaces", []):
                    eni_id = eni.get("NetworkInterfaceId", "")
                    desc = eni.get("Description", "")
                    if query in eni_id.lower() or query in desc.lower() or (allow_kw and query in "network interface"):
                        resources.append({"type": "Network Interface", "name": f"{eni_id}" + (f" ({desc})" if desc else ""), "arn": f"arn:aws:ec2:{region}:{acct}:network-interface/{eni_id}", "href": "/ec2/network-interfaces"})
            if _can_access(principal, "ec2:DescribeDhcpOptions", ec2_res, region):
                for dopt in ec2.describe_dhcp_options().get("DhcpOptions", []):
                    did = dopt.get("DhcpOptionsId", "")
                    dname = next((t["Value"] for t in dopt.get("Tags", []) if t["Key"] == "Name"), did)
                    if query in did.lower() or query in dname.lower() or (allow_kw and query in "dhcp option set"):
                        resources.append({"type": "DHCP Option Set", "name": f"{dname} ({did})" if dname != did else did, "arn": f"arn:aws:ec2:{region}:{acct}:dhcp-options/{did}", "href": "/vpc/dhcp-options"})
            if _can_access(principal, "ec2:DescribeManagedPrefixLists", ec2_res, region):
                for pl in ec2.describe_managed_prefix_lists().get("PrefixLists", []):
                    if pl.get("OwnerId") != acct or pl.get("State") == "delete-complete":
                        continue
                    pl_id = pl.get("PrefixListId", "")
                    pl_name = pl.get("PrefixListName", pl_id)
                    if query in pl_id.lower() or query in pl_name.lower() or (allow_kw and query in "prefix list"):
                        resources.append({"type": "Prefix List", "name": f"{pl_name} ({pl_id})", "arn": pl.get("PrefixListArn") or f"arn:aws:ec2:{region}:{acct}:prefix-list/{pl_id}", "href": "/vpc/prefix-lists"})
            if _can_access(principal, "ec2:DescribeVpcEndpoints", ec2_res, region):
                for ep in ec2.describe_vpc_endpoints().get("VpcEndpoints", []):
                    if ep.get("State") == "deleted":
                        continue
                    eid = ep.get("VpcEndpointId", "")
                    ename = next((t["Value"] for t in ep.get("Tags", []) if t["Key"] == "Name"), "")
                    svc = ep.get("ServiceName", "")
                    if query in eid.lower() or query in ename.lower() or query in svc.lower() or (allow_kw and query in "vpc endpoint"):
                        label = f"{ename} ({eid})" if ename else f"{svc} ({eid})"
                        resources.append({"type": "VPC Endpoint", "name": label, "arn": f"arn:aws:ec2:{region}:{acct}:vpc-endpoint/{eid}", "href": "/vpc/endpoints"})
            if _can_access(principal, "ec2:DescribeTransitGateways", ec2_res, region):
                for tgw in ec2.describe_transit_gateways().get("TransitGateways", []):
                    if tgw.get("State") == "deleted":
                        continue
                    tid = tgw.get("TransitGatewayId", "")
                    tname = next((t["Value"] for t in tgw.get("Tags", []) if t["Key"] == "Name"), tid)
                    if query in tid.lower() or query in tname.lower() or (allow_kw and query in "transit gateway"):
                        resources.append({"type": "Transit Gateway", "name": f"{tname} ({tid})" if tname != tid else tid, "arn": tgw.get("TransitGatewayArn") or f"arn:aws:ec2:{region}:{acct}:transit-gateway/{tid}", "href": "/vpc/transit-gateways"})
            if _can_access(principal, "ec2:DescribeVpnConnections", ec2_res, region):
                for vpn in ec2.describe_vpn_connections().get("VpnConnections", []):
                    if vpn.get("State") == "deleted":
                        continue
                    vid = vpn.get("VpnConnectionId", "")
                    vname = next((t["Value"] for t in vpn.get("Tags", []) if t["Key"] == "Name"), vid)
                    if query in vid.lower() or query in vname.lower() or (allow_kw and query in "vpn connection"):
                        resources.append({"type": "VPN Connection", "name": f"{vname} ({vid})" if vname != vid else vid, "arn": f"arn:aws:ec2:{region}:{acct}:vpn-connection/{vid}", "href": "/vpc/vpn-connections"})
            if _can_access(principal, "ec2:DescribeFlowLogs", ec2_res, region):
                for fl in ec2.describe_flow_logs().get("FlowLogs", []):
                    fid = fl.get("FlowLogId", "")
                    fname = next((t["Value"] for t in fl.get("Tags", []) if t["Key"] == "Name"), fid)
                    rid = fl.get("ResourceId", "")
                    if query in fid.lower() or query in fname.lower() or query in rid.lower() or (allow_kw and query in "flow log"):
                        resources.append({"type": "Flow Log", "name": f"{fname} ({fid})" if fname != fid else fid, "arn": f"arn:aws:ec2:{region}:{acct}:vpc-flow-log/{fid}", "href": "/vpc/flow-logs"})
        except Exception:
            pass
        try:
            elb_res = f"arn:aws:elasticloadbalancing:{region}:{acct}:*"
            elbv2 = boto_client("elbv2", region=region)
            if _can_access(principal, "elasticloadbalancing:DescribeLoadBalancers", elb_res, region):
                for lb in elbv2.describe_load_balancers().get("LoadBalancers", []):
                    lb_name = lb.get("LoadBalancerName", "")
                    if query in lb_name.lower() or (allow_kw and query in "load balancer"):
                        resources.append({"type": "Load Balancer", "name": lb_name, "arn": lb.get("LoadBalancerArn", ""), "href": "/ec2/load-balancers"})
            if _can_access(principal, "elasticloadbalancing:DescribeTargetGroups", elb_res, region):
                for tg in elbv2.describe_target_groups().get("TargetGroups", []):
                    tg_name = tg.get("TargetGroupName", "")
                    if query in tg_name.lower() or (allow_kw and query in "target group"):
                        resources.append({"type": "Target Group", "name": tg_name, "arn": tg.get("TargetGroupArn", ""), "href": "/ec2/target-groups"})
        except Exception:
            pass
        try:
            if _can_access(principal, "autoscaling:DescribeAutoScalingGroups", f"arn:aws:autoscaling:{region}:{acct}:autoScalingGroup:*", region):
                asg = boto_client("autoscaling", region=region)
                for g in asg.describe_auto_scaling_groups().get("AutoScalingGroups", []):
                    gname = g.get("AutoScalingGroupName", "")
                    if query in gname.lower() or (allow_kw and query in "auto scaling group"):
                        resources.append({"type": "Auto Scaling Group", "name": gname, "arn": g.get("AutoScalingGroupARN", ""), "href": "/ec2/auto-scaling-groups"})
        except Exception:
            pass
        try:
            if _can_access(principal, "kms:ListAliases", f"arn:aws:kms:{region}:{acct}:*", region):
                kms = boto_client("kms", region=region)
                for al in kms.list_aliases().get("Aliases", []):
                    if query in al["AliasName"].lower():
                        resources.append({"type": "KMS Alias", "name": al["AliasName"], "arn": al.get("AliasArn", ""), "href": "/kms"})
        except Exception:
            pass
        try:
            lam = boto_client("lambda", region=region)
            if _can_access(principal, "lambda:ListFunctions", f"arn:aws:lambda:{region}:{acct}:function:*", region):
                for fn in lam.list_functions().get("Functions", []):
                    fname = fn.get("FunctionName", "")
                    if query in fname.lower() or (allow_kw and query in "lambda"):
                        resources.append({"type": "Lambda Function", "name": fname, "arn": fn.get("FunctionArn", ""), "href": f"/lambda/functions/{fname}"})
            if _can_access(principal, "lambda:ListLayers", f"arn:aws:lambda:{region}:{acct}:layer:*", region):
                for layer in lam.list_layers().get("Layers", []):
                    lname = layer.get("LayerName", "")
                    if query in lname.lower() or (allow_kw and query in "lambda layer"):
                        resources.append({"type": "Lambda Layer", "name": lname, "arn": layer.get("LayerArn", ""), "href": "/lambda/layers"})
        except Exception:
            pass
        try:
            if _can_access(principal, "dynamodb:ListTables", f"arn:aws:dynamodb:{region}:{acct}:table/*", region):
                ddb = boto_client("dynamodb", region=region)
                for tname in ddb.list_tables().get("TableNames", []):
                    if query in tname.lower() or (allow_kw and query in "dynamodb"):
                        resources.append({"type": "DynamoDB Table", "name": tname, "arn": f"arn:aws:dynamodb:{region}:{acct}:table/{tname}", "href": f"/dynamodb/tables/{tname}"})
        except Exception:
            pass
        try:
            if _can_access(principal, "apigateway:GET", f"arn:aws:apigateway:{region}::/restapis", region):
                apigw = boto_client("apigateway", region=region)
                for api in apigw.get_rest_apis().get("items", []):
                    aname = api.get("name", "")
                    if query in aname.lower() or query in api.get("id", "").lower() or (allow_kw and query in "apigateway"):
                        resources.append({"type": "API Gateway", "name": f"{aname} ({api['id']})", "arn": f"arn:aws:apigateway:{region}::/restapis/{api['id']}", "href": f"/apigateway/apis/{api['id']}"})
        except Exception:
            pass
        try:
            if _can_access(principal, "sqs:ListQueues", f"arn:aws:sqs:{region}:{acct}:*", region):
                sqs = boto_client("sqs", region=region)
                for qurl in sqs.list_queues().get("QueueUrls", []):
                    qname = qurl.rstrip("/").rsplit("/", 1)[-1]
                    if query in qname.lower() or (allow_kw and query in "sqs"):
                        resources.append({"type": "SQS Queue", "name": qname, "arn": f"arn:aws:sqs:{region}:{acct}:{qname}", "href": f"/sqs/queues/{qname}"})
        except Exception:
            pass
        try:
            if _can_access(principal, "sns:ListTopics", f"arn:aws:sns:{region}:{acct}:*", region):
                sns = boto_client("sns", region=region)
                for topic in sns.list_topics().get("Topics", []):
                    tarn = topic["TopicArn"]
                    tname = tarn.rsplit(":", 1)[-1]
                    if query in tname.lower() or (allow_kw and query in "sns"):
                        resources.append({"type": "SNS Topic", "name": tname, "arn": tarn, "href": f"/sns/topics/{tname}"})
        except Exception:
            pass
        try:
            if _can_access(principal, "events:ListRules", f"arn:aws:events:{region}:{acct}:*", region):
                eb = boto_client("events", region=region)
                for rule in eb.list_rules(EventBusName="default").get("Rules", []):
                    rname = rule.get("Name", "")
                    if query in rname.lower() or (allow_kw and query in "eventbridge"):
                        resources.append({"type": "EventBridge Rule", "name": rname, "arn": rule.get("Arn", ""), "href": "/eventbridge"})
        except Exception:
            pass
        try:
            if _can_access(principal, "logs:DescribeLogGroups", f"arn:aws:logs:{region}:{acct}:*", region):
                logs = boto_client("logs", region=region)
                for lg in logs.describe_log_groups().get("logGroups", []):
                    lgname = lg.get("logGroupName", "")
                    if query in lgname.lower() or (allow_kw and query in "cloudwatch logs"):
                        resources.append({"type": "Log Group", "name": lgname, "arn": lg.get("arn") or f"arn:aws:logs:{region}:{acct}:log-group:{lgname}", "href": "/cloudwatch/logs"})
        except Exception:
            pass
        try:
            cw = boto_client("cloudwatch", region=region)
            if _can_access(principal, "cloudwatch:DescribeAlarms", f"arn:aws:cloudwatch:{region}:{acct}:alarm:*", region):
                for al in cw.describe_alarms().get("MetricAlarms", []):
                    aname = al.get("AlarmName", "")
                    if query in aname.lower() or (allow_kw and query in "cloudwatch alarm"):
                        resources.append({"type": "CloudWatch Alarm", "name": aname, "arn": al.get("AlarmArn", ""), "href": "/cloudwatch/alarms"})
            if _can_access(principal, "cloudwatch:ListDashboards", f"arn:aws:cloudwatch::{acct}:dashboard/*", region):
                for db in cw.list_dashboards().get("DashboardEntries", []):
                    dname = db.get("DashboardName", "")
                    darn = db.get("DashboardArn") or f"arn:aws:cloudwatch::{acct}:dashboard/{dname}"
                    if query in dname.lower() or (allow_kw and query in "cloudwatch dashboard"):
                        resources.append({"type": "CloudWatch Dashboard", "name": dname, "arn": darn, "href": "/cloudwatch/dashboards"})
        except Exception:
            pass
        try:
            if _can_access(principal, "secretsmanager:ListSecrets", f"arn:aws:secretsmanager:{region}:{acct}:secret:*", region):
                sm = boto_client("secretsmanager", region=region)
                for sec in sm.list_secrets().get("SecretList", []):
                    sname = sec.get("Name", "")
                    if query in sname.lower() or (allow_kw and query in "secretsmanager secret"):
                        resources.append({"type": "Secret", "name": sname, "arn": sec.get("ARN", ""), "href": "/secretsmanager"})
        except Exception:
            pass
        try:
            if _can_access(principal, "ssm:DescribeParameters", f"arn:aws:ssm:{region}:{acct}:parameter/*", region):
                ssm = boto_client("ssm", region=region)
                for param in ssm.describe_parameters().get("Parameters", []):
                    pname = param.get("Name", "")
                    if query in pname.lower() or (allow_kw and query in "ssm parameter"):
                        resources.append({"type": "SSM Parameter", "name": pname, "arn": f"arn:aws:ssm:{region}:{acct}:parameter/{pname.lstrip('/')}", "href": "/ssm"})
        except Exception:
            pass
        try:
            cfn = boto_client("cloudformation", region=region)
            if _can_access(principal, "cloudformation:ListStacks", f"arn:aws:cloudformation:{region}:{acct}:stack/*", region):
                for st in cfn.list_stacks().get("StackSummaries", []):
                    if st.get("StackStatus") == "DELETE_COMPLETE":
                        continue
                    stname = st.get("StackName", "")
                    if query in stname.lower() or (allow_kw and query in "cloudformation stack"):
                        resources.append({"type": "CloudFormation Stack", "name": stname, "arn": st.get("StackId", ""), "href": "/cloudformation"})
            if _can_access(principal, "cloudformation:ListStackSets", f"arn:aws:cloudformation:{region}:{acct}:stackset/*", region):
                for ss in cfn.list_stack_sets(Status="ACTIVE").get("Summaries", []):
                    ss_name = ss.get("StackSetName", "")
                    if query in ss_name.lower() or (allow_kw and query in "cloudformation stackset"):
                        resources.append({
                            "type": "CloudFormation StackSet",
                            "name": ss_name,
                            "arn": f"arn:aws:cloudformation:{region}:{acct}:stackset/{ss.get('StackSetId', ss_name)}",
                            "href": "/cloudformation/stacksets",
                        })
        except Exception:
            pass
        try:
            if _can_access(principal, "route53:ListHostedZones", "arn:aws:route53:::hostedzone/*", "us-east-1"):
                r53 = boto_client("route53", region="us-east-1")
                for hz in r53.list_hosted_zones().get("HostedZones", []):
                    hname = hz.get("Name", "")
                    hid = hz.get("Id", "").removeprefix("/hostedzone/")
                    if query in hname.lower() or query in hid.lower() or (allow_kw and query in "route53 hosted zone"):
                        resources.append({"type": "Route 53 Hosted Zone", "name": hname, "arn": f"arn:aws:route53:::hostedzone/{hid}", "href": f"/route53/zones/{hid}"})
        except Exception:
            pass
        try:
            rds = boto_client("rds", region=region)
            if _can_access(principal, "rds:DescribeDBInstances", f"arn:aws:rds:{region}:{acct}:db:*", region):
                for db in rds.describe_db_instances().get("DBInstances", []):
                    dbid = db.get("DBInstanceIdentifier", "")
                    if query in dbid.lower() or (allow_kw and query in "rds database instance"):
                        resources.append({"type": "RDS DB Instance", "name": dbid, "arn": db.get("DBInstanceArn") or f"arn:aws:rds:{region}:{acct}:db:{dbid}", "href": "/rds/databases"})
            if _can_access(principal, "rds:DescribeDBClusters", f"arn:aws:rds:{region}:{acct}:cluster:*", region):
                for cl in rds.describe_db_clusters().get("DBClusters", []):
                    cid = cl.get("DBClusterIdentifier", "")
                    if query in cid.lower() or (allow_kw and query in "rds aurora cluster database"):
                        resources.append({"type": "RDS DB Cluster", "name": cid, "arn": cl.get("DBClusterArn") or f"arn:aws:rds:{region}:{acct}:cluster:{cid}", "href": "/rds/databases?tab=clusters"})
            if _can_access(principal, "rds:DescribeDBSnapshots", f"arn:aws:rds:{region}:{acct}:snapshot:*", region):
                for sn in rds.describe_db_snapshots().get("DBSnapshots", []):
                    sid = sn.get("DBSnapshotIdentifier", "")
                    if query in sid.lower() or (allow_kw and query in "rds snapshot"):
                        resources.append({"type": "RDS DB Snapshot", "name": sid, "arn": sn.get("DBSnapshotArn") or f"arn:aws:rds:{region}:{acct}:snapshot:{sid}", "href": "/rds/snapshots"})
            if _can_access(principal, "rds:DescribeDBSubnetGroups", f"arn:aws:rds:{region}:{acct}:subgrp:*", region):
                for sg in rds.describe_db_subnet_groups().get("DBSubnetGroups", []):
                    sname = sg.get("DBSubnetGroupName", "")
                    if query in sname.lower() or (allow_kw and query in "rds subnet group"):
                        resources.append({"type": "RDS Subnet Group", "name": sname, "arn": sg.get("DBSubnetGroupArn") or f"arn:aws:rds:{region}:{acct}:subgrp:{sname}", "href": "/rds/subnet-groups"})
            if _can_access(principal, "rds:DescribeDBParameterGroups", f"arn:aws:rds:{region}:{acct}:pg:*", region):
                for pg in rds.describe_db_parameter_groups().get("DBParameterGroups", []):
                    pname = pg.get("DBParameterGroupName", "")
                    if query in pname.lower() or (allow_kw and query in "rds parameter group"):
                        resources.append({"type": "RDS Parameter Group", "name": pname, "arn": pg.get("DBParameterGroupArn") or f"arn:aws:rds:{region}:{acct}:pg:{pname}", "href": "/rds/parameter-groups"})
        except Exception:
            pass
        try:
            if _can_access(principal, "ecr:DescribeRepositories", f"arn:aws:ecr:{region}:{acct}:repository/*", region):
                ecr = boto_client("ecr", region=region)
                for repo in ecr.describe_repositories().get("repositories", []):
                    rname = repo.get("repositoryName", "")
                    if query in rname.lower() or (allow_kw and query in "ecr repository"):
                        resources.append({"type": "ECR Repository", "name": rname, "arn": repo.get("repositoryArn") or f"arn:aws:ecr:{region}:{acct}:repository/{rname}", "href": "/ecr"})
        except Exception:
            pass
        try:
            if _can_access(principal, "ecs:ListClusters", f"arn:aws:ecs:{region}:{acct}:*", region):
                ecs = boto_client("ecs", region=region)
                for carn in ecs.list_clusters().get("clusterArns", []):
                    cname = carn.rsplit("/", 1)[-1]
                    if query in cname.lower() or (allow_kw and query in "ecs cluster"):
                        resources.append({"type": "ECS Cluster", "name": cname, "arn": carn, "href": "/ecs"})
        except Exception:
            pass
        try:
            if _can_access(principal, "cognito-idp:ListUserPools", f"arn:aws:cognito-idp:{region}:{acct}:userpool/*", region):
                cog = boto_client("cognito-idp", region=region)
                for pool in cog.list_user_pools(MaxResults=60).get("UserPools", []):
                    pname = pool.get("Name", "")
                    pid = pool.get("Id", "")
                    if query in pname.lower() or query in pid.lower() or (allow_kw and query in "cognito user pool"):
                        resources.append({"type": "Cognito User Pool", "name": pname, "arn": f"arn:aws:cognito-idp:{region}:{acct}:userpool/{pid}", "href": "/cognito"})
        except Exception:
            pass
        try:
            if _can_access(principal, "budgets:ViewBudget", f"arn:aws:budgets::{acct}:*", "us-east-1"):
                bc = boto_client("budgets", region="us-east-1")
                for b in bc.describe_budgets(AccountId=acct).get("Budgets", []):
                    bname = b.get("BudgetName", "")
                    if not bname:
                        continue
                    barn = f"arn:aws:budgets::{acct}:budget/{bname}"
                    if not _can_access(principal, "budgets:ViewBudget", barn, "us-east-1"):
                        continue
                    if query in bname.lower() or (allow_kw and query in "billing budget cost"):
                        resources.append({
                            "type": "AWS Budget",
                            "name": bname,
                            "arn": barn,
                            "href": "/billing/budgets",
                        })
        except Exception:
            pass
    return {"query": q, "region": region, "resources": resources[:40]}


class ResetRequest(BaseModel):
    seed: bool = True
    keepSnapshots: bool = True


@router.post("/reset")
async def reset_env(body: ResetRequest = ResetRequest()) -> dict[str, Any]:
    res = full_reset(seed=body.seed, keep_snapshots=body.keepSnapshots)
    record_event(
        event_source="simulator.local",
        event_name="ResetEnvironment",
        aws_region=settings.default_region,
        principal_arn=settings.root_arn,
        decision="ALLOWED",
        request_source="console",
        request_params={"seed": body.seed},
    )
    return res


@router.get("/snapshots")
async def snapshots_list() -> dict[str, Any]:
    return {"snapshots": list_saved_snapshots()}


class ExportRequest(BaseModel):
    name: str = "manual-snapshot"
    description: str = ""
    save: bool = True


@router.post("/snapshots/export")
async def snapshots_export(body: ExportRequest = ExportRequest()) -> dict[str, Any]:
    return export_snapshot(name=body.name, description=body.description, save=body.save)


@router.get("/snapshots/{snapshot_id}")
async def snapshots_get(snapshot_id: str) -> dict[str, Any]:
    snap = get_saved_snapshot(snapshot_id)
    if not snap:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return snap


@router.delete("/snapshots/{snapshot_id}")
async def snapshots_delete(snapshot_id: str) -> dict[str, Any]:
    if not delete_saved_snapshot(snapshot_id):
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return {"deleted": True, "snapshotId": snapshot_id}


class ImportRequest(BaseModel):
    snapshot: dict[str, Any] | None = None
    snapshotId: str | None = None


@router.post("/snapshots/import")
async def snapshots_import(body: ImportRequest) -> dict[str, Any]:
    if body.snapshotId:
        stored = get_saved_snapshot(body.snapshotId)
        if not stored:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        payload = stored["snapshot"]
    elif body.snapshot:
        payload = body.snapshot
    else:
        raise HTTPException(status_code=400, detail="Provide either 'snapshot' JSON or 'snapshotId'")
    try:
        return import_snapshot(payload)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to import snapshot: {e}")
