"""Declarative scenario/lab loader, deterministic seeder, progressive hints, and live-state grader."""
from __future__ import annotations

import hashlib
import io
import json
import uuid
import zipfile
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from .config import CURATED_AMIS, SCENARIOS_DIR, settings
from .db import get_conn, reset_runtime_tables, set_boundary_arn, utc_now_iso
from .iam_collector import collect_policies_for_evaluation, evaluate_live_access, evaluate_live_assume_role
from .iam_engine import evaluate_policy_set, is_bucket_policy_public
from .moto_client import boto_client
from .snapshots import reset_moto


def list_scenarios() -> list[dict[str, Any]]:
    out = []
    if not SCENARIOS_DIR.exists():
        return out
    for p in sorted(SCENARIOS_DIR.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            out.append(
                {
                    "id": data["id"],
                    "kind": data.get("kind", "lab"),
                    "title": data["title"],
                    "difficulty": data.get("difficulty", "Beginner"),
                    "category": data.get("category", "Security"),
                    "estimatedMinutes": data.get("estimatedMinutes", 15),
                    "services": data.get("services", []),
                    "briefing": data.get("briefing", ""),
                    "activePrincipal": data.get("activePrincipal", settings.root_arn),
                    "region": data.get("region", settings.default_region),
                    "objectiveCount": len(data.get("objectives", [])),
                }
            )
        except Exception:
            continue
    return out


def get_scenario_raw(scenario_id: str) -> dict[str, Any] | None:
    if not SCENARIOS_DIR.exists():
        return None
    for p in SCENARIOS_DIR.glob("*.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if data.get("id") == scenario_id:
                return data
        except Exception:
            continue
    return None


def get_scenario_public(scenario_id: str) -> dict[str, Any] | None:
    data = get_scenario_raw(scenario_id)
    if not data:
        return None
    kind = data.get("kind", "lab")
    out: dict[str, Any] = {
        "id": data["id"],
        "kind": kind,
        "title": data["title"],
        "difficulty": data.get("difficulty", "Beginner"),
        "category": data.get("category", "Security"),
        "estimatedMinutes": data.get("estimatedMinutes", 15),
        "services": data.get("services", []),
        "briefing": data.get("briefing", ""),
        "activePrincipal": data.get("activePrincipal", settings.root_arn),
        "region": data.get("region", settings.default_region),
        "objectives": [
            {
                "id": o["id"],
                "title": o["title"],
                "description": o["description"],
                "hintCount": len(o.get("hints", [])),
            }
            for o in data.get("objectives", [])
        ],
    }
    if kind == "lab":
        out["solutionSteps"] = data.get("solutionSteps", [])
        out["solutionNotes"] = data.get("solutionNotes", "")
    return out


def _build_lambda_zip(code: str, filename: str = "lambda_function.py") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, code.encode("utf-8"))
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


def _apply_seed(seed: dict[str, Any], default_region: str) -> None:
    iam = boto_client("iam")
    policy_arns: dict[str, str] = {}

    for p in seed.get("policies", []):
        created = iam.create_policy(
            PolicyName=p["PolicyName"],
            Description=p.get("Description", ""),
            PolicyDocument=json.dumps(p["PolicyDocument"]),
        )["Policy"]
        policy_arns[p["PolicyName"]] = created["Arn"]

    def _pol_arn(ref: str) -> str:
        if ref.startswith("arn:"):
            return ref
        return policy_arns.get(ref, f"arn:aws:iam::aws:policy/{ref}")

    for u in seed.get("users", []):
        created_u = iam.create_user(UserName=u["UserName"])["User"]
        if u.get("PermissionsBoundary"):
            set_boundary_arn(created_u["Arn"], _pol_arn(u["PermissionsBoundary"]))
        for ap in u.get("AttachedPolicies", []):
            iam.attach_user_policy(UserName=u["UserName"], PolicyArn=_pol_arn(ap))
        for pn, pdoc in u.get("InlinePolicies", {}).items():
            iam.put_user_policy(
                UserName=u["UserName"],
                PolicyName=pn,
                PolicyDocument=json.dumps(pdoc),
            )

    for g in list(seed.get("groups", [])) + list(seed.get("iamGroups", [])):
        gname = g["GroupName"]
        iam.create_group(GroupName=gname, Path=g.get("Path", "/"))
        for ap in g.get("AttachedPolicies", []):
            iam.attach_group_policy(GroupName=gname, PolicyArn=_pol_arn(ap))
        for pn, pdoc in g.get("InlinePolicies", {}).items():
            iam.put_group_policy(
                GroupName=gname,
                PolicyName=pn,
                PolicyDocument=json.dumps(pdoc),
            )
        for member in g.get("Members", []):
            iam.add_user_to_group(GroupName=gname, UserName=member)

    for u in seed.get("users", []):
        for gname in u.get("Groups", []):
            iam.add_user_to_group(GroupName=gname, UserName=u["UserName"])

    for r in seed.get("roles", []):
        trust = r.get("AssumeRolePolicyDocument") or {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": settings.root_arn},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        created_r = iam.create_role(
            RoleName=r["RoleName"],
            Description=r.get("Description", ""),
            AssumeRolePolicyDocument=json.dumps(trust),
        )["Role"]
        if r.get("PermissionsBoundary"):
            set_boundary_arn(created_r["Arn"], _pol_arn(r["PermissionsBoundary"]))
        for ap in r.get("AttachedPolicies", []):
            iam.attach_role_policy(RoleName=r["RoleName"], PolicyArn=_pol_arn(ap))
        for pn, pdoc in r.get("InlinePolicies", {}).items():
            iam.put_role_policy(
                RoleName=r["RoleName"],
                PolicyName=pn,
                PolicyDocument=json.dumps(pdoc),
            )

    if seed.get("s3AccountBpa"):
        acct_bpa = seed["s3AccountBpa"]
        s3c = boto_client("s3control", region="us-east-1")
        s3c.put_public_access_block(
            AccountId=settings.account_id,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": bool(acct_bpa.get("BlockPublicAcls", False)),
                "IgnorePublicAcls": bool(acct_bpa.get("IgnorePublicAcls", False)),
                "BlockPublicPolicy": bool(acct_bpa.get("BlockPublicPolicy", False)),
                "RestrictPublicBuckets": bool(acct_bpa.get("RestrictPublicBuckets", False)),
            },
        )

    for b in seed.get("buckets", []):
        reg = b.get("Region", default_region)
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
            s3.put_bucket_policy(Bucket=b["Name"], Policy=json.dumps(b["Policy"]))
        for obj in b.get("Objects", []):
            s3.put_object(
                Bucket=b["Name"],
                Key=obj["Key"],
                Body=obj.get("Content", "").encode("utf-8"),
                ContentType=obj.get("ContentType", "text/plain"),
            )

    for k in seed.get("kmsKeys", []):
        reg = k.get("Region", default_region)
        kms = boto_client("kms", region=reg)
        meta = kms.create_key(
            Description=k.get("Description", ""),
            Policy=json.dumps(k["Policy"]),
        )["KeyMetadata"]
        if k.get("Alias"):
            kms.create_alias(AliasName=k["Alias"], TargetKeyId=meta["KeyId"])

    vpc_ids_by_name: dict[tuple[str, str], str] = {}
    all_subnets_by_name: dict[tuple[str, str], str] = {}
    for v in seed.get("vpcs", []):
        reg = v.get("Region", default_region)
        ec2 = boto_client("ec2", region=reg)
        vpc = ec2.create_vpc(
            CidrBlock=v["CidrBlock"],
            TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": v["Name"]}]}],
        )["Vpc"]
        vid = vpc["VpcId"]
        vpc_ids_by_name[(reg, v["Name"])] = vid

        igw_id = None
        if v.get("CreateIgw"):
            igw = ec2.create_internet_gateway(
                TagSpecifications=[
                    {"ResourceType": "internet-gateway", "Tags": [{"Key": "Name", "Value": v.get("IgwName", "lab-igw")}]}
                ]
            )["InternetGateway"]
            igw_id = igw["InternetGatewayId"]
            if v.get("AttachIgw", True):
                ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vid)

        subnet_map: dict[str, str] = {}
        for s in v.get("Subnets", []):
            sub = ec2.create_subnet(
                VpcId=vid,
                CidrBlock=s["CidrBlock"],
                AvailabilityZone=s.get("AvailabilityZone", f"{reg}a"),
                TagSpecifications=[
                    {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": s["Name"]}]}
                ],
            )["Subnet"]
            subnet_map[s["Name"]] = sub["SubnetId"]
            all_subnets_by_name[(reg, s["Name"])] = sub["SubnetId"]

        for rt in v.get("RouteTables", []):
            rtb = ec2.create_route_table(
                VpcId=vid,
                TagSpecifications=[
                    {"ResourceType": "route-table", "Tags": [{"Key": "Name", "Value": rt["Name"]}]}
                ],
            )["RouteTable"]
            for sname in rt.get("AssociatedSubnets", []):
                if sname in subnet_map:
                    ec2.associate_route_table(
                        RouteTableId=rtb["RouteTableId"],
                        SubnetId=subnet_map[sname],
                    )
            for route in rt.get("Routes", []):
                if route.get("Target") == "IGW" and igw_id:
                    ec2.create_route(
                        RouteTableId=rtb["RouteTableId"],
                        DestinationCidrBlock=route["DestinationCidrBlock"],
                        GatewayId=igw_id,
                    )

        sg_map: dict[str, str] = {}
        for sg in v.get("SecurityGroups", []):
            created_sg = ec2.create_security_group(
                GroupName=sg["GroupName"],
                Description=sg.get("Description", ""),
                VpcId=vid,
                TagSpecifications=[
                    {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": sg["GroupName"]}]}
                ],
            )
            sg_id = created_sg["GroupId"]
            sg_map[sg["GroupName"]] = sg_id
            if sg.get("Ingress"):
                ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=sg["Ingress"])

        for inst in v.get("Instances", []):
            ikw: dict[str, Any] = {
                "ImageId": inst.get("ImageId", CURATED_AMIS[0]["imageId"]),
                "InstanceType": inst.get("InstanceType", "t3.micro"),
                "MinCount": 1,
                "MaxCount": 1,
                "TagSpecifications": [
                    {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": inst["Name"]}]}
                ],
            }
            if inst.get("SubnetName") in subnet_map:
                ikw["SubnetId"] = subnet_map[inst["SubnetName"]]
            if inst.get("SecurityGroupName") in sg_map:
                ikw["SecurityGroupIds"] = [sg_map[inst["SecurityGroupName"]]]
            ec2.run_instances(**ikw)

    # Wave 2-5 seeders: SQS, SNS, Lambda, API Gateway, DynamoDB, SSM, CloudWatch, ECR
    sqs_arn_map: dict[str, str] = {}
    for q in seed.get("sqsQueues", []):
        reg = q.get("Region", default_region)
        sqs = boto_client("sqs", region=reg)
        attrs = dict(q.get("Attributes") or {})
        if q.get("Fifo") or q["QueueName"].endswith(".fifo"):
            attrs.setdefault("FifoQueue", "true")
        cq_kw: dict[str, Any] = {"QueueName": q["QueueName"]}
        if attrs:
            cq_kw["Attributes"] = {k: str(v) for k, v in attrs.items()}
        qurl = sqs.create_queue(**cq_kw)["QueueUrl"]
        qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        sqs_arn_map[q["QueueName"]] = qarn

    sns_arn_map: dict[str, str] = {}
    for t in seed.get("snsTopics", []):
        reg = t.get("Region", default_region)
        sns = boto_client("sns", region=reg)
        ct_kw: dict[str, Any] = {"Name": t["Name"]}
        if t.get("Attributes"):
            ct_kw["Attributes"] = {k: str(v) for k, v in t["Attributes"].items()}
        tarn = sns.create_topic(**ct_kw)["TopicArn"]
        sns_arn_map[t["Name"]] = tarn
        for sub in t.get("Subscriptions", []):
            endpoint = sub.get("Endpoint") or sqs_arn_map.get(sub.get("QueueName", ""), "")
            if endpoint:
                res = sns.subscribe(TopicArn=tarn, Protocol=sub.get("Protocol", "sqs"), Endpoint=endpoint)
                sub_arn = res.get("SubscriptionArn")
                if sub_arn and sub.get("Attributes"):
                    for ak, av in sub["Attributes"].items():
                        val = (
                            json.dumps(av)
                            if isinstance(av, (dict, list))
                            else (str(av).lower() if isinstance(av, bool) else str(av))
                        )
                        sns.set_subscription_attributes(
                            SubscriptionArn=sub_arn, AttributeName=ak, AttributeValue=val
                        )

    for sub in seed.get("snsSubscriptions", []):
        reg = sub.get("Region", default_region)
        sns = boto_client("sns", region=reg)
        tarn = sub.get("TopicArn") or sns_arn_map.get(sub.get("TopicName", ""))
        if not tarn:
            tarn = f"arn:aws:sns:{reg}:{settings.account_id}:{sub['TopicName']}"
        endpoint = sub.get("Endpoint") or sqs_arn_map.get(sub.get("QueueName", ""), "")
        if endpoint:
            res = sns.subscribe(TopicArn=tarn, Protocol=sub.get("Protocol", "sqs"), Endpoint=endpoint)
            sub_arn = res.get("SubscriptionArn")
            if sub_arn and sub.get("Attributes"):
                for ak, av in sub["Attributes"].items():
                    val = (
                        json.dumps(av)
                        if isinstance(av, (dict, list))
                        else (str(av).lower() if isinstance(av, bool) else str(av))
                    )
                    sns.set_subscription_attributes(
                        SubscriptionArn=sub_arn, AttributeName=ak, AttributeValue=val
                    )

    lambda_arn_map: dict[str, str] = {}
    for fn in seed.get("lambdaFunctions", []):
        reg = fn.get("Region", default_region)
        lam = boto_client("lambda", region=reg)
        role_ref = fn.get("Role", "")
        if role_ref and not role_ref.startswith("arn:"):
            role_ref = f"arn:aws:iam::{settings.account_id}:role/{role_ref}"
        if not role_ref:
            # Ensure a synthetic execution role exists if caller omitted Role
            exec_role_name = f"{fn['FunctionName']}-exec-role"
            try:
                role_ref = iam.get_role(RoleName=exec_role_name)["Role"]["Arn"]
            except ClientError:
                role_ref = iam.create_role(
                    RoleName=exec_role_name,
                    AssumeRolePolicyDocument=json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Service": "lambda.amazonaws.com"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        }
                    ),
                )["Role"]["Arn"]
        code = fn.get(
            "Code",
            "import json\n\ndef lambda_handler(event, context):\n    return {'statusCode': 200, 'body': json.dumps({'ok': True})}\n",
        )
        zip_bytes = _build_lambda_zip(code, fn.get("Filename", "lambda_function.py"))
        lkw: dict[str, Any] = {
            "FunctionName": fn["FunctionName"],
            "Runtime": fn.get("Runtime", "python3.12"),
            "Role": role_ref,
            "Handler": fn.get("Handler", "lambda_function.lambda_handler"),
            "Code": {"ZipFile": zip_bytes},
            "Description": fn.get("Description", ""),
            "Timeout": int(fn.get("Timeout", 3)),
            "MemorySize": int(fn.get("MemorySize", 128)),
        }
        if fn.get("Environment"):
            lkw["Environment"] = {"Variables": {k: str(v) for k, v in fn["Environment"].items()}}
        created_fn = lam.create_function(**lkw)
        lambda_arn_map[fn["FunctionName"]] = created_fn["FunctionArn"]

    for api_cfg in seed.get("apiGateways", []):
        reg = api_cfg.get("Region", default_region)
        apigw = boto_client("apigateway", region=reg)
        ckw: dict[str, Any] = {"name": api_cfg["Name"]}
        if api_cfg.get("Description"):
            ckw["description"] = api_cfg["Description"]
        api = apigw.create_rest_api(**ckw)
        api_id = api["id"]
        root_res = apigw.get_resources(restApiId=api_id)["items"][0]
        path_to_id: dict[str, str] = {"/": root_res["id"]}
        for res_cfg in api_cfg.get("Resources", []):
            parent_path = res_cfg.get("ParentPath", "/")
            parent_id = path_to_id.get(parent_path, root_res["id"])
            part = res_cfg["PathPart"].strip("/")
            created_res = apigw.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part)
            full_path = f"/{part}" if parent_path == "/" else f"{parent_path.rstrip('/')}/{part}"
            path_to_id[full_path] = created_res["id"]
            for mcfg in res_cfg.get("Methods", []):
                hm = mcfg["HttpMethod"].upper()
                apigw.put_method(
                    restApiId=api_id,
                    resourceId=created_res["id"],
                    httpMethod=hm,
                    authorizationType=mcfg.get("AuthorizationType", "NONE"),
                )
                icfg = mcfg.get("Integration")
                if icfg:
                    uri = icfg.get("Uri")
                    if not uri and icfg.get("FunctionName"):
                        fn_arn = lambda_arn_map.get(
                            icfg["FunctionName"],
                            f"arn:aws:lambda:{reg}:{settings.account_id}:function:{icfg['FunctionName']}",
                        )
                        uri = f"arn:aws:apigateway:{reg}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
                    ikw2: dict[str, Any] = {
                        "restApiId": api_id,
                        "resourceId": created_res["id"],
                        "httpMethod": hm,
                        "type": icfg.get("Type", "AWS_PROXY"),
                    }
                    if ikw2["type"] != "MOCK":
                        ikw2["integrationHttpMethod"] = icfg.get("IntegrationHttpMethod", "POST")
                    if uri:
                        ikw2["uri"] = uri
                    apigw.put_integration(**ikw2)
        for stage in api_cfg.get("Stages", []):
            apigw.create_deployment(restApiId=api_id, stageName=stage)

    for tbl in seed.get("dynamoTables", []):
        reg = tbl.get("Region", default_region)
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
        for item in tbl.get("Items", []):
            ddb.put_item(TableName=tbl["TableName"], Item=item)

    for param in seed.get("ssmParameters", []):
        reg = param.get("Region", default_region)
        ssm = boto_client("ssm", region=reg)
        pkw: dict[str, Any] = {
            "Name": param["Name"],
            "Value": str(param["Value"]),
            "Type": param.get("Type", "String"),
            "Overwrite": bool(param.get("Overwrite", True)),
        }
        if param.get("Description"):
            pkw["Description"] = param["Description"]
        if param.get("KeyId"):
            pkw["KeyId"] = param["KeyId"]
        ssm.put_parameter(**pkw)

    for lg in seed.get("cwLogGroups", []):
        reg = lg.get("Region", default_region)
        logs = boto_client("logs", region=reg)
        logs.create_log_group(logGroupName=lg["LogGroupName"])
        if lg.get("RetentionInDays"):
            logs.put_retention_policy(
                logGroupName=lg["LogGroupName"],
                retentionInDays=int(lg["RetentionInDays"]),
            )
        for stream_name in lg.get("LogStreams", []):
            logs.create_log_stream(logGroupName=lg["LogGroupName"], logStreamName=stream_name)

    for al in seed.get("cwAlarms", []):
        reg = al.get("Region", default_region)
        cw = boto_client("cloudwatch", region=reg)
        akw: dict[str, Any] = {
            "AlarmName": al["AlarmName"],
            "Namespace": al["Namespace"],
            "MetricName": al["MetricName"],
            "Statistic": al.get("Statistic", "Sum"),
            "Period": int(al.get("Period", 60)),
            "EvaluationPeriods": int(al.get("EvaluationPeriods", 1)),
            "Threshold": float(al["Threshold"]),
            "ComparisonOperator": al.get("ComparisonOperator", "GreaterThanOrEqualToThreshold"),
            "ActionsEnabled": bool(al.get("ActionsEnabled", True)),
        }
        if al.get("AlarmDescription"):
            akw["AlarmDescription"] = al["AlarmDescription"]
        if al.get("Dimensions"):
            akw["Dimensions"] = al["Dimensions"]
        cw.put_metric_alarm(**akw)

    for repo in list(seed.get("ecrRepos", [])) + list(seed.get("ecrRepositories", [])):
        reg = repo.get("Region", default_region)
        ecr = boto_client("ecr", region=reg)
        rkw: dict[str, Any] = {"repositoryName": repo["RepositoryName"]}
        if repo.get("ImageTagMutability"):
            rkw["imageTagMutability"] = repo["ImageTagMutability"]
        if repo.get("EncryptionConfiguration"):
            rkw["encryptionConfiguration"] = repo["EncryptionConfiguration"]
        ecr.create_repository(**rkw)
        for img in repo.get("Images", []):
            tag = img.get("ImageTag", "latest")
            manifest = img.get("ImageManifest")
            mt = img.get("ImageManifestMediaType")
            if not manifest:
                manifest, mt = _build_synthetic_ecr_manifest(repo["RepositoryName"], tag, mt)
            ecr.put_image(
                repositoryName=repo["RepositoryName"],
                imageManifest=manifest,
                imageManifestMediaType=mt or "application/vnd.docker.distribution.manifest.v2+json",
                imageTag=tag,
            )
        pol = repo.get("Policy") or repo.get("RepositoryPolicy")
        if pol:
            ecr.set_repository_policy(
                repositoryName=repo["RepositoryName"],
                policyText=json.dumps(pol) if isinstance(pol, dict) else str(pol),
            )

    raw_repo_policies = seed.get("ecrRepoPolicy")
    if raw_repo_policies:
        rp_list = raw_repo_policies if isinstance(raw_repo_policies, list) else [raw_repo_policies]
        for rp in rp_list:
            reg = rp.get("Region", default_region)
            ecr = boto_client("ecr", region=reg)
            pol = rp["Policy"]
            ecr.set_repository_policy(
                repositoryName=rp["RepositoryName"],
                policyText=json.dumps(pol) if isinstance(pol, dict) else str(pol),
            )

    # Wave 18 seeders: RDS subnet groups, parameter groups, instances, and AWS Budgets
    for sg_cfg in seed.get("rdsSubnetGroups", []):
        reg = sg_cfg.get("Region", default_region)
        rds = boto_client("rds", region=reg)
        subnet_ids: list[str] = list(sg_cfg.get("SubnetIds", []))
        if not subnet_ids and sg_cfg.get("SubnetNames"):
            for sname in sg_cfg["SubnetNames"]:
                sid = all_subnets_by_name.get((reg, sname))
                if sid:
                    subnet_ids.append(sid)
        if not subnet_ids and sg_cfg.get("VpcName"):
            ec2 = boto_client("ec2", region=reg)
            vid = vpc_ids_by_name.get((reg, sg_cfg["VpcName"]))
            if not vid:
                vpcs_found = ec2.describe_vpcs(
                    Filters=[{"Name": "tag:Name", "Values": [sg_cfg["VpcName"]]}]
                ).get("Vpcs", [])
                vid = vpcs_found[0]["VpcId"] if vpcs_found else None
            if vid:
                subs = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vid]}]).get("Subnets", [])
                cidrs = set(sg_cfg.get("SubnetCidrs") or [])
                for s in subs:
                    if not cidrs or s.get("CidrBlock") in cidrs:
                        subnet_ids.append(s["SubnetId"])
        rds.create_db_subnet_group(
            DBSubnetGroupName=sg_cfg["DBSubnetGroupName"],
            DBSubnetGroupDescription=sg_cfg.get("DBSubnetGroupDescription", "Simulated DB subnet group"),
            SubnetIds=subnet_ids,
        )

    for pg_cfg in seed.get("rdsParameterGroups", []):
        reg = pg_cfg.get("Region", default_region)
        rds = boto_client("rds", region=reg)
        rds.create_db_parameter_group(
            DBParameterGroupName=pg_cfg["DBParameterGroupName"],
            DBParameterGroupFamily=pg_cfg["DBParameterGroupFamily"],
            Description=pg_cfg.get("Description", "Simulated DB parameter group"),
        )

    for db_cfg in seed.get("rdsInstances", []):
        reg = db_cfg.get("Region", default_region)
        rds = boto_client("rds", region=reg)
        dkw: dict[str, Any] = {
            "DBInstanceIdentifier": db_cfg["DBInstanceIdentifier"],
            "Engine": db_cfg.get("Engine", "postgres"),
            "DBInstanceClass": db_cfg.get("DBInstanceClass", "db.t3.micro"),
            "AllocatedStorage": int(db_cfg.get("AllocatedStorage", 20)),
            "MasterUsername": db_cfg.get("MasterUsername", "dbadmin"),
            "MasterUserPassword": db_cfg.get("MasterUserPassword", "LabPass1234!"),
        }
        for opt_key in (
            "DBName",
            "EngineVersion",
            "DBSubnetGroupName",
            "DBParameterGroupName",
            "MultiAZ",
            "PubliclyAccessible",
            "StorageEncrypted",
            "BackupRetentionPeriod",
        ):
            if opt_key in db_cfg and db_cfg[opt_key] is not None:
                dkw[opt_key] = db_cfg[opt_key]
        rds.create_db_instance(**dkw)

    for b_cfg in seed.get("budgets", []):
        budgets = boto_client("budgets", region="us-east-1")
        budget_def = dict(b_cfg["Budget"])
        nws = b_cfg.get("NotificationsWithSubscribers", [])
        if nws:
            budgets.create_budget(
                AccountId=settings.account_id,
                Budget=budget_def,
                NotificationsWithSubscribers=nws,
            )
        else:
            budgets.create_budget(
                AccountId=settings.account_id,
                Budget=budget_def,
            )


def load_scenario(scenario_id: str) -> dict[str, Any]:
    data = get_scenario_raw(scenario_id)
    if not data:
        raise KeyError(f"Scenario not found: {scenario_id}")
    reset_moto()
    reset_runtime_tables(keep_snapshots=True)
    _apply_seed(data.get("seed", {}), data.get("region", settings.default_region))

    now = utc_now_iso()
    with get_conn() as conn:
        conn.execute(
            "UPDATE scenario_state SET active_scenario_id = ?, loaded_at = ?, last_check_json = NULL, revealed_hints_json = '{}' WHERE id = 1",
            (scenario_id, now),
        )
    return {
        "loaded": True,
        "scenario": get_scenario_public(scenario_id),
        "loadedAt": now,
    }


def _find_kms_key_arn_by_alias(alias_name: str, region: str) -> str | None:
    kms = boto_client("kms", region=region)
    try:
        for al in kms.list_aliases().get("Aliases", []):
            if al["AliasName"] == alias_name and al.get("TargetKeyId"):
                meta = kms.describe_key(KeyId=al["TargetKeyId"])["KeyMetadata"]
                return meta["Arn"]
    except ClientError:
        pass
    return None


def _eval_check(check: dict[str, Any], default_region: str) -> tuple[bool, str]:
    ctype = check["type"]
    reg = check.get("region", default_region)

    if ctype == "iam_access":
        res_arn = check["resourceArn"]
        if "alias/" in res_arn and res_arn.startswith("arn:aws:kms:"):
            alias = "alias/" + res_arn.split("alias/", 1)[1]
            resolved = _find_kms_key_arn_by_alias(alias, reg)
            if not resolved:
                return False, f"KMS key alias {alias} not found"
            res_arn = resolved
        result = evaluate_live_access(
            principal_arn=check["principalArn"],
            action=check["action"],
            resource_arn=res_arn,
            region=reg,
            context=check.get("context"),
            source="scenario-check",
            record_trace=False,
            allow_root_implicit=False,
            is_anonymous_or_external=check.get("anonymous", False),
        )
        expected = check.get("expect")
        expected_in = check.get("expectIn")
        if expected_in is not None:
            ok = result.decision in expected_in
            expect_label = f"one of {expected_in}"
        else:
            ok = result.decision == expected
            expect_label = str(expected)
        detail = (
            f"{check['action']} on {res_arn} as {check['principalArn']}: "
            f"got {result.decision} (expected {expect_label})"
        )
        return ok, detail

    if ctype == "sts_assume_role":
        result = evaluate_live_assume_role(
            caller_arn=check["callerArn"],
            role_name_or_arn=check["roleArn"],
            external_id=check.get("externalId"),
            context=check.get("context"),
            source="scenario-check",
            record_trace=False,
        )
        expected = check["expect"]
        ok = result.decision == expected
        return ok, f"sts:AssumeRole {check['roleArn']} by {check['callerArn']}: got {result.decision} (expected {expected})"

    if ctype == "s3_bpa_all_enabled":
        s3 = boto_client("s3", region=reg)
        try:
            cfg = s3.get_public_access_block(Bucket=check["bucket"])["PublicAccessBlockConfiguration"]
            required = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
            missing = [k for k in required if not cfg.get(k, False)]
            if missing:
                return False, f"Bucket {check['bucket']} missing BPA flags: {', '.join(missing)}"
            return True, f"All 4 S3 Block Public Access flags are enabled on {check['bucket']}"
        except ClientError:
            return False, f"No Public Access Block configured on {check['bucket']}"

    if ctype == "s3_policy_not_public":
        s3 = boto_client("s3", region=reg)
        try:
            doc = json.loads(s3.get_bucket_policy(Bucket=check["bucket"])["Policy"])
            if is_bucket_policy_public(doc):
                return False, f"Bucket policy on {check['bucket']} still contains an unrestricted public Allow statement"
            return True, f"Bucket policy on {check['bucket']} has no unrestricted public Allow statements"
        except ClientError:
            return True, f"Bucket {check['bucket']} has no public bucket policy"

    if ctype == "vpc_public_route_to_igw":
        ec2 = boto_client("ec2", region=reg)
        subnet_name = check["subnetName"]
        subnets = ec2.describe_subnets(Filters=[{"Name": "tag:Name", "Values": [subnet_name]}]).get("Subnets", [])
        if not subnets:
            return False, f"Subnet '{subnet_name}' not found"
        sub = subnets[0]
        sub_id = sub["SubnetId"]
        vpc_id = sub["VpcId"]
        igws = ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]).get(
            "InternetGateways", []
        )
        if not igws:
            return False, f"No Internet Gateway attached to VPC {vpc_id}"
        igw_ids = {i["InternetGatewayId"] for i in igws}

        rtbs = ec2.describe_route_tables(
            Filters=[{"Name": "association.subnet-id", "Values": [sub_id]}]
        ).get("RouteTables", [])
        if not rtbs:
            # Check main route table of VPC
            rtbs = ec2.describe_route_tables(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "association.main", "Values": ["true"]}]
            ).get("RouteTables", [])
        for rtb in rtbs:
            for r in rtb.get("Routes", []):
                if r.get("DestinationCidrBlock") == "0.0.0.0/0" and r.get("GatewayId") in igw_ids:
                    return True, f"Subnet '{subnet_name}' has 0.0.0.0/0 route to attached IGW {r['GatewayId']}"
        return False, f"Subnet '{subnet_name}' route table is missing 0.0.0.0/0 route to an attached IGW"

    if ctype == "sg_ingress_port":
        ec2 = boto_client("ec2", region=reg)
        sg_name = check["groupName"]
        port = int(check["port"])
        proto = check.get("protocol", "tcp")
        want_open = bool(check.get("expectAllowed", True))
        forbid_world = bool(check.get("forbidCidr0", False))

        sgs = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [sg_name]}]).get(
            "SecurityGroups", []
        )
        if not sgs:
            return False, f"Security group '{sg_name}' not found"
        sg = sgs[0]
        matched_ranges: list[str] = []
        for perm in sg.get("IpPermissions", []):
            p_proto = str(perm.get("IpProtocol", ""))
            if p_proto not in (proto, "-1"):
                continue
            fp = perm.get("FromPort")
            tp = perm.get("ToPort")
            port_ok = p_proto == "-1" or (fp is not None and tp is not None and fp <= port <= tp)
            if port_ok:
                for ir in perm.get("IpRanges", []):
                    matched_ranges.append(ir.get("CidrIp", ""))
        if forbid_world and "0.0.0.0/0" in matched_ranges:
            return False, f"Security group '{sg_name}' still allows {proto}/{port} from 0.0.0.0/0"
        is_allowed = len(matched_ranges) > 0
        if is_allowed == want_open:
            return True, f"Security group '{sg_name}' {proto}/{port} check passed (ranges={matched_ranges})"
        return False, f"Security group '{sg_name}' {proto}/{port} expected allowed={want_open}, got ranges={matched_ranges}"

    if ctype == "sns_sqs_subscription":
        sns = boto_client("sns", region=reg)
        sqs = boto_client("sqs", region=reg)
        topic_name = check.get("topicName", "")
        queue_name = check.get("queueName", "")
        topic_arn = check.get("topicArn")
        if not topic_arn:
            topics = sns.list_topics().get("Topics", [])
            topic_arn = next((t["TopicArn"] for t in topics if t["TopicArn"].rsplit(":", 1)[-1] == topic_name), None)
        if not topic_arn:
            return False, f"SNS topic '{topic_name}' not found"
        queue_arn = check.get("queueArn")
        if not queue_arn:
            try:
                qurl = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
                queue_arn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
            except ClientError:
                return False, f"SQS queue '{queue_name}' not found"
        subs = sns.list_subscriptions_by_topic(TopicArn=topic_arn).get("Subscriptions", [])
        for s in subs:
            if s.get("Protocol", "").lower() == "sqs" and s.get("Endpoint") == queue_arn:
                return True, f"SQS queue '{queue_name}' is subscribed to SNS topic '{topic_name}'"
        return False, f"SQS queue '{queue_name}' ({queue_arn}) is not subscribed to SNS topic '{topic_name}'"

    if ctype == "apigw_method_lambda_integration":
        apigw = boto_client("apigateway", region=reg)
        api_name = check.get("apiName", "")
        api_id = check.get("apiId")
        if not api_id:
            apis = apigw.get_rest_apis().get("items", [])
            api = next((a for a in apis if a.get("name") == api_name), None)
            if not api:
                return False, f"REST API '{api_name}' not found"
            api_id = api["id"]
        target_path = check.get("path", "/")
        resources = apigw.get_resources(restApiId=api_id).get("items", [])
        res = next((r for r in resources if r.get("path") == target_path), None)
        if not res:
            return False, f"Resource path '{target_path}' not found on API '{api_name}'"
        http_method = check.get("httpMethod", "GET").upper()
        try:
            integ = apigw.get_integration(restApiId=api_id, resourceId=res["id"], httpMethod=http_method)
        except ClientError:
            return False, f"Method {http_method} or integration missing on {target_path} for API '{api_name}'"
        allowed_types = [t.upper() for t in check.get("allowedTypes", ["AWS_PROXY", "AWS"])]
        itype = str(integ.get("type", "")).upper()
        if itype not in allowed_types:
            return False, f"Integration type on {http_method} {target_path} is {itype!r} (expected one of {allowed_types})"
        fn_name = check.get("functionName", "")
        uri = str(integ.get("uri", ""))
        if fn_name and (f":function:{fn_name}" not in uri and f"functions/{fn_name}" not in uri):
            return False, f"Integration URI {uri!r} does not target Lambda function '{fn_name}'"
        return True, f"API '{api_name}' {http_method} {target_path} integrated ({itype}) with Lambda '{fn_name}'"

    if ctype == "apigw_stage_exists":
        apigw = boto_client("apigateway", region=reg)
        api_name = check.get("apiName", "")
        stage_name = check.get("stageName", "prod")
        api_id = check.get("apiId")
        if not api_id:
            apis = apigw.get_rest_apis().get("items", [])
            api = next((a for a in apis if a.get("name") == api_name), None)
            if not api:
                return False, f"REST API '{api_name}' not found"
            api_id = api["id"]
        stages = apigw.get_stages(restApiId=api_id).get("item", [])
        if any(s.get("stageName") == stage_name for s in stages):
            return True, f"API '{api_name}' has deployed stage '{stage_name}'"
        return False, f"API '{api_name}' is missing deployed stage '{stage_name}'"

    if ctype == "cw_alarm_exists":
        cw = boto_client("cloudwatch", region=reg)
        alarms = cw.describe_alarms().get("MetricAlarms", [])
        want_name = check.get("alarmName")
        want_ns = check.get("namespace")
        want_metric = check.get("metricName")
        min_threshold = check.get("minThreshold")
        for al in alarms:
            if want_name and al.get("AlarmName") != want_name:
                continue
            if want_ns and al.get("Namespace") != want_ns:
                continue
            if want_metric and al.get("MetricName") != want_metric:
                continue
            threshold = al.get("Threshold")
            eval_periods = al.get("EvaluationPeriods")
            period = al.get("Period")
            comp = al.get("ComparisonOperator")
            if not comp or not isinstance(eval_periods, int) or eval_periods < 1 or not isinstance(period, int) or period <= 0:
                continue
            if min_threshold is not None and (threshold is None or float(threshold) < float(min_threshold)):
                continue
            if check.get("stateValue") and al.get("StateValue") != check["stateValue"]:
                continue
            return (
                True,
                f"CloudWatch alarm '{al.get('AlarmName')}' watches {al.get('Namespace')}/{al.get('MetricName')} "
                f"(threshold={threshold}, comparison={comp}, state={al.get('StateValue')})",
            )
        return (
            False,
            f"No valid CloudWatch alarm found matching namespace={want_ns}, metric={want_metric}, minThreshold={min_threshold}",
        )

    if ctype == "s3_account_bpa_flag":
        s3c = boto_client("s3control", region="us-east-1")
        try:
            cfg = s3c.get_public_access_block(AccountId=settings.account_id).get(
                "PublicAccessBlockConfiguration", {}
            )
        except ClientError:
            cfg = {}
        expected_flags: dict[str, bool] = {}
        if isinstance(check.get("flags"), dict):
            expected_flags = {k: bool(v) for k, v in check["flags"].items()}
        elif check.get("flag"):
            expected_flags = {check["flag"]: bool(check.get("expect", True))}
        mismatches = [
            f"{k}={bool(cfg.get(k, False))} (expected {v})"
            for k, v in expected_flags.items()
            if bool(cfg.get(k, False)) != v
        ]
        if mismatches:
            return False, f"Account-level S3 BPA mismatch: {', '.join(mismatches)}"
        return True, f"Account-level S3 BPA satisfies {expected_flags}"

    if ctype == "iam_user_has_group_permission":
        iam = boto_client("iam")
        user_name = check["userName"]
        action = check["action"]
        res_arn = check["resourceArn"]
        principal_arn = f"arn:aws:iam::{settings.account_id}:user/{user_name}"
        try:
            groups = iam.list_groups_for_user(UserName=user_name).get("Groups", [])
        except ClientError:
            return False, f"IAM user '{user_name}' not found"
        if not groups:
            return False, f"IAM user '{user_name}' does not belong to any IAM User Group"

        if check.get("forbidDirectUserGrant", True):
            all_pols, s3_bpa = collect_policies_for_evaluation(principal_arn, res_arn, region=reg)
            non_group_pols = [p for p in all_pols if p.policy_type != "group"]
            direct_res = evaluate_policy_set(
                principal_arn=principal_arn,
                action=action,
                resource_arn=res_arn,
                policies=non_group_pols,
                context={"aws:RequestedRegion": reg},
                account_id=settings.account_id,
                s3_public_access_block=s3_bpa,
                allow_root_implicit=False,
            )
            if direct_res.decision == "ALLOWED":
                return (
                    False,
                    f"IAM user '{user_name}' receives {action} directly via inline/attached user policy instead of IAM group membership",
                )
            if check.get("forbidInlineUserPolicies", False):
                inline_names = iam.list_user_policies(UserName=user_name).get("PolicyNames", [])
                if inline_names:
                    return (
                        False,
                        f"IAM user '{user_name}' has inline policies ({', '.join(inline_names)}); grant via IAM group instead",
                    )

        full_res = evaluate_live_access(
            principal_arn=principal_arn,
            action=action,
            resource_arn=res_arn,
            region=reg,
            source="scenario-check",
            record_trace=False,
            allow_root_implicit=False,
        )
        if full_res.decision != "ALLOWED":
            return (
                False,
                f"IAM user '{user_name}' is in groups {[g['GroupName'] for g in groups]} "
                f"but {action} on {res_arn} evaluated to {full_res.decision} (expected ALLOWED)",
            )
        return (
            True,
            f"IAM user '{user_name}' inherits {action} on {res_arn} via group(s) {[g['GroupName'] for g in groups]}",
        )

    if ctype == "eventbridge_rule_pattern":
        eb = boto_client("events", region=reg)
        rule_name = check["ruleName"]
        bus_name = check.get("eventBusName", "default")
        try:
            rule = eb.describe_rule(Name=rule_name, EventBusName=bus_name)
        except ClientError:
            return False, f"EventBridge rule '{rule_name}' not found on bus '{bus_name}'"
        want_state = check.get("state", "ENABLED")
        if rule.get("State") != want_state:
            return False, f"Rule '{rule_name}' state is '{rule.get('State')}' (expected '{want_state}')"
        raw_pat = rule.get("EventPattern", "")
        if not raw_pat:
            return False, f"Rule '{rule_name}' has no EventPattern configured"
        try:
            pat = json.loads(raw_pat)
        except json.JSONDecodeError:
            return False, f"Rule '{rule_name}' EventPattern is not valid JSON"
        for field, expected_vals in (check.get("patternIncludes") or {}).items():
            actual = pat.get(field)
            if not isinstance(actual, list) or not all(v in actual for v in expected_vals):
                return False, f"Rule '{rule_name}' pattern.{field}={actual!r} missing required {expected_vals!r}"
        return True, f"EventBridge rule '{rule_name}' ({want_state}) matches expected pattern"

    if ctype == "eventbridge_rule_target_sqs":
        eb = boto_client("events", region=reg)
        rule_name = check["ruleName"]
        bus_name = check.get("eventBusName", "default")
        queue_name = check["queueName"]
        expected_arn = f"arn:aws:sqs:{reg}:{settings.account_id}:{queue_name}"
        try:
            targets = eb.list_targets_by_rule(Rule=rule_name, EventBusName=bus_name).get("Targets", [])
        except ClientError:
            return False, f"EventBridge rule '{rule_name}' not found on bus '{bus_name}'"
        if any(t.get("Arn") == expected_arn for t in targets):
            return True, f"Rule '{rule_name}' targets SQS queue '{queue_name}'"
        return False, f"Rule '{rule_name}' has no target matching {expected_arn}"

    if ctype == "cw_metric_filter_exists":
        logs = boto_client("logs", region=reg)
        lg_name = check["logGroupName"]
        filter_name = check.get("filterName")
        pattern_sub = check.get("patternContains", "")
        ns = check.get("metricNamespace")
        metric = check.get("metricName")
        try:
            kw: dict[str, Any] = {"logGroupName": lg_name}
            if filter_name:
                kw["filterNamePrefix"] = filter_name
            mfs = logs.describe_metric_filters(**kw).get("metricFilters", [])
        except ClientError as e:
            return False, f"Failed to inspect metric filters on '{lg_name}': {e}"
        for mf in mfs:
            if filter_name and mf.get("filterName") != filter_name:
                continue
            if pattern_sub and pattern_sub not in str(mf.get("filterPattern", "")):
                continue
            for tf in mf.get("metricTransformations", []):
                if ns and tf.get("metricNamespace") != ns:
                    continue
                if metric and tf.get("metricName") != metric:
                    continue
                return True, f"Metric filter '{mf.get('filterName')}' publishes {tf.get('metricNamespace')}/{tf.get('metricName')}"
        return False, f"No metric filter on '{lg_name}' matches name={filter_name!r}, pattern~={pattern_sub!r}, metric={ns}/{metric}"

    if ctype == "cw_log_group_retention":
        logs = boto_client("logs", region=reg)
        lg_name = check["logGroupName"]
        max_days = check.get("maxDays")
        exact_days = check.get("exactDays")
        try:
            groups = logs.describe_log_groups(logGroupNamePrefix=lg_name).get("logGroups", [])
        except ClientError as e:
            return False, f"Failed to describe log group '{lg_name}': {e}"
        grp = next((g for g in groups if g.get("logGroupName") == lg_name), None)
        if not grp:
            return False, f"Log group '{lg_name}' not found"
        ret = grp.get("retentionInDays")
        if ret is None:
            return False, f"Log group '{lg_name}' retention is set to Never expire"
        if exact_days is not None and int(ret) != int(exact_days):
            return False, f"Log group '{lg_name}' retention is {ret} days (expected {exact_days})"
        if max_days is not None and int(ret) > int(max_days):
            return False, f"Log group '{lg_name}' retention is {ret} days (expected <= {max_days})"
        return True, f"Log group '{lg_name}' retention is {ret} days"

    if ctype == "cfn_stack_complete":
        cfn = boto_client("cloudformation", region=reg)
        stack_name = check["stackName"]
        try:
            stacks = cfn.describe_stacks(StackName=stack_name).get("Stacks", [])
        except ClientError:
            return False, f"CloudFormation stack '{stack_name}' not found"
        if not stacks:
            return False, f"CloudFormation stack '{stack_name}' not found"
        status = stacks[0].get("StackStatus", "")
        if status in ("CREATE_COMPLETE", "UPDATE_COMPLETE"):
            return True, f"Stack '{stack_name}' is {status}"
        return False, f"Stack '{stack_name}' status is {status} (expected CREATE_COMPLETE or UPDATE_COMPLETE)"

    if ctype == "s3_bucket_exists":
        s3 = boto_client("s3", region=reg)
        bucket = check["bucket"]
        try:
            s3.head_bucket(Bucket=bucket)
            return True, f"S3 bucket '{bucket}' exists"
        except ClientError:
            return False, f"S3 bucket '{bucket}' not found"

    if ctype == "sqs_queue_exists":
        sqs = boto_client("sqs", region=reg)
        qname = check["queueName"]
        try:
            res = sqs.get_queue_url(QueueName=qname)
            return True, f"SQS queue '{qname}' exists ({res.get('QueueUrl')})"
        except ClientError:
            return False, f"SQS queue '{qname}' not found"

    if ctype == "rds_subnet_group_exists":
        rds = boto_client("rds", region=reg)
        gname = check["groupName"]
        min_subs = int(check.get("minSubnets", 2))
        try:
            groups = rds.describe_db_subnet_groups(DBSubnetGroupName=gname).get("DBSubnetGroups", [])
        except ClientError:
            return False, f"DB subnet group '{gname}' not found"
        if not groups:
            return False, f"DB subnet group '{gname}' not found"
        subs = groups[0].get("Subnets", [])
        if len(subs) < min_subs:
            return False, f"DB subnet group '{gname}' has {len(subs)} subnet(s) (expected >= {min_subs})"
        return True, f"DB subnet group '{gname}' exists with {len(subs)} subnets"

    if ctype == "rds_parameter_group_exists":
        rds = boto_client("rds", region=reg)
        gname = check["groupName"]
        family_prefix = check.get("familyPrefix")
        try:
            groups = rds.describe_db_parameter_groups(DBParameterGroupName=gname).get("DBParameterGroups", [])
        except ClientError:
            return False, f"DB parameter group '{gname}' not found"
        if not groups:
            return False, f"DB parameter group '{gname}' not found"
        fam = str(groups[0].get("DBParameterGroupFamily", ""))
        if family_prefix and not fam.startswith(family_prefix):
            return False, f"DB parameter group '{gname}' has family '{fam}' (expected prefix '{family_prefix}')"
        return True, f"DB parameter group '{gname}' exists (family={fam})"

    if ctype == "rds_instance_configured":
        rds = boto_client("rds", region=reg)
        db_id = check["dbInstanceIdentifier"]
        try:
            dbs = rds.describe_db_instances(DBInstanceIdentifier=db_id).get("DBInstances", [])
        except ClientError:
            return False, f"RDS DB instance '{db_id}' not found"
        if not dbs:
            return False, f"RDS DB instance '{db_id}' not found"
        db = dbs[0]
        if check.get("engine") and db.get("Engine") != check["engine"]:
            return False, f"RDS instance '{db_id}' engine is '{db.get('Engine')}' (expected '{check['engine']}')"
        if check.get("subnetGroupName"):
            actual_sg = (db.get("DBSubnetGroup") or {}).get("DBSubnetGroupName")
            if actual_sg != check["subnetGroupName"]:
                return False, f"RDS instance '{db_id}' subnet group is '{actual_sg}' (expected '{check['subnetGroupName']}')"
        if check.get("parameterGroupName"):
            pg_names = [p.get("DBParameterGroupName") for p in db.get("DBParameterGroups", [])]
            if check["parameterGroupName"] not in pg_names:
                return False, f"RDS instance '{db_id}' parameter groups {pg_names} missing '{check['parameterGroupName']}'"
        return True, (
            f"RDS instance '{db_id}' configured (engine={db.get('Engine')}, "
            f"subnetGroup={(db.get('DBSubnetGroup') or {}).get('DBSubnetGroupName')})"
        )

    if ctype == "rds_snapshot_exists":
        rds = boto_client("rds", region=reg)
        snap_id = check["dbSnapshotIdentifier"]
        want_db = check.get("dbInstanceIdentifier")
        try:
            snaps = rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id).get("DBSnapshots", [])
        except ClientError:
            return False, f"RDS snapshot '{snap_id}' not found"
        if not snaps:
            return False, f"RDS snapshot '{snap_id}' not found"
        snap = snaps[0]
        if want_db and snap.get("DBInstanceIdentifier") != want_db:
            return False, f"RDS snapshot '{snap_id}' belongs to '{snap.get('DBInstanceIdentifier')}' (expected '{want_db}')"
        return True, f"RDS snapshot '{snap_id}' exists for DB instance '{snap.get('DBInstanceIdentifier')}'"

    if ctype == "sqs_dlq_redrive":
        sqs = boto_client("sqs", region=reg)
        qname = check["queueName"]
        dlq_name = check["dlqName"]
        try:
            dlq_url = sqs.get_queue_url(QueueName=dlq_name)["QueueUrl"]
            dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        except ClientError:
            return False, f"SQS DLQ '{dlq_name}' not found"
        try:
            q_url = sqs.get_queue_url(QueueName=qname)["QueueUrl"]
            q_attrs = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["All"])["Attributes"]
        except ClientError:
            return False, f"SQS queue '{qname}' not found"
        raw_rp = q_attrs.get("RedrivePolicy")
        if not raw_rp:
            return False, f"SQS queue '{qname}' has no RedrivePolicy configured"
        try:
            rp = json.loads(raw_rp) if isinstance(raw_rp, str) else raw_rp
        except json.JSONDecodeError:
            return False, f"SQS queue '{qname}' RedrivePolicy is not valid JSON"
        if rp.get("deadLetterTargetArn") != dlq_arn:
            return False, f"SQS queue '{qname}' deadLetterTargetArn is '{rp.get('deadLetterTargetArn')}' (expected '{dlq_arn}')"
        if check.get("maxReceiveCount") is not None:
            want_mrc = int(check["maxReceiveCount"])
            actual_mrc = int(rp.get("maxReceiveCount", -1))
            if actual_mrc != want_mrc:
                return False, f"SQS queue '{qname}' maxReceiveCount is {actual_mrc} (expected {want_mrc})"
        if check.get("minReceiveWaitSeconds") is not None:
            want_wait = int(check["minReceiveWaitSeconds"])
            actual_wait = int(q_attrs.get("ReceiveMessageWaitTimeSeconds", 0))
            if actual_wait < want_wait:
                return False, f"SQS queue '{qname}' ReceiveMessageWaitTimeSeconds is {actual_wait} (expected >= {want_wait})"
        return True, (
            f"SQS queue '{qname}' redrives to '{dlq_name}' "
            f"(maxReceiveCount={rp.get('maxReceiveCount')}, wait={q_attrs.get('ReceiveMessageWaitTimeSeconds', 0)}s)"
        )

    if ctype == "sns_subscription_attributes":
        sns = boto_client("sns", region=reg)
        sqs = boto_client("sqs", region=reg)
        topic_name = check["topicName"]
        queue_name = check["queueName"]
        topics = sns.list_topics().get("Topics", [])
        topic_arn = next((t["TopicArn"] for t in topics if t["TopicArn"].rsplit(":", 1)[-1] == topic_name), None)
        if not topic_arn:
            return False, f"SNS topic '{topic_name}' not found"
        try:
            q_url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
            q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        except ClientError:
            return False, f"SQS queue '{queue_name}' not found"
        subs = sns.list_subscriptions_by_topic(TopicArn=topic_arn).get("Subscriptions", [])
        sub = next((s for s in subs if s.get("Protocol", "").lower() == "sqs" and s.get("Endpoint") == q_arn), None)
        if not sub:
            return False, f"No SQS subscription linking topic '{topic_name}' to queue '{queue_name}'"
        sub_attrs = sns.get_subscription_attributes(SubscriptionArn=sub["SubscriptionArn"]).get("Attributes", {})
        if check.get("filterPolicyEquals") is not None:
            raw_fp = sub_attrs.get("FilterPolicy")
            if not raw_fp:
                return False, f"Subscription on '{topic_name}' -> '{queue_name}' has no FilterPolicy configured"
            try:
                actual_fp = json.loads(raw_fp) if isinstance(raw_fp, str) else raw_fp
            except json.JSONDecodeError:
                return False, f"Subscription FilterPolicy is not valid JSON: {raw_fp!r}"
            if actual_fp != check["filterPolicyEquals"]:
                return False, f"Subscription FilterPolicy is {actual_fp!r} (expected {check['filterPolicyEquals']!r})"
        if check.get("rawMessageDelivery") is not None:
            want_raw = bool(check["rawMessageDelivery"])
            actual_raw = str(sub_attrs.get("RawMessageDelivery", "false")).lower() == "true"
            if actual_raw != want_raw:
                return False, f"Subscription RawMessageDelivery is {actual_raw} (expected {want_raw})"
        return True, f"SNS subscription '{topic_name}' -> '{queue_name}' attributes verified"

    if ctype == "dynamodb_table_features":
        ddb = boto_client("dynamodb", region=reg)
        tname = check["tableName"]
        try:
            tbl = ddb.describe_table(TableName=tname)["Table"]
        except ClientError:
            return False, f"DynamoDB table '{tname}' not found"
        if check.get("gsiName"):
            gsi_names = [g.get("IndexName") for g in tbl.get("GlobalSecondaryIndexes", [])]
            if check["gsiName"] not in gsi_names:
                return False, f"DynamoDB table '{tname}' missing GSI '{check['gsiName']}' (found: {gsi_names})"
        if check.get("ttlAttributeName"):
            try:
                ttl = ddb.describe_time_to_live(TableName=tname).get("TimeToLiveDescription", {})
            except ClientError:
                ttl = {}
            status = ttl.get("TimeToLiveStatus", "")
            attr = ttl.get("AttributeName", "")
            if status not in ("ENABLED", "ENABLING") or attr != check["ttlAttributeName"]:
                return (
                    False,
                    f"DynamoDB table '{tname}' TTL is status={status!r}, attribute={attr!r} "
                    f"(expected ENABLED on '{check['ttlAttributeName']}')",
                )
        if check.get("pitrEnabled") is not None:
            want_pitr = bool(check["pitrEnabled"])
            try:
                cb = ddb.describe_continuous_backups(TableName=tname).get("ContinuousBackupsDescription", {})
                pitr_status = (cb.get("PointInTimeRecoveryDescription") or {}).get(
                    "PointInTimeRecoveryStatus", "DISABLED"
                )
            except ClientError:
                pitr_status = "DISABLED"
            is_enabled = pitr_status == "ENABLED"
            if is_enabled != want_pitr:
                return False, f"DynamoDB table '{tname}' PITR status is '{pitr_status}' (expected enabled={want_pitr})"
        return True, f"DynamoDB table '{tname}' satisfies requested features"

    if ctype == "budget_exists_with_alerts":
        budgets = boto_client("budgets", region="us-east-1")
        bname = check["budgetName"]
        try:
            budget = budgets.describe_budget(AccountId=settings.account_id, BudgetName=bname)["Budget"]
        except ClientError:
            return False, f"AWS Budget '{bname}' not found"
        if check.get("budgetType") and budget.get("BudgetType") != check["budgetType"]:
            return False, f"Budget '{bname}' BudgetType is '{budget.get('BudgetType')}' (expected '{check['budgetType']}')"
        if check.get("timeUnit") and budget.get("TimeUnit") != check["timeUnit"]:
            return False, f"Budget '{bname}' TimeUnit is '{budget.get('TimeUnit')}' (expected '{check['timeUnit']}')"
        limit = budget.get("BudgetLimit") or {}
        if check.get("limitAmount") is not None:
            try:
                actual_amt = float(limit.get("Amount", 0))
            except (TypeError, ValueError):
                actual_amt = -1.0
            want_amt = float(check["limitAmount"])
            if abs(actual_amt - want_amt) > 1e-6:
                return False, f"Budget '{bname}' limit amount is {actual_amt} (expected {want_amt})"
        if check.get("limitUnit") and limit.get("Unit") != check["limitUnit"]:
            return False, f"Budget '{bname}' limit unit is '{limit.get('Unit')}' (expected '{check['limitUnit']}')"
        min_notifs = check.get("minNotifications")
        req_types = check.get("requiredNotificationTypes") or []
        if min_notifs is not None or req_types:
            try:
                notifs = budgets.describe_notifications_for_budget(
                    AccountId=settings.account_id, BudgetName=bname
                ).get("Notifications", [])
            except ClientError:
                notifs = []
            if min_notifs is not None and len(notifs) < int(min_notifs):
                return False, f"Budget '{bname}' has {len(notifs)} notification(s) (expected >= {min_notifs})"
            if req_types:
                found_types = {str(n.get("NotificationType", "")).upper() for n in notifs}
                missing = [t for t in req_types if t.upper() not in found_types]
                if missing:
                    return (
                        False,
                        f"Budget '{bname}' missing notification type(s): {', '.join(missing)} "
                        f"(found: {sorted(found_types)})",
                    )
        return True, (
            f"Budget '{bname}' configured ({budget.get('BudgetType')}, {budget.get('TimeUnit')}, "
            f"{limit.get('Amount')} {limit.get('Unit')})"
        )

    return False, f"Unknown check type: {ctype}"


def check_scenario(scenario_id: str) -> dict[str, Any]:
    data = get_scenario_raw(scenario_id)
    if not data:
        raise KeyError(f"Scenario not found: {scenario_id}")
    default_reg = data.get("region", settings.default_region)
    results = []
    all_passed = True
    for obj in data.get("objectives", []):
        checks = obj.get("checks") or ([obj["check"]] if "check" in obj else [])
        obj_ok = True
        messages = []
        for chk in checks:
            ok, msg = _eval_check(chk, default_reg)
            messages.append(msg)
            if not ok:
                obj_ok = False
        if not obj_ok:
            all_passed = False
        results.append(
            {
                "id": obj["id"],
                "title": obj["title"],
                "passed": obj_ok,
                "details": messages,
            }
        )
    payload = {
        "scenarioId": scenario_id,
        "allPassed": all_passed,
        "checkedAt": utc_now_iso(),
        "objectives": results,
    }
    with get_conn() as conn:
        conn.execute(
            "UPDATE scenario_state SET last_check_json = ? WHERE id = 1",
            (json.dumps(payload),),
        )
    return payload


def close_active_scenario(reset_env: bool = False) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT active_scenario_id FROM scenario_state WHERE id = 1").fetchone()
        prev_id = row["active_scenario_id"] if row else None
        conn.execute(
            "UPDATE scenario_state SET active_scenario_id = NULL, loaded_at = NULL, last_check_json = NULL, revealed_hints_json = '{}' WHERE id = 1"
        )
    if reset_env:
        from .snapshots import seed_baseline

        reset_moto()
        reset_runtime_tables()
        seed_baseline()
    return {
        "closed": True,
        "previousScenarioId": prev_id,
        "reset": reset_env,
        "active": get_active_scenario_state(),
    }


def get_active_scenario_state() -> dict[str, Any]:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM scenario_state WHERE id = 1").fetchone()
    if not r or not r["active_scenario_id"]:
        return {"activeScenarioId": None, "scenario": None, "lastCheck": None, "revealedHints": {}}
    return {
        "activeScenarioId": r["active_scenario_id"],
        "loadedAt": r["loaded_at"],
        "scenario": get_scenario_public(r["active_scenario_id"]),
        "lastCheck": json.loads(r["last_check_json"]) if r["last_check_json"] else None,
        "revealedHints": json.loads(r["revealed_hints_json"] or "{}"),
    }


def reveal_hint(scenario_id: str, objective_id: str, index: int) -> dict[str, Any]:
    data = get_scenario_raw(scenario_id)
    if not data:
        raise KeyError(f"Scenario not found: {scenario_id}")
    obj = next((o for o in data.get("objectives", []) if o["id"] == objective_id), None)
    if not obj:
        raise KeyError(f"Objective not found: {objective_id}")
    hints = obj.get("hints", [])
    if index < 0 or index >= len(hints):
        raise IndexError("Hint index out of range")

    with get_conn() as conn:
        r = conn.execute("SELECT revealed_hints_json FROM scenario_state WHERE id = 1").fetchone()
        cur = json.loads(r["revealed_hints_json"] or "{}") if r else {}
        cur[objective_id] = max(cur.get(objective_id, -1), index)
        conn.execute("UPDATE scenario_state SET revealed_hints_json = ? WHERE id = 1", (json.dumps(cur),))

    return {"objectiveId": objective_id, "index": index, "hint": hints[index], "total": len(hints)}


def get_solution(scenario_id: str) -> dict[str, Any]:
    data = get_scenario_raw(scenario_id)
    if not data:
        raise KeyError(f"Scenario not found: {scenario_id}")
    return {
        "scenarioId": scenario_id,
        "solutionNotes": data.get("solutionNotes", ""),
        "solutionSteps": data.get("solutionSteps", []),
    }
