"""Deterministic environment reset, baseline seeding, and portable JSON snapshot export/import."""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import re
import uuid
import zipfile
from typing import Any

import httpx
from botocore.exceptions import ClientError

from .config import CURATED_AMIS, SUPPORTED_REGIONS, settings
from .db import get_boundary_arn, get_conn, reset_runtime_tables, set_boundary_arn, utc_now_iso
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


def export_snapshot(name: str = "manual-snapshot", description: str = "", save: bool = True) -> dict[str, Any]:
    regions = [r["code"] for r in SUPPORTED_REGIONS]
    iam_data = _export_iam()
    s3_data = _export_s3()
    lam_data, lam_redacted = _export_lambda(regions)
    cw_logs, cw_alarms = _export_cloudwatch(regions)
    ssm_data, ssm_excluded = _export_ssm_parameters(regions)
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
