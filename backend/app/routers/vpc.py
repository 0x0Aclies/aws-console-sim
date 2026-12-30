from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Literal

from botocore.exceptions import ClientError
from botocore.parsers import ResponseParserError
from fastapi import APIRouter, HTTPException, Path, Query, Request
from pydantic import BaseModel, Field, field_validator, model_validator

from ..cloudtrail import record_event
from ..config import settings
from ..iam_collector import evaluate_live_access
from ..moto_client import boto_client
from .system import get_req_principal, get_req_region

router = APIRouter(prefix="/api/services/vpc", tags=["vpc"])

_EC2_ID_PATTERN = r"^[a-zA-Z0-9-]{1,64}$"
_EC2_ID_RE = re.compile(_EC2_ID_PATTERN)
_NACL_PROTOCOL_RE = re.compile(r"^(-1|[0-9]{1,3}|tcp|udp|icmp|icmpv6)$")
_ENDPOINT_SERVICE_RE = re.compile(r"^[a-zA-Z0-9._-]{3,128}$")
_CIDR_MAX_PREFIX_LEN = 64
_FLOW_LOG_RESOURCE_PREFIX = {
    "VPC": "vpc-",
    "Subnet": "subnet-",
    "NetworkInterface": "eni-",
}


def _validate_private_asn(value: int | None) -> int | None:
    if value is None:
        return None
    if not ((64512 <= value <= 65534) or (4200000000 <= value <= 4294967294)):
        raise ValueError(
            f"Invalid Amazon side ASN {value}. Must be in 64512-65534 or 4200000000-4294967294."
        )
    return value


def _validate_ec2_id_list(values: list[str], field_name: str) -> list[str]:
    out: list[str] = []
    for item in values:
        if not isinstance(item, str) or not _EC2_ID_RE.match(item):
            raise ValueError(f"Invalid EC2 ID '{item}' in {field_name}.")
        out.append(item)
    return out


def _validate_sg_rule(protocol: str, from_port: int, to_port: int, cidr_ip: str) -> tuple[str, str]:
    proto = protocol.strip().lower()
    if not _NACL_PROTOCOL_RE.match(proto) or (proto.isdigit() and not (0 <= int(proto) <= 255)):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid protocol '{protocol}'. Use '-1', 'tcp', 'udp', 'icmp', 'icmpv6', or 0-255.",
        )
    if proto != "-1":
        if proto in ("icmp", "icmpv6", "1", "58"):
            if not (-1 <= from_port <= 255 and -1 <= to_port <= 255):
                raise HTTPException(status_code=400, detail="ICMP type/code must be between -1 and 255.")
        else:
            if not (0 <= from_port <= 65535 and 0 <= to_port <= 65535):
                raise HTTPException(status_code=400, detail="Ports must be between 0 and 65535.")
            if from_port > to_port:
                raise HTTPException(status_code=400, detail="fromPort must be less than or equal to toPort.")
    try:
        cidr = _validate_cidr(cidr_ip, "IPv4")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return proto, cidr


def _tag_spec(resource_type: str, name: str) -> list[dict[str, Any]]:
    clean = name.strip()
    if not clean:
        return []
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": clean}]}]


def _client_error_detail(exc: ClientError) -> str:
    err = exc.response.get("Error", {})
    code = err.get("Code", "ClientError")
    msg = err.get("Message", "EC2 operation failed")
    return f"{code}: {msg}"


def _validate_cidr(value: str, family: str | None = None) -> str:
    clean = value.strip()
    try:
        net = ipaddress.ip_network(clean, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR block: {value}") from exc
    if family == "IPv4" and not isinstance(net, ipaddress.IPv4Network):
        raise ValueError(f"Expected IPv4 CIDR block, got: {value}")
    if family == "IPv6" and not isinstance(net, ipaddress.IPv6Network):
        raise ValueError(f"Expected IPv6 CIDR block, got: {value}")
    return str(net)


def _validate_ipv4(value: str) -> str:
    clean = value.strip()
    try:
        addr = ipaddress.IPv4Address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {value}") from exc
    return str(addr)


def _raise_vpc_err(exc: ClientError) -> None:
    raise HTTPException(status_code=_vpc_err_status(exc), detail=_client_error_detail(exc))


def _enforce_action(
    request: Request, event_source: str, action: str, region: str, resource_arn: str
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
            error_code="AccessDenied",
            error_message=f"Denied {action} on {resource_arn}",
            request_source="console",
            trace_id=res.trace_id,
        )
        raise HTTPException(
            status_code=403,
            detail={
                "code": "AccessDenied",
                "message": f"User: {principal} is not authorized to perform: {action} on resource: {resource_arn}",
                "decision": res.decision,
                "trace": res.to_dict(),
            },
        )
    return res.trace_id


def _enforce_ec2(request: Request, action: str, region: str, resource_arn: str) -> str:
    return _enforce_action(request, "ec2.amazonaws.com", action, region, resource_arn)


def _name_tag(tags: list[dict[str, str]] | None) -> str:
    if not tags:
        return ""
    return next((t["Value"] for t in tags if t.get("Key") == "Name"), "")


def _ipv6_cidr_block(vpc: dict[str, Any]) -> str | None:
    for assoc in vpc.get("Ipv6CidrBlockAssociationSet") or []:
        cidr = assoc.get("Ipv6CidrBlock")
        if cidr:
            return cidr
    return None


class VpcTagItem(BaseModel):
    Key: str
    Value: str = ""


def _validate_vpc_ipv4_cidr(cidr: str) -> ipaddress.IPv4Network:
    clean = cidr.strip()
    try:
        net = ipaddress.ip_network(clean, strict=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IPv4 CIDR block: {cidr}") from exc
    if not isinstance(net, ipaddress.IPv4Network):
        raise HTTPException(status_code=400, detail=f"CIDR block must be IPv4: {cidr}")
    if not (16 <= net.prefixlen <= 28):
        raise HTTPException(
            status_code=400,
            detail=f"IPv4 CIDR block prefix length must be between /16 and /28, got /{net.prefixlen}.",
        )
    return net


def _validate_and_merge_tags(tags: list[VpcTagItem] | None, name: str = "") -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    if tags:
        if len(tags) > 50:
            raise HTTPException(status_code=400, detail="A maximum of 50 tags is allowed.")
        for item in tags:
            key = item.Key.strip()
            if not key:
                raise HTTPException(status_code=400, detail="Tag key must not be blank or whitespace-only.")
            if key in seen:
                raise HTTPException(status_code=400, detail=f"Duplicate tag key: '{key}'.")
            seen.add(key)
            out.append({"Key": key, "Value": item.Value})
    clean_name = name.strip()
    if clean_name and "Name" not in seen:
        out.append({"Key": "Name", "Value": clean_name})
    if len(out) > 50:
        raise HTTPException(status_code=400, detail="A maximum of 50 tags is allowed (including Name tag).")
    return out


def _describe_available_azs(ec2: Any) -> list[dict[str, str]]:
    azs = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    ).get("AvailabilityZones", [])
    if not azs:
        azs = ec2.describe_availability_zones().get("AvailabilityZones", [])
    return [
        {
            "zoneName": az.get("ZoneName", ""),
            "zoneId": az.get("ZoneId", ""),
            "state": az.get("State", ""),
        }
        for az in azs
    ]


def _log(request: Request, event_name: str, region: str, resource_arn: str | None = None, params: dict | None = None) -> None:
    record_event(
        event_source="ec2.amazonaws.com",
        event_name=event_name,
        aws_region=region,
        principal_arn=get_req_principal(request),
        resource_arn=resource_arn,
        decision="ALLOWED",
        request_source="console",
        request_params=params,
    )


@router.get("/availability-zones")
async def list_availability_zones(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeAvailabilityZones", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        zones = _describe_available_azs(ec2)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeAvailabilityZones", reg, res_arn)
    return {"region": reg, "availabilityZones": zones}


@router.get("/vpcs")
async def list_vpcs(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeVpcs", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    vpcs = ec2.describe_vpcs().get("Vpcs", [])
    _log(request, "DescribeVpcs", reg, res_arn)
    return {
        "region": reg,
        "vpcs": [
            {
                "vpcId": v["VpcId"],
                "name": _name_tag(v.get("Tags")),
                "cidrBlock": v["CidrBlock"],
                "ipv6CidrBlock": _ipv6_cidr_block(v),
                "instanceTenancy": v.get("InstanceTenancy", "default"),
                "state": v.get("State", "available"),
                "isDefault": v.get("IsDefault", False),
                "tags": v.get("Tags", []),
            }
            for v in vpcs
        ],
    }


class CreateVpcReq(BaseModel):
    cidrBlock: str = "10.10.0.0/16"
    name: str = ""
    instanceTenancy: Literal["default", "dedicated"] = "default"
    amazonProvidedIpv6CidrBlock: bool = False
    enableDnsSupport: bool | None = None
    enableDnsHostnames: bool | None = None
    tags: list[VpcTagItem] | None = None


@router.post("/vpcs")
async def create_vpc(body: CreateVpcReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    vpc_wildcard_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/*"
    _enforce_ec2(request, "ec2:CreateVpc", reg, vpc_wildcard_arn)
    if body.enableDnsSupport is not None or body.enableDnsHostnames is not None:
        _enforce_ec2(request, "ec2:ModifyVpcAttribute", reg, vpc_wildcard_arn)
    net = _validate_vpc_ipv4_cidr(body.cidrBlock)
    tags = _validate_and_merge_tags(body.tags, body.name)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "CidrBlock": str(net),
        "InstanceTenancy": body.instanceTenancy,
        "AmazonProvidedIpv6CidrBlock": body.amazonProvidedIpv6CidrBlock,
    }
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "vpc", "Tags": tags}]
    try:
        v = ec2.create_vpc(**kw)["Vpc"]
        vpc_id = v["VpcId"]
        if body.enableDnsSupport is not None:
            ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": body.enableDnsSupport})
        if body.enableDnsHostnames is not None:
            ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": body.enableDnsHostnames})
    except ClientError as e:
        _raise_vpc_err(e)
    vpc_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{vpc_id}"
    _log(request, "CreateVpc", reg, vpc_arn, body.model_dump())
    if body.enableDnsSupport is not None:
        _log(request, "ModifyVpcAttribute", reg, vpc_arn, {"vpcId": vpc_id, "enableDnsSupport": body.enableDnsSupport})
    if body.enableDnsHostnames is not None:
        _log(request, "ModifyVpcAttribute", reg, vpc_arn, {"vpcId": vpc_id, "enableDnsHostnames": body.enableDnsHostnames})
    returned_tags = v.get("Tags") if v.get("Tags") is not None else tags
    return {
        "vpcId": vpc_id,
        "cidrBlock": v["CidrBlock"],
        "ipv6CidrBlock": _ipv6_cidr_block(v),
        "instanceTenancy": v.get("InstanceTenancy", body.instanceTenancy),
        "name": _name_tag(returned_tags),
        "tags": returned_tags,
    }


class CreateVpcWizardReq(BaseModel):
    namePrefix: str = Field(default="", max_length=128)
    autoGenerateNames: bool = True
    cidrBlock: str = "10.0.0.0/16"
    amazonProvidedIpv6CidrBlock: bool = False
    instanceTenancy: Literal["default", "dedicated"] = "default"
    numAzs: int = Field(default=2, ge=1, le=3)
    availabilityZones: list[str] | None = None
    publicSubnetCount: int = Field(default=2, ge=0, le=3)
    privateSubnetCount: int = Field(default=2, ge=0, le=3)
    natGateways: Literal["none", "single", "per_az"] = "none"
    vpcEndpoints: Literal["none", "s3_gateway"] = "none"
    enableDnsHostnames: bool = True
    enableDnsSupport: bool = True
    tags: list[VpcTagItem] | None = None


def _allocate_subnet_cidrs(vpc_net: ipaddress.IPv4Network, count: int) -> list[str]:
    if count == 0:
        return []
    bits_needed = (count - 1).bit_length() if count > 1 else 0
    if vpc_net.prefixlen == 16:
        subnet_prefix = max(20, vpc_net.prefixlen + bits_needed)
    else:
        subnet_prefix = vpc_net.prefixlen + bits_needed
    if subnet_prefix > 28 or count > (1 << (subnet_prefix - vpc_net.prefixlen)):
        raise HTTPException(
            status_code=400,
            detail=f"CIDR block {vpc_net} does not have enough address space for {count} subnet(s) (minimum subnet size is /28).",
        )
    subnets = list(vpc_net.subnets(new_prefix=subnet_prefix))
    if len(subnets) < count:
        raise HTTPException(
            status_code=400,
            detail=f"CIDR block {vpc_net} cannot be split into {count} subnet(s).",
        )
    return [str(s) for s in subnets[:count]]


@router.post("/vpcs/wizard")
async def create_vpc_wizard(body: CreateVpcWizardReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    acct = settings.account_id
    total_subnets = body.publicSubnetCount + body.privateSubnetCount

    # 1. Input validations (before IAM/creation so invalid configs fail cleanly with 400)
    if body.natGateways != "none" and body.publicSubnetCount == 0:
        raise HTTPException(
            status_code=400,
            detail="NAT gateways require at least 1 public subnet.",
        )
    vpc_net = _validate_vpc_ipv4_cidr(body.cidrBlock)
    subnet_cidrs = _allocate_subnet_cidrs(vpc_net, total_subnets)
    user_tags = _validate_and_merge_tags(body.tags, "")

    ec2 = boto_client("ec2", region=reg)
    try:
        available_az_objs = _describe_available_azs(ec2)
    except ClientError as e:
        _raise_vpc_err(e)
    available_az_names = [a["zoneName"] for a in available_az_objs if a["zoneName"]]

    if body.availabilityZones is not None:
        if len(body.availabilityZones) == 0:
            raise HTTPException(status_code=400, detail="availabilityZones must not be empty when provided.")
        invalid_azs = [z for z in body.availabilityZones if z not in available_az_names]
        if invalid_azs:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid availability zone(s) for region {reg}: {', '.join(invalid_azs)}",
            )
        selected_azs = list(body.availabilityZones)
    else:
        selected_azs = available_az_names[: body.numAzs]
        if not selected_azs:
            raise HTTPException(status_code=400, detail=f"No available availability zones found in region {reg}.")

    # 2. Pre-check ALL required IAM actions BEFORE creating any resource
    required_checks: list[tuple[str, str]] = [
        ("ec2:CreateVpc", f"arn:aws:ec2:{reg}:{acct}:vpc/*"),
        ("ec2:ModifyVpcAttribute", f"arn:aws:ec2:{reg}:{acct}:vpc/*"),
    ]
    if total_subnets > 0:
        required_checks.append(("ec2:CreateSubnet", f"arn:aws:ec2:{reg}:{acct}:subnet/*"))
    if body.publicSubnetCount > 0:
        required_checks.append(("ec2:CreateInternetGateway", f"arn:aws:ec2:{reg}:{acct}:internet-gateway/*"))
        required_checks.append(("ec2:AttachInternetGateway", f"arn:aws:ec2:{reg}:{acct}:vpc/*"))
    if total_subnets > 0:
        required_checks.append(("ec2:CreateRouteTable", f"arn:aws:ec2:{reg}:{acct}:route-table/*"))
        required_checks.append(("ec2:AssociateRouteTable", f"arn:aws:ec2:{reg}:{acct}:route-table/*"))
    if body.publicSubnetCount > 0 or body.natGateways != "none":
        required_checks.append(("ec2:CreateRoute", f"arn:aws:ec2:{reg}:{acct}:route-table/*"))
    if body.natGateways != "none":
        required_checks.append(("ec2:AllocateAddress", f"arn:aws:ec2:{reg}:{acct}:elastic-ip/*"))
        required_checks.append(("ec2:CreateNatGateway", f"arn:aws:ec2:{reg}:{acct}:natgateway/*"))
    if body.vpcEndpoints == "s3_gateway":
        required_checks.append(("ec2:CreateVpcEndpoint", f"arn:aws:ec2:{reg}:{acct}:vpc-endpoint/*"))

    for action, res_arn in required_checks:
        _enforce_ec2(request, action, reg, res_arn)

    # 3. Helper for resource tags
    prefix = body.namePrefix.strip()

    def _rname(suffix: str) -> str:
        if not body.autoGenerateNames:
            return ""
        return f"{prefix}-{suffix}" if prefix else suffix

    def _rtags(name_val: str) -> list[dict[str, str]]:
        if body.autoGenerateNames and name_val:
            extra = [t for t in user_tags if t["Key"] != "Name"]
            merged = [{"Key": "Name", "Value": name_val}, *extra]
            if len(merged) > 50:
                raise HTTPException(
                    status_code=400,
                    detail="A maximum of 50 tags is allowed (including auto-generated Name tag).",
                )
            return merged
        return list(user_tags)

    def _rtag_spec(resource_type: str, name_val: str) -> list[dict[str, Any]]:
        t = _rtags(name_val)
        return [{"ResourceType": resource_type, "Tags": t}] if t else []

    steps: list[dict[str, str]] = []
    created_subnets: list[dict[str, Any]] = []
    created_route_tables: list[dict[str, Any]] = []
    created_nat_gateways: list[dict[str, Any]] = []
    all_route_table_ids: list[str] = []
    igw_id: str | None = None
    vpce_id: str | None = None

    try:
        # Step A: Create VPC
        vpc_name = _rname("vpc")
        vpc_kw: dict[str, Any] = {
            "CidrBlock": str(vpc_net),
            "InstanceTenancy": body.instanceTenancy,
            "AmazonProvidedIpv6CidrBlock": body.amazonProvidedIpv6CidrBlock,
        }
        vpc_tag_spec = _rtag_spec("vpc", vpc_name)
        if vpc_tag_spec:
            vpc_kw["TagSpecifications"] = vpc_tag_spec
        vpc = ec2.create_vpc(**vpc_kw)["Vpc"]
        vpc_id = vpc["VpcId"]
        vpc_arn = f"arn:aws:ec2:{reg}:{acct}:vpc/{vpc_id}"
        _log(request, "CreateVpc", reg, vpc_arn, {"cidrBlock": str(vpc_net), "instanceTenancy": body.instanceTenancy, "amazonProvidedIpv6CidrBlock": body.amazonProvidedIpv6CidrBlock})
        steps.append({"label": f"Create VPC ({vpc_name or vpc_id})", "resourceId": vpc_id, "status": "created"})

        # Step B: DNS attributes
        ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": body.enableDnsSupport})
        _log(request, "ModifyVpcAttribute", reg, vpc_arn, {"vpcId": vpc_id, "enableDnsSupport": body.enableDnsSupport})
        steps.append({"label": f"Set DNS support to {str(body.enableDnsSupport).lower()}", "resourceId": vpc_id, "status": "created"})

        ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": body.enableDnsHostnames})
        _log(request, "ModifyVpcAttribute", reg, vpc_arn, {"vpcId": vpc_id, "enableDnsHostnames": body.enableDnsHostnames})
        steps.append({"label": f"Set DNS hostnames to {str(body.enableDnsHostnames).lower()}", "resourceId": vpc_id, "status": "created"})

        # Step C: Public & Private Subnets
        public_subnets: list[dict[str, Any]] = []
        private_subnets: list[dict[str, Any]] = []
        cidr_idx = 0

        for i in range(body.publicSubnetCount):
            az = selected_azs[i % len(selected_azs)]
            s_cidr = subnet_cidrs[cidr_idx]
            cidr_idx += 1
            s_name = _rname(f"subnet-public{i + 1}-{az}")
            s_kw: dict[str, Any] = {
                "VpcId": vpc_id,
                "CidrBlock": s_cidr,
                "AvailabilityZone": az,
            }
            s_tag_spec = _rtag_spec("subnet", s_name)
            if s_tag_spec:
                s_kw["TagSpecifications"] = s_tag_spec
            s = ec2.create_subnet(**s_kw)["Subnet"]
            s_id = s["SubnetId"]
            _log(request, "CreateSubnet", reg, f"arn:aws:ec2:{reg}:{acct}:subnet/{s_id}", {"vpcId": vpc_id, "cidrBlock": s_cidr, "availabilityZone": az})
            item = {"subnetId": s_id, "name": s_name, "type": "public", "cidrBlock": s_cidr, "availabilityZone": az}
            public_subnets.append(item)
            created_subnets.append(item)
            steps.append({"label": f"Create public subnet ({s_name or s_id})", "resourceId": s_id, "status": "created"})

        for i in range(body.privateSubnetCount):
            az = selected_azs[i % len(selected_azs)]
            s_cidr = subnet_cidrs[cidr_idx]
            cidr_idx += 1
            s_name = _rname(f"subnet-private{i + 1}-{az}")
            s_kw = {
                "VpcId": vpc_id,
                "CidrBlock": s_cidr,
                "AvailabilityZone": az,
            }
            s_tag_spec = _rtag_spec("subnet", s_name)
            if s_tag_spec:
                s_kw["TagSpecifications"] = s_tag_spec
            s = ec2.create_subnet(**s_kw)["Subnet"]
            s_id = s["SubnetId"]
            _log(request, "CreateSubnet", reg, f"arn:aws:ec2:{reg}:{acct}:subnet/{s_id}", {"vpcId": vpc_id, "cidrBlock": s_cidr, "availabilityZone": az})
            item = {"subnetId": s_id, "name": s_name, "type": "private", "cidrBlock": s_cidr, "availabilityZone": az}
            private_subnets.append(item)
            created_subnets.append(item)
            steps.append({"label": f"Create private subnet ({s_name or s_id})", "resourceId": s_id, "status": "created"})

        # Step D: Internet Gateway & Public Route Table
        if public_subnets:
            igw_name = _rname("igw")
            igw_kw: dict[str, Any] = {}
            igw_tag_spec = _rtag_spec("internet-gateway", igw_name)
            if igw_tag_spec:
                igw_kw["TagSpecifications"] = igw_tag_spec
            igw = ec2.create_internet_gateway(**igw_kw)["InternetGateway"]
            igw_id = igw["InternetGatewayId"]
            _log(request, "CreateInternetGateway", reg, f"arn:aws:ec2:{reg}:{acct}:internet-gateway/{igw_id}")
            ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
            _log(request, "AttachInternetGateway", reg, vpc_arn, {"internetGatewayId": igw_id, "vpcId": vpc_id})
            steps.append({"label": f"Create and attach internet gateway ({igw_name or igw_id})", "resourceId": igw_id, "status": "created"})

            pub_rtb_name = _rname("rtb-public")
            pub_rtb_kw: dict[str, Any] = {"VpcId": vpc_id}
            pub_rtb_tag_spec = _rtag_spec("route-table", pub_rtb_name)
            if pub_rtb_tag_spec:
                pub_rtb_kw["TagSpecifications"] = pub_rtb_tag_spec
            pub_rtb = ec2.create_route_table(**pub_rtb_kw)["RouteTable"]
            pub_rtb_id = pub_rtb["RouteTableId"]
            pub_rtb_arn = f"arn:aws:ec2:{reg}:{acct}:route-table/{pub_rtb_id}"
            _log(request, "CreateRouteTable", reg, pub_rtb_arn, {"vpcId": vpc_id})
            ec2.create_route(RouteTableId=pub_rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
            _log(request, "CreateRoute", reg, pub_rtb_arn, {"destinationCidrBlock": "0.0.0.0/0", "gatewayId": igw_id})
            pub_sids: list[str] = []
            for ps in public_subnets:
                ec2.associate_route_table(RouteTableId=pub_rtb_id, SubnetId=ps["subnetId"])
                _log(request, "AssociateRouteTable", reg, pub_rtb_arn, {"subnetId": ps["subnetId"]})
                pub_sids.append(ps["subnetId"])
            all_route_table_ids.append(pub_rtb_id)
            created_route_tables.append({"routeTableId": pub_rtb_id, "name": pub_rtb_name, "type": "public", "subnetIds": pub_sids})
            steps.append({"label": f"Create public route table ({pub_rtb_name or pub_rtb_id})", "resourceId": pub_rtb_id, "status": "created"})

        # Step E: NAT Gateways
        nat_by_az: dict[str, str] = {}
        nat_targets: list[dict[str, Any]] = []
        if body.natGateways == "single":
            nat_targets = [public_subnets[0]]
        elif body.natGateways == "per_az":
            seen_azs: set[str] = set()
            for ps in public_subnets:
                if ps["availabilityZone"] not in seen_azs:
                    seen_azs.add(ps["availabilityZone"])
                    nat_targets.append(ps)

        for idx, ps in enumerate(nat_targets, start=1):
            az = ps["availabilityZone"]
            eip_name = _rname(f"eip-public{idx}-{az}")
            eip_kw: dict[str, Any] = {"Domain": "vpc"}
            eip_tag_spec = _rtag_spec("elastic-ip", eip_name)
            if eip_tag_spec:
                eip_kw["TagSpecifications"] = eip_tag_spec
            eip = ec2.allocate_address(**eip_kw)
            alloc_id = eip["AllocationId"]
            _log(request, "AllocateAddress", reg, f"arn:aws:ec2:{reg}:{acct}:elastic-ip/{alloc_id}", {"domain": "vpc"})

            nat_name = _rname(f"nat-public{idx}-{az}")
            nat_kw: dict[str, Any] = {
                "SubnetId": ps["subnetId"],
                "AllocationId": alloc_id,
                "ConnectivityType": "public",
            }
            nat_tag_spec = _rtag_spec("natgateway", nat_name)
            if nat_tag_spec:
                nat_kw["TagSpecifications"] = nat_tag_spec
            ngw = ec2.create_nat_gateway(**nat_kw)["NatGateway"]
            nat_id = ngw["NatGatewayId"]
            _log(request, "CreateNatGateway", reg, f"arn:aws:ec2:{reg}:{acct}:natgateway/{nat_id}", {"subnetId": ps["subnetId"], "allocationId": alloc_id})
            nat_by_az[az] = nat_id
            created_nat_gateways.append(
                {
                    "natGatewayId": nat_id,
                    "name": nat_name,
                    "subnetId": ps["subnetId"],
                    "allocationId": alloc_id,
                    "publicIp": eip.get("PublicIp"),
                    "availabilityZone": az,
                }
            )
            steps.append({"label": f"Create NAT gateway ({nat_name or nat_id})", "resourceId": nat_id, "status": "created"})

        # Step F: Private Route Tables
        for idx, prs in enumerate(private_subnets, start=1):
            az = prs["availabilityZone"]
            priv_rtb_name = _rname(f"rtb-private{idx}-{az}")
            priv_rtb_kw: dict[str, Any] = {"VpcId": vpc_id}
            priv_rtb_tag_spec = _rtag_spec("route-table", priv_rtb_name)
            if priv_rtb_tag_spec:
                priv_rtb_kw["TagSpecifications"] = priv_rtb_tag_spec
            priv_rtb = ec2.create_route_table(**priv_rtb_kw)["RouteTable"]
            priv_rtb_id = priv_rtb["RouteTableId"]
            priv_rtb_arn = f"arn:aws:ec2:{reg}:{acct}:route-table/{priv_rtb_id}"
            _log(request, "CreateRouteTable", reg, priv_rtb_arn, {"vpcId": vpc_id})
            if created_nat_gateways:
                target_nat_id = nat_by_az.get(az, created_nat_gateways[0]["natGatewayId"])
                ec2.create_route(
                    RouteTableId=priv_rtb_id,
                    DestinationCidrBlock="0.0.0.0/0",
                    NatGatewayId=target_nat_id,
                )
                _log(request, "CreateRoute", reg, priv_rtb_arn, {"destinationCidrBlock": "0.0.0.0/0", "natGatewayId": target_nat_id})
            ec2.associate_route_table(RouteTableId=priv_rtb_id, SubnetId=prs["subnetId"])
            _log(request, "AssociateRouteTable", reg, priv_rtb_arn, {"subnetId": prs["subnetId"]})
            all_route_table_ids.append(priv_rtb_id)
            created_route_tables.append({"routeTableId": priv_rtb_id, "name": priv_rtb_name, "type": "private", "subnetIds": [prs["subnetId"]]})
            steps.append({"label": f"Create private route table ({priv_rtb_name or priv_rtb_id})", "resourceId": priv_rtb_id, "status": "created"})

        # Step G: S3 Gateway VPC Endpoint
        if body.vpcEndpoints == "s3_gateway":
            vpce_name = _rname("vpce-s3")
            service_name = f"com.amazonaws.{reg}.s3"
            vpce_kw: dict[str, Any] = {
                "VpcId": vpc_id,
                "ServiceName": service_name,
                "VpcEndpointType": "Gateway",
            }
            if all_route_table_ids:
                vpce_kw["RouteTableIds"] = all_route_table_ids
            vpce_tag_spec = _rtag_spec("vpc-endpoint", vpce_name)
            if vpce_tag_spec:
                vpce_kw["TagSpecifications"] = vpce_tag_spec
            vpce = ec2.create_vpc_endpoint(**vpce_kw)["VpcEndpoint"]
            vpce_id = vpce["VpcEndpointId"]
            _log(request, "CreateVpcEndpoint", reg, f"arn:aws:ec2:{reg}:{acct}:vpc-endpoint/{vpce_id}", {"vpcId": vpc_id, "serviceName": service_name, "vpcEndpointType": "Gateway"})
            steps.append({"label": f"Create S3 gateway VPC endpoint ({vpce_name or vpce_id})", "resourceId": vpce_id, "status": "created"})
    except ClientError as e:
        _raise_vpc_err(e)

    return {
        "vpcId": vpc_id,
        "cidrBlock": vpc["CidrBlock"],
        "ipv6CidrBlock": _ipv6_cidr_block(vpc),
        "instanceTenancy": vpc.get("InstanceTenancy", body.instanceTenancy),
        "name": vpc_name,
        "availabilityZones": selected_azs,
        "subnets": created_subnets,
        "internetGatewayId": igw_id,
        "routeTables": created_route_tables,
        "natGateways": created_nat_gateways,
        "vpcEndpointId": vpce_id,
        "steps": steps,
    }


@router.get("/subnets")
async def list_subnets(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeSubnets", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    subnets = ec2.describe_subnets().get("Subnets", [])
    _log(request, "DescribeSubnets", reg, res_arn)
    return {
        "region": reg,
        "subnets": [
            {
                "subnetId": s["SubnetId"],
                "name": _name_tag(s.get("Tags")),
                "vpcId": s["VpcId"],
                "cidrBlock": s["CidrBlock"],
                "availabilityZone": s.get("AvailabilityZone", ""),
                "availableIpAddressCount": s.get("AvailableIpAddressCount", 0),
                "state": s.get("State", "available"),
                "tags": s.get("Tags", []),
            }
            for s in subnets
        ],
    }


class CreateSubnetReq(BaseModel):
    vpcId: str
    cidrBlock: str
    availabilityZone: str | None = None
    name: str = ""
    tags: list[VpcTagItem] | None = None


@router.post("/subnets")
async def create_subnet(body: CreateSubnetReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateSubnet", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:subnet/*")
    tags = _validate_and_merge_tags(body.tags, body.name)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "VpcId": body.vpcId,
        "CidrBlock": body.cidrBlock,
        "AvailabilityZone": body.availabilityZone or f"{reg}a",
    }
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "subnet", "Tags": tags}]
    try:
        s = ec2.create_subnet(**kw)["Subnet"]
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "CreateSubnet", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:subnet/{s['SubnetId']}", body.model_dump(exclude_none=True))
    return {"subnetId": s["SubnetId"], "name": _name_tag(s.get("Tags", tags)), "tags": s.get("Tags", tags)}


@router.get("/route-tables")
async def list_route_tables(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeRouteTables", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    rtbs = ec2.describe_route_tables().get("RouteTables", [])
    _log(request, "DescribeRouteTables", reg, res_arn)
    return {
        "region": reg,
        "routeTables": [
            {
                "routeTableId": rt["RouteTableId"],
                "name": _name_tag(rt.get("Tags")),
                "vpcId": rt["VpcId"],
                "routes": [
                    {
                        "destinationCidrBlock": r.get("DestinationCidrBlock", r.get("DestinationIpv6CidrBlock", "")),
                        "target": r.get("GatewayId") or r.get("NatGatewayId") or r.get("InstanceId") or r.get("NetworkInterfaceId") or "local",
                        "state": r.get("State", "active"),
                    }
                    for r in rt.get("Routes", [])
                ],
                "associations": [
                    {
                        "associationId": a.get("RouteTableAssociationId", ""),
                        "subnetId": a.get("SubnetId", ""),
                        "main": a.get("Main", False),
                    }
                    for a in rt.get("Associations", [])
                ],
                "tags": rt.get("Tags", []),
            }
            for rt in rtbs
        ],
    }


class RouteReq(BaseModel):
    destinationCidrBlock: str
    gatewayId: str


@router.post("/route-tables/{route_table_id}/routes")
async def create_route(route_table_id: str, body: RouteReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateRoute", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.create_route(
            RouteTableId=route_table_id,
            DestinationCidrBlock=body.destinationCidrBlock,
            GatewayId=body.gatewayId,
        )
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "CreateRoute", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}", body.model_dump())
    return {"created": True}


@router.delete("/route-tables/{route_table_id}/routes")
async def delete_route(route_table_id: str, destinationCidrBlock: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:DeleteRoute", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_route(RouteTableId=route_table_id, DestinationCidrBlock=destinationCidrBlock)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteRoute", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}")
    return {"deleted": True}


class AssocReq(BaseModel):
    subnetId: str


@router.post("/route-tables/{route_table_id}/associate")
async def associate_route_table(route_table_id: str, body: AssocReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:AssociateRouteTable", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}")
    _enforce_ec2(request, "ec2:AssociateRouteTable", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:subnet/{body.subnetId}")
    ec2 = boto_client("ec2", region=reg)
    try:
        res = ec2.associate_route_table(RouteTableId=route_table_id, SubnetId=body.subnetId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "AssociateRouteTable", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}")
    return {"associationId": res.get("AssociationId")}


@router.get("/internet-gateways")
async def list_igws(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeInternetGateways", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    igws = ec2.describe_internet_gateways().get("InternetGateways", [])
    _log(request, "DescribeInternetGateways", reg, res_arn)
    return {
        "region": reg,
        "internetGateways": [
            {
                "internetGatewayId": i["InternetGatewayId"],
                "name": _name_tag(i.get("Tags")),
                "attachments": [
                    {"vpcId": a["VpcId"], "state": a["State"]}
                    for a in i.get("Attachments", [])
                ],
            }
            for i in igws
        ],
    }


class CreateIgwReq(BaseModel):
    name: str = ""
    attachVpcId: str | None = None


@router.post("/internet-gateways")
async def create_igw(body: CreateIgwReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateInternetGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:internet-gateway/*")
    if body.attachVpcId:
        _enforce_ec2(request, "ec2:AttachInternetGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.attachVpcId}")
    ec2 = boto_client("ec2", region=reg)
    tags = [{"Key": "Name", "Value": body.name}] if body.name else []
    try:
        igw = ec2.create_internet_gateway(
            TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tags}] if tags else []
        )["InternetGateway"]
        if body.attachVpcId:
            ec2.attach_internet_gateway(InternetGatewayId=igw["InternetGatewayId"], VpcId=body.attachVpcId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "CreateInternetGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:internet-gateway/{igw['InternetGatewayId']}")
    if body.attachVpcId:
        _log(
            request,
            "AttachInternetGateway",
            reg,
            f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.attachVpcId}",
            {"internetGatewayId": igw["InternetGatewayId"], "vpcId": body.attachVpcId},
        )
    return {"internetGatewayId": igw["InternetGatewayId"]}


@router.get("/security-groups")
async def list_security_groups(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeSecurityGroups", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    sgs = ec2.describe_security_groups().get("SecurityGroups", [])
    _log(request, "DescribeSecurityGroups", reg, res_arn)
    return {
        "region": reg,
        "securityGroups": [
            {
                "groupId": g["GroupId"],
                "groupName": g["GroupName"],
                "name": _name_tag(g.get("Tags")) or g["GroupName"],
                "description": g.get("Description", ""),
                "vpcId": g.get("VpcId", ""),
                "inboundRules": g.get("IpPermissions", []),
                "outboundRules": g.get("IpPermissionsEgress", []),
                "tags": g.get("Tags", []),
            }
            for g in sgs
        ],
    }


class CreateSgReq(BaseModel):
    groupName: str
    description: str = ""
    vpcId: str
    tags: list[VpcTagItem] | None = None


@router.post("/security-groups")
async def create_sg(body: CreateSgReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateSecurityGroup", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/*")
    tags = _validate_and_merge_tags(body.tags)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "GroupName": body.groupName,
        "Description": body.description or body.groupName,
        "VpcId": body.vpcId,
    }
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "security-group", "Tags": tags}]
    try:
        g = ec2.create_security_group(**kw)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "CreateSecurityGroup", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{g['GroupId']}", body.model_dump(exclude_none=True))
    return {"groupId": g["GroupId"], "tags": tags}


class SgRuleReq(BaseModel):
    protocol: str = "tcp"
    fromPort: int = 443
    toPort: int = 443
    cidrIp: str = "0.0.0.0/0"
    description: str = ""


@router.post("/security-groups/{group_id}/ingress")
async def add_sg_ingress(group_id: str, body: SgRuleReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:AuthorizeSecurityGroupIngress", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{group_id}")
    proto, cidr = _validate_sg_rule(body.protocol, body.fromPort, body.toPort, body.cidrIp)
    ec2 = boto_client("ec2", region=reg)
    perm: dict[str, Any] = {
        "IpProtocol": proto,
        "IpRanges": [{"CidrIp": cidr, "Description": body.description}],
    }
    if proto != "-1":
        perm["FromPort"] = body.fromPort
        perm["ToPort"] = body.toPort
    try:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[perm])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "AuthorizeSecurityGroupIngress", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{group_id}", body.model_dump())
    return {"added": True}


@router.delete("/security-groups/{group_id}/ingress")
async def revoke_sg_ingress(
    group_id: str,
    protocol: str,
    fromPort: int,
    toPort: int,
    cidrIp: str,
    request: Request,
) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:RevokeSecurityGroupIngress", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{group_id}")
    proto, cidr = _validate_sg_rule(protocol, fromPort, toPort, cidrIp)
    ec2 = boto_client("ec2", region=reg)
    perm: dict[str, Any] = {"IpProtocol": proto, "IpRanges": [{"CidrIp": cidr}]}
    if proto != "-1":
        perm["FromPort"] = fromPort
        perm["ToPort"] = toPort
    try:
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[perm])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "RevokeSecurityGroupIngress", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{group_id}")
    return {"revoked": True}


@router.get("/network-acls")
async def list_nacls(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeNetworkAcls", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    nacls = ec2.describe_network_acls().get("NetworkAcls", [])
    _log(request, "DescribeNetworkAcls", reg, res_arn)
    return {
        "region": reg,
        "networkAcls": [
            {
                "networkAclId": n["NetworkAclId"],
                "name": _name_tag(n.get("Tags")),
                "vpcId": n["VpcId"],
                "isDefault": n.get("IsDefault", False),
                "entries": n.get("Entries", []),
                "associations": [a.get("SubnetId", "") for a in n.get("Associations", [])],
                "tags": n.get("Tags", []),
            }
            for n in nacls
        ],
    }


# ---------------------------------------------------------------------------
# NAT Gateways
# ---------------------------------------------------------------------------


def _vpc_err_status(exc: ClientError) -> int:
    code = exc.response.get("Error", {}).get("Code", "")
    if "NotFound" in code:
        return 404
    return 400


def _serialize_nat_gateway(ngw: dict[str, Any], reg: str) -> dict[str, Any]:
    addrs = ngw.get("NatGatewayAddresses", [])
    primary_addr = addrs[0] if addrs else {}
    tags = ngw.get("Tags", [])
    return {
        "natGatewayId": ngw["NatGatewayId"],
        "name": _name_tag(tags),
        "vpcId": ngw.get("VpcId", ""),
        "subnetId": ngw.get("SubnetId", ""),
        "state": ngw.get("State", ""),
        "connectivityType": ngw.get("ConnectivityType", "public"),
        "allocationId": primary_addr.get("AllocationId"),
        "publicIp": primary_addr.get("PublicIp"),
        "privateIp": primary_addr.get("PrivateIp"),
        "networkInterfaceId": primary_addr.get("NetworkInterfaceId"),
        "createTime": ngw["CreateTime"].isoformat() if ngw.get("CreateTime") else None,
        "tags": tags,
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:natgateway/{ngw['NatGatewayId']}",
    }


@router.get("/nat-gateways")
async def list_nat_gateways(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeNatGateways", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    ngws = ec2.describe_nat_gateways().get("NatGateways", [])
    _log(request, "DescribeNatGateways", reg, res_arn)
    return {"region": reg, "natGateways": [_serialize_nat_gateway(g, reg) for g in ngws]}


class CreateNatGatewayReq(BaseModel):
    subnetId: str = Field(..., min_length=1, max_length=64)
    allocationId: str | None = Field(default=None, max_length=64)
    connectivityType: Literal["public", "private"] | None = None
    name: str = Field(default="", max_length=255)
    tags: list[VpcTagItem] | None = None


@router.post("/nat-gateways")
async def create_nat_gateway(body: CreateNatGatewayReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:natgateway/*"
    _enforce_ec2(request, "ec2:CreateNatGateway", reg, res_arn)
    conn_type = body.connectivityType or ("public" if body.allocationId else "private")
    if conn_type == "private" and body.allocationId:
        raise HTTPException(status_code=400, detail="allocationId cannot be specified for private NAT gateways.")
    if conn_type == "public" and not body.allocationId:
        raise HTTPException(status_code=400, detail="allocationId is required for public NAT gateways.")
    tags = _validate_and_merge_tags(body.tags, body.name)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "SubnetId": body.subnetId,
        "ConnectivityType": conn_type,
    }
    if body.allocationId:
        kw["AllocationId"] = body.allocationId
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "natgateway", "Tags": tags}]
    try:
        ngw = ec2.create_nat_gateway(**kw)["NatGateway"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_nat_gateway(ngw, reg)
    _log(request, "CreateNatGateway", reg, out["arn"], body.model_dump(exclude_none=True))
    return out


@router.delete("/nat-gateways/{nat_gateway_id}")
async def delete_nat_gateway(nat_gateway_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    ngw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:natgateway/{nat_gateway_id}"
    _enforce_ec2(request, "ec2:DeleteNatGateway", reg, ngw_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_nat_gateway(NatGatewayId=nat_gateway_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteNatGateway", reg, ngw_arn, {"natGatewayId": nat_gateway_id})
    return {"deleted": True, "natGatewayId": nat_gateway_id}


# ---------------------------------------------------------------------------
# VPC Peering Connections
# ---------------------------------------------------------------------------


def _serialize_peering(pcx: dict[str, Any], reg: str) -> dict[str, Any]:
    req_info = pcx.get("RequesterVpcInfo", {})
    acc_info = pcx.get("AccepterVpcInfo", {})
    status = pcx.get("Status", {})
    tags = pcx.get("Tags", [])
    return {
        "vpcPeeringConnectionId": pcx["VpcPeeringConnectionId"],
        "name": _name_tag(tags),
        "statusCode": status.get("Code", ""),
        "statusMessage": status.get("Message", ""),
        "requesterVpcId": req_info.get("VpcId", ""),
        "requesterCidrBlock": req_info.get("CidrBlock", ""),
        "requesterOwnerId": req_info.get("OwnerId", ""),
        "accepterVpcId": acc_info.get("VpcId", ""),
        "accepterCidrBlock": acc_info.get("CidrBlock", ""),
        "accepterOwnerId": acc_info.get("OwnerId", ""),
        "tags": tags,
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-peering-connection/{pcx['VpcPeeringConnectionId']}",
    }


@router.get("/peering")
async def list_peering_connections(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeVpcPeeringConnections", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    pcxs = ec2.describe_vpc_peering_connections().get("VpcPeeringConnections", [])
    _log(request, "DescribeVpcPeeringConnections", reg, res_arn)
    return {"region": reg, "peeringConnections": [_serialize_peering(p, reg) for p in pcxs]}


class CreatePeeringReq(BaseModel):
    vpcId: str = Field(..., min_length=1, max_length=64)
    peerVpcId: str = Field(..., min_length=1, max_length=64)
    name: str = Field(default="", max_length=255)
    tags: list[VpcTagItem] | None = None


@router.post("/peering")
async def create_peering_connection(body: CreatePeeringReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    vpc_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.vpcId}"
    _enforce_ec2(request, "ec2:CreateVpcPeeringConnection", reg, vpc_arn)
    tags = _validate_and_merge_tags(body.tags, body.name)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"VpcId": body.vpcId, "PeerVpcId": body.peerVpcId}
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "vpc-peering-connection", "Tags": tags}]
    try:
        pcx = ec2.create_vpc_peering_connection(**kw)["VpcPeeringConnection"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_peering(pcx, reg)
    _log(request, "CreateVpcPeeringConnection", reg, out["arn"], body.model_dump(exclude_none=True))
    return out


@router.post("/peering/{peering_id}/accept")
async def accept_peering_connection(peering_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    pcx_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-peering-connection/{peering_id}"
    _enforce_ec2(request, "ec2:AcceptVpcPeeringConnection", reg, pcx_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        pcx = ec2.accept_vpc_peering_connection(VpcPeeringConnectionId=peering_id)["VpcPeeringConnection"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_peering(pcx, reg)
    _log(request, "AcceptVpcPeeringConnection", reg, out["arn"], {"vpcPeeringConnectionId": peering_id})
    return out


@router.delete("/peering/{peering_id}")
async def delete_peering_connection(peering_id: str, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    pcx_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-peering-connection/{peering_id}"
    _enforce_ec2(request, "ec2:DeleteVpcPeeringConnection", reg, pcx_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_vpc_peering_connection(VpcPeeringConnectionId=peering_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteVpcPeeringConnection", reg, pcx_arn, {"vpcPeeringConnectionId": peering_id})
    return {"deleted": True, "vpcPeeringConnectionId": peering_id}


# ---------------------------------------------------------------------------
# Wave 8: Core VPC Lifecycle Completeness
# ---------------------------------------------------------------------------


@router.delete("/vpcs/{vpc_id}")
async def delete_vpc(
    vpc_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    vpc_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{vpc_id}"
    _enforce_ec2(request, "ec2:DeleteVpc", reg, vpc_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteVpc", reg, vpc_arn, {"vpcId": vpc_id})
    return {"deleted": True, "vpcId": vpc_id}


@router.delete("/subnets/{subnet_id}")
async def delete_subnet(
    subnet_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    sn_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:subnet/{subnet_id}"
    _enforce_ec2(request, "ec2:DeleteSubnet", reg, sn_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteSubnet", reg, sn_arn, {"subnetId": subnet_id})
    return {"deleted": True, "subnetId": subnet_id}


class CreateRouteTableReq(BaseModel):
    vpcId: str = Field(..., pattern=_EC2_ID_PATTERN)
    name: str = Field(default="", max_length=255)
    tags: list[VpcTagItem] | None = None


@router.post("/route-tables")
async def create_route_table(body: CreateRouteTableReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateRouteTable", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/*")
    tags = _validate_and_merge_tags(body.tags, body.name)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"VpcId": body.vpcId}
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "route-table", "Tags": tags}]
    try:
        rt = ec2.create_route_table(**kw)["RouteTable"]
    except ClientError as e:
        _raise_vpc_err(e)
    rt_id = rt["RouteTableId"]
    rt_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{rt_id}"
    _log(request, "CreateRouteTable", reg, rt_arn, body.model_dump(exclude_none=True))
    return {
        "routeTableId": rt_id,
        "vpcId": rt.get("VpcId", body.vpcId),
        "name": _name_tag(rt.get("Tags")),
        "tags": rt.get("Tags", []),
        "arn": rt_arn,
    }


@router.delete("/route-tables/{route_table_id}")
async def delete_route_table(
    route_table_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    rt_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}"
    _enforce_ec2(request, "ec2:DeleteRouteTable", reg, rt_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_route_table(RouteTableId=route_table_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteRouteTable", reg, rt_arn, {"routeTableId": route_table_id})
    return {"deleted": True, "routeTableId": route_table_id}


class DisassocRouteTableReq(BaseModel):
    associationId: str = Field(..., pattern=_EC2_ID_PATTERN)


@router.post("/route-tables/{route_table_id}/disassociate")
async def disassociate_route_table(
    body: DisassocRouteTableReq,
    route_table_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    rt_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:route-table/{route_table_id}"
    _enforce_ec2(request, "ec2:DisassociateRouteTable", reg, rt_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        rtbs = ec2.describe_route_tables(RouteTableIds=[route_table_id]).get("RouteTables", [])
    except ClientError as e:
        _raise_vpc_err(e)
    if not rtbs:
        raise HTTPException(
            status_code=404,
            detail=f"InvalidRouteTableID.NotFound: The routeTable ID '{route_table_id}' does not exist.",
        )
    assoc_ids = {
        a.get("RouteTableAssociationId")
        for a in rtbs[0].get("Associations", [])
        if a.get("RouteTableAssociationId")
    }
    if body.associationId not in assoc_ids:
        raise HTTPException(
            status_code=404,
            detail=(
                f"InvalidAssociationID.NotFound: The association ID '{body.associationId}' "
                f"does not belong to route table '{route_table_id}'."
            ),
        )
    try:
        ec2.disassociate_route_table(AssociationId=body.associationId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(
        request,
        "DisassociateRouteTable",
        reg,
        rt_arn,
        {"routeTableId": route_table_id, "associationId": body.associationId},
    )
    return {"disassociated": True, "associationId": body.associationId}


class VpcAttachReq(BaseModel):
    vpcId: str = Field(..., pattern=_EC2_ID_PATTERN)


@router.post("/internet-gateways/{igw_id}/attach")
async def attach_igw(
    body: VpcAttachReq,
    igw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    igw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:internet-gateway/{igw_id}"
    _enforce_ec2(request, "ec2:AttachInternetGateway", reg, igw_arn)
    _enforce_ec2(request, "ec2:AttachInternetGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.vpcId}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=body.vpcId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "AttachInternetGateway", reg, igw_arn, {"internetGatewayId": igw_id, "vpcId": body.vpcId})
    return {"attached": True, "internetGatewayId": igw_id, "vpcId": body.vpcId}


@router.post("/internet-gateways/{igw_id}/detach")
async def detach_igw(
    body: VpcAttachReq,
    igw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    igw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:internet-gateway/{igw_id}"
    _enforce_ec2(request, "ec2:DetachInternetGateway", reg, igw_arn)
    _enforce_ec2(request, "ec2:DetachInternetGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.vpcId}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=body.vpcId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DetachInternetGateway", reg, igw_arn, {"internetGatewayId": igw_id, "vpcId": body.vpcId})
    return {"detached": True, "internetGatewayId": igw_id, "vpcId": body.vpcId}


@router.delete("/internet-gateways/{igw_id}")
async def delete_igw(
    igw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    igw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:internet-gateway/{igw_id}"
    _enforce_ec2(request, "ec2:DeleteInternetGateway", reg, igw_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_internet_gateway(InternetGatewayId=igw_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteInternetGateway", reg, igw_arn, {"internetGatewayId": igw_id})
    return {"deleted": True, "internetGatewayId": igw_id}


@router.delete("/security-groups/{group_id}")
async def delete_sg(
    group_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    sg_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{group_id}"
    _enforce_ec2(request, "ec2:DeleteSecurityGroup", reg, sg_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_security_group(GroupId=group_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteSecurityGroup", reg, sg_arn, {"groupId": group_id})
    return {"deleted": True, "groupId": group_id}


@router.post("/security-groups/{group_id}/egress")
async def add_sg_egress(
    body: SgRuleReq,
    group_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    sg_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{group_id}"
    _enforce_ec2(request, "ec2:AuthorizeSecurityGroupEgress", reg, sg_arn)
    proto, cidr = _validate_sg_rule(body.protocol, body.fromPort, body.toPort, body.cidrIp)
    ec2 = boto_client("ec2", region=reg)
    perm: dict[str, Any] = {
        "IpProtocol": proto,
        "IpRanges": [{"CidrIp": cidr, "Description": body.description}],
    }
    if proto != "-1":
        perm["FromPort"] = body.fromPort
        perm["ToPort"] = body.toPort
    try:
        ec2.authorize_security_group_egress(GroupId=group_id, IpPermissions=[perm])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "AuthorizeSecurityGroupEgress", reg, sg_arn, body.model_dump())
    return {"added": True}


@router.delete("/security-groups/{group_id}/egress")
async def revoke_sg_egress(
    protocol: str,
    fromPort: int,
    toPort: int,
    cidrIp: str,
    group_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    sg_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:security-group/{group_id}"
    _enforce_ec2(request, "ec2:RevokeSecurityGroupEgress", reg, sg_arn)
    proto, cidr = _validate_sg_rule(protocol, fromPort, toPort, cidrIp)
    ec2 = boto_client("ec2", region=reg)
    perm: dict[str, Any] = {"IpProtocol": proto, "IpRanges": [{"CidrIp": cidr}]}
    if proto != "-1":
        perm["FromPort"] = fromPort
        perm["ToPort"] = toPort
    try:
        ec2.revoke_security_group_egress(GroupId=group_id, IpPermissions=[perm])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "RevokeSecurityGroupEgress", reg, sg_arn, {"protocol": proto, "fromPort": fromPort, "toPort": toPort, "cidrIp": cidr})
    return {"revoked": True}


# ---------------------------------------------------------------------------
# Wave 8: Network ACL CRUD + Entries
# ---------------------------------------------------------------------------


class CreateNetworkAclReq(BaseModel):
    vpcId: str = Field(..., pattern=_EC2_ID_PATTERN)
    name: str = Field(default="", max_length=255)
    tags: list[VpcTagItem] | None = None


@router.post("/network-acls")
async def create_network_acl(body: CreateNetworkAclReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateNetworkAcl", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:network-acl/*")
    tags = _validate_and_merge_tags(body.tags, body.name)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"VpcId": body.vpcId}
    if tags:
        kw["TagSpecifications"] = [{"ResourceType": "network-acl", "Tags": tags}]
    try:
        nacl = ec2.create_network_acl(**kw)["NetworkAcl"]
    except ClientError as e:
        _raise_vpc_err(e)
    nacl_id = nacl["NetworkAclId"]
    nacl_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-acl/{nacl_id}"
    _log(request, "CreateNetworkAcl", reg, nacl_arn, body.model_dump(exclude_none=True))
    return {
        "networkAclId": nacl_id,
        "vpcId": nacl.get("VpcId", body.vpcId),
        "name": _name_tag(nacl.get("Tags")),
        "isDefault": nacl.get("IsDefault", False),
        "entries": nacl.get("Entries", []),
        "associations": [a.get("SubnetId", "") for a in nacl.get("Associations", [])],
        "tags": nacl.get("Tags", []),
        "arn": nacl_arn,
    }


@router.delete("/network-acls/{nacl_id}")
async def delete_network_acl(
    nacl_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    nacl_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-acl/{nacl_id}"
    _enforce_ec2(request, "ec2:DeleteNetworkAcl", reg, nacl_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_network_acl(NetworkAclId=nacl_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteNetworkAcl", reg, nacl_arn, {"networkAclId": nacl_id})
    return {"deleted": True, "networkAclId": nacl_id}


class CreateNaclEntryReq(BaseModel):
    ruleNumber: int = Field(..., ge=1, le=32766)
    protocol: str = Field(..., min_length=1, max_length=10)
    ruleAction: Literal["allow", "deny"]
    egress: bool
    cidrBlock: str = Field(..., min_length=1, max_length=_CIDR_MAX_PREFIX_LEN)
    fromPort: int | None = Field(default=None, ge=0, le=65535)
    toPort: int | None = Field(default=None, ge=0, le=65535)

    @field_validator("protocol")
    @classmethod
    def _val_protocol(cls, v: str) -> str:
        clean = v.strip().lower()
        if not _NACL_PROTOCOL_RE.match(clean):
            raise ValueError(f"Invalid protocol '{v}'. Use '-1', 'tcp', 'udp', 'icmp', 'icmpv6', or 0-255.")
        if clean.isdigit() and not (0 <= int(clean) <= 255):
            raise ValueError(f"Numeric protocol must be between 0 and 255, got: {v}")
        return clean

    @field_validator("cidrBlock")
    @classmethod
    def _val_cidr(cls, v: str) -> str:
        return _validate_cidr(v)

    @model_validator(mode="after")
    def _val_ports(self) -> "CreateNaclEntryReq":
        if (self.fromPort is None) != (self.toPort is None):
            raise ValueError("Provide both fromPort and toPort, or omit both.")
        if self.fromPort is not None and self.toPort is not None and self.fromPort > self.toPort:
            raise ValueError("fromPort must be less than or equal to toPort.")
        return self


@router.post("/network-acls/{nacl_id}/entries")
async def create_network_acl_entry(
    body: CreateNaclEntryReq,
    nacl_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    nacl_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-acl/{nacl_id}"
    _enforce_ec2(request, "ec2:CreateNetworkAclEntry", reg, nacl_arn)
    net = ipaddress.ip_network(body.cidrBlock, strict=False)
    kw: dict[str, Any] = {
        "NetworkAclId": nacl_id,
        "RuleNumber": body.ruleNumber,
        "Protocol": body.protocol,
        "RuleAction": body.ruleAction,
        "Egress": body.egress,
    }
    if isinstance(net, ipaddress.IPv6Network):
        kw["Ipv6CidrBlock"] = str(net)
    else:
        kw["CidrBlock"] = str(net)
    if body.protocol != "-1" and body.fromPort is not None and body.toPort is not None:
        kw["PortRange"] = {"From": body.fromPort, "To": body.toPort}
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.create_network_acl_entry(**kw)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "CreateNetworkAclEntry", reg, nacl_arn, body.model_dump())
    return {
        "created": True,
        "networkAclId": nacl_id,
        "ruleNumber": body.ruleNumber,
        "egress": body.egress,
    }


@router.delete("/network-acls/{nacl_id}/entries")
async def delete_network_acl_entry(
    ruleNumber: int = Query(..., ge=1, le=32766),
    egress: bool = Query(...),
    nacl_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    nacl_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:network-acl/{nacl_id}"
    _enforce_ec2(request, "ec2:DeleteNetworkAclEntry", reg, nacl_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_network_acl_entry(NetworkAclId=nacl_id, RuleNumber=ruleNumber, Egress=egress)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(
        request,
        "DeleteNetworkAclEntry",
        reg,
        nacl_arn,
        {"networkAclId": nacl_id, "ruleNumber": ruleNumber, "egress": egress},
    )
    return {"deleted": True, "networkAclId": nacl_id, "ruleNumber": ruleNumber, "egress": egress}


# ---------------------------------------------------------------------------
# Wave 8: Egress-only Internet Gateways
# ---------------------------------------------------------------------------


def _serialize_eigw(eigw: dict[str, Any], reg: str) -> dict[str, Any]:
    eid = eigw["EgressOnlyInternetGatewayId"]
    return {
        "egressOnlyInternetGatewayId": eid,
        "attachments": [
            {"vpcId": a.get("VpcId", ""), "state": a.get("State", "")}
            for a in eigw.get("Attachments", [])
        ],
        "name": _name_tag(eigw.get("Tags")),
        "tags": eigw.get("Tags", []),
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:egress-only-internet-gateway/{eid}",
    }


@router.get("/egress-only-igws")
async def list_egress_only_igws(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeEgressOnlyInternetGateways", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        items = ec2.describe_egress_only_internet_gateways().get("EgressOnlyInternetGateways", [])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeEgressOnlyInternetGateways", reg, res_arn)
    return {"region": reg, "egressOnlyIgws": [_serialize_eigw(i, reg) for i in items]}


class CreateEigwReq(BaseModel):
    vpcId: str = Field(..., pattern=_EC2_ID_PATTERN)
    name: str = Field(default="", max_length=255)


@router.post("/egress-only-igws")
async def create_egress_only_igw(body: CreateEigwReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(
        request,
        "ec2:CreateEgressOnlyInternetGateway",
        reg,
        f"arn:aws:ec2:{reg}:{settings.account_id}:egress-only-internet-gateway/*",
    )
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"VpcId": body.vpcId}
    tags = _tag_spec("egress-only-internet-gateway", body.name)
    if tags:
        kw["TagSpecifications"] = tags
    try:
        eigw = ec2.create_egress_only_internet_gateway(**kw)["EgressOnlyInternetGateway"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_eigw(eigw, reg)
    _log(request, "CreateEgressOnlyInternetGateway", reg, out["arn"], {"vpcId": body.vpcId, "name": body.name})
    return out


@router.delete("/egress-only-igws/{eigw_id}")
async def delete_egress_only_igw(
    eigw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    eigw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:egress-only-internet-gateway/{eigw_id}"
    _enforce_ec2(request, "ec2:DeleteEgressOnlyInternetGateway", reg, eigw_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_egress_only_internet_gateway(EgressOnlyInternetGatewayId=eigw_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteEgressOnlyInternetGateway", reg, eigw_arn, {"egressOnlyIgwId": eigw_id})
    return {"deleted": True, "egressOnlyIgwId": eigw_id}


# ---------------------------------------------------------------------------
# Wave 8: DHCP Option Sets
# ---------------------------------------------------------------------------


def _serialize_dhcp(
    dopt: dict[str, Any],
    reg: str,
    associated_vpcs: list[str] | None = None,
) -> dict[str, Any]:
    did = dopt["DhcpOptionsId"]
    configs = [
        {
            "key": c.get("Key", ""),
            "values": [v["Value"] for v in c.get("Values", []) if isinstance(v, dict) and "Value" in v],
        }
        for c in dopt.get("DhcpConfigurations", [])
    ]
    return {
        "dhcpOptionsId": did,
        "name": _name_tag(dopt.get("Tags")),
        "configurations": configs,
        "associatedVpcs": associated_vpcs if associated_vpcs is not None else [],
        "ownerId": dopt.get("OwnerId") or settings.account_id,
        "tags": dopt.get("Tags", []),
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:dhcp-options/{did}",
    }


@router.get("/dhcp-options")
async def list_dhcp_options(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeDhcpOptions", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        items = ec2.describe_dhcp_options().get("DhcpOptions", [])
        vpcs = ec2.describe_vpcs().get("Vpcs", [])
    except ClientError as e:
        _raise_vpc_err(e)
    assoc_map: dict[str, list[str]] = {}
    for v in vpcs:
        d_id = v.get("DhcpOptionsId")
        v_id = v.get("VpcId")
        if d_id and v_id:
            assoc_map.setdefault(d_id, []).append(v_id)
    _log(request, "DescribeDhcpOptions", reg, res_arn)
    return {
        "region": reg,
        "dhcpOptions": [_serialize_dhcp(d, reg, assoc_map.get(d["DhcpOptionsId"], [])) for d in items],
    }


class CreateDhcpOptionsReq(BaseModel):
    name: str = Field(default="", max_length=255)
    domainName: str | None = Field(default=None, max_length=255)
    domainNameServers: list[str] | None = Field(default=None, max_length=16)
    ntpServers: list[str] | None = Field(default=None, max_length=16)

    @field_validator("domainNameServers")
    @classmethod
    def _val_dns(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        out: list[str] = []
        for s in v:
            clean = s.strip()
            if clean == "AmazonProvidedDNS":
                out.append(clean)
            else:
                out.append(_validate_ipv4(clean))
        return out

    @field_validator("ntpServers")
    @classmethod
    def _val_ntp(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return [_validate_ipv4(s) for s in v]

    @model_validator(mode="after")
    def _require_one(self) -> "CreateDhcpOptionsReq":
        has_domain = bool(self.domainName and self.domainName.strip())
        has_dns = bool(self.domainNameServers)
        has_ntp = bool(self.ntpServers)
        if not (has_domain or has_dns or has_ntp):
            raise ValueError("Provide at least one of domainName, domainNameServers, or ntpServers.")
        return self


@router.post("/dhcp-options")
async def create_dhcp_options(body: CreateDhcpOptionsReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateDhcpOptions", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:dhcp-options/*")
    configs: list[dict[str, Any]] = []
    if body.domainName and body.domainName.strip():
        configs.append({"Key": "domain-name", "Values": [body.domainName.strip()]})
    if body.domainNameServers:
        configs.append({"Key": "domain-name-servers", "Values": body.domainNameServers})
    if body.ntpServers:
        configs.append({"Key": "ntp-servers", "Values": body.ntpServers})
    ec2 = boto_client("ec2", region=reg)
    try:
        dopt = ec2.create_dhcp_options(DhcpConfigurations=configs)["DhcpOptions"]
        if body.name.strip():
            # Moto 5.2.7 ignores TagSpecifications on create_dhcp_options; tag explicitly.
            ec2.create_tags(Resources=[dopt["DhcpOptionsId"]], Tags=[{"Key": "Name", "Value": body.name.strip()}])
            dopt = ec2.describe_dhcp_options(DhcpOptionsIds=[dopt["DhcpOptionsId"]])["DhcpOptions"][0]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_dhcp(dopt, reg)
    _log(request, "CreateDhcpOptions", reg, out["arn"], body.model_dump(exclude_none=True))
    return out


@router.post("/dhcp-options/{dopt_id}/associate")
async def associate_dhcp_options(
    body: VpcAttachReq,
    dopt_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    dopt_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:dhcp-options/{dopt_id}"
    _enforce_ec2(request, "ec2:AssociateDhcpOptions", reg, dopt_arn)
    _enforce_ec2(request, "ec2:AssociateDhcpOptions", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.vpcId}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.associate_dhcp_options(DhcpOptionsId=dopt_id, VpcId=body.vpcId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "AssociateDhcpOptions", reg, dopt_arn, {"dhcpOptionsId": dopt_id, "vpcId": body.vpcId})
    return {"associated": True, "dhcpOptionsId": dopt_id, "vpcId": body.vpcId}


@router.delete("/dhcp-options/{dopt_id}")
async def delete_dhcp_options(
    dopt_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    dopt_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:dhcp-options/{dopt_id}"
    _enforce_ec2(request, "ec2:DeleteDhcpOptions", reg, dopt_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_dhcp_options(DhcpOptionsId=dopt_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteDhcpOptions", reg, dopt_arn, {"dhcpOptionsId": dopt_id})
    return {"deleted": True, "dhcpOptionsId": dopt_id}


# ---------------------------------------------------------------------------
# Wave 8: Managed Prefix Lists
# ---------------------------------------------------------------------------


def _serialize_prefix_list(pl: dict[str, Any], reg: str, entries: list[dict[str, str]]) -> dict[str, Any]:
    pl_id = pl["PrefixListId"]
    pl_arn = pl.get("PrefixListArn") or f"arn:aws:ec2:{reg}:{settings.account_id}:prefix-list/{pl_id}"
    return {
        "prefixListId": pl_id,
        "prefixListArn": pl_arn,
        "prefixListName": pl.get("PrefixListName", ""),
        "addressFamily": pl.get("AddressFamily", "IPv4"),
        "maxEntries": pl.get("MaxEntries"),
        "version": pl.get("Version"),
        "state": pl.get("State", ""),
        "ownerId": pl.get("OwnerId", ""),
        "isAwsManaged": pl.get("OwnerId") == "AWS",
        "entries": entries,
        "tags": pl.get("Tags", []),
        "arn": pl_arn,
    }


@router.get("/prefix-lists")
async def list_prefix_lists(
    includeAws: bool = Query(False),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    principal = get_req_principal(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeManagedPrefixLists", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        raw_pls = ec2.describe_managed_prefix_lists().get("PrefixLists", [])
    except ClientError as e:
        _raise_vpc_err(e)
    filtered = raw_pls if includeAws else [p for p in raw_pls if p.get("OwnerId") == settings.account_id]
    out: list[dict[str, Any]] = []
    for pl in filtered:
        if pl.get("State") == "delete-complete":
            continue
        pl_id = pl["PrefixListId"]
        pl_arn = pl.get("PrefixListArn") or f"arn:aws:ec2:{reg}:{settings.account_id}:prefix-list/{pl_id}"
        bound = min(int(pl.get("MaxEntries") or 100), 100)
        entries: list[dict[str, str]] = []
        ent_res = evaluate_live_access(
            principal_arn=principal,
            action="ec2:GetManagedPrefixListEntries",
            resource_arn=pl_arn,
            region=reg,
            source="console",
            record_trace=False,
            allow_root_implicit=(principal == settings.root_arn),
        )
        if ent_res.decision != "ALLOWED":
            record_event(
                event_source="ec2.amazonaws.com",
                event_name="GetManagedPrefixListEntries",
                aws_region=reg,
                principal_arn=principal,
                resource_arn=pl_arn,
                decision=ent_res.decision,
                error_code="AccessDenied",
                error_message=f"Denied ec2:GetManagedPrefixListEntries on {pl_arn}",
                request_source="console",
                trace_id=ent_res.trace_id,
            )
        else:
            try:
                raw_entries = ec2.get_managed_prefix_list_entries(
                    PrefixListId=pl_id, MaxResults=bound
                ).get("Entries", [])
                entries = [
                    {"cidr": e.get("Cidr", ""), "description": e.get("Description", "")}
                    for e in raw_entries[:bound]
                ]
            except ClientError:
                entries = []
        out.append(_serialize_prefix_list(pl, reg, entries))
    _log(request, "DescribeManagedPrefixLists", reg, res_arn, {"includeAws": includeAws})
    return {"region": reg, "prefixLists": out}


class PrefixListEntryReq(BaseModel):
    cidr: str = Field(..., min_length=1, max_length=_CIDR_MAX_PREFIX_LEN)
    description: str = Field(default="", max_length=255)


class CreatePrefixListReq(BaseModel):
    prefixListName: str = Field(..., min_length=1, max_length=255)
    addressFamily: Literal["IPv4", "IPv6"] = "IPv4"
    maxEntries: int = Field(..., ge=1, le=100)
    entries: list[PrefixListEntryReq] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def _val_entries(self) -> "CreatePrefixListReq":
        if len(self.entries) > self.maxEntries:
            raise ValueError(f"Number of entries ({len(self.entries)}) exceeds maxEntries ({self.maxEntries}).")
        for ent in self.entries:
            ent.cidr = _validate_cidr(ent.cidr, self.addressFamily)
        return self


@router.post("/prefix-lists")
async def create_prefix_list(body: CreatePrefixListReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateManagedPrefixList", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:prefix-list/*")
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "PrefixListName": body.prefixListName.strip(),
        "AddressFamily": body.addressFamily,
        "MaxEntries": body.maxEntries,
    }
    if body.entries:
        kw["Entries"] = [
            {"Cidr": e.cidr, **({"Description": e.description} if e.description else {})}
            for e in body.entries
        ]
    try:
        pl = ec2.create_managed_prefix_list(**kw)["PrefixList"]
    except ClientError as e:
        _raise_vpc_err(e)
    entries = [{"cidr": e.cidr, "description": e.description} for e in body.entries]
    out = _serialize_prefix_list(pl, reg, entries)
    _log(request, "CreateManagedPrefixList", reg, out["arn"], {"prefixListName": body.prefixListName, "maxEntries": body.maxEntries})
    return out


@router.delete("/prefix-lists/{pl_id}")
async def delete_prefix_list(
    pl_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    pl_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:prefix-list/{pl_id}"
    _enforce_ec2(request, "ec2:DeleteManagedPrefixList", reg, pl_arn)
    ec2 = boto_client("ec2", region=reg)
    # Moto 5.2.7 raises a 500 AttributeError when deleting a nonexistent prefix list; check first.
    try:
        existing = ec2.describe_managed_prefix_lists().get("PrefixLists", [])
    except ClientError as e:
        _raise_vpc_err(e)
    match = next((p for p in existing if p.get("PrefixListId") == pl_id), None)
    if not match or match.get("OwnerId") != settings.account_id or match.get("State") == "delete-complete":
        raise HTTPException(
            status_code=404,
            detail=f"InvalidPrefixListID.NotFound: The prefix list ID '{pl_id}' does not exist.",
        )
    try:
        ec2.delete_managed_prefix_list(PrefixListId=pl_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteManagedPrefixList", reg, pl_arn, {"prefixListId": pl_id})
    return {"deleted": True, "prefixListId": pl_id}


# ---------------------------------------------------------------------------
# Wave 8: VPC Endpoints & Endpoint Services
# ---------------------------------------------------------------------------


_MAX_ENDPOINT_POLICY_BYTES = 256 * 1024


def _validate_endpoint_policy_document(policy: str | dict[str, Any] | None) -> str | None:
    if policy is None:
        return None
    if isinstance(policy, str):
        raw_bytes = policy.encode("utf-8")
        if len(raw_bytes) > _MAX_ENDPOINT_POLICY_BYTES:
            raise HTTPException(
                status_code=400,
                detail="policyDocument must not exceed 256 KB.",
            )
        clean = policy.strip()
        if not clean:
            raise HTTPException(status_code=400, detail="policyDocument must not be empty.")
        try:
            parsed = json.loads(clean)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"policyDocument must be valid JSON: {exc.msg}") from exc
    elif isinstance(policy, dict):
        parsed = policy
    else:
        raise HTTPException(status_code=400, detail="policyDocument must be a JSON object.")
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="policyDocument must be a JSON object.")
    serialized = json.dumps(parsed)
    if len(serialized.encode("utf-8")) > _MAX_ENDPOINT_POLICY_BYTES:
        raise HTTPException(
            status_code=400,
            detail="policyDocument must not exceed 256 KB.",
        )
    return serialized


def _serialize_endpoint(ep: dict[str, Any], reg: str) -> dict[str, Any]:
    eid = ep["VpcEndpointId"]
    ct = ep.get("CreationTimestamp")
    return {
        "vpcEndpointId": eid,
        "vpcId": ep.get("VpcId", ""),
        "serviceName": ep.get("ServiceName", ""),
        "vpcEndpointType": ep.get("VpcEndpointType", "Gateway"),
        "state": ep.get("State", ""),
        "routeTableIds": ep.get("RouteTableIds", []),
        "subnetIds": ep.get("SubnetIds", []),
        "groups": ep.get("Groups", []),
        "privateDnsEnabled": ep.get("PrivateDnsEnabled", False),
        "policyDocument": ep.get("PolicyDocument"),
        "creationTimestamp": ct.isoformat() if ct else None,
        "name": _name_tag(ep.get("Tags")),
        "tags": ep.get("Tags", []),
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-endpoint/{eid}",
    }


@router.get("/endpoints")
async def list_endpoints(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeVpcEndpoints", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        eps = ec2.describe_vpc_endpoints().get("VpcEndpoints", [])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeVpcEndpoints", reg, res_arn)
    return {"region": reg, "endpoints": [_serialize_endpoint(e, reg) for e in eps]}


class CreateVpcEndpointReq(BaseModel):
    vpcId: str = Field(..., pattern=_EC2_ID_PATTERN)
    serviceName: str = Field(..., pattern=_ENDPOINT_SERVICE_RE)
    vpcEndpointType: Literal["Gateway", "Interface"] = "Gateway"
    routeTableIds: list[str] = Field(default_factory=list, max_length=32)
    subnetIds: list[str] = Field(default_factory=list, max_length=32)
    securityGroupIds: list[str] = Field(default_factory=list, max_length=32)
    privateDnsEnabled: bool | None = None
    policyDocument: str | dict[str, Any] | None = None
    name: str = Field(default="", max_length=255)

    @field_validator("routeTableIds")
    @classmethod
    def _val_rtbs(cls, v: list[str]) -> list[str]:
        return _validate_ec2_id_list(v, "routeTableIds")

    @field_validator("subnetIds")
    @classmethod
    def _val_subnets(cls, v: list[str]) -> list[str]:
        return _validate_ec2_id_list(v, "subnetIds")

    @field_validator("securityGroupIds")
    @classmethod
    def _val_sgs(cls, v: list[str]) -> list[str]:
        return _validate_ec2_id_list(v, "securityGroupIds")


@router.post("/endpoints")
async def create_endpoint(body: CreateVpcEndpointReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateVpcEndpoint", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-endpoint/*")
    policy_json = _validate_endpoint_policy_document(body.policyDocument)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "VpcId": body.vpcId,
        "ServiceName": body.serviceName,
        "VpcEndpointType": body.vpcEndpointType,
    }
    if body.routeTableIds:
        kw["RouteTableIds"] = body.routeTableIds
    if body.subnetIds:
        kw["SubnetIds"] = body.subnetIds
    if body.securityGroupIds:
        kw["SecurityGroupIds"] = body.securityGroupIds
    if body.privateDnsEnabled is not None:
        kw["PrivateDnsEnabled"] = body.privateDnsEnabled
    if policy_json is not None:
        kw["PolicyDocument"] = policy_json
    tags = _tag_spec("vpc-endpoint", body.name)
    if tags:
        kw["TagSpecifications"] = tags
    try:
        ep = ec2.create_vpc_endpoint(**kw)["VpcEndpoint"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_endpoint(ep, reg)
    _log(
        request,
        "CreateVpcEndpoint",
        reg,
        out["arn"],
        {
            "vpcId": body.vpcId,
            "serviceName": body.serviceName,
            "vpcEndpointType": body.vpcEndpointType,
            **({"hasPolicyDocument": True} if policy_json is not None else {}),
        },
    )
    return out


@router.delete("/endpoints/{vpce_id}")
async def delete_endpoint(
    vpce_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    vpce_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-endpoint/{vpce_id}"
    _enforce_ec2(request, "ec2:DeleteVpcEndpoints", reg, vpce_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        resp = ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
    except ClientError as e:
        _raise_vpc_err(e)
    unsucc = resp.get("Unsuccessful", [])
    if unsucc:
        err = unsucc[0].get("Error", {})
        msg = f"{err.get('Code', 'Error')}: {err.get('Message', 'Failed to delete VPC endpoint')}"
        status = 404 if "NotFound" in err.get("Code", "") else 400
        raise HTTPException(status_code=status, detail=msg)
    _log(request, "DeleteVpcEndpoints", reg, vpce_arn, {"vpcEndpointId": vpce_id})
    return {"deleted": True, "vpcEndpointId": vpce_id}


@router.get("/endpoint-services")
async def list_endpoint_services(
    maxResults: int = Query(50, ge=1, le=200),
    search: str = Query("", max_length=128),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeVpcEndpointServices", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        details = ec2.describe_vpc_endpoint_services().get("ServiceDetails", [])
    except ClientError as e:
        _raise_vpc_err(e)
    term = search.strip().lower()
    if term:
        details = [
            d for d in details
            if term in d.get("ServiceName", "").lower() or term in d.get("ServiceId", "").lower()
        ]
    total_count = len(details)
    services = [
        {
            "serviceName": d.get("ServiceName", ""),
            "serviceId": d.get("ServiceId", ""),
            "serviceType": [
                st.get("ServiceType", "") if isinstance(st, dict) else str(st)
                for st in d.get("ServiceType", [])
            ],
            "owner": d.get("Owner", ""),
            "vpcEndpointPolicySupported": bool(d.get("VpcEndpointPolicySupported", False)),
            "acceptanceRequired": bool(d.get("AcceptanceRequired", False)),
            "privateDnsName": d.get("PrivateDnsName", ""),
            "availabilityZones": d.get("AvailabilityZones", []),
        }
        for d in details[:maxResults]
    ]
    _log(request, "DescribeVpcEndpointServices", reg, res_arn, {"search": search, "maxResults": maxResults})
    return {"region": reg, "services": services, "totalCount": total_count}


# ---------------------------------------------------------------------------
# Wave 8: Transit Gateways
# ---------------------------------------------------------------------------


_TGW_OPTION_KEYS = frozenset({
    "DnsSupport",
    "VpnEcmpSupport",
    "DefaultRouteTableAssociation",
    "DefaultRouteTablePropagation",
    "AutoAcceptSharedAttachments",
    "MulticastSupport",
})


def _serialize_tgw(tgw: dict[str, Any], reg: str) -> dict[str, Any]:
    tid = tgw["TransitGatewayId"]
    opts = tgw.get("Options", {}) or {}
    ct = tgw.get("CreationTime")
    tgw_arn = tgw.get("TransitGatewayArn") or f"arn:aws:ec2:{reg}:{settings.account_id}:transit-gateway/{tid}"
    return {
        "transitGatewayId": tid,
        "transitGatewayArn": tgw_arn,
        "name": _name_tag(tgw.get("Tags")),
        "state": tgw.get("State", ""),
        "ownerId": tgw.get("OwnerId", settings.account_id),
        "description": tgw.get("Description", ""),
        "amazonSideAsn": opts.get("AmazonSideAsn"),
        "dnsSupport": opts.get("DnsSupport", ""),
        "vpnEcmpSupport": opts.get("VpnEcmpSupport", ""),
        "defaultRouteTableAssociation": opts.get("DefaultRouteTableAssociation", ""),
        "defaultRouteTablePropagation": opts.get("DefaultRouteTablePropagation", ""),
        "autoAcceptSharedAttachments": opts.get("AutoAcceptSharedAttachments", ""),
        "multicastSupport": opts.get("MulticastSupport", ""),
        "creationTime": ct.isoformat() if ct else None,
        "tags": tgw.get("Tags", []),
        "arn": tgw_arn,
    }


@router.get("/transit-gateways")
async def list_transit_gateways(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeTransitGateways", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        items = ec2.describe_transit_gateways().get("TransitGateways", [])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeTransitGateways", reg, res_arn)
    return {
        "region": reg,
        "transitGateways": [_serialize_tgw(t, reg) for t in items if t.get("State") != "deleted"],
    }


class CreateTransitGatewayReq(BaseModel):
    description: str = Field(default="", max_length=255)
    amazonSideAsn: int | None = Field(default=None, ge=64512, le=4294967294)
    name: str = Field(default="", max_length=255)
    options: dict[str, str] | None = None

    @field_validator("amazonSideAsn")
    @classmethod
    def _val_asn(cls, v: int | None) -> int | None:
        return _validate_private_asn(v)

    @field_validator("options")
    @classmethod
    def _val_options(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        if v is None:
            return None
        validated: dict[str, str] = {}
        for k, val in v.items():
            if k not in _TGW_OPTION_KEYS:
                raise ValueError(
                    f"Unsupported transit gateway option '{k}'. "
                    f"Allowed keys: {', '.join(sorted(_TGW_OPTION_KEYS))}."
                )
            if val not in ("enable", "disable"):
                raise ValueError(
                    f"Invalid value '{val}' for option '{k}'. Must be 'enable' or 'disable'."
                )
            validated[k] = val
        return validated


@router.post("/transit-gateways")
async def create_transit_gateway(body: CreateTransitGatewayReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateTransitGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:transit-gateway/*")
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {}
    if body.description:
        kw["Description"] = body.description
    tgw_opts: dict[str, Any] = {}
    if body.amazonSideAsn is not None:
        tgw_opts["AmazonSideAsn"] = body.amazonSideAsn
    if body.options:
        tgw_opts.update(body.options)
    if tgw_opts:
        kw["Options"] = tgw_opts
    tags = _tag_spec("transit-gateway", body.name)
    if tags:
        kw["TagSpecifications"] = tags
    try:
        tgw = ec2.create_transit_gateway(**kw)["TransitGateway"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_tgw(tgw, reg)
    _log(request, "CreateTransitGateway", reg, out["arn"], body.model_dump(exclude_none=True))
    return out


@router.delete("/transit-gateways/{tgw_id}")
async def delete_transit_gateway(
    tgw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    tgw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:transit-gateway/{tgw_id}"
    _enforce_ec2(request, "ec2:DeleteTransitGateway", reg, tgw_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteTransitGateway", reg, tgw_arn, {"transitGatewayId": tgw_id})
    return {"deleted": True, "transitGatewayId": tgw_id}


# ---------------------------------------------------------------------------
# Wave 8: VPN (Customer Gateways, VPN Gateways, Site-to-Site VPN Connections)
# ---------------------------------------------------------------------------


def _serialize_cgw(cgw: dict[str, Any], reg: str) -> dict[str, Any]:
    cid = cgw["CustomerGatewayId"]
    return {
        "customerGatewayId": cid,
        "name": _name_tag(cgw.get("Tags")),
        "state": cgw.get("State", ""),
        "type": cgw.get("Type", "ipsec.1"),
        "ipAddress": cgw.get("IpAddress", ""),
        "bgpAsn": cgw.get("BgpAsn", ""),
        "tags": cgw.get("Tags", []),
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:customer-gateway/{cid}",
    }


@router.get("/customer-gateways")
async def list_customer_gateways(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeCustomerGateways", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        items = ec2.describe_customer_gateways().get("CustomerGateways", [])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeCustomerGateways", reg, res_arn)
    return {"region": reg, "customerGateways": [_serialize_cgw(c, reg) for c in items]}


class CreateCustomerGatewayReq(BaseModel):
    ipAddress: str
    bgpAsn: int = Field(default=65000, ge=1, le=2147483647)
    type: Literal["ipsec.1"] = "ipsec.1"
    name: str = Field(default="", max_length=255)

    @field_validator("ipAddress")
    @classmethod
    def _val_ip(cls, v: str) -> str:
        return _validate_ipv4(v)


@router.post("/customer-gateways")
async def create_customer_gateway(body: CreateCustomerGatewayReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateCustomerGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:customer-gateway/*")
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "Type": body.type,
        "PublicIp": body.ipAddress,
        "BgpAsn": body.bgpAsn,
    }
    tags = _tag_spec("customer-gateway", body.name)
    if tags:
        kw["TagSpecifications"] = tags
    try:
        cgw = ec2.create_customer_gateway(**kw)["CustomerGateway"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_cgw(cgw, reg)
    _log(request, "CreateCustomerGateway", reg, out["arn"], body.model_dump())
    return out


@router.delete("/customer-gateways/{cgw_id}")
async def delete_customer_gateway(
    cgw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    cgw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:customer-gateway/{cgw_id}"
    _enforce_ec2(request, "ec2:DeleteCustomerGateway", reg, cgw_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_customer_gateway(CustomerGatewayId=cgw_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteCustomerGateway", reg, cgw_arn, {"customerGatewayId": cgw_id})
    return {"deleted": True, "customerGatewayId": cgw_id}


def _serialize_vgw(vgw: dict[str, Any], reg: str) -> dict[str, Any]:
    vid = vgw["VpnGatewayId"]
    return {
        "vpnGatewayId": vid,
        "name": _name_tag(vgw.get("Tags")),
        "state": vgw.get("State", ""),
        "type": vgw.get("Type", "ipsec.1"),
        "amazonSideAsn": vgw.get("AmazonSideAsn"),
        "vpcAttachments": [
            {"vpcId": a.get("VpcId", ""), "state": a.get("State", "")}
            for a in vgw.get("VpcAttachments", [])
        ],
        "tags": vgw.get("Tags", []),
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-gateway/{vid}",
    }


@router.get("/vpn-gateways")
async def list_vpn_gateways(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeVpnGateways", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        items = ec2.describe_vpn_gateways().get("VpnGateways", [])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeVpnGateways", reg, res_arn)
    return {"region": reg, "vpnGateways": [_serialize_vgw(v, reg) for v in items]}


class CreateVpnGatewayReq(BaseModel):
    type: Literal["ipsec.1"] = "ipsec.1"
    amazonSideAsn: int | None = Field(default=None, ge=64512, le=4294967294)
    name: str = Field(default="", max_length=255)

    @field_validator("amazonSideAsn")
    @classmethod
    def _val_asn(cls, v: int | None) -> int | None:
        return _validate_private_asn(v)


@router.post("/vpn-gateways")
async def create_vpn_gateway(body: CreateVpnGatewayReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateVpnGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-gateway/*")
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {"Type": body.type}
    if body.amazonSideAsn is not None:
        kw["AmazonSideAsn"] = body.amazonSideAsn
    tags = _tag_spec("vpn-gateway", body.name)
    if tags:
        kw["TagSpecifications"] = tags
    try:
        vgw = ec2.create_vpn_gateway(**kw)["VpnGateway"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_vgw(vgw, reg)
    _log(request, "CreateVpnGateway", reg, out["arn"], body.model_dump(exclude_none=True))
    return out


@router.post("/vpn-gateways/{vgw_id}/attach")
async def attach_vpn_gateway(
    body: VpcAttachReq,
    vgw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    vgw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-gateway/{vgw_id}"
    _enforce_ec2(request, "ec2:AttachVpnGateway", reg, vgw_arn)
    _enforce_ec2(request, "ec2:AttachVpnGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.vpcId}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.attach_vpn_gateway(VpnGatewayId=vgw_id, VpcId=body.vpcId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "AttachVpnGateway", reg, vgw_arn, {"vpnGatewayId": vgw_id, "vpcId": body.vpcId})
    return {"attached": True, "vpnGatewayId": vgw_id, "vpcId": body.vpcId}


@router.post("/vpn-gateways/{vgw_id}/detach")
async def detach_vpn_gateway(
    body: VpcAttachReq,
    vgw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    vgw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-gateway/{vgw_id}"
    _enforce_ec2(request, "ec2:DetachVpnGateway", reg, vgw_arn)
    _enforce_ec2(request, "ec2:DetachVpnGateway", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc/{body.vpcId}")
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.detach_vpn_gateway(VpnGatewayId=vgw_id, VpcId=body.vpcId)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DetachVpnGateway", reg, vgw_arn, {"vpnGatewayId": vgw_id, "vpcId": body.vpcId})
    return {"detached": True, "vpnGatewayId": vgw_id, "vpcId": body.vpcId}


@router.delete("/vpn-gateways/{vgw_id}")
async def delete_vpn_gateway(
    vgw_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    vgw_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-gateway/{vgw_id}"
    _enforce_ec2(request, "ec2:DeleteVpnGateway", reg, vgw_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteVpnGateway", reg, vgw_arn, {"vpnGatewayId": vgw_id})
    return {"deleted": True, "vpnGatewayId": vgw_id}


def _serialize_vpn_connection(vpn: dict[str, Any], reg: str) -> dict[str, Any]:
    vid = vpn["VpnConnectionId"]
    return {
        "vpnConnectionId": vid,
        "name": _name_tag(vpn.get("Tags")),
        "state": vpn.get("State", ""),
        "type": vpn.get("Type", "ipsec.1"),
        "customerGatewayId": vpn.get("CustomerGatewayId", ""),
        "vpnGatewayId": vpn.get("VpnGatewayId"),
        "transitGatewayId": vpn.get("TransitGatewayId"),
        "staticRoutesOnly": bool((vpn.get("Options") or {}).get("StaticRoutesOnly", False)),
        "tags": vpn.get("Tags", []),
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-connection/{vid}",
    }


@router.get("/vpn-connections")
async def list_vpn_connections(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeVpnConnections", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        items = ec2.describe_vpn_connections().get("VpnConnections", [])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeVpnConnections", reg, res_arn)
    return {
        "region": reg,
        "vpnConnections": [_serialize_vpn_connection(v, reg) for v in items if v.get("State") != "deleted"],
    }


class CreateVpnConnectionReq(BaseModel):
    customerGatewayId: str = Field(..., pattern=_EC2_ID_PATTERN)
    vpnGatewayId: str | None = Field(default=None, pattern=_EC2_ID_PATTERN)
    transitGatewayId: str | None = Field(default=None, pattern=_EC2_ID_PATTERN)
    staticRoutesOnly: bool = True
    staticRoutes: list[str] = Field(default_factory=list, max_length=100)
    name: str = Field(default="", max_length=255)

    @field_validator("staticRoutes")
    @classmethod
    def _val_static_routes(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for entry in v:
            clean = entry.strip() if isinstance(entry, str) else ""
            if not clean:
                raise ValueError("staticRoutes entries must not be blank.")
            try:
                net = ipaddress.IPv4Network(clean, strict=True)
            except ValueError as exc:
                raise ValueError(f"Invalid strict IPv4 CIDR in staticRoutes: '{entry}'.") from exc
            norm = str(net)
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
        return out

    @model_validator(mode="after")
    def _val_target(self) -> "CreateVpnConnectionReq":
        has_vgw = bool(self.vpnGatewayId)
        has_tgw = bool(self.transitGatewayId)
        if has_vgw == has_tgw:
            raise ValueError("Provide exactly one of vpnGatewayId or transitGatewayId.")
        return self


@router.post("/vpn-connections")
async def create_vpn_connection(body: CreateVpnConnectionReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    vpn_wildcard_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-connection/*"
    _enforce_ec2(request, "ec2:CreateVpnConnection", reg, vpn_wildcard_arn)
    route_trace_id: str | None = None
    if body.staticRoutesOnly and body.staticRoutes:
        # Enforce secondary route permission BEFORE creating the VPN connection
        # so denied requests leave zero dangling VPN connections.
        route_trace_id = _enforce_ec2(request, "ec2:CreateVpnConnectionRoute", reg, vpn_wildcard_arn)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "Type": "ipsec.1",
        "CustomerGatewayId": body.customerGatewayId,
        "Options": {"StaticRoutesOnly": body.staticRoutesOnly},
    }
    if body.vpnGatewayId:
        kw["VpnGatewayId"] = body.vpnGatewayId
    if body.transitGatewayId:
        kw["TransitGatewayId"] = body.transitGatewayId
    tags = _tag_spec("vpn-connection", body.name)
    if tags:
        kw["TagSpecifications"] = tags
    try:
        vpn = ec2.create_vpn_connection(**kw)["VpnConnection"]
    except ClientError as e:
        _raise_vpc_err(e)
    out = _serialize_vpn_connection(vpn, reg)
    _log(request, "CreateVpnConnection", reg, out["arn"], body.model_dump(exclude_none=True))
    if body.staticRoutesOnly and body.staticRoutes:
        applied_routes: list[str] = []
        unsupported_routes: list[str] = []
        for cidr in body.staticRoutes:
            try:
                ec2.create_vpn_connection_route(
                    VpnConnectionId=vpn["VpnConnectionId"],
                    DestinationCidrBlock=cidr,
                )
                applied_routes.append(cidr)
                _log(
                    request,
                    "CreateVpnConnectionRoute",
                    reg,
                    out["arn"],
                    {"vpnConnectionId": vpn["VpnConnectionId"], "destinationCidrBlock": cidr},
                )
            except (ClientError, ResponseParserError) as route_exc:
                # Moto 5.2.7 raises NotImplementedError (HTTP 500 HTML -> ResponseParserError)
                # for create_vpn_connection_route.
                is_not_impl = isinstance(route_exc, ResponseParserError) or (
                    isinstance(route_exc, ClientError)
                    and route_exc.response.get("Error", {}).get("Code") in ("NotImplemented", "NotImplementedError")
                )
                if is_not_impl:
                    unsupported_routes.append(cidr)
                    record_event(
                        event_source="ec2.amazonaws.com",
                        event_name="CreateVpnConnectionRoute",
                        aws_region=reg,
                        principal_arn=get_req_principal(request),
                        resource_arn=out["arn"],
                        decision="ALLOWED",
                        error_code="NotImplemented",
                        error_message="Moto 5.2.7 does not implement create_vpn_connection_route.",
                        request_source="console",
                        request_params={
                            "vpnConnectionId": vpn["VpnConnectionId"],
                            "destinationCidrBlock": cidr,
                        },
                        trace_id=route_trace_id,
                    )
                else:
                    _raise_vpc_err(route_exc)
        out["staticRoutes"] = applied_routes
        if unsupported_routes:
            out["unsupportedStaticRoutes"] = unsupported_routes
            out["staticRoutesNote"] = (
                "Moto 5.2.7 does not implement ec2:CreateVpnConnectionRoute; "
                "static routes could not be persisted."
            )
    return out


@router.delete("/vpn-connections/{vpn_id}")
async def delete_vpn_connection(
    vpn_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    vpn_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpn-connection/{vpn_id}"
    _enforce_ec2(request, "ec2:DeleteVpnConnection", reg, vpn_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DeleteVpnConnection", reg, vpn_arn, {"vpnConnectionId": vpn_id})
    return {"deleted": True, "vpnConnectionId": vpn_id}


# ---------------------------------------------------------------------------
# Wave 8: VPC Flow Logs
# ---------------------------------------------------------------------------


def _serialize_flow_log(fl: dict[str, Any], reg: str) -> dict[str, Any]:
    fid = fl["FlowLogId"]
    ct = fl.get("CreationTime")
    return {
        "flowLogId": fid,
        "name": _name_tag(fl.get("Tags")),
        "resourceId": fl.get("ResourceId", ""),
        "trafficType": fl.get("TrafficType", "ALL"),
        "logDestinationType": fl.get("LogDestinationType", ""),
        "logDestination": fl.get("LogDestination"),
        "logGroupName": fl.get("LogGroupName"),
        "flowLogStatus": fl.get("FlowLogStatus", ""),
        "creationTime": ct.isoformat() if ct else None,
        "tags": fl.get("Tags", []),
        "arn": f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-flow-log/{fid}",
    }


@router.get("/flow-logs")
async def list_flow_logs(request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    res_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:*"
    _enforce_ec2(request, "ec2:DescribeFlowLogs", reg, res_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        items = ec2.describe_flow_logs().get("FlowLogs", [])
    except ClientError as e:
        _raise_vpc_err(e)
    _log(request, "DescribeFlowLogs", reg, res_arn)
    return {"region": reg, "flowLogs": [_serialize_flow_log(f, reg) for f in items]}


class CreateFlowLogReq(BaseModel):
    resourceType: Literal["VPC", "Subnet", "NetworkInterface"]
    resourceId: str = Field(..., pattern=_EC2_ID_PATTERN)
    trafficType: Literal["ACCEPT", "REJECT", "ALL"] = "ALL"
    logDestinationType: Literal["cloud-watch-logs", "s3"] = "cloud-watch-logs"
    logGroupName: str | None = Field(default=None, max_length=512)
    logDestination: str | None = Field(default=None, max_length=512)
    deliverLogsPermissionArn: str | None = Field(default=None, max_length=512)
    name: str = Field(default="", max_length=255)

    @model_validator(mode="after")
    def _val_dest(self) -> "CreateFlowLogReq":
        expected_prefix = _FLOW_LOG_RESOURCE_PREFIX[self.resourceType]
        if not self.resourceId.startswith(expected_prefix):
            raise ValueError(
                f"resourceId '{self.resourceId}' does not match resourceType '{self.resourceType}' "
                f"(expected prefix '{expected_prefix}')."
            )
        if self.logDestinationType == "cloud-watch-logs":
            if not ((self.logGroupName and self.logGroupName.strip()) or (self.logDestination and self.logDestination.strip())):
                raise ValueError("Provide logGroupName or logDestination for cloud-watch-logs flow logs.")
        else:
            dest = self.logDestination.strip() if self.logDestination else ""
            if not dest:
                raise ValueError("Provide logDestination (S3 bucket ARN) for s3 flow logs.")
            if not dest.startswith("arn:aws:s3:::"):
                raise ValueError("S3 flow log logDestination must start with 'arn:aws:s3:::'.")
        if self.deliverLogsPermissionArn is not None and self.deliverLogsPermissionArn.strip():
            role_arn = self.deliverLogsPermissionArn.strip()
            if not re.match(rf"^arn:aws:iam::{re.escape(settings.account_id)}:role/.+$", role_arn):
                raise ValueError(
                    f"deliverLogsPermissionArn must match arn:aws:iam::{settings.account_id}:role/<role-name>."
                )
        return self


@router.post("/flow-logs")
async def create_flow_log(body: CreateFlowLogReq, request: Request) -> dict[str, Any]:
    reg = get_req_region(request)
    _enforce_ec2(request, "ec2:CreateFlowLogs", reg, f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-flow-log/*")
    role_arn: str | None = None
    if body.logDestinationType == "cloud-watch-logs":
        role_arn = (
            body.deliverLogsPermissionArn.strip()
            if body.deliverLogsPermissionArn and body.deliverLogsPermissionArn.strip()
            else f"arn:aws:iam::{settings.account_id}:role/vpc-flow-logs-role"
        )
        if not re.match(rf"^arn:aws:iam::{re.escape(settings.account_id)}:role/.+$", role_arn):
            raise HTTPException(
                status_code=422,
                detail=f"deliverLogsPermissionArn must match arn:aws:iam::{settings.account_id}:role/<role-name>.",
            )
        _enforce_action(request, "iam.amazonaws.com", "iam:PassRole", reg, role_arn)
    ec2 = boto_client("ec2", region=reg)
    kw: dict[str, Any] = {
        "ResourceType": body.resourceType,
        "ResourceIds": [body.resourceId],
        "TrafficType": body.trafficType,
        "LogDestinationType": body.logDestinationType,
    }
    if body.logDestinationType == "cloud-watch-logs":
        if body.logGroupName and body.logGroupName.strip():
            kw["LogGroupName"] = body.logGroupName.strip()
        if body.logDestination and body.logDestination.strip():
            kw["LogDestination"] = body.logDestination.strip()
        # Moto 5.2.7 requires DeliverLogsPermissionArn for cloud-watch-logs destination.
        kw["DeliverLogsPermissionArn"] = role_arn
    else:
        kw["LogDestination"] = body.logDestination.strip() if body.logDestination else ""
    tags = _tag_spec("vpc-flow-log", body.name)
    if tags:
        kw["TagSpecifications"] = tags
    try:
        resp = ec2.create_flow_logs(**kw)
    except ClientError as e:
        _raise_vpc_err(e)
    unsucc = resp.get("Unsuccessful", [])
    fl_ids = resp.get("FlowLogIds", [])
    if unsucc or not fl_ids:
        err = unsucc[0].get("Error", {}) if unsucc else {}
        msg = f"{err.get('Code', 'InvalidParameter')}: {err.get('Message', 'Failed to create flow log')}"
        raise HTTPException(status_code=400, detail=msg)
    fl_id = fl_ids[0]
    fl_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-flow-log/{fl_id}"
    try:
        created = ec2.describe_flow_logs(FlowLogIds=[fl_id]).get("FlowLogs", [])
        if created:
            out = _serialize_flow_log(created[0], reg)
            _log(request, "CreateFlowLogs", reg, fl_arn, body.model_dump(exclude_none=True))
            return out
    except ClientError:
        pass
    _log(request, "CreateFlowLogs", reg, fl_arn, body.model_dump(exclude_none=True))
    return {"flowLogId": fl_id, "resourceId": body.resourceId, "trafficType": body.trafficType, "arn": fl_arn}


@router.delete("/flow-logs/{fl_id}")
async def delete_flow_log(
    fl_id: str = Path(..., pattern=_EC2_ID_PATTERN),
    request: Request = None,
) -> dict[str, Any]:
    reg = get_req_region(request)
    fl_arn = f"arn:aws:ec2:{reg}:{settings.account_id}:vpc-flow-log/{fl_id}"
    _enforce_ec2(request, "ec2:DeleteFlowLogs", reg, fl_arn)
    ec2 = boto_client("ec2", region=reg)
    try:
        resp = ec2.delete_flow_logs(FlowLogIds=[fl_id])
    except ClientError as e:
        _raise_vpc_err(e)
    unsucc = resp.get("Unsuccessful", [])
    if unsucc:
        err = unsucc[0].get("Error", {})
        msg = f"{err.get('Code', 'Error')}: {err.get('Message', 'Failed to delete flow log')}"
        status = 404 if "NotFound" in err.get("Code", "") else 400
        raise HTTPException(status_code=status, detail=msg)
    _log(request, "DeleteFlowLogs", reg, fl_arn, {"flowLogId": fl_id})
    return {"deleted": True, "flowLogId": fl_id}
