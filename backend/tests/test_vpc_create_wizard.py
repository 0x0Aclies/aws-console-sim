"""Focused integration tests for the full-page AWS Create VPC wizard endpoints.

Covers:
- POST /api/services/vpc/vpcs (extended options, strict CIDR & tag validation, IAM ModifyVpcAttribute deny)
- GET /api/services/vpc/vpcs (backwards-compatible instanceTenancy & ipv6CidrBlock fields)
- GET /api/services/vpc/availability-zones (region-aware AZ list + IAM deny)
- POST /api/services/vpc/vpcs/wizard ("VPC and more" full stack, per-AZ NAT, validations,
  atomic IAM pre-check leaving zero dangling resources, CloudTrail logging)
"""
from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app
from app.moto_client import boto_client


def _create_user_with_policy(
    client: TestClient, username: str, statements: list[dict]
) -> str:
    assert client.post("/api/services/iam/users", json={"userName": username}).status_code == 200
    assert (
        client.put(
            f"/api/services/iam/users/{username}/inline-policies",
            json={
                "policyName": "TestPolicy",
                "document": {"Version": "2012-10-17", "Statement": statements},
            },
        ).status_code
        == 200
    )
    return f"arn:aws:iam::123456789012:user/{username}"


def test_create_vpc_extended_options_and_list_fields(sim_env):
    with TestClient(app) as client:
        # Backwards-compatible minimal request
        r_min = client.post(
            "/api/services/vpc/vpcs",
            json={"cidrBlock": "10.10.0.0/16", "name": "simple-vpc"},
        )
        assert r_min.status_code == 200
        d_min = r_min.json()
        assert d_min["cidrBlock"] == "10.10.0.0/16"
        assert d_min["instanceTenancy"] == "default"
        assert d_min["ipv6CidrBlock"] is None
        assert d_min["name"] == "simple-vpc"

        # Full VPC-only options
        r_full = client.post(
            "/api/services/vpc/vpcs",
            json={
                "cidrBlock": "10.20.0.0/16",
                "name": "fallback-name",
                "instanceTenancy": "dedicated",
                "amazonProvidedIpv6CidrBlock": True,
                "enableDnsSupport": True,
                "enableDnsHostnames": True,
                "tags": [
                    {"Key": "Env", "Value": "prod"},
                    {"Key": "Owner", "Value": "platform"},
                ],
            },
        )
        assert r_full.status_code == 200, r_full.text
        d_full = r_full.json()
        vpc_id = d_full["vpcId"]
        assert d_full["cidrBlock"] == "10.20.0.0/16"
        assert d_full["instanceTenancy"] == "dedicated"
        assert d_full["ipv6CidrBlock"] and d_full["ipv6CidrBlock"].endswith("/56")
        assert d_full["name"] == "fallback-name"
        tag_map = {t["Key"]: t["Value"] for t in d_full["tags"]}
        assert tag_map == {"Name": "fallback-name", "Env": "prod", "Owner": "platform"}

        # Verify real Moto state
        ec2 = boto_client("ec2", region="us-east-1")
        v_raw = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        assert v_raw["InstanceTenancy"] == "dedicated"
        assert v_raw["Ipv6CidrBlockAssociationSet"][0]["Ipv6CidrBlock"] == d_full["ipv6CidrBlock"]
        assert ec2.describe_vpc_attribute(VpcId=vpc_id, Attribute="enableDnsSupport")["EnableDnsSupport"]["Value"] is True
        assert ec2.describe_vpc_attribute(VpcId=vpc_id, Attribute="enableDnsHostnames")["EnableDnsHostnames"]["Value"] is True

        # Existing Name tag takes precedence over body.name (no duplicate Name tag)
        r_dup_name = client.post(
            "/api/services/vpc/vpcs",
            json={
                "cidrBlock": "10.30.0.0/16",
                "name": "ignored-name",
                "tags": [{"Key": "Name", "Value": "explicit-name"}],
            },
        )
        assert r_dup_name.status_code == 200
        name_tags = [t for t in r_dup_name.json()["tags"] if t["Key"] == "Name"]
        assert len(name_tags) == 1
        assert name_tags[0]["Value"] == "explicit-name"

        # list_vpcs includes instanceTenancy and ipv6CidrBlock
        listed = client.get("/api/services/vpc/vpcs").json()["vpcs"]
        by_id = {v["vpcId"]: v for v in listed}
        assert by_id[vpc_id]["instanceTenancy"] == "dedicated"
        assert by_id[vpc_id]["ipv6CidrBlock"] == d_full["ipv6CidrBlock"]
        assert by_id[d_min["vpcId"]]["instanceTenancy"] == "default"
        assert by_id[d_min["vpcId"]]["ipv6CidrBlock"] is None


def test_create_vpc_validation_errors(sim_env):
    with TestClient(app) as client:
        for bad_cidr in (
            "10.10.0.1/16",       # non-strict host bits
            "2001:db8::/32",      # IPv6 not allowed
            "10.0.0.0/15",        # prefixlen < 16
            "10.0.0.0/29",        # prefixlen > 28
            "not-a-cidr",
        ):
            r = client.post("/api/services/vpc/vpcs", json={"cidrBlock": bad_cidr})
            assert r.status_code == 400, f"Expected 400 for CIDR {bad_cidr}, got {r.status_code}: {r.text}"

        # Blank / whitespace-only tag key
        r_blank = client.post(
            "/api/services/vpc/vpcs",
            json={"cidrBlock": "10.40.0.0/16", "tags": [{"Key": "   ", "Value": "x"}]},
        )
        assert r_blank.status_code == 400

        # Duplicate tag key (including trimmed duplicate)
        r_dup = client.post(
            "/api/services/vpc/vpcs",
            json={
                "cidrBlock": "10.40.0.0/16",
                "tags": [{"Key": "Env", "Value": "a"}, {"Key": " Env ", "Value": "b"}],
            },
        )
        assert r_dup.status_code == 400

        # More than 50 tags
        too_many = [{"Key": f"k{i}", "Value": "v"} for i in range(51)]
        r_many = client.post(
            "/api/services/vpc/vpcs",
            json={"cidrBlock": "10.40.0.0/16", "tags": too_many},
        )
        assert r_many.status_code == 400

        # 50 user tags + separate name tag exceeds 50 total
        exact_50 = [{"Key": f"k{i}", "Value": "v"} for i in range(50)]
        r_51_with_name = client.post(
            "/api/services/vpc/vpcs",
            json={"cidrBlock": "10.40.0.0/16", "name": "extra", "tags": exact_50},
        )
        assert r_51_with_name.status_code == 400


def test_create_vpc_iam_modify_vpc_attribute_deny(sim_env):
    with TestClient(app) as client:
        user_arn = _create_user_with_policy(
            client,
            "no-dns-mod",
            [
                {"Effect": "Allow", "Action": "ec2:CreateVpc", "Resource": "*"},
                {"Effect": "Deny", "Action": "ec2:ModifyVpcAttribute", "Resource": "*"},
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": user_arn}
        ec2 = boto_client("ec2", region="us-east-1")
        before_vpcs = {v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]}
        r = client.post(
            "/api/services/vpc/vpcs",
            headers=hdrs,
            json={"cidrBlock": "10.50.0.0/16", "enableDnsHostnames": True},
        )
        assert r.status_code == 403
        # Ensure no new VPC was created before the ModifyVpcAttribute check failed
        after_vpcs = {v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]}
        assert after_vpcs == before_vpcs
        assert not [v for v in ec2.describe_vpcs()["Vpcs"] if not v.get("IsDefault")]


def test_availability_zones_endpoint_and_iam(sim_env):
    with TestClient(app) as client:
        r = client.get("/api/services/vpc/availability-zones")
        assert r.status_code == 200
        body = r.json()
        assert body["region"] == "us-east-1"
        assert len(body["availabilityZones"]) >= 2
        first = body["availabilityZones"][0]
        assert {"zoneName", "zoneId", "state"} <= set(first.keys())
        assert first["zoneName"].startswith("us-east-1")
        assert first["state"] == "available"

        # Region switch respected
        r_west = client.get(
            "/api/services/vpc/availability-zones",
            headers={"X-Sim-Region": "us-west-2"},
        )
        assert r_west.status_code == 200
        assert r_west.json()["region"] == "us-west-2"
        assert all(z["zoneName"].startswith("us-west-2") for z in r_west.json()["availabilityZones"])

        # IAM deny
        denied_arn = _create_user_with_policy(
            client,
            "no-az-desc",
            [{"Effect": "Deny", "Action": "ec2:DescribeAvailabilityZones", "Resource": "*"}],
        )
        r_deny = client.get(
            "/api/services/vpc/availability-zones",
            headers={"X-Sim-Principal-Arn": denied_arn},
        )
        assert r_deny.status_code == 403


def test_vpc_wizard_full_stack_and_moto_verification(sim_env):
    with TestClient(app) as client:
        r = client.post(
            "/api/services/vpc/vpcs/wizard",
            json={
                "namePrefix": "prod",
                "autoGenerateNames": True,
                "cidrBlock": "10.0.0.0/16",
                "amazonProvidedIpv6CidrBlock": True,
                "instanceTenancy": "default",
                "numAzs": 2,
                "publicSubnetCount": 2,
                "privateSubnetCount": 2,
                "natGateways": "single",
                "vpcEndpoints": "s3_gateway",
                "enableDnsHostnames": True,
                "enableDnsSupport": True,
                "tags": [{"Key": "Project", "Value": "sim"}],
            },
        )
        assert r.status_code == 200, r.text
        data = r.json()
        vpc_id = data["vpcId"]
        assert data["cidrBlock"] == "10.0.0.0/16"
        assert data["ipv6CidrBlock"] and data["ipv6CidrBlock"].endswith("/56")
        assert data["name"] == "prod-vpc"
        assert len(data["availabilityZones"]) == 2
        assert len(data["subnets"]) == 4
        assert data["internetGatewayId"].startswith("igw-")
        assert len(data["routeTables"]) == 3
        assert len(data["natGateways"]) == 1
        assert data["vpcEndpointId"].startswith("vpce-")
        assert len(data["steps"]) >= 10
        assert all(s["status"] == "created" and s["resourceId"] for s in data["steps"])

        # Verify subnets are non-overlapping /20s inside 10.0.0.0/16
        vpc_net = ipaddress.ip_network("10.0.0.0/16")
        sub_nets = [ipaddress.ip_network(s["cidrBlock"]) for s in data["subnets"]]
        assert all(sn.subnet_of(vpc_net) and sn.prefixlen == 20 for sn in sub_nets)
        for i in range(len(sub_nets)):
            for j in range(i + 1, len(sub_nets)):
                assert not sub_nets[i].overlaps(sub_nets[j])

        # Verify real Moto resources
        ec2 = boto_client("ec2", region="us-east-1")
        vpcs = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
        assert len(vpcs) == 1
        assert {t["Key"]: t["Value"] for t in vpcs[0]["Tags"]} == {"Name": "prod-vpc", "Project": "sim"}
        assert ec2.describe_vpc_attribute(VpcId=vpc_id, Attribute="enableDnsSupport")["EnableDnsSupport"]["Value"] is True
        assert ec2.describe_vpc_attribute(VpcId=vpc_id, Attribute="enableDnsHostnames")["EnableDnsHostnames"]["Value"] is True

        subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]
        assert len(subnets) == 4
        subnet_names = {next(t["Value"] for t in s["Tags"] if t["Key"] == "Name") for s in subnets}
        assert any(n.startswith("prod-subnet-public1-") for n in subnet_names)
        assert any(n.startswith("prod-subnet-public2-") for n in subnet_names)
        assert any(n.startswith("prod-subnet-private1-") for n in subnet_names)
        assert any(n.startswith("prod-subnet-private2-") for n in subnet_names)

        igws = ec2.describe_internet_gateways(InternetGatewayIds=[data["internetGatewayId"]])["InternetGateways"]
        assert len(igws) == 1
        assert igws[0]["Attachments"][0]["VpcId"] == vpc_id
        assert {t["Key"]: t["Value"] for t in igws[0]["Tags"]}["Name"] == "prod-igw"

        nats = ec2.describe_nat_gateways(NatGatewayIds=[data["natGateways"][0]["natGatewayId"]])["NatGateways"]
        assert len(nats) == 1
        assert nats[0]["VpcId"] == vpc_id
        assert nats[0]["Tags"] and any(t["Key"] == "Name" and t["Value"].startswith("prod-nat-public1-") for t in nats[0]["Tags"])

        pub_rtb_id = next(rt["routeTableId"] for rt in data["routeTables"] if rt["type"] == "public")
        priv_rtb_ids = [rt["routeTableId"] for rt in data["routeTables"] if rt["type"] == "private"]
        rtbs = {rt["RouteTableId"]: rt for rt in ec2.describe_route_tables(RouteTableIds=[pub_rtb_id, *priv_rtb_ids])["RouteTables"]}
        assert any(
            route.get("DestinationCidrBlock") == "0.0.0.0/0" and route.get("GatewayId") == data["internetGatewayId"]
            for route in rtbs[pub_rtb_id]["Routes"]
        )
        nat_id = data["natGateways"][0]["natGatewayId"]
        for pr_id in priv_rtb_ids:
            assert any(
                route.get("DestinationCidrBlock") == "0.0.0.0/0" and route.get("NatGatewayId") == nat_id
                for route in rtbs[pr_id]["Routes"]
            )

        vpces = ec2.describe_vpc_endpoints(VpcEndpointIds=[data["vpcEndpointId"]])["VpcEndpoints"]
        assert len(vpces) == 1
        assert vpces[0]["ServiceName"] == "com.amazonaws.us-east-1.s3"
        assert vpces[0]["VpcEndpointType"] == "Gateway"
        assert set(vpces[0]["RouteTableIds"]) == {pub_rtb_id, *priv_rtb_ids}

        # CloudTrail events recorded
        ct_events = client.get("/api/services/cloudtrail/events?limit=100").json().get("events", [])
        event_names = {e["eventName"] for e in ct_events}
        for expected in (
            "CreateVpc",
            "ModifyVpcAttribute",
            "CreateSubnet",
            "CreateInternetGateway",
            "AttachInternetGateway",
            "CreateRouteTable",
            "CreateRoute",
            "AssociateRouteTable",
            "AllocateAddress",
            "CreateNatGateway",
            "CreateVpcEndpoint",
        ):
            assert expected in event_names, f"Missing CloudTrail event {expected}"


def test_vpc_wizard_per_az_nat_and_validations(sim_env):
    with TestClient(app) as client:
        # NAT without public subnet -> 400
        r_no_pub = client.post(
            "/api/services/vpc/vpcs/wizard",
            json={
                "namePrefix": "bad",
                "cidrBlock": "10.1.0.0/16",
                "publicSubnetCount": 0,
                "privateSubnetCount": 2,
                "natGateways": "single",
            },
        )
        assert r_no_pub.status_code == 400
        assert "public subnet" in r_no_pub.json()["detail"].lower()

        # Insufficient CIDR address space -> 400
        r_small = client.post(
            "/api/services/vpc/vpcs/wizard",
            json={
                "cidrBlock": "10.1.0.0/28",
                "publicSubnetCount": 1,
                "privateSubnetCount": 1,
            },
        )
        assert r_small.status_code == 400

        # Invalid AZ override -> 400
        r_bad_az = client.post(
            "/api/services/vpc/vpcs/wizard",
            json={
                "cidrBlock": "10.1.0.0/16",
                "availabilityZones": ["us-east-1z-fake"],
                "publicSubnetCount": 1,
                "privateSubnetCount": 0,
            },
        )
        assert r_bad_az.status_code == 400

        # per_az NAT creates 2 NAT gateways across 2 AZs
        r_per_az = client.post(
            "/api/services/vpc/vpcs/wizard",
            json={
                "namePrefix": "ha",
                "cidrBlock": "10.2.0.0/16",
                "numAzs": 2,
                "publicSubnetCount": 2,
                "privateSubnetCount": 2,
                "natGateways": "per_az",
                "vpcEndpoints": "none",
            },
        )
        assert r_per_az.status_code == 200, r_per_az.text
        data = r_per_az.json()
        assert len(data["natGateways"]) == 2
        assert data["vpcEndpointId"] is None
        azs = [n["availabilityZone"] for n in data["natGateways"]]
        assert len(set(azs)) == 2


def test_vpc_wizard_iam_precheck_leaves_zero_dangling_resources(sim_env):
    with TestClient(app) as client:
        # Allow everything EXCEPT ec2:CreateNatGateway
        user_arn = _create_user_with_policy(
            client,
            "no-nat-wiz",
            [
                {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "ec2:CreateNatGateway", "Resource": "*"},
            ],
        )
        ec2 = boto_client("ec2", region="us-east-1")
        before_vpcs = {v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]}
        before_subnets = {s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]}
        before_igws = {i["InternetGatewayId"] for i in ec2.describe_internet_gateways()["InternetGateways"]}
        before_addrs = {a["AllocationId"] for a in ec2.describe_addresses()["Addresses"] if a.get("AllocationId")}
        before_nats = {n["NatGatewayId"] for n in ec2.describe_nat_gateways()["NatGateways"]}
        before_vpces = {e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints()["VpcEndpoints"]}

        r = client.post(
            "/api/services/vpc/vpcs/wizard",
            headers={"X-Sim-Principal-Arn": user_arn},
            json={
                "namePrefix": "denied",
                "cidrBlock": "10.3.0.0/16",
                "numAzs": 2,
                "publicSubnetCount": 2,
                "privateSubnetCount": 2,
                "natGateways": "single",
                "vpcEndpoints": "s3_gateway",
            },
        )
        assert r.status_code == 403
        assert {v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]} == before_vpcs
        assert {s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]} == before_subnets
        assert {i["InternetGatewayId"] for i in ec2.describe_internet_gateways()["InternetGateways"]} == before_igws
        assert {a["AllocationId"] for a in ec2.describe_addresses()["Addresses"] if a.get("AllocationId")} == before_addrs
        assert {n["NatGatewayId"] for n in ec2.describe_nat_gateways()["NatGateways"]} == before_nats
        assert {e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints()["VpcEndpoints"]} == before_vpces

        # Also deny ec2:CreateVpcEndpoint with s3_gateway -> zero dangling VPCs
        user_arn_vpce = _create_user_with_policy(
            client,
            "no-vpce-wiz",
            [
                {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "ec2:CreateVpcEndpoint", "Resource": "*"},
            ],
        )
        r2 = client.post(
            "/api/services/vpc/vpcs/wizard",
            headers={"X-Sim-Principal-Arn": user_arn_vpce},
            json={
                "namePrefix": "denied-vpce",
                "cidrBlock": "10.4.0.0/16",
                "publicSubnetCount": 1,
                "privateSubnetCount": 1,
                "natGateways": "none",
                "vpcEndpoints": "s3_gateway",
            },
        )
        assert r2.status_code == 403
        assert {v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]} == before_vpcs
