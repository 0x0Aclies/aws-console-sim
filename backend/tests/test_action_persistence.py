"""Integration tests verifying Moto 5.2.7 action & parameter persistence across VPC, EC2, and ELBv2.

Covers:
- VPC endpoint policyDocument (dict & JSON string persistence + validation)
- VPC peering name + tags (POST & GET persistence + tag validation)
- VPC security group tags (POST & GET persistence + tag validation)
- VPC subnet, route table, and network ACL tags merged with name
- VPC NAT gateway name, tags, and connectivityType validation (POST & GET)
- VPC transit gateway options allowlist & persistence (POST & GET)
- VPC VPN connection staticRoutes strict IPv4 CIDR validation, 403 IAM pre-check
  leaving zero dangling VPNs, and graceful handling of Moto 5.2.7's unimplemented
  create_vpn_connection_route with CloudTrail logging
- EC2 snapshot tags, key-pair tags, and ENI privateIpAddress + tags persistence
- ELBv2 target group custom health check fields (instance & lambda target types)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _create_user_with_policy(client: TestClient, username: str, statements: list[dict]) -> str:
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


def _setup_vpc(client: TestClient, cidr: str = "10.42.0.0/16", name: str = "persist-vpc") -> str:
    r = client.post("/api/services/vpc/vpcs", json={"cidrBlock": cidr, "name": name})
    assert r.status_code == 200, r.text
    return r.json()["vpcId"]


def test_vpc_endpoint_policy_document_persistence_and_validation(sim_env):
    with TestClient(app) as client:
        vpc_id = _setup_vpc(client)
        rtb_id = client.post("/api/services/vpc/route-tables", json={"vpcId": vpc_id}).json()["routeTableId"]
        policy_obj = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["s3:GetObject"],
                    "Resource": "arn:aws:s3:::example-bucket/*",
                }
            ],
        }

        # Invalid policy documents rejected with 400
        assert (
            client.post(
                "/api/services/vpc/endpoints",
                json={
                    "vpcId": vpc_id,
                    "serviceName": "com.amazonaws.us-east-1.s3",
                    "policyDocument": "{not valid json",
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/vpc/endpoints",
                json={
                    "vpcId": vpc_id,
                    "serviceName": "com.amazonaws.us-east-1.s3",
                    "policyDocument": json.dumps(["not", "an", "object"]),
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/vpc/endpoints",
                json={
                    "vpcId": vpc_id,
                    "serviceName": "com.amazonaws.us-east-1.s3",
                    "policyDocument": "   ",
                },
            ).status_code
            == 400
        )
        oversized = json.dumps({"Version": "2012-10-17", "Pad": "x" * (256 * 1024 + 10)})
        assert (
            client.post(
                "/api/services/vpc/endpoints",
                json={
                    "vpcId": vpc_id,
                    "serviceName": "com.amazonaws.us-east-1.s3",
                    "policyDocument": oversized,
                },
            ).status_code
            == 400
        )

        # Dict form persists
        r_dict = client.post(
            "/api/services/vpc/endpoints",
            json={
                "vpcId": vpc_id,
                "serviceName": "com.amazonaws.us-east-1.s3",
                "vpcEndpointType": "Gateway",
                "routeTableIds": [rtb_id],
                "policyDocument": policy_obj,
                "name": "s3-dict",
            },
        )
        assert r_dict.status_code == 200, r_dict.text
        ep_dict_id = r_dict.json()["vpcEndpointId"]
        assert json.loads(r_dict.json()["policyDocument"]) == policy_obj

        # JSON string form persists
        r_str = client.post(
            "/api/services/vpc/endpoints",
            json={
                "vpcId": vpc_id,
                "serviceName": "com.amazonaws.us-east-1.dynamodb",
                "vpcEndpointType": "Gateway",
                "routeTableIds": [rtb_id],
                "policyDocument": json.dumps(policy_obj),
                "name": "ddb-str",
            },
        )
        assert r_str.status_code == 200, r_str.text
        ep_str_id = r_str.json()["vpcEndpointId"]

        eps = {e["vpcEndpointId"]: e for e in client.get("/api/services/vpc/endpoints").json()["endpoints"]}
        assert json.loads(eps[ep_dict_id]["policyDocument"]) == policy_obj
        assert json.loads(eps[ep_str_id]["policyDocument"]) == policy_obj


def test_vpc_peering_sg_subnet_rtb_nacl_tags_persistence(sim_env):
    with TestClient(app) as client:
        vpc1 = _setup_vpc(client, "10.50.0.0/16", "vpc-a")
        vpc2 = _setup_vpc(client, "10.51.0.0/16", "vpc-b")

        # Tag validation: blank, duplicate, >50
        for bad_tags in (
            [{"Key": "   ", "Value": "v"}],
            [{"Key": "Env", "Value": "a"}, {"Key": "Env", "Value": "b"}],
            [{"Key": f"K{i}", "Value": "v"} for i in range(51)],
        ):
            assert (
                client.post(
                    "/api/services/vpc/peering",
                    json={"vpcId": vpc1, "peerVpcId": vpc2, "tags": bad_tags},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/api/services/vpc/security-groups",
                    json={"groupName": "sg-bad", "vpcId": vpc1, "tags": bad_tags},
                ).status_code
                == 400
            )

        # Peering name + tags persist via GET
        r_pcx = client.post(
            "/api/services/vpc/peering",
            json={
                "vpcId": vpc1,
                "peerVpcId": vpc2,
                "name": "peer-ab",
                "tags": [{"Key": "Team", "Value": "platform"}],
            },
        )
        assert r_pcx.status_code == 200, r_pcx.text
        pcx_id = r_pcx.json()["vpcPeeringConnectionId"]
        assert r_pcx.json()["name"] == "peer-ab"
        pcxs = {p["vpcPeeringConnectionId"]: p for p in client.get("/api/services/vpc/peering").json()["peeringConnections"]}
        assert pcxs[pcx_id]["name"] == "peer-ab"
        assert {"Key": "Team", "Value": "platform"} in pcxs[pcx_id]["tags"]
        assert {"Key": "Name", "Value": "peer-ab"} in pcxs[pcx_id]["tags"]

        # Security group tags persist via GET
        r_sg = client.post(
            "/api/services/vpc/security-groups",
            json={
                "groupName": "sg-tagged",
                "description": "Tagged SG",
                "vpcId": vpc1,
                "tags": [{"Key": "Name", "Value": "web-sg"}, {"Key": "Env", "Value": "prod"}],
            },
        )
        assert r_sg.status_code == 200, r_sg.text
        sg_id = r_sg.json()["groupId"]
        sgs = {g["groupId"]: g for g in client.get("/api/services/vpc/security-groups").json()["securityGroups"]}
        assert sgs[sg_id]["name"] == "web-sg"
        assert {"Key": "Env", "Value": "prod"} in sgs[sg_id]["tags"]

        # Subnet, route table, NACL tags merged with name
        r_sn = client.post(
            "/api/services/vpc/subnets",
            json={
                "vpcId": vpc1,
                "cidrBlock": "10.50.1.0/24",
                "name": "sn-tagged",
                "tags": [{"Key": "Tier", "Value": "app"}],
            },
        )
        assert r_sn.status_code == 200, r_sn.text
        sn_id = r_sn.json()["subnetId"]
        sns = {s["subnetId"]: s for s in client.get("/api/services/vpc/subnets").json()["subnets"]}
        assert sns[sn_id]["name"] == "sn-tagged"
        assert {"Key": "Tier", "Value": "app"} in sns[sn_id]["tags"]
        assert {"Key": "Name", "Value": "sn-tagged"} in sns[sn_id]["tags"]

        r_rt = client.post(
            "/api/services/vpc/route-tables",
            json={
                "vpcId": vpc1,
                "name": "rt-tagged",
                "tags": [{"Key": "Tier", "Value": "app"}],
            },
        )
        assert r_rt.status_code == 200, r_rt.text
        rt_id = r_rt.json()["routeTableId"]
        rts = {r["routeTableId"]: r for r in client.get("/api/services/vpc/route-tables").json()["routeTables"]}
        assert rts[rt_id]["name"] == "rt-tagged"
        assert {"Key": "Tier", "Value": "app"} in rts[rt_id]["tags"]

        r_nacl = client.post(
            "/api/services/vpc/network-acls",
            json={
                "vpcId": vpc1,
                "name": "nacl-tagged",
                "tags": [{"Key": "Tier", "Value": "app"}],
            },
        )
        assert r_nacl.status_code == 200, r_nacl.text
        nacl_id = r_nacl.json()["networkAclId"]
        nacls = {n["networkAclId"]: n for n in client.get("/api/services/vpc/network-acls").json()["networkAcls"]}
        assert nacls[nacl_id]["name"] == "nacl-tagged"
        assert {"Key": "Tier", "Value": "app"} in nacls[nacl_id]["tags"]


def test_vpc_nat_gateway_name_tags_and_connectivity_type(sim_env):
    with TestClient(app) as client:
        vpc_id = _setup_vpc(client, "10.60.0.0/16", "nat-vpc")
        sn_id = client.post("/api/services/vpc/subnets", json={"vpcId": vpc_id, "cidrBlock": "10.60.1.0/24"}).json()["subnetId"]
        alloc_id = client.post("/api/services/ec2/elastic-ips", json={"domain": "vpc"}).json()["allocationId"]

        # Mismatched connectivityType / allocationId rejected
        assert (
            client.post(
                "/api/services/vpc/nat-gateways",
                json={"subnetId": sn_id, "connectivityType": "public"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/vpc/nat-gateways",
                json={"subnetId": sn_id, "allocationId": alloc_id, "connectivityType": "private"},
            ).status_code
            == 400
        )

        # Private NAT GW with name + tags
        r_priv = client.post(
            "/api/services/vpc/nat-gateways",
            json={
                "subnetId": sn_id,
                "connectivityType": "private",
                "name": "nat-priv",
                "tags": [{"Key": "Env", "Value": "staging"}],
            },
        )
        assert r_priv.status_code == 200, r_priv.text
        priv_id = r_priv.json()["natGatewayId"]
        assert r_priv.json()["connectivityType"] == "private"
        assert r_priv.json()["name"] == "nat-priv"

        # Public NAT GW with name + tags
        r_pub = client.post(
            "/api/services/vpc/nat-gateways",
            json={
                "subnetId": sn_id,
                "allocationId": alloc_id,
                "connectivityType": "public",
                "name": "nat-pub",
                "tags": [{"Key": "Role", "Value": "egress"}],
            },
        )
        assert r_pub.status_code == 200, r_pub.text
        pub_id = r_pub.json()["natGatewayId"]

        ngws = {n["natGatewayId"]: n for n in client.get("/api/services/vpc/nat-gateways").json()["natGateways"]}
        assert ngws[priv_id]["name"] == "nat-priv"
        assert {"Key": "Env", "Value": "staging"} in ngws[priv_id]["tags"]
        assert ngws[priv_id]["connectivityType"] == "private"
        assert ngws[pub_id]["name"] == "nat-pub"
        assert {"Key": "Role", "Value": "egress"} in ngws[pub_id]["tags"]
        assert ngws[pub_id]["connectivityType"] == "public"


def test_vpc_transit_gateway_options_persistence_and_validation(sim_env):
    with TestClient(app) as client:
        # Reject unknown option key and invalid value
        assert (
            client.post(
                "/api/services/vpc/transit-gateways",
                json={"options": {"UnknownOption": "enable"}},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/vpc/transit-gateways",
                json={"options": {"DnsSupport": "yes"}},
            ).status_code
            == 422
        )

        opts = {
            "DnsSupport": "disable",
            "VpnEcmpSupport": "disable",
            "DefaultRouteTableAssociation": "disable",
            "DefaultRouteTablePropagation": "disable",
            "AutoAcceptSharedAttachments": "enable",
            "MulticastSupport": "enable",
        }
        r = client.post(
            "/api/services/vpc/transit-gateways",
            json={"name": "tgw-opts", "amazonSideAsn": 64514, "options": opts},
        )
        assert r.status_code == 200, r.text
        tgw_id = r.json()["transitGatewayId"]

        tgws = {t["transitGatewayId"]: t for t in client.get("/api/services/vpc/transit-gateways").json()["transitGateways"]}
        t = tgws[tgw_id]
        assert t["amazonSideAsn"] == 64514
        assert t["dnsSupport"] == "disable"
        assert t["vpnEcmpSupport"] == "disable"
        assert t["defaultRouteTableAssociation"] == "disable"
        assert t["defaultRouteTablePropagation"] == "disable"
        assert t["autoAcceptSharedAttachments"] == "enable"
        assert t["multicastSupport"] == "enable"


def test_vpc_vpn_static_routes_validation_iam_precheck_and_moto_handling(sim_env):
    with TestClient(app) as client:
        cgw_id = client.post(
            "/api/services/vpc/customer-gateways",
            json={"ipAddress": "203.0.113.10", "bgpAsn": 65001, "name": "cgw-vpn"},
        ).json()["customerGatewayId"]
        vgw_id = client.post("/api/services/vpc/vpn-gateways", json={"name": "vgw-vpn"}).json()["vpnGatewayId"]

        # Strict IPv4 CIDR validation (host bits set, IPv6, invalid, blank)
        for bad_route in (["192.168.1.5/24"], ["2001:db8::/32"], ["not-a-cidr"], ["   "]):
            assert (
                client.post(
                    "/api/services/vpc/vpn-connections",
                    json={
                        "customerGatewayId": cgw_id,
                        "vpnGatewayId": vgw_id,
                        "staticRoutesOnly": True,
                        "staticRoutes": bad_route,
                    },
                ).status_code
                == 422
            )

        # IAM pre-check: allow CreateVpnConnection, deny CreateVpnConnectionRoute -> 403 & zero dangling VPNs
        denied_arn = _create_user_with_policy(
            client,
            "vpn-no-route",
            [
                {"Effect": "Allow", "Action": "ec2:CreateVpnConnection", "Resource": "*"},
                {"Effect": "Deny", "Action": "ec2:CreateVpnConnectionRoute", "Resource": "*"},
            ],
        )
        r_deny = client.post(
            "/api/services/vpc/vpn-connections",
            headers={"X-Sim-Principal-Arn": denied_arn},
            json={
                "customerGatewayId": cgw_id,
                "vpnGatewayId": vgw_id,
                "staticRoutesOnly": True,
                "staticRoutes": ["192.168.10.0/24"],
            },
        )
        assert r_deny.status_code == 403, r_deny.text
        assert client.get("/api/services/vpc/vpn-connections").json()["vpnConnections"] == []

        # Allowed call does not crash even though Moto 5.2.7 lacks create_vpn_connection_route;
        # verifies CloudTrail recorded the route attempt.
        r_ok = client.post(
            "/api/services/vpc/vpn-connections",
            json={
                "customerGatewayId": cgw_id,
                "vpnGatewayId": vgw_id,
                "staticRoutesOnly": True,
                "staticRoutes": ["192.168.10.0/24", "172.16.0.0/16"],
                "name": "vpn-static",
            },
        )
        assert r_ok.status_code == 200, r_ok.text
        body = r_ok.json()
        assert body["vpnConnectionId"].startswith("vpn-")
        # Moto 5.2.7 does not implement create_vpn_connection_route, so prefixes are reported explicitly.
        assert body.get("staticRoutes") == []
        assert body.get("unsupportedStaticRoutes") == ["192.168.10.0/24", "172.16.0.0/16"]

        events = client.get("/api/services/cloudtrail/events", params={"eventName": "CreateVpnConnectionRoute"}).json()["events"]
        assert any(e["decision"] != "ALLOWED" and e["errorCode"] == "AccessDenied" for e in events)
        assert any(
            e["decision"] == "ALLOWED"
            and e["errorCode"] == "NotImplemented"
            and e["resourceArn"].endswith(f"vpn-connection/{body['vpnConnectionId']}")
            for e in events
        )


def test_ec2_snapshot_keypair_and_eni_persistence(sim_env):
    with TestClient(app) as client:
        vpc_id = _setup_vpc(client, "10.70.0.0/16", "ec2-vpc")
        sn_id = client.post(
            "/api/services/vpc/subnets",
            json={"vpcId": vpc_id, "cidrBlock": "10.70.1.0/24"},
        ).json()["subnetId"]
        vol_id = client.post("/api/services/ec2/volumes", json={"size": 8, "availabilityZone": "us-east-1a"}).json()["volumeId"]

        # Duplicate & blank tag validation
        assert (
            client.post(
                "/api/services/ec2/snapshots",
                json={"volumeId": vol_id, "tags": [{"Key": "   ", "Value": "x"}]},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/ec2/key-pairs",
                json={"keyName": "kp-dup", "tags": [{"Key": "A", "Value": "1"}, {"Key": "A", "Value": "2"}]},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/ec2/network-interfaces",
                json={"subnetId": sn_id, "privateIpAddress": "not-an-ip"},
            ).status_code
            == 422
        )

        # Snapshot tags persist
        r_snap = client.post(
            "/api/services/ec2/snapshots",
            json={
                "volumeId": vol_id,
                "description": "tagged snap",
                "tags": [{"Key": "Name", "Value": "snap-1"}, {"Key": "Backup", "Value": "daily"}],
            },
        )
        assert r_snap.status_code == 200, r_snap.text
        snap_id = r_snap.json()["snapshotId"]
        snaps = {s["snapshotId"]: s for s in client.get("/api/services/ec2/snapshots").json()["snapshots"]}
        assert {"Key": "Name", "Value": "snap-1"} in snaps[snap_id]["tags"]
        assert {"Key": "Backup", "Value": "daily"} in snaps[snap_id]["tags"]

        # Key pair tags persist
        r_kp = client.post(
            "/api/services/ec2/key-pairs",
            json={
                "keyName": "kp-tagged",
                "keyType": "ed25519",
                "tags": [{"Key": "Owner", "Value": "secops"}],
            },
        )
        assert r_kp.status_code == 200, r_kp.text
        kps = {k["keyName"]: k for k in client.get("/api/services/ec2/key-pairs").json()["keyPairs"]}
        assert {"Key": "Owner", "Value": "secops"} in kps["kp-tagged"]["tags"]

        # ENI privateIpAddress + tags persist
        r_eni = client.post(
            "/api/services/ec2/network-interfaces",
            json={
                "subnetId": sn_id,
                "description": "static IP ENI",
                "privateIpAddress": "10.70.1.42",
                "tags": [{"Key": "Name", "Value": "eni-static"}, {"Key": "Role", "Value": "db"}],
            },
        )
        assert r_eni.status_code == 200, r_eni.text
        eni_id = r_eni.json()["networkInterfaceId"]
        assert r_eni.json()["privateIpAddress"] == "10.70.1.42"
        enis = {e["networkInterfaceId"]: e for e in client.get("/api/services/ec2/network-interfaces").json()["networkInterfaces"]}
        assert enis[eni_id]["privateIpAddress"] == "10.70.1.42"
        assert {"Key": "Name", "Value": "eni-static"} in enis[eni_id]["tags"]
        assert {"Key": "Role", "Value": "db"} in enis[eni_id]["tags"]


def test_elbv2_target_group_health_check_persistence(sim_env):
    with TestClient(app) as client:
        vpc_id = _setup_vpc(client, "10.80.0.0/16", "elb-vpc")

        # Invalid bounds & timeout >= interval rejected
        assert (
            client.post(
                "/api/services/elbv2/target-groups",
                json={
                    "name": "tg-bad-timeout",
                    "protocol": "HTTP",
                    "port": 80,
                    "vpcId": vpc_id,
                    "healthCheckIntervalSeconds": 10,
                    "healthCheckTimeoutSeconds": 10,
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/elbv2/target-groups",
                json={
                    "name": "tg-bad-path",
                    "protocol": "HTTP",
                    "port": 80,
                    "vpcId": vpc_id,
                    "healthCheckPath": "healthz",
                },
            ).status_code
            == 422
        )

        # Instance target group with full custom health check settings
        r = client.post(
            "/api/services/elbv2/target-groups",
            json={
                "name": "tg-custom-hc",
                "protocol": "HTTP",
                "port": 8080,
                "vpcId": vpc_id,
                "targetType": "instance",
                "healthCheckProtocol": "https",
                "healthCheckPath": "/healthz",
                "healthCheckIntervalSeconds": 15,
                "healthCheckTimeoutSeconds": 5,
                "healthyThresholdCount": 3,
                "unhealthyThresholdCount": 4,
            },
        )
        assert r.status_code == 200, r.text
        tg_arn = r.json()["targetGroupArn"]
        assert r.json()["healthCheckProtocol"] == "HTTPS"
        assert r.json()["healthCheckPath"] == "/healthz"
        assert r.json()["healthCheckIntervalSeconds"] == 15
        assert r.json()["healthCheckTimeoutSeconds"] == 5
        assert r.json()["healthyThresholdCount"] == 3
        assert r.json()["unhealthyThresholdCount"] == 4

        tgs = {t["targetGroupArn"]: t for t in client.get("/api/services/elbv2/target-groups").json()["targetGroups"]}
        tg = tgs[tg_arn]
        assert tg["healthCheckProtocol"] == "HTTPS"
        assert tg["healthCheckPath"] == "/healthz"
        assert tg["healthCheckIntervalSeconds"] == 15
        assert tg["healthCheckTimeoutSeconds"] == 5
        assert tg["healthyThresholdCount"] == 3
        assert tg["unhealthyThresholdCount"] == 4

        # Lambda target group skips Path/Protocol cleanly while persisting interval/thresholds
        r_lam = client.post(
            "/api/services/elbv2/target-groups",
            json={
                "name": "tg-lam-hc",
                "targetType": "lambda",
                "healthCheckProtocol": "HTTP",
                "healthCheckPath": "/ignored",
                "healthCheckIntervalSeconds": 20,
                "healthCheckTimeoutSeconds": 6,
                "healthyThresholdCount": 2,
                "unhealthyThresholdCount": 3,
            },
        )
        assert r_lam.status_code == 200, r_lam.text
        lam = r_lam.json()
        assert lam["healthCheckProtocol"] == ""
        assert lam["healthCheckIntervalSeconds"] == 20
        assert lam["healthCheckTimeoutSeconds"] == 6
        assert lam["healthyThresholdCount"] == 2
        assert lam["unhealthyThresholdCount"] == 3
