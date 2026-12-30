"""Wave 8 (v1.7.0) integration tests: Deep VPC Console Parity.

Covers:
- Core VPC lifecycle completeness (VPC/Subnet/RTB/IGW/SG/NACL CRUD, attach/detach, disassociate, SG egress, NACL entries)
- Egress-only Internet Gateways CRUD
- DHCP Option Sets CRUD, tagging, associate, validation
- Managed Prefix Lists CRUD, owner filtering (includeAws), entries, Moto 500 guard on missing delete
- VPC Endpoints (Gateway & Interface) CRUD + Endpoint Services search/bounds
- Transit Gateways CRUD
- VPN (Customer Gateways, VPN Gateways attach/detach, Site-to-Site VPN Connections VGW/TGW & mutual exclusivity)
- VPC Flow Logs (CloudWatch Logs & S3 destinations, Moto Unsuccessful guard)
- IAM explicit deny / fail-closed enforcement (403 + CloudTrail) across mutating & read routes
- /api/dashboard & /api/search IAM gating for new VPC resources (including >=3 char keyword threshold)
- AWS wire-protocol proxy parity & blank/duplicate VPC param guards
"""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _sigv4(service: str = "ec2", access_key: str = "test", region: str = "us-east-1") -> str:
    return (
        f"AWS4-HMAC-SHA256 Credential={access_key}/20261229/{region}/{service}/aws4_request, "
        "SignedHeaders=host, Signature=deadbeef"
    )


def _create_user_with_policy(
    client: TestClient, username: str, statements: list[dict]
) -> tuple[str, str]:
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
    ak = client.post(f"/api/services/iam/users/{username}/access-keys").json()["accessKeyId"]
    return f"arn:aws:iam::123456789012:user/{username}", ak


def test_wave8_version_and_dashboard_baseline(sim_env):
    assert tuple(int(x) for x in app.version.split(".")) >= (1, 7, 0)
    with TestClient(app) as client:
        counts = client.get("/api/dashboard").json()["counts"]
        for key in (
            "egressOnlyIgws",
            "dhcpOptions",
            "prefixLists",
            "vpcEndpoints",
            "transitGateways",
            "vpnConnections",
            "flowLogs",
        ):
            assert key in counts
            assert counts[key] == 0


def test_wave8_core_vpc_lifecycle_and_nacl_sg_egress(sim_env):
    with TestClient(app) as client:
        # VPC + Subnet
        vpc = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.80.0.0/16", "name": "w8-vpc"})
        assert vpc.status_code == 200
        vpc_id = vpc.json()["vpcId"]

        sn = client.post(
            "/api/services/vpc/subnets",
            json={"vpcId": vpc_id, "cidrBlock": "10.80.1.0/24", "name": "w8-sub"},
        )
        assert sn.status_code == 200
        sn_id = sn.json()["subnetId"]

        # Route table create -> associate -> disassociate -> delete
        rtb = client.post("/api/services/vpc/route-tables", json={"vpcId": vpc_id, "name": "w8-rtb"})
        assert rtb.status_code == 200
        rtb_id = rtb.json()["routeTableId"]
        assert rtb.json()["name"] == "w8-rtb"
        assert rtb.json()["arn"].endswith(f":route-table/{rtb_id}")

        assoc = client.post(f"/api/services/vpc/route-tables/{rtb_id}/associate", json={"subnetId": sn_id})
        assert assoc.status_code == 200
        assoc_id = assoc.json()["associationId"]

        dis = client.post(
            f"/api/services/vpc/route-tables/{rtb_id}/disassociate",
            json={"associationId": assoc_id},
        )
        assert dis.status_code == 200
        assert dis.json()["disassociated"] is True

        # Missing association returns 404
        dis_miss = client.post(
            f"/api/services/vpc/route-tables/{rtb_id}/disassociate",
            json={"associationId": "rtbassoc-00000000"},
        )
        assert dis_miss.status_code == 404

        assert client.delete(f"/api/services/vpc/route-tables/{rtb_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/route-tables/rtb-00000000").status_code == 404

        # IGW create -> attach -> detach -> delete
        igw = client.post("/api/services/vpc/internet-gateways", json={"name": "w8-igw"})
        assert igw.status_code == 200
        igw_id = igw.json()["internetGatewayId"]
        assert client.post(f"/api/services/vpc/internet-gateways/{igw_id}/attach", json={"vpcId": vpc_id}).status_code == 200
        listed_igw = next(i for i in client.get("/api/services/vpc/internet-gateways").json()["internetGateways"] if i["internetGatewayId"] == igw_id)
        assert listed_igw["attachments"][0]["vpcId"] == vpc_id
        assert client.post(f"/api/services/vpc/internet-gateways/{igw_id}/detach", json={"vpcId": vpc_id}).status_code == 200
        assert client.delete(f"/api/services/vpc/internet-gateways/{igw_id}").status_code == 200

        # SG create -> egress add -> egress revoke -> delete
        sg = client.post(
            "/api/services/vpc/security-groups",
            json={"groupName": "w8-sg", "description": "wave8", "vpcId": vpc_id},
        )
        assert sg.status_code == 200
        sg_id = sg.json()["groupId"]
        assert (
            client.post(
                f"/api/services/vpc/security-groups/{sg_id}/egress",
                json={"protocol": "tcp", "fromPort": 8443, "toPort": 8443, "cidrIp": "10.0.0.0/8", "description": "internal"},
            ).status_code
            == 200
        )
        # Bad CIDR rejected
        assert (
            client.post(
                f"/api/services/vpc/security-groups/{sg_id}/egress",
                json={"protocol": "tcp", "fromPort": 80, "toPort": 80, "cidrIp": "not-a-cidr"},
            ).status_code
            == 400
        )
        assert (
            client.delete(
                f"/api/services/vpc/security-groups/{sg_id}/egress",
                params={"protocol": "tcp", "fromPort": 8443, "toPort": 8443, "cidrIp": "10.0.0.0/8"},
            ).status_code
            == 200
        )
        assert client.delete(f"/api/services/vpc/security-groups/{sg_id}").status_code == 200

        # Network ACL create -> entries CRUD -> delete
        nacl = client.post("/api/services/vpc/network-acls", json={"vpcId": vpc_id, "name": "w8-nacl"})
        assert nacl.status_code == 200
        nacl_id = nacl.json()["networkAclId"]
        assert nacl.json()["name"] == "w8-nacl"

        assert (
            client.post(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                json={
                    "ruleNumber": 100,
                    "protocol": "tcp",
                    "ruleAction": "allow",
                    "egress": False,
                    "cidrBlock": "10.0.0.0/8",
                    "fromPort": 443,
                    "toPort": 443,
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                json={
                    "ruleNumber": 110,
                    "protocol": "-1",
                    "ruleAction": "deny",
                    "egress": True,
                    "cidrBlock": "0.0.0.0/0",
                },
            ).status_code
            == 200
        )
        # Invalid rule number / CIDR / mismatched ports
        assert (
            client.post(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                json={"ruleNumber": 40000, "protocol": "tcp", "ruleAction": "allow", "egress": False, "cidrBlock": "10.0.0.0/8"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                json={"ruleNumber": 120, "protocol": "tcp", "ruleAction": "allow", "egress": False, "cidrBlock": "bad/cidr"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                json={"ruleNumber": 120, "protocol": "tcp", "ruleAction": "allow", "egress": False, "cidrBlock": "10.0.0.0/8", "fromPort": 443},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                json={"ruleNumber": 120, "protocol": "tcp", "ruleAction": "allow", "egress": False, "cidrBlock": "10.0.0.0/8", "fromPort": 500, "toPort": 400},
            ).status_code
            == 422
        )

        assert (
            client.delete(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                params={"ruleNumber": 100, "egress": False},
            ).status_code
            == 200
        )
        assert (
            client.delete(
                f"/api/services/vpc/network-acls/{nacl_id}/entries",
                params={"ruleNumber": 110, "egress": True},
            ).status_code
            == 200
        )
        assert client.delete(f"/api/services/vpc/network-acls/{nacl_id}").status_code == 200
        assert client.delete("/api/services/vpc/network-acls/acl-00000000").status_code == 404

        # Subnet & VPC delete
        assert client.delete(f"/api/services/vpc/subnets/{sn_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/vpcs/{vpc_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/vpcs/{vpc_id}").status_code in (400, 404)


def test_wave8_eigw_and_dhcp_options(sim_env):
    with TestClient(app) as client:
        vpc_id = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.81.0.0/16"}).json()["vpcId"]

        # Egress-only IGW CRUD
        eigw = client.post("/api/services/vpc/egress-only-igws", json={"vpcId": vpc_id, "name": "w8-eigw"})
        assert eigw.status_code == 200
        eigw_id = eigw.json()["egressOnlyInternetGatewayId"]
        assert eigw.json()["name"] == "w8-eigw"
        assert eigw.json()["attachments"][0]["vpcId"] == vpc_id
        listed = client.get("/api/services/vpc/egress-only-igws").json()["egressOnlyIgws"]
        assert any(i["egressOnlyInternetGatewayId"] == eigw_id for i in listed)
        assert client.delete(f"/api/services/vpc/egress-only-igws/{eigw_id}").status_code == 200
        assert client.delete("/api/services/vpc/egress-only-igws/eigw-00000000").status_code == 404

        # DHCP Options validation
        assert client.post("/api/services/vpc/dhcp-options", json={"name": "empty"}).status_code == 422
        assert (
            client.post(
                "/api/services/vpc/dhcp-options",
                json={"domainNameServers": ["not-an-ip"]},
            ).status_code
            == 422
        )

        # DHCP Options CRUD + associate + tag persistence
        dopt = client.post(
            "/api/services/vpc/dhcp-options",
            json={
                "name": "corp-dhcp",
                "domainName": "corp.local",
                "domainNameServers": ["AmazonProvidedDNS", "10.81.0.2"],
                "ntpServers": ["10.81.0.10"],
            },
        )
        assert dopt.status_code == 200
        dopt_id = dopt.json()["dhcpOptionsId"]
        assert dopt.json()["name"] == "corp-dhcp"
        assert dopt.json()["ownerId"] == "123456789012"
        cfg_keys = {c["key"]: c["values"] for c in dopt.json()["configurations"]}
        assert cfg_keys["domain-name"] == ["corp.local"]
        assert "10.81.0.2" in cfg_keys["domain-name-servers"]

        assert (
            client.post(f"/api/services/vpc/dhcp-options/{dopt_id}/associate", json={"vpcId": vpc_id}).status_code
            == 200
        )
        listed_dhcp = client.get("/api/services/vpc/dhcp-options").json()["dhcpOptions"]
        dopt_item = next(d for d in listed_dhcp if d["dhcpOptionsId"] == dopt_id)
        assert vpc_id in dopt_item["associatedVpcs"]
        # Re-associate default before deleting
        assert (
            client.post("/api/services/vpc/dhcp-options/default/associate", json={"vpcId": vpc_id}).status_code
            == 200
        )
        assert client.delete(f"/api/services/vpc/dhcp-options/{dopt_id}").status_code == 200


def test_wave8_prefix_lists_endpoints_and_services(sim_env):
    with TestClient(app) as client:
        vpc_id = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.82.0.0/16"}).json()["vpcId"]
        sn_id = client.post("/api/services/vpc/subnets", json={"vpcId": vpc_id, "cidrBlock": "10.82.1.0/24"}).json()["subnetId"]
        rtb_id = client.post("/api/services/vpc/route-tables", json={"vpcId": vpc_id}).json()["routeTableId"]
        sg_id = client.post(
            "/api/services/vpc/security-groups",
            json={"groupName": "ep-sg", "description": "ep", "vpcId": vpc_id},
        ).json()["groupId"]

        # Prefix list validation
        assert (
            client.post(
                "/api/services/vpc/prefix-lists",
                json={"prefixListName": "bad-fam", "addressFamily": "IPv4", "maxEntries": 5, "entries": [{"cidr": "2001:db8::/32"}]},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/vpc/prefix-lists",
                json={
                    "prefixListName": "too-many",
                    "addressFamily": "IPv4",
                    "maxEntries": 1,
                    "entries": [{"cidr": "10.0.0.0/24"}, {"cidr": "10.0.1.0/24"}],
                },
            ).status_code
            == 422
        )

        # Prefix list CRUD + includeAws filter
        pl = client.post(
            "/api/services/vpc/prefix-lists",
            json={
                "prefixListName": "corp-egress",
                "addressFamily": "IPv4",
                "maxEntries": 10,
                "entries": [{"cidr": "10.82.0.0/16", "description": "vpc"}],
            },
        )
        assert pl.status_code == 200
        pl_id = pl.json()["prefixListId"]

        own_pls = client.get("/api/services/vpc/prefix-lists").json()["prefixLists"]
        assert len(own_pls) == 1
        assert own_pls[0]["prefixListId"] == pl_id
        assert own_pls[0]["prefixListArn"].endswith(f":prefix-list/{pl_id}")
        assert own_pls[0]["arn"] == own_pls[0]["prefixListArn"]
        assert isinstance(own_pls[0]["version"], int)
        assert own_pls[0]["isAwsManaged"] is False
        assert own_pls[0]["entries"][0]["cidr"] == "10.82.0.0/16"

        all_pls = client.get("/api/services/vpc/prefix-lists?includeAws=true").json()["prefixLists"]
        assert len(all_pls) > 1
        assert any(p["ownerId"] == "AWS" and p["isAwsManaged"] is True for p in all_pls)

        # Missing prefix list delete returns clean 404 (guards Moto 5.2.7 AttributeError 500)
        assert client.delete("/api/services/vpc/prefix-lists/pl-00000000").status_code == 404
        assert client.delete(f"/api/services/vpc/prefix-lists/{pl_id}").status_code == 200

        # VPC Endpoints (Gateway + Interface)
        ep_gw = client.post(
            "/api/services/vpc/endpoints",
            json={
                "vpcId": vpc_id,
                "serviceName": "com.amazonaws.us-east-1.s3",
                "vpcEndpointType": "Gateway",
                "routeTableIds": [rtb_id],
                "name": "s3-gw-ep",
            },
        )
        assert ep_gw.status_code == 200
        ep_gw_id = ep_gw.json()["vpcEndpointId"]
        assert ep_gw.json()["vpcEndpointType"] == "Gateway"

        ep_if = client.post(
            "/api/services/vpc/endpoints",
            json={
                "vpcId": vpc_id,
                "serviceName": "com.amazonaws.us-east-1.sqs",
                "vpcEndpointType": "Interface",
                "subnetIds": [sn_id],
                "securityGroupIds": [sg_id],
                "privateDnsEnabled": True,
                "name": "sqs-if-ep",
            },
        )
        assert ep_if.status_code == 200
        ep_if_id = ep_if.json()["vpcEndpointId"]
        assert len(client.get("/api/services/vpc/endpoints").json()["endpoints"]) == 2
        assert client.delete(f"/api/services/vpc/endpoints/{ep_gw_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/endpoints/{ep_if_id}").status_code == 200

        # Endpoint services search & bounds
        es_all = client.get("/api/services/vpc/endpoint-services?maxResults=10")
        assert es_all.status_code == 200
        assert len(es_all.json()["services"]) == 10
        assert es_all.json()["totalCount"] > 10
        es_s3 = client.get("/api/services/vpc/endpoint-services?search=.s3").json()
        assert es_s3["totalCount"] >= 1
        assert all(".s3" in s["serviceName"].lower() or ".s3" in s["serviceId"].lower() for s in es_s3["services"])
        assert "acceptanceRequired" in es_s3["services"][0]
        assert isinstance(es_s3["services"][0]["acceptanceRequired"], bool)
        assert "privateDnsName" in es_s3["services"][0]
        assert client.get("/api/services/vpc/endpoint-services?maxResults=0").status_code == 422
        assert client.get("/api/services/vpc/endpoint-services?maxResults=201").status_code == 422


def test_wave8_tgw_vpn_and_flow_logs(sim_env):
    with TestClient(app) as client:
        vpc_id = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.83.0.0/16"}).json()["vpcId"]

        # Transit Gateway CRUD
        tgw = client.post(
            "/api/services/vpc/transit-gateways",
            json={"name": "hub-tgw", "description": "main hub", "amazonSideAsn": 64512},
        )
        assert tgw.status_code == 200
        tgw_body = tgw.json()
        tgw_id = tgw_body["transitGatewayId"]
        assert tgw_body["transitGatewayArn"].endswith(f":transit-gateway/{tgw_id}")
        assert tgw_body["arn"] == tgw_body["transitGatewayArn"]
        assert tgw_body["name"] == "hub-tgw"
        assert tgw_body["amazonSideAsn"] == 64512
        for opt_key in (
            "dnsSupport",
            "vpnEcmpSupport",
            "defaultRouteTableAssociation",
            "defaultRouteTablePropagation",
            "autoAcceptSharedAttachments",
        ):
            assert opt_key in tgw_body
        assert any(t["transitGatewayId"] == tgw_id for t in client.get("/api/services/vpc/transit-gateways").json()["transitGateways"])

        # Customer Gateway validation + CRUD
        assert (
            client.post("/api/services/vpc/customer-gateways", json={"ipAddress": "999.0.0.1"}).status_code
            == 422
        )
        cgw = client.post(
            "/api/services/vpc/customer-gateways",
            json={"ipAddress": "203.0.113.10", "bgpAsn": 65001, "name": "hq-cgw"},
        )
        assert cgw.status_code == 200
        cgw_id = cgw.json()["customerGatewayId"]
        assert cgw.json()["ipAddress"] == "203.0.113.10"

        # VPN Gateway CRUD + attach/detach
        vgw = client.post("/api/services/vpc/vpn-gateways", json={"amazonSideAsn": 64513, "name": "corp-vgw"})
        assert vgw.status_code == 200
        vgw_id = vgw.json()["vpnGatewayId"]
        assert client.post(f"/api/services/vpc/vpn-gateways/{vgw_id}/attach", json={"vpcId": vpc_id}).status_code == 200
        vgws = client.get("/api/services/vpc/vpn-gateways").json()["vpnGateways"]
        assert any(v["vpnGatewayId"] == vgw_id and v["vpcAttachments"][0]["vpcId"] == vpc_id for v in vgws)

        # VPN connection mutual exclusivity validation
        assert (
            client.post("/api/services/vpc/vpn-connections", json={"customerGatewayId": cgw_id}).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/vpc/vpn-connections",
                json={"customerGatewayId": cgw_id, "vpnGatewayId": vgw_id, "transitGatewayId": tgw_id},
            ).status_code
            == 422
        )

        # VPN connection via VGW & via TGW
        vpn_vgw = client.post(
            "/api/services/vpc/vpn-connections",
            json={"customerGatewayId": cgw_id, "vpnGatewayId": vgw_id, "staticRoutesOnly": True, "name": "site-vgw"},
        )
        assert vpn_vgw.status_code == 200
        vpn_vgw_id = vpn_vgw.json()["vpnConnectionId"]
        assert vpn_vgw.json()["vpnGatewayId"] == vgw_id
        assert isinstance(vpn_vgw.json()["staticRoutesOnly"], bool)

        vpn_tgw = client.post(
            "/api/services/vpc/vpn-connections",
            json={"customerGatewayId": cgw_id, "transitGatewayId": tgw_id, "staticRoutesOnly": True, "name": "site-tgw"},
        )
        assert vpn_tgw.status_code == 200
        vpn_tgw_id = vpn_tgw.json()["vpnConnectionId"]
        assert vpn_tgw.json()["transitGatewayId"] == tgw_id

        assert len(client.get("/api/services/vpc/vpn-connections").json()["vpnConnections"]) == 2
        assert client.delete(f"/api/services/vpc/vpn-connections/{vpn_vgw_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/vpn-connections/{vpn_tgw_id}").status_code == 200
        assert client.post(f"/api/services/vpc/vpn-gateways/{vgw_id}/detach", json={"vpcId": vpc_id}).status_code == 200
        assert client.delete(f"/api/services/vpc/vpn-gateways/{vgw_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/customer-gateways/{cgw_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/transit-gateways/{tgw_id}").status_code == 200

        # Flow Logs validation
        assert (
            client.post(
                "/api/services/vpc/flow-logs",
                json={"resourceType": "VPC", "resourceId": vpc_id, "logDestinationType": "cloud-watch-logs"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/vpc/flow-logs",
                json={"resourceType": "VPC", "resourceId": vpc_id, "logDestinationType": "s3"},
            ).status_code
            == 422
        )
        # Missing S3 bucket -> clean 400 (Moto returns 200 with Unsuccessful[])
        fl_bad = client.post(
            "/api/services/vpc/flow-logs",
            json={
                "resourceType": "VPC",
                "resourceId": vpc_id,
                "logDestinationType": "s3",
                "logDestination": "arn:aws:s3:::does-not-exist-w8",
            },
        )
        assert fl_bad.status_code == 400

        # Flow Logs CW (default DeliverLogsPermissionArn)
        fl_cw = client.post(
            "/api/services/vpc/flow-logs",
            json={
                "resourceType": "VPC",
                "resourceId": vpc_id,
                "trafficType": "ALL",
                "logDestinationType": "cloud-watch-logs",
                "logGroupName": "/aws/vpc/w8-flow",
                "name": "cw-flow",
            },
        )
        assert fl_cw.status_code == 200
        fl_cw_id = fl_cw.json()["flowLogId"]
        assert fl_cw.json()["logGroupName"] == "/aws/vpc/w8-flow"

        # Flow Logs S3
        assert client.post("/api/services/s3/buckets", json={"name": "w8-flow-bucket"}).status_code == 200
        fl_s3 = client.post(
            "/api/services/vpc/flow-logs",
            json={
                "resourceType": "VPC",
                "resourceId": vpc_id,
                "trafficType": "REJECT",
                "logDestinationType": "s3",
                "logDestination": "arn:aws:s3:::w8-flow-bucket",
                "name": "s3-flow",
            },
        )
        assert fl_s3.status_code == 200
        fl_s3_id = fl_s3.json()["flowLogId"]

        assert len(client.get("/api/services/vpc/flow-logs").json()["flowLogs"]) == 2
        assert client.delete(f"/api/services/vpc/flow-logs/{fl_cw_id}").status_code == 200
        assert client.delete(f"/api/services/vpc/flow-logs/{fl_s3_id}").status_code == 200
        assert client.delete("/api/services/vpc/flow-logs/fl-00000000").status_code == 404


def test_wave8_iam_deny_dashboard_search_and_wire_proxy(sim_env):
    with TestClient(app) as client:
        vpc_id = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.84.0.0/16", "name": "srch-vpc"}).json()["vpcId"]
        client.post("/api/services/vpc/egress-only-igws", json={"vpcId": vpc_id, "name": "srch-eigw"})
        client.post("/api/services/vpc/dhcp-options", json={"name": "srch-dhcp", "domainName": "srch.local"})
        client.post("/api/services/vpc/prefix-lists", json={"prefixListName": "srch-pl", "addressFamily": "IPv4", "maxEntries": 5})
        client.post("/api/services/vpc/endpoints", json={"vpcId": vpc_id, "serviceName": "com.amazonaws.us-east-1.s3", "vpcEndpointType": "Gateway", "name": "srch-vpce"})
        tgw_id = client.post("/api/services/vpc/transit-gateways", json={"name": "srch-tgw"}).json()["transitGatewayId"]
        cgw_id = client.post("/api/services/vpc/customer-gateways", json={"ipAddress": "198.51.100.1", "name": "srch-cgw"}).json()["customerGatewayId"]
        client.post("/api/services/vpc/vpn-connections", json={"customerGatewayId": cgw_id, "transitGatewayId": tgw_id, "name": "srch-vpn"})
        client.post(
            "/api/services/vpc/flow-logs",
            json={"resourceType": "VPC", "resourceId": vpc_id, "logDestinationType": "cloud-watch-logs", "logGroupName": "/aws/vpc/srch", "name": "srch-fl"},
        )

        # Dashboard counts reflect created resources
        counts = client.get("/api/dashboard").json()["counts"]
        assert counts["egressOnlyIgws"] == 1
        assert counts["dhcpOptions"] == 1
        assert counts["prefixLists"] == 1
        assert counts["vpcEndpoints"] == 1
        assert counts["transitGateways"] == 1
        assert counts["vpnConnections"] == 1
        assert counts["flowLogs"] == 1

        # Search hits every new resource type
        found_types = {r["type"] for r in client.get("/api/search?q=srch").json()["resources"]}
        for expected in ("DHCP Option Set", "Prefix List", "VPC Endpoint", "Transit Gateway", "VPN Connection", "Flow Log"):
            assert expected in found_types

        # Short query (<3 chars) does not trigger keyword matching ("ti" is in "option", not in "srch-dhcp"/"dopt-...")
        short_types = {r["type"] for r in client.get("/api/search?q=ti").json()["resources"]}
        assert "DHCP Option Set" not in short_types
        kw_types = {r["type"] for r in client.get("/api/search?q=dhcp").json()["resources"]}
        assert "DHCP Option Set" in kw_types
        kw_opt_types = {r["type"] for r in client.get("/api/search?q=opti").json()["resources"]}
        assert "DHCP Option Set" in kw_opt_types

        # Explicit deny IAM user
        deny_arn, deny_ak = _create_user_with_policy(
            client,
            "vpc-denied",
            [
                {"Effect": "Allow", "Action": ["ec2:*"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "ec2:DeleteVpc",
                        "ec2:CreateRouteTable",
                        "ec2:CreateNetworkAcl",
                        "ec2:DescribeEgressOnlyInternetGateways",
                        "ec2:DescribeDhcpOptions",
                        "ec2:DescribeManagedPrefixLists",
                        "ec2:DescribeVpcEndpoints",
                        "ec2:DescribeVpcEndpointServices",
                        "ec2:DescribeTransitGateways",
                        "ec2:DescribeCustomerGateways",
                        "ec2:DescribeVpnGateways",
                        "ec2:DescribeVpnConnections",
                        "ec2:DescribeFlowLogs",
                    ],
                    "Resource": "*",
                },
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": deny_arn}
        for path in (
            "/api/services/vpc/egress-only-igws",
            "/api/services/vpc/dhcp-options",
            "/api/services/vpc/prefix-lists",
            "/api/services/vpc/endpoints",
            "/api/services/vpc/endpoint-services",
            "/api/services/vpc/transit-gateways",
            "/api/services/vpc/customer-gateways",
            "/api/services/vpc/vpn-gateways",
            "/api/services/vpc/vpn-connections",
            "/api/services/vpc/flow-logs",
        ):
            assert client.get(path, headers=hdrs).status_code == 403, f"expected 403 for {path}"

        assert client.delete(f"/api/services/vpc/vpcs/{vpc_id}", headers=hdrs).status_code == 403
        assert client.post("/api/services/vpc/route-tables", json={"vpcId": vpc_id}, headers=hdrs).status_code == 403
        assert client.post("/api/services/vpc/network-acls", json={"vpcId": vpc_id}, headers=hdrs).status_code == 403

        # Dashboard & search gated for denied user
        denied_counts = client.get("/api/dashboard", headers=hdrs).json()["counts"]
        for key in ("egressOnlyIgws", "dhcpOptions", "prefixLists", "vpcEndpoints", "transitGateways", "vpnConnections", "flowLogs"):
            assert denied_counts[key] == 0
        denied_search_types = {r["type"] for r in client.get("/api/search?q=srch", headers=hdrs).json()["resources"]}
        for expected in ("DHCP Option Set", "Prefix List", "VPC Endpoint", "Transit Gateway", "VPN Connection", "Flow Log"):
            assert expected not in denied_search_types

        # CloudTrail recorded EXPLICIT_DENY
        events = client.get("/api/services/cloudtrail/events?eventName=DescribeFlowLogs").json()["events"]
        assert any(e["decision"] == "EXPLICIT_DENY" for e in events)

        # Wire-proxy CLI parity
        for action in (
            "DescribeDhcpOptions",
            "DescribeVpcEndpoints",
            "DescribeManagedPrefixLists",
            "DescribeTransitGateways",
            "DescribeFlowLogs",
            "DescribeVpnConnections",
        ):
            r_ok = client.post(
                "/",
                data={"Action": action, "Version": "2016-11-15"},
                headers={"Authorization": _sigv4("ec2")},
            )
            assert r_ok.status_code == 200, f"wire proxy {action} failed: {r_ok.text}"
            assert r_ok.headers.get("X-Sim-Decision") == "ALLOWED"

            r_deny = client.post(
                "/",
                data={"Action": action, "Version": "2016-11-15"},
                headers={"Authorization": _sigv4("ec2", access_key=deny_ak)},
            )
            assert r_deny.status_code == 403, f"expected wire proxy 403 for {action}"

        # Wire-proxy rejects blank VPC ID param
        r_blank = client.post(
            "/",
            data={"Action": "DeleteVpc", "Version": "2016-11-15", "VpcId": "   "},
            headers={"Authorization": _sigv4("ec2")},
        )
        assert r_blank.status_code == 400


def test_wave8_security_authz_and_validation_regressions(sim_env):
    with TestClient(app) as client:
        # Setup resources
        vpc1 = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.90.0.0/16", "name": "sec-vpc-1"}).json()["vpcId"]
        vpc2 = client.post("/api/services/vpc/vpcs", json={"cidrBlock": "10.91.0.0/16", "name": "sec-vpc-2"}).json()["vpcId"]
        sn1 = client.post("/api/services/vpc/subnets", json={"vpcId": vpc1, "cidrBlock": "10.90.1.0/24"}).json()["subnetId"]
        rtb1 = client.post("/api/services/vpc/route-tables", json={"vpcId": vpc1}).json()["routeTableId"]
        rtb2 = client.post("/api/services/vpc/route-tables", json={"vpcId": vpc1}).json()["routeTableId"]
        assoc1 = client.post(f"/api/services/vpc/route-tables/{rtb1}/associate", json={"subnetId": sn1}).json()["associationId"]

        # Cross-route-table disassociate must fail with 404
        dis_wrong = client.post(
            f"/api/services/vpc/route-tables/{rtb2}/disassociate",
            json={"associationId": assoc1},
        )
        assert dis_wrong.status_code in (400, 404)

        igw_id = client.post("/api/services/vpc/internet-gateways", json={"name": "sec-igw", "attachVpcId": vpc1}).json()["internetGatewayId"]
        attach_events = client.get("/api/services/cloudtrail/events?eventName=AttachInternetGateway").json()["events"]
        assert any(e["decision"] == "ALLOWED" for e in attach_events)
        assert client.post(f"/api/services/vpc/internet-gateways/{igw_id}/detach", json={"vpcId": vpc1}).status_code == 200

        vgw_id = client.post("/api/services/vpc/vpn-gateways", json={"name": "sec-vgw"}).json()["vpnGatewayId"]
        dopt_id = client.post("/api/services/vpc/dhcp-options", json={"name": "sec-dhcp", "domainName": "sec.local"}).json()["dhcpOptionsId"]
        pl_id = client.post(
            "/api/services/vpc/prefix-lists",
            json={
                "prefixListName": "sec-pl",
                "addressFamily": "IPv4",
                "maxEntries": 5,
                "entries": [{"cidr": "10.90.0.0/16", "description": "secret-cidr"}],
            },
        ).json()["prefixListId"]
        ep_deny = client.post(
            "/api/services/vpc/endpoints",
            json={"vpcId": vpc1, "serviceName": "com.amazonaws.us-east-1.s3", "vpcEndpointType": "Gateway"},
        ).json()["vpcEndpointId"]
        ep_ok = client.post(
            "/api/services/vpc/endpoints",
            json={"vpcId": vpc2, "serviceName": "com.amazonaws.us-east-1.s3", "vpcEndpointType": "Gateway"},
        ).json()["vpcEndpointId"]
        fl_deny = client.post(
            "/api/services/vpc/flow-logs",
            json={"resourceType": "VPC", "resourceId": vpc1, "logDestinationType": "cloud-watch-logs", "logGroupName": "/aws/vpc/sec"},
        ).json()["flowLogId"]
        tgw_deny = client.post("/api/services/vpc/transit-gateways", json={"name": "sec-tgw"}).json()["transitGatewayId"]

        # Exact-ARN scoped deny user
        scoped_arn, scoped_ak = _create_user_with_policy(
            client,
            "vpc-scoped-deny",
            [
                {"Effect": "Allow", "Action": ["ec2:*", "iam:PassRole"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["ec2:DeleteVpc"],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:vpc/{vpc1}",
                },
                {
                    "Effect": "Deny",
                    "Action": ["ec2:DeleteVpcEndpoints"],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:vpc-endpoint/{ep_deny}",
                },
                {
                    "Effect": "Deny",
                    "Action": ["ec2:DeleteFlowLogs"],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:vpc-flow-log/{fl_deny}",
                },
                {
                    "Effect": "Deny",
                    "Action": ["ec2:DeleteTransitGateway"],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:transit-gateway/{tgw_deny}",
                },
                {
                    "Effect": "Deny",
                    "Action": ["ec2:GetManagedPrefixListEntries"],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:prefix-list/{pl_id}",
                },
                {
                    "Effect": "Deny",
                    "Action": [
                        "ec2:AttachInternetGateway",
                        "ec2:AttachVpnGateway",
                        "ec2:AssociateDhcpOptions",
                    ],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:vpc/{vpc1}",
                },
                {
                    "Effect": "Deny",
                    "Action": ["ec2:AssociateRouteTable"],
                    "Resource": f"arn:aws:ec2:us-east-1:123456789012:subnet/{sn1}",
                },
                {
                    "Effect": "Deny",
                    "Action": ["iam:PassRole"],
                    "Resource": "arn:aws:iam::123456789012:role/denied-flow-role",
                },
            ],
        )
        hdrs = {"X-Sim-Principal-Arn": scoped_arn}

        # Wire-proxy exact-ARN explicit denies (including plural VpcEndpointId.1 / FlowLogId.1)
        assert (
            client.post(
                "/",
                data={"Action": "DeleteVpc", "Version": "2016-11-15", "VpcId": vpc1},
                headers={"Authorization": _sigv4("ec2", access_key=scoped_ak)},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/",
                data={
                    "Action": "DeleteVpcEndpoints",
                    "Version": "2016-11-15",
                    "VpcEndpointId.1": ep_ok,
                    "VpcEndpointId.2": ep_deny,
                },
                headers={"Authorization": _sigv4("ec2", access_key=scoped_ak)},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/",
                data={"Action": "DeleteFlowLogs", "Version": "2016-11-15", "FlowLogId.1": fl_deny},
                headers={"Authorization": _sigv4("ec2", access_key=scoped_ak)},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/",
                data={"Action": "DeleteTransitGateway", "Version": "2016-11-15", "TransitGatewayId": tgw_deny},
                headers={"Authorization": _sigv4("ec2", access_key=scoped_ak)},
            ).status_code
            == 403
        )

        # GET /prefix-lists omits entries when ec2:GetManagedPrefixListEntries is denied
        pls_resp = client.get("/api/services/vpc/prefix-lists", headers=hdrs)
        assert pls_resp.status_code == 200
        pl_entry = next(p for p in pls_resp.json()["prefixLists"] if p["prefixListId"] == pl_id)
        assert pl_entry["entries"] == []
        pl_events = client.get("/api/services/cloudtrail/events?eventName=GetManagedPrefixListEntries").json()["events"]
        assert any(e["decision"] == "EXPLICIT_DENY" for e in pl_events)

        # Sibling attach/associate checks enforce parent vpc/{vpcId} (and subnet/{subnetId})
        assert client.post(f"/api/services/vpc/internet-gateways/{igw_id}/attach", json={"vpcId": vpc1}, headers=hdrs).status_code == 403
        assert client.post(f"/api/services/vpc/vpn-gateways/{vgw_id}/attach", json={"vpcId": vpc1}, headers=hdrs).status_code == 403
        assert client.post(f"/api/services/vpc/dhcp-options/{dopt_id}/associate", json={"vpcId": vpc1}, headers=hdrs).status_code == 403
        assert client.post(f"/api/services/vpc/route-tables/{rtb2}/associate", json={"subnetId": sn1}, headers=hdrs).status_code == 403

        # create_flow_log enforces iam:PassRole and rejects wrong account/role ARN, bad s3 destination, bad resourceId prefix
        assert (
            client.post(
                "/api/services/vpc/flow-logs",
                json={
                    "resourceType": "VPC",
                    "resourceId": vpc1,
                    "logDestinationType": "cloud-watch-logs",
                    "logGroupName": "/aws/vpc/denied-role",
                    "deliverLogsPermissionArn": "arn:aws:iam::123456789012:role/denied-flow-role",
                },
                headers=hdrs,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/services/vpc/flow-logs",
                json={
                    "resourceType": "VPC",
                    "resourceId": vpc1,
                    "logDestinationType": "cloud-watch-logs",
                    "logGroupName": "/aws/vpc/wrong-acct",
                    "deliverLogsPermissionArn": "arn:aws:iam::999999999999:role/evil",
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/vpc/flow-logs",
                json={
                    "resourceType": "VPC",
                    "resourceId": vpc1,
                    "logDestinationType": "s3",
                    "logDestination": "not-an-s3-arn",
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/vpc/flow-logs",
                json={
                    "resourceType": "VPC",
                    "resourceId": sn1,
                    "logDestinationType": "cloud-watch-logs",
                    "logGroupName": "/aws/vpc/bad-prefix",
                },
            ).status_code
            == 422
        )

        # Private ASN, endpoint ID list, and SG protocol/port validations
        assert client.post("/api/services/vpc/transit-gateways", json={"amazonSideAsn": 65535}).status_code == 422
        assert client.post("/api/services/vpc/vpn-gateways", json={"amazonSideAsn": 70000}).status_code == 422
        assert (
            client.post(
                "/api/services/vpc/endpoints",
                json={
                    "vpcId": vpc1,
                    "serviceName": "com.amazonaws.us-east-1.s3",
                    "routeTableIds": ["bad id!"],
                },
            ).status_code
            == 422
        )
        sg_id = client.post("/api/services/vpc/security-groups", json={"groupName": "val-sg", "vpcId": vpc1}).json()["groupId"]
        assert (
            client.post(
                f"/api/services/vpc/security-groups/{sg_id}/ingress",
                json={"protocol": "bogus", "fromPort": 80, "toPort": 80, "cidrIp": "10.0.0.0/8"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                f"/api/services/vpc/security-groups/{sg_id}/egress",
                json={"protocol": "tcp", "fromPort": 500, "toPort": 400, "cidrIp": "10.0.0.0/8"},
            ).status_code
            == 400
        )

        # Tombstones filtered from prefix lists, TGWs, and VPN connections
        assert client.delete(f"/api/services/vpc/prefix-lists/{pl_id}").status_code == 200
        assert all(p["prefixListId"] != pl_id for p in client.get("/api/services/vpc/prefix-lists").json()["prefixLists"])
        assert client.delete(f"/api/services/vpc/prefix-lists/{pl_id}").status_code == 404
        assert client.delete(f"/api/services/vpc/transit-gateways/{tgw_deny}").status_code == 200
        assert all(t["transitGatewayId"] != tgw_deny for t in client.get("/api/services/vpc/transit-gateways").json()["transitGateways"])
