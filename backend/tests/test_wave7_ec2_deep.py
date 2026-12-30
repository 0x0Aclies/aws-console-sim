"""Wave 7 (v1.6.0) integration tests: Deep EC2 Console Parity.

Covers:
- EC2 Instance Types (filtered common families, prefix filter, bounds, IAM, CloudTrail)
- EC2 Launch Templates (CRUD + versions + userData base64 + IAM + CloudTrail)
- EC2 AMIs (account-owned default, includeAws curated starters, create/deregister, IAM, CloudTrail)
- EC2 Placement Groups (SQLite-backed for Moto 5.2.7 compatibility, CRUD, 409/404/422, region isolation, IAM, CloudTrail)
- EC2 Network Interfaces / ENIs (create, list, attach, detach, delete, IAM, CloudTrail)
- ELBv2 Load Balancers, Listeners, Target Groups, Target Health & Register/Deregister (IAM, CloudTrail)
- Auto Scaling Groups (create by LT ID & name, validation, update, delete, IAM, CloudTrail)
- Dashboard counts & /api/search indexing for Launch Templates, LBs, TGs, ASGs
- Wire-protocol proxy enforcement & cross-service routing guards for ELBv2 (2015-12-01) and ASG (2011-01-01)
"""
from __future__ import annotations

import base64
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app


def _sigv4(service: str, access_key: str = "test", region: str = "us-east-1") -> str:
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


def _default_vpc_subnets_sg(client: TestClient) -> tuple[str, list[str], str]:
    vpc_id = client.get("/api/services/vpc/vpcs").json()["vpcs"][0]["vpcId"]
    subs = [
        s["subnetId"]
        for s in client.get("/api/services/vpc/subnets").json()["subnets"]
        if s["vpcId"] == vpc_id
    ]
    sg_id = [
        sg["groupId"]
        for sg in client.get("/api/services/vpc/security-groups").json()["securityGroups"]
        if sg["vpcId"] == vpc_id
    ][0]
    return vpc_id, subs, sg_id


def test_wave7_version_health_and_dashboard_baseline(sim_env):
    assert tuple(int(x) for x in app.version.split(".")) >= (1, 6, 0)
    with TestClient(app) as client:
        health = client.get("/api/health").json()
        assert "elbv2" in health["services"]
        assert "autoscaling" in health["services"]

        counts = client.get("/api/dashboard").json()["counts"]
        for key in ("launchTemplates", "loadBalancers", "targetGroups", "autoScalingGroups"):
            assert key in counts
            assert counts[key] == 0
        # Existing fields intact
        for key in ("ec2Instances", "vpcs", "securityGroups", "iamUsers"):
            assert key in counts


def test_wave7_instance_types_filtering_bounds_and_iam(sim_env):
    with TestClient(app) as client:
        r = client.get("/api/services/ec2/instance-types")
        assert r.status_code == 200
        items = r.json()["instanceTypes"]
        assert len(items) > 0
        assert all(i["instanceType"].startswith(("t3.", "m5.", "c5.", "r5.")) for i in items)
        sample = items[0]
        for field in ("instanceType", "vCpus", "memoryMiB", "architecture", "networkPerformance", "freeTierEligible"):
            assert field in sample

        r_t3 = client.get("/api/services/ec2/instance-types?prefix=t3.&maxResults=3")
        assert r_t3.status_code == 200
        t3_items = r_t3.json()["instanceTypes"]
        assert len(t3_items) == 3
        assert all(i["instanceType"].startswith("t3.") for i in t3_items)

        # Pydantic/Query bounds
        assert client.get("/api/services/ec2/instance-types?maxResults=0").status_code == 422
        assert client.get("/api/services/ec2/instance-types?maxResults=201").status_code == 422

        # Fail-closed IAM
        denied_arn, _ = _create_user_with_policy(
            client,
            "ec2-no-types",
            [{"Effect": "Allow", "Action": ["s3:ListAllMyBuckets"], "Resource": "*"}],
        )
        assert (
            client.get(
                "/api/services/ec2/instance-types",
                headers={"X-Sim-Principal-Arn": denied_arn},
            ).status_code
            == 403
        )
        events = client.get("/api/services/cloudtrail/events?eventName=DescribeInstanceTypes").json()["events"]
        assert any(e["decision"] == "IMPLICIT_DENY" for e in events)
        assert any(e["decision"] == "ALLOWED" for e in events)


def test_wave7_launch_templates_crud_and_iam(sim_env):
    with TestClient(app) as client:
        _, _, sg_id = _default_vpc_subnets_sg(client)
        created = client.post(
            "/api/services/ec2/launch-templates",
            json={
                "launchTemplateName": "web-lt",
                "versionDescription": "initial v1",
                "imageId": "ami-0c55b159cbfafe1f0",
                "instanceType": "t3.micro",
                "securityGroupIds": [sg_id],
                "userData": "#!/bin/bash\necho hi\n",
            },
        )
        assert created.status_code == 200
        lt_id = created.json()["launchTemplateId"]
        assert lt_id.startswith("lt-")

        listed = client.get("/api/services/ec2/launch-templates").json()["launchTemplates"]
        assert any(lt["launchTemplateId"] == lt_id and lt["launchTemplateName"] == "web-lt" for lt in listed)

        vers = client.get(f"/api/services/ec2/launch-templates/{lt_id}")
        assert vers.status_code == 200
        v1 = vers.json()["versions"][0]
        assert v1["versionDescription"] == "initial v1"
        assert v1["launchTemplateData"]["InstanceType"] == "t3.micro"
        assert base64.b64decode(v1["launchTemplateData"]["UserData"]).decode() == "#!/bin/bash\necho hi\n"

        # Missing LT -> 404
        assert client.get("/api/services/ec2/launch-templates/lt-00000000000000000").status_code == 404

        # IAM read-only allowed list, denied create/delete
        ro_arn, _ = _create_user_with_policy(
            client,
            "lt-reader",
            [{"Effect": "Allow", "Action": ["ec2:DescribeLaunchTemplates"], "Resource": "*"}],
        )
        assert (
            client.get("/api/services/ec2/launch-templates", headers={"X-Sim-Principal-Arn": ro_arn}).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/ec2/launch-templates",
                json={"launchTemplateName": "blocked-lt"},
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/services/ec2/launch-templates/{lt_id}",
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )

        # Delete as root
        assert client.delete(f"/api/services/ec2/launch-templates/{lt_id}").status_code == 200
        assert client.get("/api/services/ec2/launch-templates").json()["launchTemplates"] == []

        events = client.get("/api/services/cloudtrail/events?eventSource=ec2.amazonaws.com").json()["events"]
        ev_names = {e["eventName"] for e in events}
        assert {"CreateLaunchTemplate", "DescribeLaunchTemplates", "DescribeLaunchTemplateVersions", "DeleteLaunchTemplate"} <= ev_names


def test_wave7_amis_lifecycle_and_filtering(sim_env):
    with TestClient(app) as client:
        # Default returns ONLY account-owned AMIs (no 1,365 Moto images!)
        init = client.get("/api/services/ec2/amis")
        assert init.status_code == 200
        assert init.json()["amis"] == []

        # includeAws=true returns curated starter AMIs
        starter = client.get("/api/services/ec2/amis?includeAws=true").json()["amis"]
        assert 1 <= len(starter) <= 10
        assert all(a["ownerId"] == "amazon" for a in starter)

        # Missing instance -> 404
        assert (
            client.post("/api/services/ec2/amis", json={"instanceId": "i-doesnotexist", "name": "bad-ami"}).status_code
            == 404
        )

        # Launch instance and create custom AMI
        inst_id = client.post("/api/services/ec2/instances", json={"name": "ami-src"}).json()["instanceIds"][0]
        created = client.post(
            "/api/services/ec2/amis",
            json={"instanceId": inst_id, "name": "golden-app", "description": "bake v1", "noReboot": True},
        )
        assert created.status_code == 200
        img_id = created.json()["imageId"]
        assert img_id.startswith("ami-")

        owned = client.get("/api/services/ec2/amis").json()["amis"]
        assert len(owned) == 1
        assert owned[0]["imageId"] == img_id
        assert owned[0]["ownerId"] == "123456789012"

        both = client.get("/api/services/ec2/amis?includeAws=true").json()["amis"]
        assert any(a["imageId"] == img_id for a in both)
        assert any(a["ownerId"] == "amazon" for a in both)

        # IAM deny deregister
        ro_arn, _ = _create_user_with_policy(
            client,
            "ami-reader",
            [{"Effect": "Allow", "Action": ["ec2:DescribeImages"], "Resource": "*"}],
        )
        assert client.get("/api/services/ec2/amis", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 200
        assert (
            client.delete(
                f"/api/services/ec2/amis/{img_id}",
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )

        assert client.delete(f"/api/services/ec2/amis/{img_id}").status_code == 200
        assert client.get("/api/services/ec2/amis").json()["amis"] == []

        ev_names = {
            e["eventName"]
            for e in client.get("/api/services/cloudtrail/events?eventSource=ec2.amazonaws.com").json()["events"]
        }
        assert {"DescribeImages", "CreateImage", "DeregisterImage"} <= ev_names


def test_wave7_placement_groups_crud_region_and_iam(sim_env):
    with TestClient(app) as client:
        assert client.get("/api/services/ec2/placement-groups").json()["placementGroups"] == []

        # Invalid strategy -> 422
        assert (
            client.post("/api/services/ec2/placement-groups", json={"groupName": "pg-bad", "strategy": "invalid"}).status_code
            == 422
        )

        pg = client.post(
            "/api/services/ec2/placement-groups",
            json={"groupName": "pg-cluster-1", "strategy": "cluster"},
        )
        assert pg.status_code == 200
        assert pg.json()["strategy"] == "cluster"
        assert pg.json()["groupId"].startswith("pg-")

        # Duplicate in same region -> 409
        assert (
            client.post(
                "/api/services/ec2/placement-groups",
                json={"groupName": "pg-cluster-1", "strategy": "spread"},
            ).status_code
            == 409
        )

        # Region isolation: us-west-2 does not show us-east-1 placement group
        assert (
            client.get(
                "/api/services/ec2/placement-groups",
                headers={"X-Sim-Region": "us-west-2"},
            ).json()["placementGroups"]
            == []
        )

        # IAM deny
        ro_arn, _ = _create_user_with_policy(
            client,
            "pg-reader",
            [{"Effect": "Allow", "Action": ["ec2:DescribePlacementGroups"], "Resource": "*"}],
        )
        assert (
            client.get("/api/services/ec2/placement-groups", headers={"X-Sim-Principal-Arn": ro_arn}).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/ec2/placement-groups",
                json={"groupName": "pg-denied", "strategy": "partition"},
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )

        assert client.delete("/api/services/ec2/placement-groups/pg-cluster-1").status_code == 200
        assert client.delete("/api/services/ec2/placement-groups/pg-cluster-1").status_code == 404


def test_wave7_network_interfaces_lifecycle_and_iam(sim_env):
    with TestClient(app) as client:
        _, subs, sg_id = _default_vpc_subnets_sg(client)
        inst_id = client.post(
            "/api/services/ec2/instances",
            json={"name": "eni-host", "subnetId": subs[0]},
        ).json()["instanceIds"][0]

        eni = client.post(
            "/api/services/ec2/network-interfaces",
            json={"subnetId": subs[0], "description": "app-secondary", "securityGroupIds": [sg_id]},
        )
        assert eni.status_code == 200
        eni_id = eni.json()["networkInterfaceId"]
        assert eni_id.startswith("eni-")
        assert eni.json()["description"] == "app-secondary"

        # Detach before attach -> 400
        assert client.post(f"/api/services/ec2/network-interfaces/{eni_id}/detach").status_code == 400

        # Attach
        att = client.post(
            f"/api/services/ec2/network-interfaces/{eni_id}/attach",
            json={"instanceId": inst_id, "deviceIndex": 1},
        )
        assert att.status_code == 200
        assert att.json()["attachmentId"].startswith("eni-attach-")

        listed = client.get("/api/services/ec2/network-interfaces").json()["networkInterfaces"]
        mine = next(e for e in listed if e["networkInterfaceId"] == eni_id)
        assert mine["status"] == "in-use"
        assert mine["attachment"]["instanceId"] == inst_id

        # IAM deny detach & delete
        ro_arn, _ = _create_user_with_policy(
            client,
            "eni-reader",
            [{"Effect": "Allow", "Action": ["ec2:DescribeNetworkInterfaces"], "Resource": "*"}],
        )
        assert (
            client.post(
                f"/api/services/ec2/network-interfaces/{eni_id}/detach",
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/services/ec2/network-interfaces/{eni_id}",
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )

        # Detach & delete
        assert client.post(f"/api/services/ec2/network-interfaces/{eni_id}/detach").status_code == 200
        assert client.delete(f"/api/services/ec2/network-interfaces/{eni_id}").status_code == 200


def test_wave7_elbv2_and_autoscaling_full_lifecycle_dashboard_and_search(sim_env):
    with TestClient(app) as client:
        vpc_id, subs, sg_id = _default_vpc_subnets_sg(client)
        inst_id = client.post(
            "/api/services/ec2/instances",
            json={"name": "web-target", "subnetId": subs[0]},
        ).json()["instanceIds"][0]

        # ELBv2 Load Balancer
        lb = client.post(
            "/api/services/elbv2/load-balancers",
            json={
                "name": "app-alb",
                "type": "application",
                "scheme": "internet-facing",
                "subnets": subs[:2],
                "securityGroups": [sg_id],
            },
        )
        assert lb.status_code == 200
        lb_arn = lb.json()["loadBalancerArn"]
        assert lb.json()["dnsName"]

        # Target Group
        tg = client.post(
            "/api/services/elbv2/target-groups",
            json={
                "name": "app-tg",
                "protocol": "HTTP",
                "port": 80,
                "vpcId": vpc_id,
                "targetType": "instance",
            },
        )
        assert tg.status_code == 200
        tg_arn = tg.json()["targetGroupArn"]

        # Register & Health
        reg = client.post(
            "/api/services/elbv2/target-groups/targets/register",
            json={"targetGroupArn": tg_arn, "targets": [{"id": inst_id, "port": 80}]},
        )
        assert reg.status_code == 200
        health = client.get("/api/services/elbv2/target-groups/health", params={"targetGroupArn": tg_arn})
        assert health.status_code == 200
        assert health.json()["targets"][0]["id"] == inst_id

        # Listener
        ls = client.post(
            "/api/services/elbv2/load-balancers/listeners",
            json={"loadBalancerArn": lb_arn, "protocol": "HTTP", "port": 80, "targetGroupArn": tg_arn},
        )
        assert ls.status_code == 200
        ls_list = client.get(f"/api/services/elbv2/load-balancers/{lb_arn}/listeners")
        assert ls_list.status_code == 200
        assert len(ls_list.json()["listeners"]) == 1
        assert ls_list.json()["listeners"][0]["defaultActions"][0]["targetGroupArn"] == tg_arn

        # Launch Template + Auto Scaling Group
        lt_id = client.post(
            "/api/services/ec2/launch-templates",
            json={"launchTemplateName": "asg-lt", "imageId": "ami-0c55b159cbfafe1f0", "instanceType": "t3.micro"},
        ).json()["launchTemplateId"]

        # Validation errors
        assert (
            client.post(
                "/api/services/autoscaling/groups",
                json={"autoScalingGroupName": "bad-asg", "vpcZoneIdentifier": ",".join(subs[:2])},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/autoscaling/groups",
                json={
                    "autoScalingGroupName": "bad-bounds",
                    "launchTemplateId": lt_id,
                    "minSize": 3,
                    "maxSize": 1,
                    "desiredCapacity": 2,
                    "vpcZoneIdentifier": ",".join(subs[:2]),
                },
            ).status_code
            == 400
        )

        # Create ASG by LT ID
        asg1 = client.post(
            "/api/services/autoscaling/groups",
            json={
                "autoScalingGroupName": "web-asg",
                "launchTemplateId": lt_id,
                "minSize": 0,
                "maxSize": 2,
                "desiredCapacity": 1,
                "vpcZoneIdentifier": ",".join(subs[:2]),
            },
        )
        assert asg1.status_code == 200
        assert asg1.json()["autoScalingGroupName"] == "web-asg"

        # Update ASG
        upd = client.put(
            "/api/services/autoscaling/groups/web-asg",
            json={"minSize": 1, "maxSize": 4, "desiredCapacity": 2},
        )
        assert upd.status_code == 200
        assert upd.json()["desiredCapacity"] == 2
        assert upd.json()["maxSize"] == 4

        # Missing ASG update -> 404
        assert (
            client.put("/api/services/autoscaling/groups/does-not-exist", json={"desiredCapacity": 1}).status_code
            == 404
        )

        # Dashboard counts reflect all 4 new Wave 7 metrics
        counts = client.get("/api/dashboard").json()["counts"]
        assert counts["launchTemplates"] == 1
        assert counts["loadBalancers"] == 1
        assert counts["targetGroups"] == 1
        assert counts["autoScalingGroups"] == 1

        # Unified search indexes all 4
        assert any(r["type"] == "EC2 Launch Template" for r in client.get("/api/search?q=asg-lt").json()["resources"])
        assert any(r["type"] == "Load Balancer" for r in client.get("/api/search?q=app-alb").json()["resources"])
        assert any(r["type"] == "Target Group" for r in client.get("/api/search?q=app-tg").json()["resources"])
        assert any(r["type"] == "Auto Scaling Group" for r in client.get("/api/search?q=web-asg").json()["resources"])

        # IAM AccessDenied checks on ELBv2 & ASG
        denied_arn, _ = _create_user_with_policy(
            client,
            "no-elb-asg",
            [{"Effect": "Allow", "Action": ["s3:ListAllMyBuckets"], "Resource": "*"}],
        )
        assert (
            client.get("/api/services/elbv2/load-balancers", headers={"X-Sim-Principal-Arn": denied_arn}).status_code
            == 403
        )
        assert (
            client.get("/api/services/elbv2/target-groups", headers={"X-Sim-Principal-Arn": denied_arn}).status_code
            == 403
        )
        assert (
            client.get("/api/services/autoscaling/groups", headers={"X-Sim-Principal-Arn": denied_arn}).status_code
            == 403
        )

        # Deregister & clean up
        assert (
            client.post(
                "/api/services/elbv2/target-groups/targets/deregister",
                json={"targetGroupArn": tg_arn, "targets": [{"id": inst_id, "port": 80}]},
            ).status_code
            == 200
        )
        assert (
            client.get("/api/services/elbv2/target-groups/health", params={"targetGroupArn": tg_arn}).json()["targets"]
            == []
        )
        assert client.delete("/api/services/elbv2/load-balancers", params={"loadBalancerArn": lb_arn}).status_code == 200
        assert client.delete("/api/services/elbv2/target-groups", params={"targetGroupArn": tg_arn}).status_code == 200
        assert client.delete("/api/services/autoscaling/groups/web-asg?forceDelete=true").status_code == 200

        # CloudTrail recorded ELBv2 & ASG events
        elb_evs = {
            e["eventName"]
            for e in client.get("/api/services/cloudtrail/events?eventSource=elasticloadbalancing.amazonaws.com").json()["events"]
        }
        assert {"CreateLoadBalancer", "CreateTargetGroup", "CreateListener", "RegisterTargets", "DeregisterTargets", "DeleteLoadBalancer", "DeleteTargetGroup"} <= elb_evs
        asg_evs = {
            e["eventName"]
            for e in client.get("/api/services/cloudtrail/events?eventSource=autoscaling.amazonaws.com").json()["events"]
        }
        assert {"CreateAutoScalingGroup", "UpdateAutoScalingGroup", "DeleteAutoScalingGroup"} <= asg_evs


def test_wave7_wire_proxy_elbv2_and_autoscaling_iam_and_guards(sim_env):
    with TestClient(app) as client:
        _, subs, sg_id = _default_vpc_subnets_sg(client)
        lb1 = client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "proxy-alb-1", "subnets": subs[:2], "securityGroups": [sg_id]},
        ).json()["loadBalancerArn"]
        lb2 = client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "proxy-alb-2", "subnets": subs[:2], "securityGroups": [sg_id]},
        ).json()["loadBalancerArn"]
        lt_id = client.post(
            "/api/services/ec2/launch-templates",
            json={"launchTemplateName": "proxy-lt", "imageId": "ami-0c55b159cbfafe1f0", "instanceType": "t3.micro"},
        ).json()["launchTemplateId"]
        client.post(
            "/api/services/autoscaling/groups",
            json={
                "autoScalingGroupName": "proxy-asg-1",
                "launchTemplateId": lt_id,
                "minSize": 0,
                "maxSize": 1,
                "desiredCapacity": 0,
                "vpcZoneIdentifier": ",".join(subs[:2]),
            },
        )
        client.post(
            "/api/services/autoscaling/groups",
            json={
                "autoScalingGroupName": "proxy-asg-2",
                "launchTemplateId": lt_id,
                "minSize": 0,
                "maxSize": 1,
                "desiredCapacity": 0,
                "vpcZoneIdentifier": ",".join(subs[:2]),
            },
        )

        # Users with scoped allow + explicit deny on resource 2
        _, ak_elb = _create_user_with_policy(
            client,
            "proxy-elb-user",
            [
                {"Effect": "Allow", "Action": ["elasticloadbalancing:DescribeLoadBalancers"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["elasticloadbalancing:DescribeLoadBalancers"], "Resource": lb2},
            ],
        )
        _, ak_asg = _create_user_with_policy(
            client,
            "proxy-asg-user",
            [
                {"Effect": "Allow", "Action": ["autoscaling:DescribeAutoScalingGroups"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["autoscaling:DescribeAutoScalingGroups"],
                    "Resource": "arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:*:autoScalingGroupName/proxy-asg-2",
                },
            ],
        )

        # ELBv2 allowed single
        r_ok = client.post(
            "/",
            data={"Action": "DescribeLoadBalancers", "Version": "2015-12-01", "LoadBalancerArns.member.1": lb1},
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_ok.status_code == 200
        assert "proxy-alb-1" in r_ok.text

        # ELBv2 multi-member with denied resource -> 403 fail-closed
        r_deny = client.post(
            "/",
            data={
                "Action": "DescribeLoadBalancers",
                "Version": "2015-12-01",
                "LoadBalancerArns.member.1": lb1,
                "LoadBalancerArns.member.2": lb2,
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_deny.status_code == 403
        assert "AccessDenied" in r_deny.text

        # ELBv2 cross-service routing guard conflict (SigV4 ec2 vs Version 2015-12-01)
        r_conflict = client.post(
            "/",
            data={"Action": "DescribeLoadBalancers", "Version": "2015-12-01"},
            headers={"Authorization": _sigv4("ec2", access_key=ak_elb)},
        )
        assert r_conflict.status_code == 400
        assert "InvalidRequest" in r_conflict.text

        # ASG allowed single
        r_asg_ok = client.post(
            "/",
            data={
                "Action": "DescribeAutoScalingGroups",
                "Version": "2011-01-01",
                "AutoScalingGroupNames.member.1": "proxy-asg-1",
            },
            headers={"Authorization": _sigv4("autoscaling", access_key=ak_asg)},
        )
        assert r_asg_ok.status_code == 200
        assert "proxy-asg-1" in r_asg_ok.text

        # ASG multi-member with denied resource -> 403 fail-closed
        r_asg_deny = client.post(
            "/",
            data={
                "Action": "DescribeAutoScalingGroups",
                "Version": "2011-01-01",
                "AutoScalingGroupNames.member.1": "proxy-asg-1",
                "AutoScalingGroupNames.member.2": "proxy-asg-2",
            },
            headers={"Authorization": _sigv4("autoscaling", access_key=ak_asg)},
        )
        assert r_asg_deny.status_code == 403
        assert "AccessDenied" in r_asg_deny.text

        # ASG cross-service routing guard conflict (SigV4 s3 vs Version 2011-01-01)
        r_asg_conflict = client.post(
            "/",
            data={"Action": "DescribeAutoScalingGroups", "Version": "2011-01-01"},
            headers={"Authorization": _sigv4("s3", access_key=ak_asg)},
        )
        assert r_asg_conflict.status_code == 400
        assert "InvalidRequest" in r_asg_conflict.text

        # Verify CloudTrail logged wire-proxy CLI calls
        ct_elb = client.get("/api/services/cloudtrail/events?eventSource=elasticloadbalancing.amazonaws.com").json()["events"]
        assert any(e["requestSource"] == "cli" and e["decision"] == "ALLOWED" for e in ct_elb)
        assert any(e["requestSource"] == "cli" and e["decision"] == "EXPLICIT_DENY" for e in ct_elb)
        ct_asg = client.get("/api/services/cloudtrail/events?eventSource=autoscaling.amazonaws.com").json()["events"]
        assert any(e["requestSource"] == "cli" and e["decision"] == "ALLOWED" for e in ct_asg)
        assert any(e["requestSource"] == "cli" and e["decision"] == "EXPLICIT_DENY" for e in ct_asg)


def test_wave7_wire_proxy_duplicate_blank_and_names_member_enforcement(sim_env):
    with TestClient(app) as client:
        vpc_id, subs, sg_id = _default_vpc_subnets_sg(client)
        lb1 = client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "dup-alb-1", "subnets": subs[:2], "securityGroups": [sg_id]},
        ).json()["loadBalancerArn"]
        lb2 = client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "dup-alb-2", "subnets": subs[:2], "securityGroups": [sg_id]},
        ).json()["loadBalancerArn"]
        client.post(
            "/api/services/elbv2/target-groups",
            json={"name": "named-tg-1", "protocol": "HTTP", "port": 80, "vpcId": vpc_id},
        )
        client.post(
            "/api/services/elbv2/target-groups",
            json={"name": "named-tg-2", "protocol": "HTTP", "port": 80, "vpcId": vpc_id},
        )
        _, ak_elb = _create_user_with_policy(
            client,
            "names-elb-user",
            [
                {"Effect": "Allow", "Action": ["elasticloadbalancing:Describe*"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["elasticloadbalancing:DescribeLoadBalancers"],
                    "Resource": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/*/dup-alb-2/*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["elasticloadbalancing:DescribeTargetGroups"],
                    "Resource": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/named-tg-2/*",
                },
            ],
        )
        _, ak_asg = _create_user_with_policy(
            client,
            "dup-asg-user",
            [{"Effect": "Allow", "Action": ["autoscaling:DescribeAutoScalingGroups"], "Resource": "*"}],
        )

        # Duplicate key across query + body for ELBv2 -> 400 InvalidParameterValue
        r_dup_elb = client.post(
            f"/?LoadBalancerArns.member.1={lb1}",
            data={
                "Action": "DescribeLoadBalancers",
                "Version": "2015-12-01",
                "LoadBalancerArns.member.1": lb2,
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_dup_elb.status_code == 400
        assert "InvalidParameterValue" in r_dup_elb.text

        # Duplicate key across query + body for ASG -> 400 InvalidParameterValue
        r_dup_asg = client.post(
            "/?AutoScalingGroupNames.member.1=asg-a",
            data={
                "Action": "DescribeAutoScalingGroups",
                "Version": "2011-01-01",
                "AutoScalingGroupNames.member.1": "asg-b",
            },
            headers={"Authorization": _sigv4("autoscaling", access_key=ak_asg)},
        )
        assert r_dup_asg.status_code == 400
        assert "InvalidParameterValue" in r_dup_asg.text

        # Blank LoadBalancerArns.member.1= -> 400 InvalidParameterValue
        r_blank_elb = client.post(
            "/",
            content="Action=DescribeLoadBalancers&Version=2015-12-01&LoadBalancerArns.member.1=",
            headers={
                "Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb),
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        assert r_blank_elb.status_code == 400
        assert "InvalidParameterValue" in r_blank_elb.text

        # Names.member.1 allow vs explicit deny for DescribeLoadBalancers
        r_name_ok = client.post(
            "/",
            data={
                "Action": "DescribeLoadBalancers",
                "Version": "2015-12-01",
                "Names.member.1": "dup-alb-1",
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_name_ok.status_code == 200
        assert "dup-alb-1" in r_name_ok.text

        r_name_deny = client.post(
            "/",
            data={
                "Action": "DescribeLoadBalancers",
                "Version": "2015-12-01",
                "Names.member.1": "dup-alb-2",
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_name_deny.status_code == 403
        assert "AccessDenied" in r_name_deny.text

        # Multi-member Names.member.* explicit deny blocks DescribeLoadBalancers
        r_name_multi_deny = client.post(
            "/",
            data={
                "Action": "DescribeLoadBalancers",
                "Version": "2015-12-01",
                "Names.member.1": "dup-alb-1",
                "Names.member.2": "dup-alb-2",
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_name_multi_deny.status_code == 403

        # Names.member.1 explicit deny blocks DescribeTargetGroups
        r_tg_ok = client.post(
            "/",
            data={
                "Action": "DescribeTargetGroups",
                "Version": "2015-12-01",
                "Names.member.1": "named-tg-1",
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_tg_ok.status_code == 200
        assert "named-tg-1" in r_tg_ok.text

        r_tg_deny = client.post(
            "/",
            data={
                "Action": "DescribeTargetGroups",
                "Version": "2015-12-01",
                "Names.member.1": "named-tg-2",
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_tg_deny.status_code == 403
        assert "AccessDenied" in r_tg_deny.text

        # Duplicate Names.member.1 across query+body -> 400
        r_dup_name = client.post(
            "/?Names.member.1=dup-alb-1",
            data={
                "Action": "DescribeLoadBalancers",
                "Version": "2015-12-01",
                "Names.member.1": "dup-alb-2",
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_dup_name.status_code == 400
        assert "InvalidParameterValue" in r_dup_name.text


def test_wave7_wire_proxy_placement_groups_and_iam(sim_env):
    with TestClient(app) as client:
        # Create via wire proxy as root
        r_create = client.post(
            "/",
            data={
                "Action": "CreatePlacementGroup",
                "Version": "2016-11-15",
                "GroupName": "proxy-pg-public",
                "Strategy": "cluster",
            },
            headers={"Authorization": _sigv4("ec2")},
        )
        assert r_create.status_code == 200
        assert "<CreatePlacementGroupResponse" in r_create.text
        assert "<groupName>proxy-pg-public</groupName>" in r_create.text

        # Duplicate -> 400 InvalidPlacementGroup.Duplicate
        r_dup = client.post(
            "/",
            data={
                "Action": "CreatePlacementGroup",
                "Version": "2016-11-15",
                "GroupName": "proxy-pg-public",
                "Strategy": "spread",
            },
            headers={"Authorization": _sigv4("ec2")},
        )
        assert r_dup.status_code == 400
        assert "InvalidPlacementGroup.Duplicate" in r_dup.text

        # Invalid strategy -> 400 InvalidParameterValue
        r_bad_strat = client.post(
            "/",
            data={
                "Action": "CreatePlacementGroup",
                "Version": "2016-11-15",
                "GroupName": "proxy-pg-bad",
                "Strategy": "bogus",
            },
            headers={"Authorization": _sigv4("ec2")},
        )
        assert r_bad_strat.status_code == 400
        assert "InvalidParameterValue" in r_bad_strat.text

        # Create second PG to test explicit deny
        r_create2 = client.post(
            "/",
            data={
                "Action": "CreatePlacementGroup",
                "Version": "2016-11-15",
                "GroupName": "proxy-pg-secret",
                "Strategy": "spread",
            },
            headers={"Authorization": _sigv4("ec2")},
        )
        assert r_create2.status_code == 200
        secret_pg_id = (
            client.get("/api/services/ec2/placement-groups").json()["placementGroups"][1]["groupId"]
        )

        # User allowed EC2 placement group ops except explicit deny on proxy-pg-secret
        _, ak_pg = _create_user_with_policy(
            client,
            "pg-scoped-user",
            [
                {
                    "Effect": "Allow",
                    "Action": [
                        "ec2:CreatePlacementGroup",
                        "ec2:DescribePlacementGroups",
                        "ec2:DeletePlacementGroup",
                    ],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": [
                        "ec2:CreatePlacementGroup",
                        "ec2:DescribePlacementGroups",
                        "ec2:DeletePlacementGroup",
                    ],
                    "Resource": "arn:aws:ec2:us-east-1:123456789012:placement-group/proxy-pg-secret",
                },
            ],
        )

        # Describe with empty filter hides denied PG
        r_list = client.post(
            "/",
            data={"Action": "DescribePlacementGroups", "Version": "2016-11-15"},
            headers={"Authorization": _sigv4("ec2", access_key=ak_pg)},
        )
        assert r_list.status_code == 200
        assert "proxy-pg-public" in r_list.text
        assert "proxy-pg-secret" not in r_list.text

        # Describe with explicit GroupName.1 on denied PG -> 403
        r_desc_deny = client.post(
            "/",
            data={
                "Action": "DescribePlacementGroups",
                "Version": "2016-11-15",
                "GroupName.1": "proxy-pg-secret",
            },
            headers={"Authorization": _sigv4("ec2", access_key=ak_pg)},
        )
        assert r_desc_deny.status_code == 403

        # Describe with explicit GroupId.1 on denied PG -> 403
        r_id_deny = client.post(
            "/",
            data={
                "Action": "DescribePlacementGroups",
                "Version": "2016-11-15",
                "GroupId.1": secret_pg_id,
            },
            headers={"Authorization": _sigv4("ec2", access_key=ak_pg)},
        )
        assert r_id_deny.status_code == 403

        # Create/Delete denied on specific ARN -> 403
        r_del_deny = client.post(
            "/",
            data={
                "Action": "DeletePlacementGroup",
                "Version": "2016-11-15",
                "GroupName": "proxy-pg-secret",
            },
            headers={"Authorization": _sigv4("ec2", access_key=ak_pg)},
        )
        assert r_del_deny.status_code == 403

        # Delete allowed PG succeeds
        r_del_ok = client.post(
            "/",
            data={
                "Action": "DeletePlacementGroup",
                "Version": "2016-11-15",
                "GroupName": "proxy-pg-public",
            },
            headers={"Authorization": _sigv4("ec2", access_key=ak_pg)},
        )
        assert r_del_ok.status_code == 200
        assert "<return>true</return>" in r_del_ok.text

        # Delete unknown -> 400 InvalidPlacementGroup.Unknown
        r_del_unk = client.post(
            "/",
            data={
                "Action": "DeletePlacementGroup",
                "Version": "2016-11-15",
                "GroupName": "proxy-pg-does-not-exist",
            },
            headers={"Authorization": _sigv4("ec2")},
        )
        assert r_del_unk.status_code == 400
        assert "InvalidPlacementGroup.Unknown" in r_del_unk.text


def test_wave7_dashboard_and_search_iam_gating_and_query_bounds(sim_env):
    with TestClient(app) as client:
        vpc_id, subs, sg_id = _default_vpc_subnets_sg(client)
        inst_id = client.post(
            "/api/services/ec2/instances",
            json={"name": "idx-host", "subnetId": subs[0]},
        ).json()["instanceIds"][0]
        client.post(
            "/api/services/ec2/amis",
            json={"instanceId": inst_id, "name": "idx-golden-ami"},
        )
        client.post(
            "/api/services/ec2/placement-groups",
            json={"groupName": "idx-pg-alpha", "strategy": "cluster"},
        )
        client.post(
            "/api/services/ec2/network-interfaces",
            json={"subnetId": subs[0], "description": "idx-eni-desc", "securityGroupIds": [sg_id]},
        )
        lt_id = client.post(
            "/api/services/ec2/launch-templates",
            json={"launchTemplateName": "idx-lt", "imageId": "ami-0c55b159cbfafe1f0", "instanceType": "t3.micro"},
        ).json()["launchTemplateId"]
        client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "idx-alb", "subnets": subs[:2], "securityGroups": [sg_id]},
        )
        client.post(
            "/api/services/elbv2/target-groups",
            json={"name": "idx-tg", "protocol": "HTTP", "port": 80, "vpcId": vpc_id},
        )
        client.post(
            "/api/services/autoscaling/groups",
            json={
                "autoScalingGroupName": "idx-asg",
                "launchTemplateId": lt_id,
                "minSize": 0,
                "maxSize": 1,
                "desiredCapacity": 0,
                "vpcZoneIdentifier": ",".join(subs[:2]),
            },
        )

        # Root sees all counts & search hits including amis, placementGroups, networkInterfaces
        root_counts = client.get("/api/dashboard").json()["counts"]
        assert root_counts["amis"] == 1
        assert root_counts["placementGroups"] == 1
        assert root_counts["networkInterfaces"] >= 1
        assert root_counts["launchTemplates"] == 1
        assert root_counts["loadBalancers"] == 1
        assert root_counts["targetGroups"] == 1
        assert root_counts["autoScalingGroups"] == 1

        assert any(r["type"] == "EC2 AMI" for r in client.get("/api/search?q=idx-golden-ami").json()["resources"])
        assert any(r["type"] == "EC2 Placement Group" for r in client.get("/api/search?q=idx-pg-alpha").json()["resources"])
        assert any(r["type"] == "Network Interface" for r in client.get("/api/search?q=idx-eni-desc").json()["resources"])

        # Short query (len < 3) must NOT match keyword phrases like "launch template"
        short_res = client.get("/api/search?q=la").json()["resources"]
        assert not any(r["type"] == "EC2 Launch Template" for r in short_res)
        short_lb = client.get("/api/search?q=ba").json()["resources"]
        assert not any(r["type"] == "Load Balancer" for r in short_lb)

        # q > 128 rejected with 422
        assert client.get(f"/api/search?q={'a' * 129}").status_code == 422

        # Restricted principal with ONLY S3 access sees zero Wave 7 counts and zero search hits
        s3_only_arn, _ = _create_user_with_policy(
            client,
            "s3-only-dash",
            [{"Effect": "Allow", "Action": ["s3:ListAllMyBuckets"], "Resource": "*"}],
        )
        r_counts = client.get(
            "/api/dashboard",
            headers={"X-Sim-Principal-Arn": s3_only_arn},
        ).json()["counts"]
        for key in (
            "launchTemplates",
            "amis",
            "placementGroups",
            "networkInterfaces",
            "loadBalancers",
            "targetGroups",
            "autoScalingGroups",
            "ec2Instances",
            "vpcs",
            "iamUsers",
        ):
            assert r_counts[key] == 0

        r_search = client.get(
            "/api/search?q=idx",
            headers={"X-Sim-Principal-Arn": s3_only_arn},
        ).json()["resources"]
        assert r_search == []


def test_wave7_asg_merged_bounds_elbv2_lambda_tg_listeners_and_redaction(sim_env):
    from app.cloudtrail import _redact_sensitive

    # CloudTrail redacts userData / UserData
    redacted = _redact_sensitive({"userData": "secret-script", "UserData": "nested", "safe": "ok"})
    assert redacted["userData"] == "[REDACTED]"
    assert redacted["UserData"] == "[REDACTED]"
    assert redacted["safe"] == "ok"

    with TestClient(app) as client:
        vpc_id, subs, sg_id = _default_vpc_subnets_sg(client)

        # Instance-types returns totalCount & caches cleanly
        r_types = client.get("/api/services/ec2/instance-types?prefix=t3.&maxResults=2")
        assert r_types.status_code == 200
        assert r_types.json()["count"] == 2
        assert r_types.json()["totalCount"] >= 2

        # Invalid EC2 LT & PG names rejected
        assert (
            client.post("/api/services/ec2/launch-templates", json={"launchTemplateName": "bad/lt"}).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/ec2/placement-groups",
                json={"groupName": "bad*pg", "strategy": "cluster"},
            ).status_code
            == 422
        )

        # ASG merged bounds validation & AZ deduplication
        lt_id = client.post(
            "/api/services/ec2/launch-templates",
            json={"launchTemplateName": "bounds-lt", "imageId": "ami-0c55b159cbfafe1f0", "instanceType": "t3.micro"},
        ).json()["launchTemplateId"]
        assert (
            client.post(
                "/api/services/autoscaling/groups",
                json={
                    "autoScalingGroupName": "bad/asg",
                    "launchTemplateId": lt_id,
                    "vpcZoneIdentifier": subs[0],
                },
            ).status_code
            == 422
        )
        created_asg = client.post(
            "/api/services/autoscaling/groups",
            json={
                "autoScalingGroupName": "bounds-asg",
                "launchTemplateId": lt_id,
                "minSize": 1,
                "maxSize": 3,
                "desiredCapacity": 2,
                "vpcZoneIdentifier": ",".join(subs[:2]),
            },
        )
        assert created_asg.status_code == 200
        azs = created_asg.json()["availabilityZones"]
        assert len(azs) == len(set(azs))

        # minSize > existing maxSize (3) -> 400
        assert client.put("/api/services/autoscaling/groups/bounds-asg", json={"minSize": 5}).status_code == 400
        # desiredCapacity > existing maxSize (3) -> 400
        assert client.put("/api/services/autoscaling/groups/bounds-asg", json={"desiredCapacity": 4}).status_code == 400
        # maxSize < existing desiredCapacity (2) -> 400
        assert client.put("/api/services/autoscaling/groups/bounds-asg", json={"maxSize": 1}).status_code == 400
        # desiredCapacity < existing minSize (1) -> 400
        assert client.put("/api/services/autoscaling/groups/bounds-asg", json={"desiredCapacity": 0}).status_code == 400

        # ELBv2 lambda target group without vpcId succeeds
        tg_lam = client.post(
            "/api/services/elbv2/target-groups",
            json={"name": "lam-tg", "targetType": "lambda"},
        )
        assert tg_lam.status_code == 200
        assert tg_lam.json()["targetType"] == "lambda"

        # Non-lambda target group missing vpcId -> 400
        assert (
            client.post(
                "/api/services/elbv2/target-groups",
                json={"name": "inst-tg-novpc", "protocol": "HTTP", "port": 80, "targetType": "instance"},
            ).status_code
            == 400
        )

        # Invalid protocol -> 422, invalid LB/TG name -> 422
        assert (
            client.post(
                "/api/services/elbv2/target-groups",
                json={"name": "bad-proto-tg", "protocol": "FTP", "port": 21, "vpcId": vpc_id},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/elbv2/load-balancers",
                json={"name": "-bad-lb-", "subnets": subs[:2]},
            ).status_code
            == 422
        )

        # Cross-region ARN mismatch -> 400
        fake_west_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/fake/1234"
        assert (
            client.delete("/api/services/elbv2/load-balancers", params={"loadBalancerArn": fake_west_arn}).status_code
            == 400
        )
        assert (
            client.get("/api/services/elbv2/load-balancers/listeners", params={"loadBalancerArn": fake_west_arn}).status_code
            == 400
        )

        # GET & DELETE /load-balancers/listeners + IAM enforcement
        lb_arn = client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "ls-alb", "subnets": subs[:2], "securityGroups": [sg_id]},
        ).json()["loadBalancerArn"]
        tg_arn = client.post(
            "/api/services/elbv2/target-groups",
            json={"name": "ls-tg", "protocol": "HTTP", "port": 80, "vpcId": vpc_id},
        ).json()["targetGroupArn"]
        ls_arn = client.post(
            "/api/services/elbv2/load-balancers/listeners",
            json={"loadBalancerArn": lb_arn, "protocol": "HTTP", "port": 80, "targetGroupArn": tg_arn},
        ).json()["listenerArn"]

        # Query form
        q_ls = client.get("/api/services/elbv2/load-balancers/listeners", params={"loadBalancerArn": lb_arn})
        assert q_ls.status_code == 200
        assert len(q_ls.json()["listeners"]) == 1
        assert q_ls.json()["listeners"][0]["listenerArn"] == ls_arn

        # IAM deny DELETE listener
        ro_arn, _ = _create_user_with_policy(
            client,
            "elb-ls-ro",
            [{"Effect": "Allow", "Action": ["elasticloadbalancing:DescribeListeners"], "Resource": "*"}],
        )
        assert (
            client.delete(
                "/api/services/elbv2/load-balancers/listeners",
                params={"listenerArn": ls_arn},
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )

        # Delete listener as root
        assert (
            client.delete(
                "/api/services/elbv2/load-balancers/listeners",
                params={"listenerArn": ls_arn},
            ).status_code
            == 200
        )
        assert (
            client.get("/api/services/elbv2/load-balancers/listeners", params={"loadBalancerArn": lb_arn}).json()[
                "listeners"
            ]
            == []
        )
        elb_evs = {
            e["eventName"]
            for e in client.get("/api/services/cloudtrail/events?eventSource=elasticloadbalancing.amazonaws.com").json()["events"]
        }
        assert "DeleteListener" in elb_evs


def test_wave7_final_hardening_canonical_elb_pg_dups_and_mixing(sim_env):
    with TestClient(app) as client:
        vpc_id, subs, sg_id = _default_vpc_subnets_sg(client)

        # Create 2 load balancers & 2 target groups and capture exact canonical ARNs
        lb_allow = client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "canon-alb-ok", "subnets": subs[:2], "securityGroups": [sg_id]},
        ).json()["loadBalancerArn"]
        lb_deny = client.post(
            "/api/services/elbv2/load-balancers",
            json={"name": "canon-alb-deny", "subnets": subs[:2], "securityGroups": [sg_id]},
        ).json()["loadBalancerArn"]
        tg_allow = client.post(
            "/api/services/elbv2/target-groups",
            json={"name": "canon-tg-ok", "protocol": "HTTP", "port": 80, "vpcId": vpc_id},
        ).json()["targetGroupArn"]
        tg_deny = client.post(
            "/api/services/elbv2/target-groups",
            json={"name": "canon-tg-deny", "protocol": "HTTP", "port": 80, "vpcId": vpc_id},
        ).json()["targetGroupArn"]

        # Policy explicitly denies ONLY the exact canonical ARNs (not wildcard /*/name/*)
        _, ak_elb = _create_user_with_policy(
            client,
            "canon-elb-user",
            [
                {"Effect": "Allow", "Action": ["elasticloadbalancing:Describe*"], "Resource": "*"},
                {"Effect": "Deny", "Action": ["elasticloadbalancing:DescribeLoadBalancers"], "Resource": lb_deny},
                {"Effect": "Deny", "Action": ["elasticloadbalancing:DescribeTargetGroups"], "Resource": tg_deny},
            ],
        )

        # 1a. Exact-ARN explicit Deny blocks DescribeLoadBalancers --names
        r_lb_ok = client.post(
            "/",
            data={"Action": "DescribeLoadBalancers", "Version": "2015-12-01", "Names.member.1": "canon-alb-ok"},
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_lb_ok.status_code == 200
        assert "canon-alb-ok" in r_lb_ok.text

        r_lb_deny = client.post(
            "/",
            data={"Action": "DescribeLoadBalancers", "Version": "2015-12-01", "Names.member.1": " canon-alb-deny "},
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_lb_deny.status_code == 403
        assert "AccessDenied" in r_lb_deny.text

        # 1b. Exact-ARN explicit Deny blocks DescribeTargetGroups --names
        r_tg_ok = client.post(
            "/",
            data={"Action": "DescribeTargetGroups", "Version": "2015-12-01", "Names.member.1": "canon-tg-ok"},
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_tg_ok.status_code == 200
        assert "canon-tg-ok" in r_tg_ok.text

        r_tg_deny = client.post(
            "/",
            data={"Action": "DescribeTargetGroups", "Version": "2015-12-01", "Names.member.1": " canon-tg-deny "},
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_tg_deny.status_code == 403
        assert "AccessDenied" in r_tg_deny.text

        # 1c. Non-existent lookup falls back to synthetic ARN instead of crashing
        r_lb_missing = client.post(
            "/",
            data={"Action": "DescribeLoadBalancers", "Version": "2015-12-01", "Names.member.1": "no-such-lb-xyz"},
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_lb_missing.status_code == 400
        assert "LoadBalancerNotFound" in r_lb_missing.text

        # 1d. Singular LoadBalancerArn (denied) + LoadBalancerArns.member.1 (allowed) evaluates BOTH -> 403
        r_mix_elb = client.post(
            "/",
            data={
                "Action": "DescribeLoadBalancers",
                "Version": "2015-12-01",
                "LoadBalancerArn": lb_deny,
                "LoadBalancerArns.member.1": lb_allow,
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_mix_elb.status_code == 403
        assert "AccessDenied" in r_mix_elb.text

        # 1e. Same mixing check for TargetGroupArn (denied) + TargetGroupArns.member.1 (allowed)
        r_mix_tg = client.post(
            "/",
            data={
                "Action": "DescribeTargetGroups",
                "Version": "2015-12-01",
                "TargetGroupArn": tg_deny,
                "TargetGroupArns.member.1": tg_allow,
            },
            headers={"Authorization": _sigv4("elasticloadbalancing", access_key=ak_elb)},
        )
        assert r_mix_tg.status_code == 403
        assert "AccessDenied" in r_mix_tg.text

        # 2. Exact-ARN explicit Deny hides placement group in GET /api/services/ec2/placement-groups
        assert (
            client.post(
                "/api/services/ec2/placement-groups",
                json={"groupName": "qa-allow-pg", "strategy": "cluster"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/ec2/placement-groups",
                json={"groupName": "qa-deny-pg", "strategy": "spread"},
            ).status_code
            == 200
        )
        pg_user_arn, _ = _create_user_with_policy(
            client,
            "pg-filter-user",
            [
                {"Effect": "Allow", "Action": ["ec2:DescribePlacementGroups"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["ec2:DescribePlacementGroups"],
                    "Resource": "arn:aws:ec2:us-east-1:123456789012:placement-group/qa-deny-pg",
                },
            ],
        )
        pg_resp = client.get(
            "/api/services/ec2/placement-groups",
            headers={"X-Sim-Principal-Arn": pg_user_arn},
        )
        assert pg_resp.status_code == 200
        pg_names = {p["groupName"] for p in pg_resp.json()["placementGroups"]}
        assert "qa-allow-pg" in pg_names
        assert "qa-deny-pg" not in pg_names

        # 3. Duplicate security-critical query keys rejected 400 InvalidParameterValue
        dup_cases = [
            ("sns", "2010-03-31", "Subscribe", "Protocol", "protocol", "email", "http"),
            ("cloudformation", "2010-05-15", "ValidateTemplate", "TemplateBody", "templatebody", "{}", '{"Resources":{}}'),
            ("sts", "2011-06-15", "AssumeRole", "ExternalId", "externalid", "ext-1", "ext-2"),
            ("iam", "2010-05-08", "CreateUser", "Path", "path", "/a/", "/b/"),
            ("ec2", "2016-11-15", "DescribeInstances", "Version", "version", "2016-11-15", "2015-10-01"),
        ]
        for svc, ver, act, k1, k2, v1, v2 in dup_cases:
            r_dup = client.post(
                f"/?{k1}={v1}",
                data={"Action": act, "Version": ver, k2: v2} if k1.lower() != "version" else {"Action": act, k2: v2},
                headers={"Authorization": _sigv4(svc)},
            )
            assert r_dup.status_code == 400, f"Expected 400 for duplicate {k1}/{k2}, got {r_dup.status_code}: {r_dup.text}"
            assert "InvalidParameterValue" in r_dup.text, f"Missing InvalidParameterValue for {k1}/{k2}: {r_dup.text}"

        # 4. Mixing singular AutoScalingGroupName (denied) + AutoScalingGroupNames.member.1 (allowed)
        _, ak_asg = _create_user_with_policy(
            client,
            "mix-asg-user",
            [
                {"Effect": "Allow", "Action": ["autoscaling:DescribeAutoScalingGroups"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["autoscaling:DescribeAutoScalingGroups"],
                    "Resource": "arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:*:autoScalingGroupName/mix-asg-deny",
                },
            ],
        )
        r_mix_asg = client.post(
            "/",
            data={
                "Action": "DescribeAutoScalingGroups",
                "Version": "2011-01-01",
                "AutoScalingGroupName": "mix-asg-deny",
                "AutoScalingGroupNames.member.1": "mix-asg-ok",
            },
            headers={"Authorization": _sigv4("autoscaling", access_key=ak_asg)},
        )
        assert r_mix_asg.status_code == 403
        assert "AccessDenied" in r_mix_asg.text

        # 5. Mixing singular AlarmName (denied) + AlarmNames.member.1 (allowed)
        _, ak_cw = _create_user_with_policy(
            client,
            "mix-cw-user",
            [
                {"Effect": "Allow", "Action": ["cloudwatch:DescribeAlarms"], "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["cloudwatch:DescribeAlarms"],
                    "Resource": "arn:aws:cloudwatch:us-east-1:123456789012:alarm:mix-alarm-deny",
                },
            ],
        )
        r_mix_cw = client.post(
            "/",
            data={
                "Action": "DescribeAlarms",
                "Version": "2010-08-01",
                "AlarmName": "mix-alarm-deny",
                "AlarmNames.member.1": "mix-alarm-ok",
            },
            headers={"Authorization": _sigv4("monitoring", access_key=ak_cw)},
        )
        assert r_mix_cw.status_code == 403
        assert "AccessDenied" in r_mix_cw.text
