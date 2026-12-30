"""Verify all 12 built-in scenarios: fresh seed FAILS -> intended fix PASSES -> reset restores clean baseline."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.moto_client import boto_client
from app.scenarios import check_scenario, list_scenarios, load_scenario
from app.snapshots import full_reset


def test_all_twelve_scenarios_present():
    ids = [s["id"] for s in list_scenarios()]
    assert len(ids) >= 12
    expected = [
        "01-lock-down-public-s3",
        "02-least-privilege-iam",
        "03-debug-explicit-deny",
        "04-vpc-sg-connectivity",
        "05-kms-cross-role-access",
        "06-sns-sqs-fanout",
        "07-lambda-api-gateway",
        "08-dynamodb-least-privilege",
        "09-ssm-cmk-secrets-access",
        "10-cloudwatch-alarm-incident",
        "11-ecr-repo-policy-lockdown",
        "12-iam-group-account-bpa",
    ]
    for eid in expected:
        assert eid in ids, f"Missing scenario {eid}"


def test_scenario_01_lock_down_public_s3(sim_env):
    load_scenario("01-lock-down-public-s3")
    before = check_scenario("01-lock-down-public-s3")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["enable-bpa"] is False
    assert obj_map["remove-public-policy"] is False
    assert obj_map["preserve-app-role"] is True

    # Apply solution
    s3 = boto_client("s3", region="us-east-1")
    b = "corp-public-reports-123456789012"
    s3.put_public_access_block(
        Bucket=b,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.delete_bucket_policy(Bucket=b)

    after = check_scenario("01-lock-down-public-s3")
    assert after["allPassed"] is True, after


def test_scenario_02_least_privilege_iam(sim_env):
    load_scenario("02-least-privilege-iam")
    before = check_scenario("02-least-privilege-iam")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["deny-delete-and-other-buckets"] is False

    iam = boto_client("iam")
    iam.put_user_policy(
        UserName="invoice-worker",
        PolicyName="OverbroadS3Access",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:ListBucket",
                        "Resource": "arn:aws:s3:::finance-invoices-123456789012",
                    },
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:PutObject"],
                        "Resource": "arn:aws:s3:::finance-invoices-123456789012/uploads/*",
                    },
                ],
            }
        ),
    )

    after = check_scenario("02-least-privilege-iam")
    assert after["allPassed"] is True, after


def test_scenario_03_debug_explicit_deny(sim_env):
    load_scenario("03-debug-explicit-deny")
    before = check_scenario("03-debug-explicit-deny")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["allow-jordan-list"] is False
    assert obj_map["allow-jordan-get"] is False
    assert obj_map["keep-deny-delete"] is True

    iam = boto_client("iam")
    s3 = boto_client("s3", region="us-east-1")

    # 1. Fix boundary to allow ListBucket on bucket ARN and GetObject on /*
    b_arn = f"arn:aws:iam::{settings.account_id}:policy/JordanDevBoundary"
    iam.create_policy_version(
        PolicyArn=b_arn,
        SetAsDefault=True,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "FixedBoundary",
                        "Effect": "Allow",
                        "Action": ["s3:ListBucket", "s3:GetObject", "s3:ListAllMyBuckets", "ec2:Describe*"],
                        "Resource": [
                            "arn:aws:s3:::eng-artifacts-123456789012",
                            "arn:aws:s3:::eng-artifacts-123456789012/*",
                        ],
                    }
                ],
            }
        ),
    )
    # 2. Remove s3:GetObject from explicit Deny, keep s3:DeleteObject denied
    s3.put_bucket_policy(
        Bucket="eng-artifacts-123456789012",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyJordanDeleteOnly",
                        "Effect": "Deny",
                        "Principal": {"AWS": f"arn:aws:iam::{settings.account_id}:user/dev-jordan"},
                        "Action": "s3:DeleteObject",
                        "Resource": "arn:aws:s3:::eng-artifacts-123456789012/*",
                    }
                ],
            }
        ),
    )

    after = check_scenario("03-debug-explicit-deny")
    assert after["allPassed"] is True, after


def test_scenario_04_vpc_sg_connectivity(sim_env):
    load_scenario("04-vpc-sg-connectivity")
    before = check_scenario("04-vpc-sg-connectivity")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["add-igw-route"] is False
    assert obj_map["allow-https"] is False
    assert obj_map["remove-open-ssh"] is False

    ec2 = boto_client("ec2", region="us-east-1")
    rtb_id = ec2.describe_route_tables(Filters=[{"Name": "tag:Name", "Values": ["lab-public-rtb"]}])["RouteTables"][0]["RouteTableId"]
    igw_id = ec2.describe_internet_gateways(Filters=[{"Name": "tag:Name", "Values": ["lab-web-igw"]}])["InternetGateways"][0]["InternetGatewayId"]
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)

    sg_id = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["lab-web-sg"]}])["SecurityGroups"][0]["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    ec2.revoke_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )

    after = check_scenario("04-vpc-sg-connectivity")
    assert after["allPassed"] is True, after


def test_scenario_05_kms_cross_role_access(sim_env):
    load_scenario("05-kms-cross-role-access")
    before = check_scenario("05-kms-cross-role-access")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["fix-trust-policy"] is False
    assert obj_map["fix-kms-policy"] is False
    assert obj_map["keep-intern-denied"] is True

    iam = boto_client("iam")
    kms = boto_client("kms", region="us-east-1")

    iam.update_assume_role_policy(
        RoleName="PaymentsDecryptRole",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{settings.account_id}:user/ci-deployer"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )

    kid = next(a["TargetKeyId"] for a in kms.list_aliases()["Aliases"] if a["AliasName"] == "alias/payments-cmk")
    kms.put_key_policy(
        KeyId=kid,
        PolicyName="default",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "EnableRootAdmin",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{settings.account_id}:root"},
                        "Action": "kms:*",
                        "Resource": "*",
                    },
                    {
                        "Sid": "AllowDecryptRole",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{settings.account_id}:role/PaymentsDecryptRole"},
                        "Action": ["kms:Decrypt", "kms:DescribeKey"],
                        "Resource": "*",
                    },
                ],
            }
        ),
    )

    after = check_scenario("05-kms-cross-role-access")
    assert after["allPassed"] is True, after

    # Reset restores clean baseline
    reset = full_reset(seed=True)
    assert reset["reset"] is True
    s3 = boto_client("s3", region="us-east-1")
    names = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    assert names == ["sim-welcome-assets-123456789012"]


def test_scenario_06_sns_sqs_fanout(sim_env):
    load_scenario("06-sns-sqs-fanout")
    before = check_scenario("06-sns-sqs-fanout")
    assert before["allPassed"] is False

    sns = boto_client("sns", region="us-east-1")
    sqs = boto_client("sqs", region="us-east-1")
    tarn = next(t["TopicArn"] for t in sns.list_topics()["Topics"] if t["TopicArn"].endswith(":orders-events"))
    qurl = sqs.get_queue_url(QueueName="orders-worker")["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=tarn, Protocol="sqs", Endpoint=qarn)

    after = check_scenario("06-sns-sqs-fanout")
    assert after["allPassed"] is True, after

    reset = full_reset(seed=True)
    assert reset["reset"] is True
    assert sns.list_topics().get("Topics", []) == []


def test_scenario_07_lambda_api_gateway(sim_env):
    load_scenario("07-lambda-api-gateway")
    before = check_scenario("07-lambda-api-gateway")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["wire-get-orders-lambda"] is False
    assert obj_map["deploy-prod-stage"] is False

    apigw = boto_client("apigateway", region="us-east-1")
    lam = boto_client("lambda", region="us-east-1")
    api_id = next(a["id"] for a in apigw.get_rest_apis()["items"] if a["name"] == "orders-api")
    res_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/orders")
    fn_arn = lam.get_function(FunctionName="orders-handler")["Configuration"]["FunctionArn"]

    apigw.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id,
        resourceId=res_id,
        httpMethod="GET",
        type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )
    apigw.create_deployment(restApiId=api_id, stageName="prod")

    after = check_scenario("07-lambda-api-gateway")
    assert after["allPassed"] is True, after

    full_reset(seed=True)
    assert apigw.get_rest_apis().get("items", []) == []


def test_scenario_08_dynamodb_least_privilege(sim_env):
    load_scenario("08-dynamodb-least-privilege")
    before = check_scenario("08-dynamodb-least-privilege")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["allow-query-and-putitem"] is True
    assert obj_map["deny-delete-and-other-tables"] is False

    iam = boto_client("iam")
    iam.put_user_policy(
        UserName="orders-svc",
        PolicyName="OverbroadDynamoAccess",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["dynamodb:Query", "dynamodb:PutItem"],
                        "Resource": f"arn:aws:dynamodb:us-east-1:{settings.account_id}:table/app-orders",
                    }
                ],
            }
        ),
    )

    after = check_scenario("08-dynamodb-least-privilege")
    assert after["allPassed"] is True, after

    full_reset(seed=True)
    ddb = boto_client("dynamodb", region="us-east-1")
    assert ddb.list_tables().get("TableNames", []) == []


def test_scenario_09_ssm_cmk_secrets_access(sim_env):
    load_scenario("09-ssm-cmk-secrets-access")
    before = check_scenario("09-ssm-cmk-secrets-access")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["grant-kms-decrypt-on-cmk"] is False
    assert obj_map["enforce-kms-least-privilege"] is True

    kms = boto_client("kms", region="us-east-1")
    iam = boto_client("iam")
    kid = next(a["TargetKeyId"] for a in kms.list_aliases()["Aliases"] if a["AliasName"] == "alias/app-config-key")
    key_arn = kms.describe_key(KeyId=kid)["KeyMetadata"]["Arn"]

    iam.put_user_policy(
        UserName="config-reader",
        PolicyName="DecryptConfigKey",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "kms:Decrypt",
                        "Resource": key_arn,
                    }
                ],
            }
        ),
    )

    after = check_scenario("09-ssm-cmk-secrets-access")
    assert after["allPassed"] is True, after

    # Verify wildcard kms:* fails negative safety check
    iam.put_user_policy(
        UserName="config-reader",
        PolicyName="DecryptConfigKey",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "kms:*", "Resource": "*"}]}
        ),
    )
    bad = check_scenario("09-ssm-cmk-secrets-access")
    assert bad["allPassed"] is False

    full_reset(seed=True)
    ssm = boto_client("ssm", region="us-east-1")
    assert ssm.describe_parameters().get("Parameters", []) == []


def test_scenario_10_cloudwatch_alarm_incident(sim_env):
    load_scenario("10-cloudwatch-alarm-incident")
    before = check_scenario("10-cloudwatch-alarm-incident")
    assert before["allPassed"] is False

    cw = boto_client("cloudwatch", region="us-east-1")
    cw.put_metric_alarm(
        AlarmName="checkout-errors-high",
        Namespace="Custom/Checkout",
        MetricName="ErrorCount",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
    )

    after = check_scenario("10-cloudwatch-alarm-incident")
    assert after["allPassed"] is True, after

    full_reset(seed=True)
    assert cw.describe_alarms().get("MetricAlarms", []) == []


def test_scenario_11_ecr_repo_policy_lockdown(sim_env):
    load_scenario("11-ecr-repo-policy-lockdown")
    before = check_scenario("11-ecr-repo-policy-lockdown")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["allow-describe-images"] is False
    assert obj_map["deny-delete-repository"] is False

    ecr = boto_client("ecr", region="us-east-1")
    repo_arn = f"arn:aws:ecr:us-east-1:{settings.account_id}:repository/platform/api"
    ecr.set_repository_policy(
        repositoryName="platform/api",
        policyText=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyDeleteRepo",
                        "Effect": "Deny",
                        "Principal": {"AWS": f"arn:aws:iam::{settings.account_id}:role/AppReadOnlyRole"},
                        "Action": "ecr:DeleteRepository",
                        "Resource": repo_arn,
                    }
                ],
            }
        ),
    )

    after = check_scenario("11-ecr-repo-policy-lockdown")
    assert after["allPassed"] is True, after

    full_reset(seed=True)
    assert ecr.describe_repositories().get("repositories", []) == []


def test_scenario_12_iam_group_account_bpa(sim_env):
    load_scenario("12-iam-group-account-bpa")
    before = check_scenario("12-iam-group-account-bpa")
    assert before["allPassed"] is False
    obj_map = {o["id"]: o["passed"] for o in before["objectives"]}
    assert obj_map["enable-account-bpa-block-public-policy"] is False
    assert obj_map["grant-via-iam-group"] is False

    # 1. Enable account-level BlockPublicPolicy
    s3c = boto_client("s3control", region="us-east-1")
    s3c.put_public_access_block(
        AccountId=settings.account_id,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": False,
        },
    )

    # 2. Verify inline policy alone does NOT satisfy group objective
    iam = boto_client("iam")
    iam.put_user_policy(
        UserName="dev-new-hire",
        PolicyName="DirectInlineGet",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::corp-reports-123456789012/*",
                    }
                ],
            }
        ),
    )
    mid = check_scenario("12-iam-group-account-bpa")
    assert mid["allPassed"] is False

    # 3. Remove inline policy and grant strictly via IAM User Group
    iam.delete_user_policy(UserName="dev-new-hire", PolicyName="DirectInlineGet")
    iam.create_group(GroupName="ReportReaders")
    iam.put_group_policy(
        GroupName="ReportReaders",
        PolicyName="ReadCorpReports",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::corp-reports-123456789012/*",
                    }
                ],
            }
        ),
    )
    iam.add_user_to_group(GroupName="ReportReaders", UserName="dev-new-hire")

    after = check_scenario("12-iam-group-account-bpa")
    assert after["allPassed"] is True, after

    full_reset(seed=True)
    assert iam.list_groups().get("Groups", []) == []
