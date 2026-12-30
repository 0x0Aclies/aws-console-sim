"""Wave 2 services integration tests: Lambda, DynamoDB, API Gateway, SQS, SNS, EventBridge.

Covers CRUD, safe simulations (Lambda/APIGW/EB), IAM fail-closed enforcement + Decision Trace,
CloudTrail audit recording, cross-service fan-out (SNS->SQS, EB->SQS, EB->SNS->SQS, EB->Lambda),
wire-protocol proxy checks, and dashboard/search indexing.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app
from app.routers.dynamodb import ddb_to_item, item_to_ddb

ROOT_AUTH = {
    "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/execute-api/aws4_request, SignedHeaders=host, Signature=deadbeef"
}


def _create_lambda_role(client: TestClient, name: str = "lambda-exec-role") -> str:
    r = client.post(
        "/api/services/iam/roles",
        json={
            "roleName": name,
            "trustPolicy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
        },
    )
    assert r.status_code == 200
    return r.json()["arn"]


def _create_user_with_policy(client: TestClient, username: str, statements: list[dict]) -> tuple[str, str]:
    assert client.post("/api/services/iam/users", json={"userName": username}).status_code == 200
    assert (
        client.put(
            f"/api/services/iam/users/{username}/inline-policies",
            json={"policyName": "TestPolicy", "document": {"Version": "2012-10-17", "Statement": statements}},
        ).status_code
        == 200
    )
    ak = client.post(f"/api/services/iam/users/{username}/access-keys").json()["accessKeyId"]
    return f"arn:aws:iam::123456789012:user/{username}", ak


def test_lambda_crud_simulated_invoke_iam_and_proxy(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client)

        # Create function
        code = "def lambda_handler(event, context):\n    return {'ok': True}\n"
        r = client.post(
            "/api/services/lambda/functions",
            json={
                "functionName": "hello-world",
                "runtime": "python3.12",
                "roleArn": role_arn,
                "handler": "lambda_function.lambda_handler",
                "description": "wave2 test",
                "environment": {"STAGE": "dev"},
                "code": code,
            },
        )
        assert r.status_code == 200
        fn = r.json()
        assert fn["functionName"] == "hello-world"
        assert fn["environment"] == {"STAGE": "dev"}

        # List & get detail
        lst = client.get("/api/services/lambda/functions").json()["functions"]
        assert any(f["functionName"] == "hello-world" for f in lst)
        det = client.get("/api/services/lambda/functions/hello-world").json()
        assert det["codeSummary"]["sourceCode"] == code
        assert det["codeSummary"]["executionMode"] == "simulated"

        # Update config
        upd = client.put(
            "/api/services/lambda/functions/hello-world/configuration",
            json={"timeout": 15, "memorySize": 256, "environment": {"STAGE": "prod", "FLAG": "1"}},
        )
        assert upd.status_code == 200
        assert upd.json()["timeout"] == 15
        assert upd.json()["memorySize"] == 256
        assert upd.json()["environment"]["FLAG"] == "1"

        # Simulated invoke (success)
        inv = client.post(
            "/api/services/lambda/functions/hello-world/invoke",
            json={"payload": {"user": "alice"}},
        )
        assert inv.status_code == 200
        ibody = inv.json()
        assert ibody["functionError"] is None
        assert ibody["statusCode"] == 200
        assert "START RequestId:" in ibody["logOutput"]
        assert "REPORT RequestId:" in ibody["logOutput"]
        parsed_body = json.loads(ibody["payload"]["body"])
        assert parsed_body["input"] == {"user": "alice"}
        assert "FLAG" in parsed_body["envKeys"]

        # Simulated invoke error via payload trigger
        inv_err = client.post(
            "/api/services/lambda/functions/hello-world/invoke",
            json={"payload": {"_simulateError": "boom"}},
        )
        assert inv_err.status_code == 200
        assert inv_err.json()["functionError"] == "Unhandled"
        assert inv_err.json()["payload"]["errorMessage"] == "boom"

        # Update code with missing handler -> Runtime.HandlerNotFound
        assert (
            client.put(
                "/api/services/lambda/functions/hello-world/code",
                json={"code": "def other_fn(e, c):\n    return 1\n"},
            ).status_code
            == 200
        )
        inv_miss = client.post("/api/services/lambda/functions/hello-world/invoke", json={"payload": {}})
        assert inv_miss.json()["payload"]["errorType"] == "Runtime.HandlerNotFound"

        # Restore valid code & check wire-proxy invoke interception (no Docker hang!)
        assert (
            client.put("/api/services/lambda/functions/hello-world/code", json={"code": code}).status_code == 200
        )
        wp_inv = client.post(
            "/2015-03-31/functions/hello-world/invocations",
            content=json.dumps({"from": "cli"}),
            headers={
                "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/lambda/aws4_request, SignedHeaders=host, Signature=deadbeef"
            },
        )
        assert wp_inv.status_code == 200
        assert wp_inv.json()["simulated"] is True

        # Invocation history recorded
        hist = client.get("/api/services/lambda/functions/hello-world/invocations").json()["invocations"]
        assert len(hist) >= 4

        # IAM AccessDenied check
        ro_arn, ro_ak = _create_user_with_policy(
            client,
            "lam-ro",
            [{"Effect": "Allow", "Action": ["lambda:ListFunctions", "lambda:GetFunction"], "Resource": "*"}],
        )
        assert client.get("/api/services/lambda/functions", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 200
        r_den = client.delete(
            "/api/services/lambda/functions/hello-world",
            headers={"X-Sim-Principal-Arn": ro_arn},
        )
        assert r_den.status_code == 403
        assert r_den.json()["detail"]["decision"] == "IMPLICIT_DENY"

        # Wire proxy denies invoke for lam-ro
        r_wp_den = client.post(
            "/2015-03-31/functions/hello-world/invocations",
            content=b"{}",
            headers={
                "Authorization": f"AWS4-HMAC-SHA256 Credential={ro_ak}/20261223/us-east-1/lambda/aws4_request, SignedHeaders=host, Signature=deadbeef"
            },
        )
        assert r_wp_den.status_code == 403

        # Delete function as root
        assert client.delete("/api/services/lambda/functions/hello-world").status_code == 200

        # CloudTrail recorded allowed + denied Lambda events
        ct = client.get("/api/services/cloudtrail/events?eventSource=lambda.amazonaws.com").json()["events"]
        assert any(e["eventName"] == "CreateFunction" and e["decision"] == "ALLOWED" for e in ct)
        assert any(e["eventName"] == "DeleteFunction" and e["decision"] == "IMPLICIT_DENY" for e in ct)


def test_dynamodb_serialization_crud_query_iam_and_proxy(sim_env):
    # Recursive JSON <-> DynamoDB helper round-trip
    sample = {"id": "u1", "age": 30, "score": 9.5, "active": True, "empty": None, "tags": ["a", "b"], "meta": {"k": 1}}
    assert ddb_to_item(item_to_ddb(sample)) == sample

    with TestClient(app) as client:
        # Create table with PK, SK, and GSI
        r = client.post(
            "/api/services/dynamodb/tables",
            json={
                "tableName": "orders",
                "partitionKey": {"name": "pk", "type": "S"},
                "sortKey": {"name": "sk", "type": "S"},
                "billingMode": "PAY_PER_REQUEST",
                "globalSecondaryIndexes": [
                    {
                        "indexName": "status-idx",
                        "partitionKey": {"name": "status", "type": "S"},
                        "projectionType": "ALL",
                    }
                ],
            },
        )
        assert r.status_code == 200
        assert r.json()["tableName"] == "orders"
        assert r.json()["gsiCount"] == 1

        # Put items
        for oid, status, total in [("o1", "OPEN", 42.5), ("o2", "PAID", 99)]:
            assert (
                client.post(
                    "/api/services/dynamodb/tables/orders/items",
                    json={"item": {"pk": "cust#1", "sk": oid, "status": status, "total": total, "items": ["x"]}},
                ).status_code
                == 200
            )

        # Scan
        sc = client.post("/api/services/dynamodb/tables/orders/scan", json={}).json()
        assert sc["count"] == 2
        assert {it["sk"] for it in sc["items"]} == {"o1", "o2"}

        # Query by PK + SK
        q = client.post(
            "/api/services/dynamodb/tables/orders/query",
            json={"partitionKeyName": "pk", "partitionKeyValue": "cust#1", "sortKeyName": "sk", "sortKeyValue": "o1"},
        ).json()
        assert q["count"] == 1
        assert q["items"][0]["total"] == 42.5

        # Query GSI
        qg = client.post(
            "/api/services/dynamodb/tables/orders/query",
            json={"indexName": "status-idx", "partitionKeyName": "status", "partitionKeyValue": "PAID"},
        ).json()
        assert qg["count"] == 1
        assert qg["items"][0]["sk"] == "o2"

        # IAM AccessDenied check
        ro_arn, ro_ak = _create_user_with_policy(
            client,
            "ddb-ro",
            [{"Effect": "Allow", "Action": ["dynamodb:ListTables", "dynamodb:Scan"], "Resource": "*"}],
        )
        assert (
            client.post("/api/services/dynamodb/tables/orders/scan", json={}, headers={"X-Sim-Principal-Arn": ro_arn}).status_code
            == 200
        )
        r_den = client.post(
            "/api/services/dynamodb/tables/orders/items",
            json={"item": {"pk": "x", "sk": "y"}},
            headers={"X-Sim-Principal-Arn": ro_arn},
        )
        assert r_den.status_code == 403

        # Wire-proxy fail-closed check (DynamoDB JSON target)
        r_wp_den = client.post(
            "/",
            content=json.dumps({"TableName": "orders"}),
            headers={
                "X-Amz-Target": "DynamoDB_20120810.DeleteTable",
                "Content-Type": "application/x-amz-json-1.0",
                "Authorization": f"AWS4-HMAC-SHA256 Credential={ro_ak}/20261223/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=deadbeef",
            },
        )
        assert r_wp_den.status_code == 400
        assert "AccessDeniedException" in r_wp_den.text

        # Delete item & table
        assert (
            client.post(
                "/api/services/dynamodb/tables/orders/items/delete",
                json={"key": {"pk": "cust#1", "sk": "o1"}},
            ).status_code
            == 200
        )
        assert client.post("/api/services/dynamodb/tables/orders/scan", json={}).json()["count"] == 1
        assert client.delete("/api/services/dynamodb/tables/orders").status_code == 200

        ct = client.get("/api/services/cloudtrail/events?eventSource=dynamodb.amazonaws.com").json()["events"]
        assert any(e["decision"] == "IMPLICIT_DENY" for e in ct)


def test_apigateway_mock_and_lambda_invoke_iam_and_proxy(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client)
        client.post(
            "/api/services/lambda/functions",
            json={"functionName": "api-backend", "roleArn": role_arn},
        )

        # Create REST API
        api = client.post("/api/services/apigateway/apis", json={"name": "orders-api", "description": "demo"}).json()
        api_id = api["id"]

        det = client.get(f"/api/services/apigateway/apis/{api_id}").json()
        root_id = det["resources"][0]["id"]

        # Resource /health with MOCK integration
        res_h = client.post(
            f"/api/services/apigateway/apis/{api_id}/resources",
            json={"parentId": root_id, "pathPart": "health"},
        ).json()
        assert (
            client.put(
                f"/api/services/apigateway/apis/{api_id}/resources/{res_h['id']}/methods/GET",
                json={"authorizationType": "NONE"},
            ).status_code
            == 200
        )
        assert (
            client.put(
                f"/api/services/apigateway/apis/{api_id}/resources/{res_h['id']}/methods/GET/integration",
                json={
                    "type": "MOCK",
                    "statusCode": "200",
                    "responseBody": '{"status":"healthy"}',
                    "responseHeaders": {"X-Custom": "sim"},
                },
            ).status_code
            == 200
        )

        # Resource /proxy with AWS_PROXY Lambda integration
        res_p = client.post(
            f"/api/services/apigateway/apis/{api_id}/resources",
            json={"parentId": root_id, "pathPart": "proxy"},
        ).json()
        client.put(
            f"/api/services/apigateway/apis/{api_id}/resources/{res_p['id']}/methods/POST",
            json={"authorizationType": "NONE"},
        )
        client.put(
            f"/api/services/apigateway/apis/{api_id}/resources/{res_p['id']}/methods/POST/integration",
            json={"type": "AWS_PROXY", "uri": "api-backend"},
        )

        # Deploy stage
        dep = client.post(
            f"/api/services/apigateway/apis/{api_id}/deployments",
            json={"stageName": "prod", "description": "initial"},
        )
        assert dep.status_code == 200
        assert "/prod" in dep.json()["invokeUrl"]

        # Test-invoke MOCK
        ti_mock = client.post(
            f"/api/services/apigateway/apis/{api_id}/test-invoke",
            json={"resourceId": res_h["id"], "httpMethod": "GET"},
        )
        assert ti_mock.status_code == 200
        assert ti_mock.json()["status"] == 200
        assert ti_mock.json()["headers"]["X-Custom"] == "sim"
        assert json.loads(ti_mock.json()["body"]) == {"status": "healthy"}

        # Test-invoke AWS_PROXY (Lambda)
        ti_lam = client.post(
            f"/api/services/apigateway/apis/{api_id}/test-invoke",
            json={"resourceId": res_p["id"], "httpMethod": "POST", "body": {"hello": "world"}},
        )
        assert ti_lam.status_code == 200
        assert ti_lam.json()["status"] == 200
        assert ti_lam.json()["integrationType"] == "AWS_PROXY"
        assert "api-backend" in ti_lam.json()["log"]

        # IAM AccessDenied check
        ro_arn, ro_ak = _create_user_with_policy(
            client,
            "apigw-ro",
            [{"Effect": "Allow", "Action": "apigateway:GET", "Resource": "arn:aws:apigateway:us-east-1::/restapis*"}],
        )
        assert client.get("/api/services/apigateway/apis", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 200
        assert (
            client.delete(
                f"/api/services/apigateway/apis/{api_id}",
                headers={"X-Sim-Principal-Arn": ro_arn},
            ).status_code
            == 403
        )

        # Wire proxy check
        r_wp_den = client.delete(
            f"/restapis/{api_id}",
            headers={
                "Authorization": f"AWS4-HMAC-SHA256 Credential={ro_ak}/20261223/us-east-1/apigateway/aws4_request, SignedHeaders=host, Signature=deadbeef"
            },
        )
        assert r_wp_den.status_code == 403

        # Delete API
        assert client.delete(f"/api/services/apigateway/apis/{api_id}").status_code == 200


def test_sqs_sns_fanout_and_eventbridge_delivery(sim_env):
    with TestClient(app) as client:
        # 1. SQS standard + DLQ + FIFO
        dlq = client.post("/api/services/sqs/queues", json={"queueName": "orders-dlq"}).json()
        q = client.post(
            "/api/services/sqs/queues",
            json={
                "queueName": "orders-queue",
                "visibilityTimeout": 45,
                "deadLetterQueueArn": dlq["queueArn"],
                "maxReceiveCount": 3,
            },
        ).json()
        assert q["redrivePolicy"]["deadLetterTargetArn"] == dlq["queueArn"]
        assert q["visibilityTimeout"] == 45

        fq = client.post(
            "/api/services/sqs/queues",
            json={"queueName": "orders-fifo", "fifo": True, "contentBasedDeduplication": True},
        ).json()
        assert fq["isFifo"] is True
        assert fq["queueName"].endswith(".fifo")

        # Send + non-destructive peek (delete=false) + receive & delete
        assert (
            client.post(
                "/api/services/sqs/queues/orders-queue/messages",
                json={"messageBody": "msg-1", "messageAttributes": {"env": "test"}},
            ).status_code
            == 200
        )
        peek1 = client.get("/api/services/sqs/queues/orders-queue/messages?delete=false").json()
        assert peek1["peek"] is True
        assert len(peek1["messages"]) == 1
        assert peek1["messages"][0]["body"] == "msg-1"
        assert peek1["messages"][0]["messageAttributes"] == {"env": "test"}

        # Peek again -> still there!
        peek2 = client.get("/api/services/sqs/queues/orders-queue/messages?delete=false").json()
        assert len(peek2["messages"]) == 1

        # Consume with delete=true -> removed!
        cons = client.get("/api/services/sqs/queues/orders-queue/messages?delete=true").json()
        assert len(cons["messages"]) == 1
        assert client.get("/api/services/sqs/queues/orders-queue/messages?delete=false").json()["messages"] == []

        # FIFO send + purge
        assert (
            client.post(
                f"/api/services/sqs/queues/{fq['queueName']}/messages",
                json={"messageBody": "fifo-msg"},
            ).status_code
            == 200
        )
        assert client.post(f"/api/services/sqs/queues/{fq['queueName']}/purge").status_code == 200

        # 2. SNS topic + SQS fan-out + email sub
        topic = client.post("/api/services/sns/topics", json={"name": "orders-events", "displayName": "Orders"}).json()
        sub_sqs = client.post(
            "/api/services/sns/topics/orders-events/subscriptions",
            json={"protocol": "sqs", "endpoint": q["queueArn"]},
        ).json()
        sub_email = client.post(
            "/api/services/sns/topics/orders-events/subscriptions",
            json={"protocol": "email", "endpoint": "alerts@example.com"},
        ).json()
        assert sub_sqs["subscriptionArn"]
        assert sub_email["subscriptionArn"]

        # Publish -> verify real Moto fan-out to SQS queue
        pub = client.post(
            "/api/services/sns/topics/orders-events/publish",
            json={"message": "order-created-99", "subject": "New Order"},
        )
        assert pub.status_code == 200
        fanout_msgs = client.get("/api/services/sqs/queues/orders-queue/messages?delete=true").json()["messages"]
        assert len(fanout_msgs) == 1
        envelope = json.loads(fanout_msgs[0]["body"])
        assert envelope["Message"] == "order-created-99"
        assert envelope["Subject"] == "New Order"

        # 3. EventBridge -> SQS, SNS (-> SQS!), and simulated Lambda!
        role_arn = _create_lambda_role(client)
        lam = client.post(
            "/api/services/lambda/functions",
            json={"functionName": "eb-consumer", "roleArn": role_arn},
        ).json()

        buses = client.get("/api/services/events/buses").json()["buses"]
        assert any(b["name"] == "default" for b in buses)

        # Rule matching source="shop.orders" -> targets SQS, SNS, Lambda
        assert (
            client.post(
                "/api/services/events/rules",
                json={
                    "name": "route-orders",
                    "description": "Fan out order events",
                    "eventPattern": {"source": ["shop.orders"], "detail-type": ["OrderPlaced"]},
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/events/rules/route-orders/targets",
                json={
                    "targets": [
                        {"id": "t-sqs", "arn": dlq["queueArn"]},
                        {"id": "t-sns", "arn": topic["topicArn"]},
                        {"id": "t-lam", "arn": lam["functionArn"]},
                    ]
                },
            ).status_code
            == 200
        )

        # Disabled rule should NOT fire
        assert client.post("/api/services/events/rules/route-orders/disable").status_code == 200
        ev_dis = client.post(
            "/api/services/events/events",
            json={"entries": [{"source": "shop.orders", "detailType": "OrderPlaced", "detail": {"orderId": 1}}]},
        ).json()
        assert ev_dis["deliveries"] == []

        # Enable rule -> fires to SQS + SNS (-> orders-queue) + Lambda!
        assert client.post("/api/services/events/rules/route-orders/enable").status_code == 200
        ev_res = client.post(
            "/api/services/events/events",
            json={"entries": [{"source": "shop.orders", "detailType": "OrderPlaced", "detail": {"orderId": 777}}]},
        ).json()
        assert len(ev_res["deliveries"]) == 3
        by_type = {d["targetType"]: d["status"] for d in ev_res["deliveries"]}
        assert by_type["sqs"] == "DELIVERED"
        assert by_type["sns"] == "DELIVERED"
        assert by_type["lambda"] == "SIMULATED_INVOKED"

        # Confirm DLQ received EventBridge JSON directly
        dlq_msgs = client.get("/api/services/sqs/queues/orders-dlq/messages?delete=false").json()["messages"]
        assert len(dlq_msgs) == 1
        assert json.loads(dlq_msgs[0]["body"])["detail"]["orderId"] == 777

        # Confirm orders-queue received EventBridge -> SNS -> SQS fan-out!
        sns_eb_msgs = client.get("/api/services/sqs/queues/orders-queue/messages?delete=false").json()["messages"]
        assert len(sns_eb_msgs) == 1
        assert "777" in sns_eb_msgs[0]["body"]

        # Confirm Lambda recorded the EventBridge simulated invocation
        lam_invs = client.get("/api/services/lambda/functions/eb-consumer/invocations").json()["invocations"]
        assert len(lam_invs) == 1

        # 4. Dashboard counts + unified search + health check
        health = client.get("/api/health").json()
        for svc in ("lambda", "dynamodb", "apigateway", "sqs", "sns", "events"):
            assert svc in health["services"]

        counts = client.get("/api/dashboard").json()["counts"]
        assert counts["lambdaFunctions"] == 1
        assert counts["sqsQueues"] == 3
        assert counts["snsTopics"] == 1
        assert counts["eventRules"] == 1

        s_res = client.get("/api/search?q=orders").json()["resources"]
        types = {x["type"] for x in s_res}
        assert "SQS Queue" in types
        assert "SNS Topic" in types
        assert "EventBridge Rule" in types

        # 5. IAM AccessDenied + Wire-proxy checks for SQS, SNS, EventBridge
        ro_arn, ro_ak = _create_user_with_policy(
            client,
            "msg-none",
            [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
        )
        assert client.get("/api/services/sqs/queues", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 403
        assert client.get("/api/services/sns/topics", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 403
        assert client.get("/api/services/events/rules", headers={"X-Sim-Principal-Arn": ro_arn}).status_code == 403

        assert (
            client.post(
                "/",
                content=b"{}",
                headers={
                    "X-Amz-Target": "AmazonSQS.ListQueues",
                    "Content-Type": "application/x-amz-json-1.0",
                    "Authorization": f"AWS4-HMAC-SHA256 Credential={ro_ak}/20261223/us-east-1/sqs/aws4_request, SignedHeaders=host, Signature=deadbeef",
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/",
                content=b"Action=ListTopics&Version=2010-03-31",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Authorization": f"AWS4-HMAC-SHA256 Credential={ro_ak}/20261223/us-east-1/sns/aws4_request, SignedHeaders=host, Signature=deadbeef",
                },
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/",
                content=b"{}",
                headers={
                    "X-Amz-Target": "AWSEvents.ListRules",
                    "Content-Type": "application/x-amz-json-1.1",
                    "Authorization": f"AWS4-HMAC-SHA256 Credential={ro_ak}/20261223/us-east-1/events/aws4_request, SignedHeaders=host, Signature=deadbeef",
                },
            ).status_code
            == 400
        )

        # Clean up rule targets + rule + unsubscribe + delete topic + delete queues
        assert (
            client.post(
                "/api/services/events/rules/route-orders/targets/remove",
                json={"ids": ["t-sqs", "t-sns", "t-lam"]},
            ).status_code
            == 200
        )
        assert client.delete("/api/services/events/rules/route-orders").status_code == 200
        assert (
            client.post(
                "/api/services/sns/subscriptions/unsubscribe",
                json={"subscriptionArn": sub_sqs["subscriptionArn"]},
            ).status_code
            == 200
        )
        assert client.delete("/api/services/sns/topics/orders-events").status_code == 200
        assert client.delete("/api/services/sqs/queues/orders-queue").status_code == 200
        assert client.delete("/api/services/sqs/queues/orders-dlq").status_code == 200


def test_security_regression_wire_proxy_routing_and_region_pinning(sim_env):
    with TestClient(app) as client:
        # 1. Cross-service routing confusion rejected with 400
        s3_auth = {
            "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
        }
        r_lam_as_s3 = client.post(
            "/2015-03-31/functions/hello-world/invocations",
            content=b"{}",
            headers=s3_auth,
        )
        assert r_lam_as_s3.status_code == 400
        assert "InvalidRequest" in r_lam_as_s3.text

        r_apigw_as_s3 = client.get("/restapis/abc123", headers=s3_auth)
        assert r_apigw_as_s3.status_code == 400
        assert "InvalidRequest" in r_apigw_as_s3.text

        r_target_mismatch = client.post(
            "/",
            content=b"{}",
            headers={
                "X-Amz-Target": "DynamoDB_20120810.ListTables",
                "Content-Type": "application/x-amz-json-1.0",
                "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/sqs/aws4_request, SignedHeaders=host, Signature=deadbeef",
            },
        )
        assert r_target_mismatch.status_code == 400
        assert "InvalidRequest" in r_target_mismatch.text

        r_s3_with_target = client.post(
            "/",
            content=b"{}",
            headers={
                "X-Amz-Target": "TrentService.ListKeys",
                "Content-Type": "application/x-amz-json-1.1",
                **s3_auth,
            },
        )
        assert r_s3_with_target.status_code == 400
        assert "InvalidRequest" in r_s3_with_target.text

        r_rest_with_target = client.post(
            "/2015-03-31/functions/hello-world",
            content=b"{}",
            headers={
                "X-Amz-Target": "DynamoDB_20120810.ListTables",
                "Content-Type": "application/x-amz-json-1.0",
            },
        )
        assert r_rest_with_target.status_code == 400
        assert "InvalidRequest" in r_rest_with_target.text

        # 2. X-Sim-Region is ignored on wire proxy (uses SigV4 region, preventing region-scoped Deny bypass)
        _, ak = _create_user_with_policy(
            client,
            "region-deny-user",
            [
                {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "dynamodb:Scan",
                    "Resource": "arn:aws:dynamodb:us-west-2:123456789012:table/secret-tbl",
                },
            ],
        )
        r_bypass = client.post(
            "/",
            content=json.dumps({"TableName": "secret-tbl"}),
            headers={
                "X-Amz-Target": "DynamoDB_20120810.Scan",
                "Content-Type": "application/x-amz-json-1.0",
                "X-Sim-Region": "us-east-1",
                "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/20261223/us-west-2/dynamodb/aws4_request, SignedHeaders=host, Signature=deadbeef",
            },
        )
        assert r_bypass.status_code == 400
        assert "AccessDeniedException" in r_bypass.text
        assert "explicit deny" in r_bypass.text.lower()

        # Confirm SigV4 region is recorded even when X-Sim-Region claims another region
        ct = client.get("/api/services/cloudtrail/events?eventSource=dynamodb.amazonaws.com").json()["events"]
        assert any(
            e["eventName"] == "Scan"
            and e["decision"] == "EXPLICIT_DENY"
            and e["awsRegion"] == "us-west-2"
            for e in ct
        )


def test_security_regression_dynamodb_multi_table_explicit_deny(sim_env):
    with TestClient(app) as client:
        for tname in ("allowed-tbl", "denied-tbl"):
            assert (
                client.post(
                    "/api/services/dynamodb/tables",
                    json={"tableName": tname, "partitionKey": {"name": "pk", "type": "S"}},
                ).status_code
                == 200
            )

        _, ak = _create_user_with_policy(
            client,
            "ddb-multi-deny",
            [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:BatchGetItem", "dynamodb:TransactWriteItems"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": ["dynamodb:BatchGetItem", "dynamodb:TransactWriteItems"],
                    "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/denied-tbl",
                },
            ],
        )
        ddb_headers = {
            "Content-Type": "application/x-amz-json-1.0",
            "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/20261223/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=deadbeef",
        }

        # BatchGetItem touching allowed-tbl + denied-tbl must be explicitly denied
        r_batch_deny = client.post(
            "/",
            content=json.dumps(
                {
                    "RequestItems": {
                        "allowed-tbl": {"Keys": [{"pk": {"S": "1"}}]},
                        "denied-tbl": {"Keys": [{"pk": {"S": "2"}}]},
                    }
                }
            ),
            headers={**ddb_headers, "X-Amz-Target": "DynamoDB_20120810.BatchGetItem"},
        )
        assert r_batch_deny.status_code == 400
        assert "AccessDeniedException" in r_batch_deny.text
        assert "denied-tbl" in r_batch_deny.text
        assert "explicit deny" in r_batch_deny.text.lower()

        # TransactWriteItems touching allowed-tbl + denied-tbl must be explicitly denied
        r_tx_deny = client.post(
            "/",
            content=json.dumps(
                {
                    "TransactItems": [
                        {"Put": {"TableName": "allowed-tbl", "Item": {"pk": {"S": "1"}}}},
                        {"Put": {"TableName": "denied-tbl", "Item": {"pk": {"S": "2"}}}},
                    ]
                }
            ),
            headers={**ddb_headers, "X-Amz-Target": "DynamoDB_20120810.TransactWriteItems"},
        )
        assert r_tx_deny.status_code == 400
        assert "AccessDeniedException" in r_tx_deny.text
        assert "denied-tbl" in r_tx_deny.text
        assert "explicit deny" in r_tx_deny.text.lower()

        # BatchGetItem touching only allowed-tbl is permitted
        r_batch_ok = client.post(
            "/",
            content=json.dumps({"RequestItems": {"allowed-tbl": {"Keys": [{"pk": {"S": "1"}}]}}}),
            headers={**ddb_headers, "X-Amz-Target": "DynamoDB_20120810.BatchGetItem"},
        )
        assert r_batch_ok.status_code == 200
        assert r_batch_ok.headers.get("X-Sim-Decision") == "ALLOWED"

        # Clean up tables
        assert client.delete("/api/services/dynamodb/tables/allowed-tbl").status_code == 200
        assert client.delete("/api/services/dynamodb/tables/denied-tbl").status_code == 200


def test_security_regression_sns_ssrf_protocols_blocked(sim_env):
    with TestClient(app) as client:
        topic = client.post("/api/services/sns/topics", json={"name": "ssrf-check"}).json()
        tarn = topic["topicArn"]

        # Console API rejects http and https with 400
        for proto in ("http", "https"):
            r_console = client.post(
                "/api/services/sns/topics/ssrf-check/subscriptions",
                json={"protocol": proto, "endpoint": f"{proto}://169.254.169.254/latest/meta-data/"},
            )
            assert r_console.status_code == 400
            assert "Unsupported SNS subscription protocol" in r_console.text

            # Wire proxy also rejects http and https with 400
            r_proxy = client.post(
                "/",
                content=(
                    f"Action=Subscribe&Version=2010-03-31&TopicArn={tarn}"
                    f"&Protocol={proto}&Endpoint={proto}%3A%2F%2F169.254.169.254%2F"
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/us-east-1/sns/aws4_request, SignedHeaders=host, Signature=deadbeef",
                },
            )
            assert r_proxy.status_code == 400
            assert "InvalidParameter" in r_proxy.text

        assert client.delete("/api/services/sns/topics/ssrf-check").status_code == 200


def test_security_regression_eu_north_1_region_preserved(sim_env):
    with TestClient(app) as client:
        meta = client.get("/api/meta", headers={"X-Sim-Region": "eu-north-1"}).json()
        assert {"code": "eu-north-1", "name": "Europe (Stockholm)"} in meta["regions"]
        assert meta["activeRegion"] == "eu-north-1"

        topic = client.post(
            "/api/services/sns/topics",
            json={"name": "stockholm-topic"},
            headers={"X-Sim-Region": "eu-north-1"},
        )
        assert topic.status_code == 200
        assert ":eu-north-1:" in topic.json()["topicArn"]

        topics = client.get("/api/services/sns/topics", headers={"X-Sim-Region": "eu-north-1"}).json()
        assert topics["region"] == "eu-north-1"
        assert any(t["topicName"] == "stockholm-topic" for t in topics["topics"])

        # Wire proxy preserves SigV4 region eu-north-1 (no fallback to us-east-1)
        r_proxy = client.post(
            "/",
            content=b"Action=ListTopics&Version=2010-03-31",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Sim-Region": "us-west-2",
                "Authorization": "AWS4-HMAC-SHA256 Credential=test/20261223/eu-north-1/sns/aws4_request, SignedHeaders=host, Signature=deadbeef",
            },
        )
        assert r_proxy.status_code == 200
        assert "stockholm-topic" in r_proxy.text

        ct = client.get("/api/services/cloudtrail/events?eventSource=sns.amazonaws.com").json()["events"]
        assert any(e["eventName"] == "ListTopics" and e["awsRegion"] == "eu-north-1" for e in ct)

        assert (
            client.delete(
                "/api/services/sns/topics/stockholm-topic",
                headers={"X-Sim-Region": "eu-north-1"},
            ).status_code
            == 200
        )


def test_security_regression_lambda_ast_safety(sim_env):
    with TestClient(app) as client:
        role_arn = _create_lambda_role(client, "lambda-ast-role")
        assert (
            client.post(
                "/api/services/lambda/functions",
                json={
                    "functionName": "ast-safety-fn",
                    "runtime": "python3.12",
                    "roleArn": role_arn,
                    "handler": "lambda_function.lambda_handler",
                    "code": "def lambda_handler(event, context):\n    return {'ok': True}\n",
                },
            ).status_code
            == 200
        )

        for bad_code in ("def lambda_handler(e, c):\n    return 1\n\x00", "(" * 2000 + ")" * 2000):
            assert (
                client.put(
                    "/api/services/lambda/functions/ast-safety-fn/code",
                    json={"code": bad_code},
                ).status_code
                == 200
            )
            inv = client.post(
                "/api/services/lambda/functions/ast-safety-fn/invoke",
                json={"payload": {}},
            )
            assert inv.status_code == 200
            body = inv.json()
            assert body["functionError"] == "Unhandled"
            assert body["payload"]["errorType"] == "Runtime.UserCodeSyntaxError"

        assert client.delete("/api/services/lambda/functions/ast-safety-fn").status_code == 200


def test_security_regression_ec2_read_routes_explicit_deny(sim_env):
    with TestClient(app) as client:
        denied_arn, _ = _create_user_with_policy(
            client,
            "ec2-read-denied",
            [
                {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": ["ec2:DescribeInstances", "ec2:DescribeVolumes", "ec2:DescribeKeyPairs"],
                    "Resource": "*",
                },
            ],
        )
        headers = {"X-Sim-Principal-Arn": denied_arn}
        for path in (
            "/api/services/ec2/instances",
            "/api/services/ec2/volumes",
            "/api/services/ec2/key-pairs",
        ):
            r = client.get(path, headers=headers)
            assert r.status_code == 403
            assert r.json()["detail"]["decision"] == "EXPLICIT_DENY"
