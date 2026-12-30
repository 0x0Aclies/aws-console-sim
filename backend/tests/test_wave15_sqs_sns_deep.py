from __future__ import annotations

import datetime
import hashlib
import json
import urllib.parse

from fastapi.testclient import TestClient

from app.cloudtrail import list_events
from app.config import settings
from app.main import app
from app.moto_client import boto_client

REGION = "us-east-1"
ACCT = settings.account_id
ROOT_HEADERS = {"X-Sim-Principal-Arn": settings.root_arn, "X-Sim-Region": REGION}
FAKE_PUSH_CRED = "synthetic-push-credential-do-not-log-9999"
FAKE_PUSH_PRINCIPAL = "synthetic-push-principal-do-not-log-8888"


def _headers(principal_arn: str, region: str = REGION) -> dict[str, str]:
    return {"X-Sim-Principal-Arn": principal_arn, "X-Sim-Region": region}


def _create_user_with_policy(
    username: str,
    policy_name: str,
    policy_doc: dict,
) -> tuple[str, str, str]:
    iam = boto_client("iam")
    u = iam.create_user(UserName=username)["User"]
    user_arn = u["Arn"]
    iam.put_user_policy(
        UserName=username,
        PolicyName=policy_name,
        PolicyDocument=json.dumps(policy_doc),
    )
    key = iam.create_access_key(UserName=username)["AccessKey"]
    return user_arn, key["AccessKeyId"], key["SecretAccessKey"]


def _signed_query(
    client: TestClient,
    service: str,
    version: str,
    access_key: str,
    params: dict[str, str] | list[tuple[str, str]],
    *,
    region: str = REGION,
):
    pairs = [("Version", version), *(params.items() if isinstance(params, dict) else params)]
    body = urllib.parse.urlencode(pairs)
    now = datetime.datetime(2026, 12, 30, 7, 0, 0, tzinfo=datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    cred_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    auth = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, "
        f"SignedHeaders=content-type;host;x-amz-date, Signature={'0' * 64}"
    )
    return client.post(
        "/",
        content=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "Host": "127.0.0.1:8000",
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_hash,
            "Authorization": auth,
        },
    )


def _signed_sqs_json(
    client: TestClient,
    access_key: str,
    op: str,
    payload: dict,
    *,
    region: str = REGION,
):
    body = json.dumps(payload)
    now = datetime.datetime(2026, 12, 30, 7, 0, 0, tzinfo=datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    cred_scope = f"{date_stamp}/{region}/sqs/aws4_request"
    auth = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, "
        f"SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature={'0' * 64}"
    )
    return client.post(
        "/",
        content=body,
        headers={
            "Content-Type": "application/x-amz-json-1.0",
            "Host": "127.0.0.1:8000",
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_hash,
            "X-Amz-Target": f"AmazonSQS.{op}",
            "Authorization": auth,
        },
    )


def test_wave15_version(sim_env):
    assert tuple(int(x) for x in app.version.split(".")) >= (1, 14, 0)


def test_wave15_sqs_create_update_dlq_sources_and_validation(sim_env):
    with TestClient(app) as client:
        dlq = client.post("/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": "w15-dlq"})
        assert dlq.status_code == 200
        dlq_arn = dlq.json()["queueArn"]

        # Create queue with wait time, policy, tags, and DLQ
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sqs:SendMessage",
                    "Resource": f"arn:aws:sqs:{REGION}:{ACCT}:w15-main",
                }
            ],
        }
        created = client.post(
            "/api/services/sqs/queues",
            headers=ROOT_HEADERS,
            json={
                "queueName": "w15-main",
                "receiveMessageWaitTimeSeconds": 12,
                "deadLetterQueueArn": dlq_arn,
                "maxReceiveCount": 4,
                "policy": policy_doc,
                "tags": [{"Key": "env", "Value": "dev"}, {"Key": "team", "Value": "core"}],
            },
        )
        assert created.status_code == 200, created.text
        q = created.json()
        assert q["receiveMessageWaitTimeSeconds"] == 12
        assert q["redrivePolicy"]["deadLetterTargetArn"] == dlq_arn
        assert q["redrivePolicy"]["maxReceiveCount"] == 4
        assert json.loads(q["policy"])["Version"] == "2012-10-17"

        # Validation errors on create
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-bad-wait", "receiveMessageWaitTimeSeconds": 21},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-bad-pol", "policy": "[]"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-big-pol", "policy": json.dumps({"a": "x" * (256 * 1024 + 10)})},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-bad-dlq", "deadLetterQueueArn": "arn:aws:sqs:us-east-1:999999999999:evil"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-dup-tag", "tags": [{"Key": "k", "Value": "1"}, {"Key": "k", "Value": "2"}]},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-blank-tag", "tags": [{"Key": "   ", "Value": "v"}]},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-too-many-tags", "tags": {f"k{i}": "v" for i in range(51)}},
            ).status_code
            == 400
        )

        # Dead-letter source queues
        sources = client.get("/api/services/sqs/queues/w15-dlq/dead-letter-sources", headers=ROOT_HEADERS)
        assert sources.status_code == 200
        assert [s["queueName"] for s in sources.json()["sourceQueues"]] == ["w15-main"]

        # Update attributes via PUT
        upd = client.put(
            "/api/services/sqs/queues/w15-main",
            headers=ROOT_HEADERS,
            json={
                "visibilityTimeout": 120,
                "messageRetentionPeriod": 86400,
                "delaySeconds": 5,
                "receiveMessageWaitTimeSeconds": 18,
                "maxReceiveCount": 7,
            },
        )
        assert upd.status_code == 200, upd.text
        u = upd.json()
        assert u["visibilityTimeout"] == 120
        assert u["messageRetentionPeriod"] == 86400
        assert u["delaySeconds"] == 5
        assert u["receiveMessageWaitTimeSeconds"] == 18
        assert u["redrivePolicy"]["maxReceiveCount"] == 7

        # Update validation errors
        assert (
            client.put("/api/services/sqs/queues/w15-main", headers=ROOT_HEADERS, json={}).status_code == 400
        )
        assert (
            client.put("/api/services/sqs/queues/w15-main", headers=ROOT_HEADERS, json={"visibilityTimeout": 50000}).status_code
            == 400
        )
        assert (
            client.put("/api/services/sqs/queues/w15-main", headers=ROOT_HEADERS, json={"messageRetentionPeriod": 10}).status_code
            == 400
        )
        assert (
            client.put("/api/services/sqs/queues/w15-main", headers=ROOT_HEADERS, json={"delaySeconds": 901}).status_code
            == 400
        )
        assert (
            client.put("/api/services/sqs/queues/w15-main", headers=ROOT_HEADERS, json={"receiveMessageWaitTimeSeconds": 21}).status_code
            == 400
        )
        assert (
            client.put("/api/services/sqs/queues/w15-main", headers=ROOT_HEADERS, json={"maxReceiveCount": 1001}).status_code
            == 400
        )

        # Clear RedrivePolicy and Policy using empty strings
        cleared = client.put(
            "/api/services/sqs/queues/w15-main",
            headers=ROOT_HEADERS,
            json={"deadLetterQueueArn": "", "policy": ""},
        )
        assert cleared.status_code == 200, cleared.text
        assert cleared.json()["redrivePolicy"] is None
        assert cleared.json()["policy"] == ""

        sources_after = client.get("/api/services/sqs/queues/w15-dlq/dead-letter-sources", headers=ROOT_HEADERS)
        assert sources_after.status_code == 200
        assert sources_after.json()["sourceQueues"] == []

        # Nonexistent queue -> 404
        assert (
            client.put("/api/services/sqs/queues/does-not-exist", headers=ROOT_HEADERS, json={"delaySeconds": 1}).status_code
            == 404
        )


def test_wave15_sqs_tags_and_iam_gating(sim_env):
    creator_arn, _, _ = _create_user_with_policy(
        "w15-sqs-no-tag",
        "CreateOnly",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["sqs:CreateQueue"], "Resource": "*"}],
        },
    )
    untag_only_arn, _, _ = _create_user_with_policy(
        "w15-sqs-untag-only",
        "UntagOnly",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["sqs:ListQueueTags", "sqs:UntagQueue"],
                    "Resource": f"arn:aws:sqs:{REGION}:{ACCT}:w15-tag-q",
                }
            ],
        },
    )

    with TestClient(app) as client:
        # Create with tags denied when missing sqs:TagQueue -> zero dangling queue!
        deny_create = client.post(
            "/api/services/sqs/queues",
            headers=_headers(creator_arn),
            json={"queueName": "w15-dangling-q", "tags": {"env": "prod"}},
        )
        assert deny_create.status_code == 403
        all_qs = [q["queueName"] for q in client.get("/api/services/sqs/queues", headers=ROOT_HEADERS).json()["queues"]]
        assert "w15-dangling-q" not in all_qs

        # Root creates tagged queue
        ok = client.post(
            "/api/services/sqs/queues",
            headers=ROOT_HEADERS,
            json={"queueName": "w15-tag-q", "tags": [{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}]},
        )
        assert ok.status_code == 200

        # Untag-only user can read tags
        got = client.get("/api/services/sqs/queues/w15-tag-q/tags", headers=_headers(untag_only_arn))
        assert got.status_code == 200
        assert got.json()["tags"] == [{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}]

        # Pure removal succeeds WITHOUT sqs:TagQueue
        removed = client.put(
            "/api/services/sqs/queues/w15-tag-q/tags",
            headers=_headers(untag_only_arn),
            json={"tags": [{"Key": "a", "Value": "1"}]},
        )
        assert removed.status_code == 200, removed.text
        assert removed.json()["tags"] == [{"Key": "a", "Value": "1"}]

        # Adding/modifying a tag fails without sqs:TagQueue
        add_denied = client.put(
            "/api/services/sqs/queues/w15-tag-q/tags",
            headers=_headers(untag_only_arn),
            json={"tags": [{"Key": "a", "Value": "1"}, {"Key": "c", "Value": "3"}]},
        )
        assert add_denied.status_code == 403

        # Validation errors on PUT /tags
        assert (
            client.put(
                "/api/services/sqs/queues/w15-tag-q/tags",
                headers=ROOT_HEADERS,
                json={"tags": [{"Key": "", "Value": "x"}]},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/services/sqs/queues/w15-tag-q/tags",
                headers=ROOT_HEADERS,
                json={"tags": [{"Key": "x", "Value": "1"}, {"Key": "x", "Value": "2"}]},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/services/sqs/queues/w15-tag-q/tags",
                headers=ROOT_HEADERS,
                json={"tags": [{"Key": f"k{i}", "Value": "v"} for i in range(51)]},
            ).status_code
            == 400
        )


def test_wave15_sns_overview_topics_tags_subscriptions_and_platform_apps(sim_env):
    list_only_arn, _, _ = _create_user_with_policy(
        "w15-sns-list-only",
        "ListTopicsOnly",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["sns:ListTopics"], "Resource": "*"}],
        },
    )
    no_tag_arn, _, _ = _create_user_with_policy(
        "w15-sns-no-tag",
        "CreateTopicOnly",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["sns:CreateTopic"], "Resource": "*"}],
        },
    )
    untag_only_arn, _, _ = _create_user_with_policy(
        "w15-sns-untag-only",
        "UntagTopicOnly",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["sns:ListTagsForResource", "sns:UntagResource"],
                    "Resource": f"arn:aws:sns:{REGION}:{ACCT}:w15-topic",
                }
            ],
        },
    )

    with TestClient(app) as client:
        # Create topic with tags denied when missing sns:TagResource -> zero dangling topic!
        deny_t = client.post(
            "/api/services/sns/topics",
            headers=_headers(no_tag_arn),
            json={"name": "w15-dangling-topic", "tags": [{"Key": "env", "Value": "prod"}]},
        )
        assert deny_t.status_code == 403
        all_topics = [t["topicName"] for t in client.get("/api/services/sns/topics", headers=ROOT_HEADERS).json()["topics"]]
        assert "w15-dangling-topic" not in all_topics

        # Root creates topic with KMS key, policy, tags
        pol = {"Version": "2012-10-17", "Statement": []}
        created = client.post(
            "/api/services/sns/topics",
            headers=ROOT_HEADERS,
            json={
                "name": "w15-topic",
                "displayName": "Wave 15",
                "kmsMasterKeyId": "alias/aws/sns",
                "policy": pol,
                "tags": [{"Key": "env", "Value": "dev"}, {"Key": "owner", "Value": "platform"}],
            },
        )
        assert created.status_code == 200, created.text
        tarn = created.json()["topicArn"]

        # GET topic includes policy and kmsMasterKeyId
        got_t = client.get("/api/services/sns/topics/w15-topic", headers=ROOT_HEADERS)
        assert got_t.status_code == 200
        assert got_t.json()["kmsMasterKeyId"] == "alias/aws/sns"
        assert json.loads(got_t.json()["policy"]) == pol

        # PUT topic updates attributes and clears deliveryPolicy/kmsMasterKeyId
        upd_t = client.put(
            "/api/services/sns/topics/w15-topic",
            headers=ROOT_HEADERS,
            json={
                "displayName": "Wave 15 Updated",
                "deliveryPolicy": {"http": {"defaultHealthyRetryPolicy": {"numRetries": 5}}},
                "policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sns:Publish", "Resource": tarn}]},
            },
        )
        assert upd_t.status_code == 200, upd_t.text
        assert upd_t.json()["displayName"] == "Wave 15 Updated"
        assert json.loads(upd_t.json()["deliveryPolicy"])["http"]["defaultHealthyRetryPolicy"]["numRetries"] == 5

        clr_t = client.put(
            "/api/services/sns/topics/w15-topic",
            headers=ROOT_HEADERS,
            json={"kmsMasterKeyId": ""},
        )
        assert clr_t.status_code == 200
        assert clr_t.json()["kmsMasterKeyId"] == ""

        # Topic tags pure removal succeeds WITHOUT sns:TagResource
        assert client.get("/api/services/sns/topics/w15-topic/tags", headers=_headers(untag_only_arn)).status_code == 200
        rm_t = client.put(
            "/api/services/sns/topics/w15-topic/tags",
            headers=_headers(untag_only_arn),
            json={"tags": [{"Key": "env", "Value": "dev"}]},
        )
        assert rm_t.status_code == 200, rm_t.text
        assert rm_t.json()["tags"] == [{"Key": "env", "Value": "dev"}]

        # Adding tag denied without sns:TagResource
        assert (
            client.put(
                "/api/services/sns/topics/w15-topic/tags",
                headers=_headers(untag_only_arn),
                json={"tags": [{"Key": "env", "Value": "dev"}, {"Key": "x", "Value": "y"}]},
            ).status_code
            == 403
        )

        # Tag validation errors
        assert (
            client.put(
                "/api/services/sns/topics/w15-topic/tags",
                headers=ROOT_HEADERS,
                json={"tags": [{"Key": " ", "Value": "1"}]},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/services/sns/topics/w15-topic/tags",
                headers=ROOT_HEADERS,
                json={"tags": [{"Key": "k", "Value": "1"}, {"Key": "k", "Value": "2"}]},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/services/sns/topics/w15-topic/tags",
                headers=ROOT_HEADERS,
                json={"tags": [{"Key": f"k{i}", "Value": "v"} for i in range(51)]},
            ).status_code
            == 400
        )

        # Subscriptions + FilterPolicy + RawMessageDelivery
        q = client.post("/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": "w15-sub-q"}).json()
        sub = client.post(
            "/api/services/sns/topics/w15-topic/subscriptions",
            headers=ROOT_HEADERS,
            json={"protocol": "sqs", "endpoint": q["queueArn"]},
        )
        assert sub.status_code == 200
        sub_arn = sub.json()["subscriptionArn"]

        global_subs = client.get("/api/services/sns/subscriptions", headers=ROOT_HEADERS)
        assert global_subs.status_code == 200
        assert any(s["subscriptionArn"] == sub_arn for s in global_subs.json()["subscriptions"])

        # Bad subscription ARNs -> 400
        assert (
            client.get(
                "/api/services/sns/subscriptions/attributes",
                params={"subscriptionArn": "arn:aws:sns:us-east-1:999999999999:t:1"},
                headers=ROOT_HEADERS,
            ).status_code
            == 400
        )
        assert (
            client.get(
                "/api/services/sns/subscriptions/attributes",
                params={"subscriptionArn": f"arn:aws:sns:{REGION}:{ACCT}:t:*"},
                headers=ROOT_HEADERS,
            ).status_code
            == 400
        )

        # Set and clear FilterPolicy + RawMessageDelivery
        set_sa = client.put(
            "/api/services/sns/subscriptions/attributes",
            headers=ROOT_HEADERS,
            json={
                "subscriptionArn": sub_arn,
                "filterPolicy": {"eventType": ["order", "refund"]},
                "rawMessageDelivery": True,
            },
        )
        assert set_sa.status_code == 200, set_sa.text
        assert set_sa.json()["rawMessageDelivery"] is True
        assert json.loads(set_sa.json()["filterPolicy"]) == {"eventType": ["order", "refund"]}

        get_sa = client.get(
            "/api/services/sns/subscriptions/attributes",
            params={"subscriptionArn": sub_arn},
            headers=ROOT_HEADERS,
        )
        assert get_sa.status_code == 200
        assert get_sa.json()["rawMessageDelivery"] is True

        # Invalid filterPolicy -> 400
        assert (
            client.put(
                "/api/services/sns/subscriptions/attributes",
                headers=ROOT_HEADERS,
                json={"subscriptionArn": sub_arn, "filterPolicy": "[1,2]"},
            ).status_code
            == 400
        )

        clr_sa = client.put(
            "/api/services/sns/subscriptions/attributes",
            headers=ROOT_HEADERS,
            json={"subscriptionArn": sub_arn, "filterPolicy": "", "rawMessageDelivery": False},
        )
        assert clr_sa.status_code == 200
        assert clr_sa.json()["filterPolicy"] == ""
        assert clr_sa.json()["rawMessageDelivery"] is False

        # Platform applications CRUD + secret redaction check
        pa = client.post(
            "/api/services/sns/platform-applications",
            headers=ROOT_HEADERS,
            json={
                "name": "w15-mobile-app",
                "platform": "GCM",
                "platformCredential": FAKE_PUSH_CRED,
                "platformPrincipal": FAKE_PUSH_PRINCIPAL,
            },
        )
        assert pa.status_code == 200, pa.text
        pa_arn = pa.json()["platformApplicationArn"]
        assert FAKE_PUSH_CRED not in pa.text
        assert FAKE_PUSH_PRINCIPAL not in pa.text
        assert pa.json()["hasCredential"] is True

        pa_list = client.get("/api/services/sns/platform-applications", headers=ROOT_HEADERS)
        assert pa_list.status_code == 200
        assert any(a["platformApplicationArn"] == pa_arn for a in pa_list.json()["platformApplications"])
        assert FAKE_PUSH_CRED not in pa_list.text
        assert FAKE_PUSH_PRINCIPAL not in pa_list.text

        # Overview: root sees all counts, list-only user sees None for secondary fail-closed counts
        ov_root = client.get("/api/services/sns/overview", headers=ROOT_HEADERS)
        assert ov_root.status_code == 200
        assert ov_root.json()["topicsCount"] >= 1
        assert ov_root.json()["subscriptionsCount"] >= 1
        assert ov_root.json()["platformAppsCount"] >= 1

        ov_limited = client.get("/api/services/sns/overview", headers=_headers(list_only_arn))
        assert ov_limited.status_code == 200
        assert ov_limited.json()["topicsCount"] >= 1
        assert ov_limited.json()["subscriptionsCount"] is None
        assert ov_limited.json()["platformAppsCount"] is None

        # Invalid platform app ARN -> 400
        assert (
            client.delete(
                "/api/services/sns/platform-applications",
                params={"platformApplicationArn": "arn:aws:sns:us-east-1:999999999999:app/GCM/bad"},
                headers=ROOT_HEADERS,
            ).status_code
            == 400
        )

        # Verify platformCredential / platformPrincipal NEVER appear in CloudTrail
        events_blob = json.dumps(list_events(limit=500))
        assert FAKE_PUSH_CRED not in events_blob
        assert FAKE_PUSH_PRINCIPAL not in events_blob

        del_pa = client.delete(
            "/api/services/sns/platform-applications",
            params={"platformApplicationArn": pa_arn},
            headers=ROOT_HEADERS,
        )
        assert del_pa.status_code == 200
        assert del_pa.json()["deleted"] is True


def test_wave15_wire_proxy_tag_parity_arn_validation_and_decoy_params(sim_env):
    allowed_topic = "w15-wire-allowed"
    denied_topic = "w15-wire-denied"
    allowed_t_arn = f"arn:aws:sns:{REGION}:{ACCT}:{allowed_topic}"
    denied_t_arn = f"arn:aws:sns:{REGION}:{ACCT}:{denied_topic}"

    _, limited_ak, _ = _create_user_with_policy(
        "w15-wire-user",
        "WireScoped",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "sns:CreateTopic",
                        "sns:TagResource",
                        "sns:GetSubscriptionAttributes",
                        "sns:SetSubscriptionAttributes",
                        "sns:Unsubscribe",
                        "sns:DeletePlatformApplication",
                    ],
                    "Resource": allowed_t_arn,
                },
                {
                    "Effect": "Allow",
                    "Action": ["sqs:CreateQueue"],
                    "Resource": f"arn:aws:sqs:{REGION}:{ACCT}:w15-wire-*",
                },
            ],
        },
    )
    _, root_like_ak, _ = _create_user_with_policy(
        "w15-wire-full",
        "WireFull",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["sns:*", "sqs:*"], "Resource": "*"}],
        },
    )

    with TestClient(app) as client:
        # Setup topics, sub, and platform app
        t_denied = client.post("/api/services/sns/topics", headers=ROOT_HEADERS, json={"name": denied_topic}).json()
        q = client.post("/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": "w15-wire-sub-q"}).json()
        sub_denied = client.post(
            f"/api/services/sns/topics/{denied_topic}/subscriptions",
            headers=ROOT_HEADERS,
            json={"protocol": "sqs", "endpoint": q["queueArn"]},
        ).json()["subscriptionArn"]
        pa_denied = client.post(
            "/api/services/sns/platform-applications",
            headers=ROOT_HEADERS,
            json={"name": "w15-wire-pa", "platform": "GCM", "platformCredential": FAKE_PUSH_CRED},
        ).json()["platformApplicationArn"]

        # 1. SQS Query CreateQueue with Tag.1.Key enforces sqs:TagQueue (denied -> zero queue)
        r_sqs_q_tag = _signed_query(
            client,
            "sqs",
            "2012-11-05",
            limited_ak,
            {"Action": "CreateQueue", "QueueName": "w15-wire-q-tagged", "Tag.1.Key": "env", "Tag.1.Value": "dev"},
        )
        assert r_sqs_q_tag.status_code == 403
        # 2. SQS JSON CreateQueue with tags enforces sqs:TagQueue (denied -> zero queue)
        r_sqs_j_tag = _signed_sqs_json(
            client,
            limited_ak,
            "CreateQueue",
            {"QueueName": "w15-wire-j-tagged", "tags": {"env": "dev"}},
        )
        assert r_sqs_j_tag.status_code == 400
        assert "AccessDenied" in r_sqs_j_tag.text
        assert "sqs:TagQueue" in r_sqs_j_tag.text
        qs_after = [x["queueName"] for x in client.get("/api/services/sqs/queues", headers=ROOT_HEADERS).json()["queues"]]
        assert "w15-wire-q-tagged" not in qs_after
        assert "w15-wire-j-tagged" not in qs_after

        # 3. SQS cross-account QueueUrl rejected with 400
        r_bad_qurl = _signed_sqs_json(
            client,
            root_like_ak,
            "GetQueueAttributes",
            {"QueueUrl": "https://sqs.us-east-1.amazonaws.com/999999999999/evil-q"},
        )
        assert r_bad_qurl.status_code == 400

        r_bad_qname = _signed_sqs_json(
            client,
            root_like_ak,
            "GetQueueAttributes",
            {"QueueName": "../evil"},
        )
        assert r_bad_qname.status_code == 400

        # 4. SNS Query CreateTopic with Tags.member.1.Key enforces sns:TagResource
        r_sns_tag_deny = _signed_query(
            client,
            "sns",
            "2010-03-31",
            limited_ak,
            {
                "Action": "CreateTopic",
                "Name": denied_topic,
                "TopicArn": allowed_t_arn,  # decoy
                "Tags.member.1.Key": "env",
                "Tags.member.1.Value": "dev",
            },
        )
        assert r_sns_tag_deny.status_code == 403

        # Allowed CreateTopic with tags succeeds
        r_sns_tag_ok = _signed_query(
            client,
            "sns",
            "2010-03-31",
            limited_ak,
            {
                "Action": "CreateTopic",
                "Name": allowed_topic,
                "Tags.member.1.Key": "env",
                "Tags.member.1.Value": "dev",
            },
        )
        assert r_sns_tag_ok.status_code == 200, r_sns_tag_ok.text

        # 5. SNS decoy TopicArn cannot bypass ResourceArn / SubscriptionArn / PlatformApplicationArn
        r_decoy_tag = _signed_query(
            client,
            "sns",
            "2010-03-31",
            limited_ak,
            {
                "Action": "TagResource",
                "ResourceArn": denied_t_arn,
                "TopicArn": allowed_t_arn,  # decoy
                "Tags.member.1.Key": "k",
                "Tags.member.1.Value": "v",
            },
        )
        assert r_decoy_tag.status_code == 403

        for sub_action in ("GetSubscriptionAttributes", "SetSubscriptionAttributes", "Unsubscribe"):
            r_decoy_sub = _signed_query(
                client,
                "sns",
                "2010-03-31",
                limited_ak,
                {
                    "Action": sub_action,
                    "SubscriptionArn": sub_denied,
                    "TopicArn": allowed_t_arn,  # decoy
                },
            )
            assert r_decoy_sub.status_code == 403, f"{sub_action} should deny: {r_decoy_sub.text}"

        r_decoy_pa = _signed_query(
            client,
            "sns",
            "2010-03-31",
            limited_ak,
            {
                "Action": "DeletePlatformApplication",
                "PlatformApplicationArn": pa_denied,
                "TopicArn": allowed_t_arn,  # decoy
            },
        )
        assert r_decoy_pa.status_code == 403

        r_decoy_list = _signed_query(
            client,
            "sns",
            "2010-03-31",
            limited_ak,
            {"Action": "ListTopics", "TopicArn": allowed_t_arn},
        )
        assert r_decoy_list.status_code == 403

        # 6. SNS invalid ARNs (wildcards, traversal, cross-account) -> 400
        for bad_arn in (
            f"arn:aws:sns:{REGION}:{ACCT}:*",
            f"arn:aws:sns:{REGION}:{ACCT}:../bad",
            f"arn:aws:sns:{REGION}:999999999999:other",
            f"arn:aws:sns:us-west-2:{ACCT}:other",
        ):
            r_bad_topic = _signed_query(
                client,
                "sns",
                "2010-03-31",
                root_like_ak,
                {"Action": "GetTopicAttributes", "TopicArn": bad_arn},
            )
            assert r_bad_topic.status_code == 400, f"Expected 400 for {bad_arn}, got {r_bad_topic.status_code}"

        r_bad_sub = _signed_query(
            client,
            "sns",
            "2010-03-31",
            root_like_ak,
            {"Action": "GetSubscriptionAttributes", "SubscriptionArn": f"arn:aws:sns:{REGION}:{ACCT}:t:*"},
        )
        assert r_bad_sub.status_code == 400

        r_bad_pa = _signed_query(
            client,
            "sns",
            "2010-03-31",
            root_like_ak,
            {"Action": "DeletePlatformApplication", "PlatformApplicationArn": f"arn:aws:sns:{REGION}:999999999999:app/GCM/x"},
        )
        assert r_bad_pa.status_code == 400

        # Ensure denied topic ARN sanity check
        assert t_denied["topicArn"] == denied_t_arn


def test_wave15_sqs_wire_proxy_action_gating_and_double_encode(sim_env):
    allowed_q = "w15-gate-allowed"
    denied_q = "w15-gate-denied"
    denied_q_arn = f"arn:aws:sqs:{REGION}:{ACCT}:{denied_q}"

    _, user_ak, _ = _create_user_with_policy(
        "w15-sqs-gate-user",
        "AllowAllDenyOne",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "sqs:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "sqs:*", "Resource": denied_q_arn},
            ],
        },
    )

    with TestClient(app) as client:
        denied_url = client.post(
            "/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": denied_q}
        ).json()["queueUrl"]
        allowed_url = client.post(
            "/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": allowed_q}
        ).json()["queueUrl"]

        # Decoy QueueName cannot bypass explicit Deny on QueueUrl (JSON & Query)
        for op, extra in (
            ("SendMessage", {"MessageBody": "hello"}),
            ("PurgeQueue", {}),
            ("SetQueueAttributes", {"Attributes": {"VisibilityTimeout": "45"}}),
        ):
            r_json = _signed_sqs_json(
                client,
                user_ak,
                op,
                {"QueueUrl": denied_url, "QueueName": allowed_q, **extra},
            )
            assert r_json.status_code in (400, 403), f"JSON {op} expected 400/403, got {r_json.status_code}: {r_json.text}"

            q_params = {"Action": op, "QueueUrl": denied_url, "QueueName": allowed_q}
            if op == "SendMessage":
                q_params["MessageBody"] = "hello"
            elif op == "SetQueueAttributes":
                q_params["Attribute.1.Name"] = "VisibilityTimeout"
                q_params["Attribute.1.Value"] = "45"
            r_query = _signed_query(client, "sqs", "2012-11-05", user_ak, q_params)
            assert r_query.status_code in (400, 403), f"Query {op} expected 400/403, got {r_query.status_code}: {r_query.text}"

            # Without decoy, explicit Deny on QueueUrl returns 403
            r_deny = _signed_sqs_json(client, user_ak, op, {"QueueUrl": denied_url, **extra})
            assert r_deny.status_code == 400 and "AccessDenied" in r_deny.text or r_deny.status_code == 403

        # CreateQueue / GetQueueUrl reject decoy QueueUrl
        for op in ("CreateQueue", "GetQueueUrl"):
            r_decoy_url = _signed_sqs_json(
                client, user_ak, op, {"QueueName": "w15-new-q", "QueueUrl": allowed_url}
            )
            assert r_decoy_url.status_code == 400

        # Missing QueueUrl on queue-url action rejected 400
        assert _signed_sqs_json(client, user_ak, "PurgeQueue", {}).status_code == 400

        # Non-string JSON QueueUrl / QueueName rejected 400
        assert _signed_sqs_json(client, user_ak, "PurgeQueue", {"QueueUrl": 123}).status_code == 400
        assert _signed_sqs_json(client, user_ak, "GetQueueUrl", {"QueueName": ["bad"]}).status_code == 400

        # Double-encoded %252e%252e in QueueUrl path rejected 400
        bad_qurl = f"http://127.0.0.1:8000/{ACCT}/%252e%252e"
        assert (
            _signed_sqs_json(client, user_ak, "GetQueueAttributes", {"QueueUrl": bad_qurl}).status_code == 400
        )
        assert (
            _signed_query(
                client, "sqs", "2012-11-05", user_ak, {"Action": "GetQueueAttributes", "QueueUrl": bad_qurl}
            ).status_code
            == 400
        )

        # ListQueues ignores decoys
        r_lq = _signed_sqs_json(client, user_ak, "ListQueues", {"QueueUrl": denied_url})
        assert r_lq.status_code == 200, r_lq.text


def test_wave15_sns_wire_proxy_redaction_endpoint_and_publish_gating(sim_env):
    _, full_ak, _ = _create_user_with_policy(
        "w15-sns-wire-sec",
        "FullSns",
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sns:*", "Resource": "*"}]},
    )
    _, sms_only_ak, _ = _create_user_with_policy(
        "w15-sns-sms-only",
        "SmsOnly",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sns:SetSMSAttributes",
                    "Resource": f"arn:aws:sns:{REGION}:{ACCT}:*",
                }
            ],
        },
    )

    with TestClient(app) as client:
        pa_arn = client.post(
            "/api/services/sns/platform-applications",
            headers=ROOT_HEADERS,
            json={
                "name": "w15-redact-app",
                "platform": "GCM",
                "platformCredential": FAKE_PUSH_CRED,
                "platformPrincipal": FAKE_PUSH_PRINCIPAL,
            },
        ).json()["platformApplicationArn"]
        t_arn = client.post(
            "/api/services/sns/topics",
            headers=ROOT_HEADERS,
            json={"name": "w15-pub-topic"},
        ).json()["topicArn"]

        # ListPlatformApplications & GetPlatformApplicationAttributes redact secrets on wire proxy
        r_list_pa = _signed_query(
            client, "sns", "2010-03-31", full_ak, {"Action": "ListPlatformApplications"}
        )
        assert r_list_pa.status_code == 200, r_list_pa.text
        assert "PlatformCredential" not in r_list_pa.text
        assert "PlatformPrincipal" not in r_list_pa.text
        assert FAKE_PUSH_CRED not in r_list_pa.text
        assert FAKE_PUSH_PRINCIPAL not in r_list_pa.text

        r_get_pa = _signed_query(
            client,
            "sns",
            "2010-03-31",
            full_ak,
            {"Action": "GetPlatformApplicationAttributes", "PlatformApplicationArn": pa_arn},
        )
        assert r_get_pa.status_code == 200, r_get_pa.text
        assert "PlatformCredential" not in r_get_pa.text
        assert "PlatformPrincipal" not in r_get_pa.text
        assert FAKE_PUSH_CRED not in r_get_pa.text
        assert FAKE_PUSH_PRINCIPAL not in r_get_pa.text

        # Publish with BOTH TargetArn and TopicArn -> 400
        r_both = _signed_query(
            client,
            "sns",
            "2010-03-31",
            full_ak,
            {
                "Action": "Publish",
                "TargetArn": f"arn:aws:sns:{REGION}:{ACCT}:endpoint/GCM/w15-redact-app/ep1",
                "TopicArn": t_arn,
                "Message": "hi",
            },
        )
        assert r_both.status_code == 400

        # Duplicate and blank EndpointArn -> 400; invalid/wildcard/cross-account -> 400
        good_ep = f"arn:aws:sns:{REGION}:{ACCT}:endpoint/GCM/w15-redact-app/ep1"
        r_dup_ep = _signed_query(
            client,
            "sns",
            "2010-03-31",
            full_ak,
            [
                ("Action", "GetEndpointAttributes"),
                ("EndpointArn", good_ep),
                ("EndpointArn", good_ep),
            ],
        )
        assert r_dup_ep.status_code == 400
        r_blank_ep = _signed_query(
            client,
            "sns",
            "2010-03-31",
            full_ak,
            {"Action": "GetEndpointAttributes", "EndpointArn": "   "},
        )
        assert r_blank_ep.status_code == 400
        for ep_act in ("GetEndpointAttributes", "SetEndpointAttributes", "DeleteEndpoint"):
            for bad_ep in (
                f"arn:aws:sns:{REGION}:{ACCT}:endpoint/GCM/w15-redact-app/*",
                f"arn:aws:sns:{REGION}:999999999999:endpoint/GCM/w15-redact-app/ep1",
                f"arn:aws:sns:us-west-2:{ACCT}:endpoint/GCM/w15-redact-app/ep1",
            ):
                r_bad_ep = _signed_query(
                    client, "sns", "2010-03-31", full_ak, {"Action": ep_act, "EndpointArn": bad_ep}
                )
                assert r_bad_ep.status_code == 400, f"{ep_act} {bad_ep}: {r_bad_ep.status_code}"

        # Decoy TopicArn ignored on SetSMSAttributes (even malformed value doesn't override resource)
        r_sms = _signed_query(
            client,
            "sns",
            "2010-03-31",
            sms_only_ak,
            {
                "Action": "SetSMSAttributes",
                "TopicArn": "arn:aws:sns:us-east-1:999999999999:decoy",
                "attributes.entry.1.key": "DefaultSMSType",
                "attributes.entry.1.value": "Transactional",
            },
        )
        assert r_sms.status_code == 200, r_sms.text


def test_wave15_secondary_list_gating_and_low_hardening(sim_env):
    sqs_list_only_arn, _, _ = _create_user_with_policy(
        "w15-sqs-list-only",
        "ListQueuesOnly",
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sqs:ListQueues", "Resource": "*"}]},
    )
    sns_list_only_arn, _, _ = _create_user_with_policy(
        "w15-sns-topics-list-only",
        "ListTopicsOnly",
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*"}]},
    )

    with TestClient(app) as client:
        # Create tagged queue & topic (verify TagQueue / TagResource CloudTrail events with trace_id)
        cq = client.post(
            "/api/services/sqs/queues",
            headers=ROOT_HEADERS,
            json={
                "queueName": "w15-sec-q",
                "policy": {"Version": "2012-10-17", "Statement": []},
                "tags": {"env": "sec"},
            },
        )
        assert cq.status_code == 200, cq.text
        ct = client.post(
            "/api/services/sns/topics",
            headers=ROOT_HEADERS,
            json={"name": "w15-sec-t", "displayName": "Secret Display", "tags": [{"Key": "env", "Value": "sec"}]},
        )
        assert ct.status_code == 200, ct.text

        events = list_events(limit=200)
        tag_q_ev = [e for e in events if e.get("eventSource") == "sqs.amazonaws.com" and e.get("eventName") == "TagQueue"]
        tag_t_ev = [e for e in events if e.get("eventSource") == "sns.amazonaws.com" and e.get("eventName") == "TagResource"]
        assert tag_q_ev and tag_q_ev[0].get("decision") == "ALLOWED" and tag_q_ev[0].get("traceId")
        assert tag_t_ev and tag_t_ev[0].get("decision") == "ALLOWED" and tag_t_ev[0].get("traceId")

        # GET /queues with sqs:GetQueueAttributes denied omits secondary fields
        lq = client.get("/api/services/sqs/queues", headers=_headers(sqs_list_only_arn))
        assert lq.status_code == 200, lq.text
        item_q = next(q for q in lq.json()["queues"] if q["queueName"] == "w15-sec-q")
        assert item_q["policy"] is None
        assert item_q["redrivePolicy"] is None
        assert item_q["attributes"] is None
        assert item_q["approximateNumberOfMessages"] is None

        # GET /topics with sns:GetTopicAttributes & sns:ListSubscriptionsByTopic denied omits secondary fields
        lt = client.get("/api/services/sns/topics", headers=_headers(sns_list_only_arn))
        assert lt.status_code == 200, lt.text
        item_t = next(t for t in lt.json()["topics"] if t["topicName"] == "w15-sec-t")
        assert item_t["displayName"] is None
        assert item_t["subscriptionCount"] is None
        assert item_t["subscriptionsConfirmed"] is None
        assert item_t["subscriptionsPending"] is None

        # Invalid {queue_name} / {topic_name} (*) -> 400 on routes
        assert client.get("/api/services/sqs/queues/*", headers=ROOT_HEADERS).status_code == 400
        assert client.put("/api/services/sqs/queues/*", headers=ROOT_HEADERS, json={"delaySeconds": 1}).status_code == 400
        assert client.delete("/api/services/sqs/queues/*", headers=ROOT_HEADERS).status_code == 400
        assert client.get("/api/services/sqs/queues/*/tags", headers=ROOT_HEADERS).status_code == 400
        assert client.put("/api/services/sqs/queues/*/tags", headers=ROOT_HEADERS, json={"tags": []}).status_code == 400
        assert client.get("/api/services/sqs/queues/*/dead-letter-sources", headers=ROOT_HEADERS).status_code == 400
        assert client.post("/api/services/sqs/queues/*/messages", headers=ROOT_HEADERS, json={"messageBody": "x"}).status_code == 400
        assert client.get("/api/services/sqs/queues/*/messages", headers=ROOT_HEADERS).status_code == 400
        assert client.post("/api/services/sqs/queues/*/messages/delete", headers=ROOT_HEADERS, json={"receiptHandle": "r"}).status_code == 400
        assert client.post("/api/services/sqs/queues/*/purge", headers=ROOT_HEADERS).status_code == 400

        assert client.get("/api/services/sns/topics/*", headers=ROOT_HEADERS).status_code == 400
        assert client.put("/api/services/sns/topics/*", headers=ROOT_HEADERS, json={"displayName": "x"}).status_code == 400
        assert client.delete("/api/services/sns/topics/*", headers=ROOT_HEADERS).status_code == 400
        assert client.get("/api/services/sns/topics/*/tags", headers=ROOT_HEADERS).status_code == 400
        assert client.put("/api/services/sns/topics/*/tags", headers=ROOT_HEADERS, json={"tags": []}).status_code == 400
        assert client.post("/api/services/sns/topics/*/subscriptions", headers=ROOT_HEADERS, json={"protocol": "email", "endpoint": "a@b.com"}).status_code == 400
        assert client.post("/api/services/sns/topics/*/publish", headers=ROOT_HEADERS, json={"message": "x"}).status_code == 400

        # Out-of-range POST /queues values rejected 400 (instead of clamping)
        assert (
            client.post("/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": "w15-oor-ret", "messageRetentionPeriod": 10}).status_code
            == 400
        )
        assert (
            client.post("/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": "w15-oor-delay", "delaySeconds": 901}).status_code
            == 400
        )
        assert (
            client.post("/api/services/sqs/queues", headers=ROOT_HEADERS, json={"queueName": "w15-oor-mrc", "maxReceiveCount": 1001}).status_code
            == 400
        )

        # Trimmed duplicate tag keys -> 400 in both SQS and SNS
        assert (
            client.post(
                "/api/services/sqs/queues",
                headers=ROOT_HEADERS,
                json={"queueName": "w15-trim-dup-q", "tags": [{"Key": "env", "Value": "1"}, {"Key": " env ", "Value": "2"}]},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/sns/topics",
                headers=ROOT_HEADERS,
                json={"name": "w15-trim-dup-t", "tags": [{"Key": "env", "Value": "1"}, {"Key": " env ", "Value": "2"}]},
            ).status_code
            == 400
        )
