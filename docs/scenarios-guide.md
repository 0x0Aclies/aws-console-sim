# Practice Labs & Scenarios Guide

Scenarios live as declarative JSON manifests in `backend/scenarios/*.json`. Loading a scenario fully resets Moto and SQLite runtime tables (including `iam_boundaries`, while preserving saved snapshots), seeds the exact starting misconfiguration, and grades completion strictly against **live simulator state and the IAM Policy Engine** — never hardcoded UI clicks. Therefore, solving a lab via the Console UI, JSON editor, CloudShell, or external `aws` CLI all pass identically.

## Manifest Structure
Each objective accepts either a single `"check": { ... }` object or a `"checks": [ ... ]` list (evaluated together in `backend/app/scenarios.py`).

```json
{
  "id": "my-new-lab",
  "title": "Human-readable title",
  "difficulty": "Beginner | Intermediate | Advanced",
  "category": "Category label",
  "estimatedMinutes": 15,
  "services": ["IAM", "S3"],
  "region": "us-east-1",
  "activePrincipal": "arn:aws:iam::123456789012:root",
  "briefing": "Realistic problem statement without spoilers",
  "seed": {
    "policies": [],
    "users": [],
    "groups": [],
    "roles": [],
    "s3AccountBpa": {},
    "buckets": [],
    "kmsKeys": [],
    "vpcs": [],
    "sqsQueues": [],
    "snsTopics": [],
    "snsSubscriptions": [],
    "lambdaFunctions": [],
    "apiGateways": [],
    "dynamoTables": [],
    "ssmParameters": [],
    "cwLogGroups": [],
    "cwAlarms": [],
    "ecrRepos": [],
    "ecrRepoPolicy": []
  },
  "objectives": [
    {
      "id": "obj-1",
      "title": "Short objective title",
      "description": "What end state must be true",
      "hints": ["Gentle nudge", "Specific concept", "Exact CLI/UI hint"],
      "check": { "type": "iam_access", "...": "..." }
    }
  ],
  "solutionNotes": "Why this fix matches AWS best practice",
  "solutionSteps": ["Step 1", "Step 2"]
}
```

## Additional Seed Aliases (`_apply_seed`)
- `iamGroups` is accepted as an alias for `groups` (both lists are seeded in order); `users[].Groups` adds users to groups after group creation.
- `ecrRepositories` is accepted as an alias for `ecrRepos`; `ecrRepoPolicy` accepts either a single policy object or a list.

## Supported Declarative Check Types (`backend/app/scenarios.py`)
| `type` | Purpose | Key Fields | Behavior Notes |
|---|---|---|---|
| `iam_access` | Evaluates live IAM decision (resolves `arn:aws:kms:...:alias/...` to key ARN) | `principalArn`, `action`, `resourceArn`, `expect` (`ALLOWED` \| `IMPLICIT_DENY` \| `EXPLICIT_DENY`) **or** `expectIn` (list of allowed decisions, e.g., `["IMPLICIT_DENY", "EXPLICIT_DENY"]`), `anonymous`, `context`, `region` | Runs with `source="scenario-check"`, `record_trace=False`, `allow_root_implicit=False` |
| `sts_assume_role` | Evaluates role trust policy | `callerArn`, `roleArn`, `externalId`, `expect`, `context` | Runs with `source="scenario-check"`, `record_trace=False` |
| `s3_bpa_all_enabled` | Verifies all 4 bucket-level S3 BPA flags (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) are `true` | `bucket`, `region` | Fails if no Public Access Block is configured |
| `s3_policy_not_public` | Ensures `is_bucket_policy_public(doc)` is `False` | `bucket`, `region` | Passes (`True`) when no bucket policy exists (`ClientError`) |
| `vpc_public_route_to_igw` | Checks subnet's route table (or main RTB if no explicit association) has `0.0.0.0/0` → attached IGW | `subnetName`, `region` | Matches subnet by `tag:Name` |
| `sg_ingress_port` | Checks security group ingress rule presence/absence (handles `-1` all-traffic rules) | `groupName`, `protocol`, `port`, `expectAllowed`, `forbidCidr0`, `region` | Matches SG by `group-name` |
| `sns_sqs_subscription` | Verifies an SQS-protocol subscription links the target SNS topic and SQS queue ARN | `topicName` (or `topicArn`), `queueName` (or `queueArn`), `region` | Resolves queue ARN via `sqs.get_queue_attributes` when omitted |
| `apigw_method_lambda_integration` | Verifies an API Gateway REST method has an integration targeting a Lambda function | `apiName` (or `apiId`), `path`, `httpMethod`, `functionName`, `allowedTypes` (default `["AWS_PROXY", "AWS"]`), `region` | Matches `:function:{name}` or `functions/{name}` in integration URI |
| `apigw_stage_exists` | Verifies a deployed stage exists on a REST API | `apiName` (or `apiId`), `stageName` (default `"prod"`), `region` | Queries `apigateway.get_stages` |
| `cw_alarm_exists` | Verifies a valid CloudWatch metric alarm matching optional filters | `alarmName`, `namespace`, `metricName`, `minThreshold`, `stateValue`, `region` | Requires `ComparisonOperator`, `EvaluationPeriods >= 1`, and `Period > 0` |
| `s3_account_bpa_flag` | Verifies account-level S3 BPA flag(s) via `s3control` (`us-east-1`) | `flags` (dict of flag → bool) **or** `flag` + `expect` | Compares configured account-level flags (defaults absent config to `false`) |
| `iam_user_has_group_permission` | Verifies an IAM user inherits `action` on `resourceArn` via IAM User Group membership (not direct user policies) | `userName`, `action`, `resourceArn`, `forbidDirectUserGrant` (default `true`), `forbidInlineUserPolicies` (default `false`), `region` | Evaluates non-group policies first when `forbidDirectUserGrant=true`, then full policy set including groups |
| `eventbridge_rule_pattern` | Verifies an EventBridge rule exists, matches expected state, and includes target pattern entries | `ruleName`, `eventBusName` (default `"default"`), `state`, `patternIncludes` | Evaluates rule JSON event pattern on the target bus |
| `eventbridge_rule_target_sqs` | Verifies an SQS queue is attached as a target of an EventBridge rule | `ruleName`, `eventBusName` (default `"default"`), `queueName` (or `queueArn`) | Resolves queue ARN via SQS when omitted |
| `cw_metric_filter_exists` | Verifies a CloudWatch Logs metric filter exists on a log group with expected pattern/metric | `logGroupName`, `filterName`, `patternContains`, `metricNamespace`, `metricName` | Queries `logs.describe_metric_filters` |
| `cw_log_group_retention` | Verifies a CloudWatch log group has bounded retention `<= maxDays` | `logGroupName`, `maxDays` | Fails if retention is `Never expire` (`None`) or exceeds `maxDays` |
| `cfn_stack_complete` | Verifies a CloudFormation stack reached `CREATE_COMPLETE` or `UPDATE_COMPLETE` | `stackName` | Queries `cloudformation.describe_stacks` |
| `s3_bucket_exists` | Verifies an S3 bucket exists | `bucket` | Checks `s3.head_bucket` |
| `sqs_queue_exists` | Verifies an SQS queue exists | `queueName` | Checks `sqs.get_queue_url` |

## Built-In Labs & Challenges (`23` total: `9` Guided Labs, `14` Challenges)
Scenarios are split cleanly by `"kind": "lab"` (inline numbered `solutionSteps` shown in the Lab Hub and Active Lab drawer) and `"kind": "challenge"` (progressive hints persisted across reloads; solution hidden behind an explicit reveal confirmation modal).

| ID | Kind | Title | Difficulty | Category | Est. | Services |
|---|---|---|---|---|---:|---|
| `01-lock-down-public-s3` | Challenge | Lock Down a Public S3 Bucket | Beginner | Storage & Security | 10 min | S3, IAM |
| `02-least-privilege-iam` | Challenge | Least-Privilege IAM Policy Fix | Beginner | Identity & Access Management | 12 min | IAM, S3 |
| `03-debug-explicit-deny` | Challenge | Debug an Explicit Deny | Intermediate | IAM Troubleshooting | 15 min | IAM, S3 |
| `04-vpc-sg-connectivity` | Challenge | Fix VPC & Security Group Connectivity | Intermediate | Networking | 15 min | VPC, EC2 |
| `05-kms-cross-role-access` | Challenge | KMS Key Policy & Cross-Role Access | Advanced | Cryptography & IAM | 20 min | KMS, IAM, STS |
| `06-sns-sqs-fanout` | Guided Lab | Wire Up SNS-to-SQS Fan-Out | Beginner | Messaging & Integration | 10 min | SNS, SQS |
| `07-lambda-api-gateway` | Guided Lab | Integrate Lambda with API Gateway | Intermediate | Serverless | 15 min | Lambda, API Gateway, IAM |
| `08-dynamodb-least-privilege` | Challenge | Scope DynamoDB IAM Least Privilege | Intermediate | IAM & Databases | 15 min | DynamoDB, IAM |
| `09-ssm-cmk-secrets-access` | Challenge | Fix SSM SecureString & KMS Decrypt Access | Intermediate | Cryptography & Configuration | 15 min | SSM, KMS, IAM |
| `10-cloudwatch-alarm-incident` | Challenge | Create a Checkout Error Alarm | Beginner | Observability | 10 min | CloudWatch |
| `11-ecr-repo-policy-lockdown` | Challenge | Fix & Lock Down an ECR Repository Policy | Advanced | Containers & Security | 20 min | ECR, IAM |
| `12-iam-group-account-bpa` | Challenge | IAM Group Access & Account S3 BPA | Intermediate | IAM & Storage Governance | 15 min | IAM, S3 |
| `13-eventbridge-sqs-routing` | Guided Lab | Route Order Events via EventBridge to SQS | Intermediate | Application Integration | 12 min | EventBridge, SQS |
| `14-cloudwatch-logs-metric-filter-alarm` | Guided Lab | Build a CloudWatch Log Metric Filter & Error Alarm | Intermediate | Observability | 15 min | CloudWatch |
| `15-cloudformation-s3-sqs-stack` | Guided Lab | Deploy an S3 + SQS Stack with CloudFormation | Intermediate | Infrastructure as Code | 15 min | CloudFormation, S3, SQS |
| `16-rds-subnet-param-db-lab` | Guided Lab | Provision an RDS PostgreSQL Instance with Subnet & Parameter Groups | Intermediate | Databases & Networking | 15 min | RDS, VPC |
| `17-sqs-dlq-redrive-lab` | Guided Lab | Build a Resilient SQS Queue with Dead-Letter Queue (DLQ) | Intermediate | Messaging & Integration | 12 min | SQS |
| `18-dynamodb-ttl-pitr-gsi-lab` | Guided Lab | Configure DynamoDB Table with GSI, TTL & PITR | Intermediate | Databases | 15 min | DynamoDB |
| `19-billing-budget-alerts-lab` | Guided Lab | Set Up Monthly AWS Cost Budgets & Threshold Alerts | Beginner | Billing & Cost Management | 10 min | Billing, Budgets |
| `20-rds-snapshot-iam-challenge` | Challenge | Back Up Unprotected RDS & Enforce Least-Privilege Access | Intermediate | Databases & Security | 15 min | RDS, IAM |
| `21-sqs-sns-filter-challenge` | Challenge | Fix Filtered SNS-to-SQS Order Routing | Intermediate | Messaging & Integration | 15 min | SNS, SQS |
| `22-dynamodb-partiql-access-challenge` | Challenge | Debug DynamoDB PartiQL Access Denied | Advanced | Databases & Security | 20 min | DynamoDB, IAM |
| `23-billing-budget-iam-challenge` | Challenge | Delegate Read-Only Budget & Cost Explorer Access to Dev Lead | Intermediate | Billing & Security | 15 min | Billing, Budgets, IAM |

## Console UX (`/scenarios`)
The **Practice Labs & Scenarios** page (`frontend/src/pages/scenarios/ScenariosPage.tsx`) supports filtering by **search text** (`title`, `service`, or `category`) and **difficulty** (`All difficulties`, `Beginner`, `Intermediate`, `Advanced`), shows matching counts with a **Clear filters** empty-state action, reports errors cleanly if **Reveal Solution** fails, and provides **`Close lab`** / **`Close & reset environment`** actions backed by `POST /api/scenarios/close` (also available in `LabChecklistPanel.tsx`).

## Authoring & Verifying a New Lab
1. Add `backend/scenarios/13-your-lab.json`.
2. Add a pytest case in `backend/tests/test_scenarios.py` that asserts:
   - Loading the fresh seed **fails** `check_scenario(...)["allPassed"]`.
   - Applying the intended fix via `boto3` (or API) **passes** every objective (`allPassed is True`).
   - Calling `full_reset(seed=True)` restores the clean baseline.
3. Run:
   ```bash
   cd backend && ./.venv/bin/python -m pytest tests/test_scenarios.py -v
   ```
