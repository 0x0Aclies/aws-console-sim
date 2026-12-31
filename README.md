# aws-console-sim

[![CI](https://github.com/0x0Aclies/aws-console-sim/actions/workflows/ci.yml/badge.svg)](https://github.com/0x0Aclies/aws-console-sim/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A local AWS Management Console simulator for practicing IAM, networking, serverless, storage, messaging, databases, and billing without an AWS account or any risk of spending money.

The UI is built with React, TypeScript, and AWS Cloudscape Design System so it looks and behaves like the real console. Behind it sits a FastAPI server that enforces IAM policies (including explicit denies, permission boundaries, trust policies, and S3 Block Public Access), logs events to CloudTrail, and forwards allowed requests to a local Moto (`5.2.7`) server. Both the browser UI and external `aws` CLI / `boto3` calls hit the same backend and share the same state.

Everything binds to `127.0.0.1` and runs with a fake account (`123456789012`) and fake keys (`test` / `test`). It never reads your host `~/.aws` credentials.

## What's in it

The console UI shows **26 implemented services** (preview-only placeholders are hidden from the UI):

- **Live (18):** IAM, STS, KMS, IAM Policy Simulator, S3, CloudTrail, Practice Labs, Snapshots & Reset, DynamoDB, SQS, SNS, EventBridge, CloudWatch, Secrets Manager, Systems Manager (Parameter Store), CloudFormation, Route 53, and Cognito. Backed by Moto state with IAM enforcement and CloudTrail logging.
- **Modeled (8):** EC2, VPC, Lambda, API Gateway, RDS, ECS, ECR, and Billing & Cost Management. Real API state and IAM checks, but without a hypervisor, real packet forwarding, container runtime, or live database engine. Billing runs live Moto Budgets with `$0.00` modeled Cost Explorer and bills.

There's also an embedded **CloudShell** (`xterm.js`), an **IAM Policy Simulator** that prints step-by-step decision traces, and **snapshots/reset** so you can export or wipe the sandbox cleanly.

## Running it

### Local dev

Requires Python 3.11+ and Node 18+.

```bash
chmod +x scripts/*.sh
./scripts/start.sh
```

- Console UI: `http://127.0.0.1:5173`
- Backend / AWS endpoint: `http://127.0.0.1:8000`
- Moto (internal): `http://127.0.0.1:5000`

Stop with `./scripts/stop.sh`. If port `8000` is already busy, pass `BACKEND_PORT=18000 SIM_BACKEND_URL=http://127.0.0.1:18000` (and matching `MOTO_PORT` / `FRONTEND_PORT`). You can also override allowed CORS / CloudShell WebSocket origins with `SIM_ALLOWED_ORIGINS` (comma-separated; wildcards `*` are rejected).

### Docker Compose

Runs the CloudShell in an isolated container with dropped capabilities and keeps Moto on an internal-only Docker network:

```bash
./scripts/start.sh --docker
```

- Console UI: `http://127.0.0.1:8080`
- Backend / AWS endpoint: `http://127.0.0.1:8000`

Stop with `./scripts/stop.sh --docker`.

## Using the AWS CLI against it

```bash
export AWS_ENDPOINT_URL=http://127.0.0.1:8000
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE=/dev/null
export AWS_SHARED_CREDENTIALS_FILE=/dev/null

aws s3 ls
aws iam list-users
aws ec2 describe-vpcs
aws dynamodb list-tables
aws rds describe-db-instances
aws sqs list-queues
aws sns list-topics
aws budgets describe-budgets --account-id 123456789012
aws ce get-cost-and-usage --time-period Start=2026-12-01,End=2027-01-01 --granularity MONTHLY --metrics UnblendedCost
```

To test IAM denial from the CLI, create an access key for an IAM user in **IAM → Users → Security Credentials** and export that key instead of `test` / `test`. Unknown or inactive keys fail closed as `anonymous`, and the wire proxy ignores the console's `X-Sim-Principal-Arn` header.

> Note: raw `aws s3control` CLI rewrites local IP URLs into `<account-id>.127.0.0.1`, which won't resolve locally. Use the Console UI or a `boto3` `before-send.s3-control.*` hook (see `backend/app/moto_client.py`).

## Guided Labs & Challenges

There are **23 built-in scenarios** on `/scenarios`, split into two tabs:

- **Guided Labs (9):** Hands-on builds with visible, numbered **solution steps** in both the Lab Hub and the Active Lab drawer so you can walk through a service step by step.
- **Challenges (14):** Realistic misconfigurations and least-privilege tasks with **progressive hints** (saved in SQLite so they survive reloads). Solutions stay hidden behind a confirmation modal until you choose to reveal them.

Grading checks the real Moto/IAM state rather than UI clicks, so solving a lab through the console, JSON editor, CloudShell, or `aws` CLI all pass the same way.

### Guided Labs (9)
| ID | Title | Difficulty | Services |
|---|---|---|---|
| `06-sns-sqs-fanout` | Wire Up SNS-to-SQS Fan-Out | Beginner | SNS, SQS |
| `07-lambda-api-gateway` | Integrate Lambda with API Gateway | Intermediate | Lambda, API Gateway, IAM |
| `13-eventbridge-sqs-routing` | Route Order Events via EventBridge to SQS | Intermediate | EventBridge, SQS |
| `14-cloudwatch-logs-metric-filter-alarm` | Build a CloudWatch Log Metric Filter & Error Alarm | Intermediate | CloudWatch |
| `15-cloudformation-s3-sqs-stack` | Deploy an S3 + SQS Stack with CloudFormation | Intermediate | CloudFormation, S3, SQS |
| `16-rds-subnet-param-db-lab` | Provision an RDS PostgreSQL Instance with Subnet & Parameter Groups | Intermediate | RDS, VPC |
| `17-sqs-dlq-redrive-lab` | Build a Resilient SQS Queue with Dead-Letter Queue (DLQ) | Intermediate | SQS |
| `18-dynamodb-ttl-pitr-gsi-lab` | Configure DynamoDB Table with GSI, TTL & PITR | Intermediate | DynamoDB |
| `19-billing-budget-alerts-lab` | Set Up Monthly AWS Cost Budgets & Threshold Alerts | Beginner | Billing, Budgets |

### Challenges (14)
| ID | Title | Difficulty | Services |
|---|---|---|---|
| `01-lock-down-public-s3` | Lock Down a Public S3 Bucket | Beginner | S3, IAM |
| `02-least-privilege-iam` | Least-Privilege IAM Policy Fix | Beginner | IAM, S3 |
| `03-debug-explicit-deny` | Debug an Explicit Deny | Intermediate | IAM, S3 |
| `04-vpc-sg-connectivity` | Fix VPC & Security Group Connectivity | Intermediate | VPC, EC2 |
| `05-kms-cross-role-access` | KMS Key Policy & Cross-Role Access | Advanced | KMS, IAM, STS |
| `08-dynamodb-least-privilege` | Scope DynamoDB IAM Least Privilege | Intermediate | DynamoDB, IAM |
| `09-ssm-cmk-secrets-access` | Fix SSM SecureString & KMS Decrypt Access | Intermediate | SSM, KMS, IAM |
| `10-cloudwatch-alarm-incident` | Create a Checkout Error Alarm | Beginner | CloudWatch |
| `11-ecr-repo-policy-lockdown` | Fix & Lock Down an ECR Repository Policy | Advanced | ECR, IAM |
| `12-iam-group-account-bpa` | IAM Group Access & Account S3 BPA | Intermediate | IAM, S3 |
| `20-rds-snapshot-iam-challenge` | Back Up Unprotected RDS & Enforce Least-Privilege Access | Intermediate | RDS, IAM |
| `21-sqs-sns-filter-challenge` | Fix Filtered SNS-to-SQS Order Routing | Intermediate | SNS, SQS |
| `22-dynamodb-partiql-access-challenge` | Debug DynamoDB PartiQL Access Denied | Advanced | DynamoDB, IAM |
| `23-billing-budget-iam-challenge` | Delegate Read-Only Budget & Cost Explorer Access to Dev Lead | Intermediate | Billing, Budgets, IAM |

You can add your own scenario by dropping a JSON file into `backend/scenarios/` — see [docs/scenarios-guide.md](docs/scenarios-guide.md).

## Project layout

```
backend/
  app/
    routers/       FastAPI endpoints per AWS service
    aws_proxy.py   SigV4 wire-protocol proxy for CLI/boto3 traffic
    iam_engine.py  IAM policy evaluator + decision traces
    scenarios.py   Seed loader, progressive hints, live-state grader
  scenarios/       23 JSON lab & challenge manifests
  tests/           Pytest suites (unit, parity, IAM, scenarios)
frontend/
  src/
    pages/         Cloudscape UI pages per service
    components/    Shell, sidebar, CloudShell, lab drawer, policy trace
    state/         Region, principal, theme, active scenario context
docs/              Architecture, API reference, IAM notes, testing log
scripts/           start.sh / stop.sh helpers
```

## Tests

```bash
cd backend && .venv/bin/python -m pytest -v
cd frontend && npx tsc --noEmit && npm run build
```

## Docs

- [docs/design.md](docs/design.md) — architecture and Moto tradeoffs
- [docs/api-reference.md](docs/api-reference.md) — REST and wire-proxy endpoints
- [docs/iam-engine.md](docs/iam-engine.md) — evaluation rules and edge cases
- [docs/scenarios-guide.md](docs/scenarios-guide.md) — authoring labs and challenges
- [docs/service-catalog.md](docs/service-catalog.md) — all 42 services and limits
- [docs/testing-and-audits.md](docs/testing-and-audits.md) — test runs and security notes
- [CHANGELOG.md](CHANGELOG.md) — version history

## License

Released under the [MIT License](LICENSE).

## Known limits

Moto `5.2.7` doesn't implement everything (for example `budgets.update_budget`, `ce.get_cost_forecast`, `cur`, `rds` option groups, `sqs.start_message_move_task`, or real Lambda/EC2/RDS execution). Where an API isn't backed by Moto, the UI labels it honestly as modeled or preview rather than faking persistence.
