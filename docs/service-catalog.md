# Data-Driven AWS Service Catalog & Preview Layer

The console stays both authentic **and** honest by driving the Services mega-menu, Unified Search, and Console Home directly from a single catalog file: `frontend/src/data/servicesCatalog.json`.

**Total catalog entries: 42** (`18 live`, `8 modeled`, `16 preview`).

## Maturity Tiers
| Tier | Count | Badge | Meaning | Services (exact catalog names) |
|---|---:|---|---|---|
| `live` | 18 | Green (`Live`) | Backed by Moto `5.2.7` + FastAPI IAM enforcement + CloudTrail logging | IAM, STS, KMS, IAM Policy Simulator, S3, CloudTrail, Practice Labs, Snapshots & Reset, DynamoDB, SQS, SNS, EventBridge, CloudWatch, Secrets Manager, Systems Manager, CloudFormation, Route 53, Amazon Cognito |
| `modeled` | 8 | Blue (`Modeled`) | Real Moto API/state + IAM enforcement, with documented runtime limits (no kernel packet forwarding, no VM boot, static AST Lambda simulation with no Docker/exec, simulated API Gateway `test-invoke` with no outbound SSRF, metadata-only RDS without live DB engine/VM, state-modeled ECS without container execution, synthetic ECR image manifests without a live Docker registry, Billing with live Moto Budgets + modeled `$0.00` Cost Explorer/bills/local SQLite preferences) | EC2, VPC, Lambda, API Gateway, RDS, ECS, ECR, Billing and Cost Management |
| `preview` | 16 | Grey (`Preview`) | Catalog entry only — **not emulated locally yet**. Routes to shared `ServicePreviewPage` with an explicit Cloudscape info `Alert`, IAM action prefix (e.g., `eks:*`), link to IAM Policy Simulator, and **zero fake Create/Mutate buttons** | Elastic Beanstalk, EFS, S3 Glacier, WAF & Shield, GuardDuty, Security Hub, CloudFront, ElastiCache, EKS, Step Functions, CodePipeline, CodeBuild, Athena, AWS Glue, Amazon Bedrock, SageMaker |

> **Global routing note:** `IAM`, `STS`, `IAM Policy Simulator`, `S3`, `Practice Labs`, `Snapshots & Reset`, `Route 53`, `Billing and Cost Management`, and `CloudFront` (`preview`) are marked `"global": true` in `servicesCatalog.json`. Route 53, Budgets, and Cost Explorer API and wire-proxy calls always target `us-east-1` internally.

## How to Promote a `preview` Service to `live` (or `modeled`)
1. Confirm `moto[server]==5.2.7` supports the service APIs and add any needed action/resource mapping to `backend/app/aws_proxy.py` and `backend/app/iam_collector.py`.
2. Add a backend router under `backend/app/routers/<service>.py` with IAM enforcement and CloudTrail recording, and register it in `backend/app/main.py`.
3. Add snapshot export/import hooks and validation in `backend/app/snapshots.py` (if stateful).
4. Build the React page(s) under `frontend/src/pages/<service>/` and register the route in `frontend/src/App.tsx`.
5. Update the service's entry in `frontend/src/data/servicesCatalog.json` from `"maturity": "preview"` and `"href": "/services/<id>"` to `"maturity": "live"` (or `"modeled"`) and `"href": "/<service>"`.
6. Add `pytest` coverage and a Playwright E2E check in `scripts/e2e_verify.py`.
