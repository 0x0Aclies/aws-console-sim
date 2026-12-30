# AWS Management Console Simulator — Implementation Plan & Roadmap

## Completed v1.0.0 Milestones

### Milestone 1: Environment & Skills Audit
- [x] Read all 5 project skills (`aws-console-ui`, `aws-local-emulation`, `aws-iam-policy-engine`, `aws-sim-scenarios`, `aws-sim-qa`).
- [x] Verify host tooling (`docker` 28.5.2, `docker compose` v2.29.7, `python3` 3.13.12, `node` v24.18.0, `aws-cli` v2.31.35, `jq` 1.8.1, `playwright`).

### Milestone 2: Architecture & Planning
- [x] Write `docs/design.md`.
- [x] Write `docs/plan.md`.

### Milestone 3: Backend (`backend/`)
- [x] `requirements.txt` & Python venv pinned to `moto[server]==5.2.7` (+ `fastapi`, `uvicorn[standard]`, `boto3`, `httpx`, `websockets`, `pydantic`, `python-multipart`, `pytest`, `pytest-asyncio`).
- [x] `app/config.py`, `app/db.py` (SQLite persistence incl. `iam_boundaries` sidecar for Moto `5.2.7`), `app/moto_client.py`.
- [x] `app/iam_engine.py` (strict precedence, wildcards, `NotAction`/`NotResource`, `match_resource`, `is_direct_principal`, `allow_account_delegation`, conditions incl. fail-closed `NotIpAddress`, trust policies, `is_s3_statement_public` across `AWS`/`Federated`/`CanonicalUser`/`Service`, S3 BPA, `matched` flag in decision trace).
- [x] `app/iam_collector.py` (live policy resolution from Moto + SQLite, `is_session_expired`, fail-closed access-key resolution).
- [x] `app/cloudtrail.py` (event recorder + filtered lookup).
- [x] `app/snapshots.py` (deterministic reset + baseline seed + portable v1.0 JSON snapshot export/import with validate-before-reset and route table/SG/IGW/instance preservation).
- [x] `app/scenarios.py` + 5 declarative JSON lab manifests in `backend/scenarios/`.
- [x] `app/aws_proxy.py` (S3-first routing immune to `Action=` smuggling, `X-Sim-Principal-Arn` ignored/stripped, iterative decode/normpath `/moto-api` block, fail-closed auth & BPA checks, `nosniff`/`attachment` active MIME hardening, exact AWS error responses, CloudTrail recording, Moto forwarding).
- [x] `app/cloudshell.py` (WebSocket PTY with strict `Origin` + `principal` `1008` validation, no silent escalation to Root, clamped resize, isolated temp HOME / Docker container).
- [x] All REST routers (`system`, `iam`, `sts`, `s3`, `vpc`, `ec2`, `kms`, `cloudtrail`, `scenarios`).
- [x] `backend/tests/` (`test_iam_engine.py`: 13, `test_scenarios.py`: 6, `test_cloudtrail_and_snapshots.py`: 3, `test_api_and_cli_parity.py`: 8 — **30 total**).

### Milestone 4: Frontend (`frontend/`)
- [x] Vite + React 18 + TypeScript scaffold with Cloudscape Design System, lazy-loaded `ace-builds` (`AceEditorInner` chunk), and `@xterm/xterm` CloudShell.
- [x] `ConsoleContext` (light/dark `applyMode` + WCAG contrast tokens, region, activePrincipal, favorites, flashbar, splitPanel, activeScenario).
- [x] `ConsoleShell` (`TopNavigation`, Services mega-menu from 40-service `servicesCatalog.json`, unified search, region switcher, account menu w/ Switch Role & Reset, collapsible left nav, breadcrumbs, `SplitPanel` w/ CloudShell, IAM Decision Trace, Active Lab Checklist w/ `loadedAt` hint reset).
- [x] Pages: Console Home, IAM (Dashboard, Users, Roles, Policies + JSON editor, Policy Simulator), S3 (Buckets, Detail tabs w/ Objects/Properties/Permissions/BPA/Policy JSON), VPC (VPCs, Subnets, Route Tables, IGWs, SGs, NACLs), EC2 (Instances, Launch Wizard, Volumes, Key Pairs), KMS (Keys, Aliases, Key Policy JSON, Encrypt/Decrypt test), CloudTrail (Event History + Trace Drawer), Scenarios Hub, Snapshots Export/Import, honest `ServicePreviewPage` (30 preview services, zero fake mutating buttons).

### Milestone 5: Docker Compose, Scripts & Docs
- [x] `backend/Dockerfile`, `backend/Dockerfile.moto` (`moto[server]==5.2.7`), `frontend/Dockerfile` + `nginx.conf`, `cloudshell/Dockerfile`.
- [x] `compose.yaml` (`moto_net` internal network vs `app_net`, all host ports strictly bound to `127.0.0.1`, `cloudshell` `cap_drop: [ALL]` + `no-new-privileges:true`).
- [x] `scripts/start.sh`, `scripts/stop.sh`, `scripts/verify.sh`, `scripts/e2e_verify.py`.
- [x] All 9 documentation files verified (`README.md`, `CHANGELOG.md`, `docs/design.md`, `docs/plan.md`, `docs/api-reference.md`, `docs/iam-engine.md`, `docs/scenarios-guide.md`, `docs/service-catalog.md`, `docs/testing-and-audits.md`).

### Milestone 6: Final Verification & Audits
- [x] `helium-tester`: **PASS** (`pytest` **30 passed in 22.11s**; `tsc --noEmit && npm run build` exit `0` in `4.08s`; `docker compose config -q` exit `0`; `scripts/e2e_verify.py` exit `0` — 4/4 CLI parity, 18/18 Playwright routes, `0` page errors, `0` console errors; 8 screenshots saved; live security smokes returned `403`).
- [x] `helium-security-auditor`: **PASS** (zero CRITICAL/HIGH/MEDIUM findings; 1 non-blocking LOW fail-closed note).
- [x] `helium-code-reviewer`: **PASS** (zero stubs, honest Preview tier, lazy Ace chunk, WCAG contrast, modal/error/disposed polish verified).

---

## Completed v1.1.0 Milestones (Wave 2 & 2026 Console Visual Refresh)

### Wave 2 Services & Wire-Protocol Proxy
- [x] Promote **DynamoDB**, **SQS**, **SNS**, and **EventBridge** from `preview` to `live` (`backend/app/routers/{dynamodb,sqs,sns,eventbridge}.py` + frontend pages + wire-proxy mapping).
- [x] Promote **Lambda** and **API Gateway** from `preview` to `modeled` (`backend/app/routers/{lambda_svc,apigateway}.py` + frontend pages + wire-proxy mapping).
- [x] Moto `5.2.7` workarounds: static Python AST Lambda simulation (SQLite `lambda_sources` / `lambda_invocations`, no Docker/exec), simulated API Gateway `test-invoke` (no outbound SSRF), and local EventBridge JSON pattern dispatch + SNS→SQS fan-out (avoiding duplicate SQS delivery).
- [x] Register all 6 Wave 2 services in `GET /api/health` (13 services), `GET /api/dashboard`, and `GET /api/search`.
- [x] Update `reset_runtime_tables()` to clear `lambda_sources` and `lambda_invocations`.
- [x] Update `frontend/src/data/servicesCatalog.json` to **`12 live / 4 modeled / 24 preview` (40 total)**.
- [x] Add `backend/tests/test_wave2_services.py` (4 integration tests).

### 2026 Visual Refresh Redesign & UX
- [x] Switch default theme to neutral dark charcoal (`Mode.Dark` + `Theme.VisualRefresh`, `#0a0a0a` canvas / `#161616` surface / `#0f0f0f` chrome) with Light mode toggle.
- [x] Add `AccessDeniedAlert` diagnostic card with copy action, **Inspect Trace**, and pre-filled **Open Policy Simulator**.
- [x] Add multi-select tables and bottom inspector panes across **EC2 Instances**, **VPC** (all 6 sub-tabs), **KMS**, and **CloudTrail**.
- [x] Sync `eu-north-1` (`Europe (Stockholm)`) into `backend/app/config.py` `SUPPORTED_REGIONS` (verified present in both frontend and backend — `9` supported regions).
- [x] Record final v1.1.0 verification counts in `docs/testing-and-audits.md` (`40 passed in 34.52s`, `18/18` Playwright routes, `4/4` + `6/6` CLI parity).

---

## Completed v1.2.0 Milestones (Wave 3 & Deep Wizard Polish)

### Wave 3 Services & Wire-Protocol Proxy
- [x] Promote **CloudWatch** (`cloudwatch`), **Secrets Manager** (`secrets-manager`), **Systems Manager Parameter Store** (`ssm`), and **CloudFormation** (`cloudformation`) from `preview` to `live` (`backend/app/routers/{cloudwatch,secretsmanager,ssm,cloudformation}.py` + frontend pages + wire-proxy mappings).
- [x] Add **Amazon Cognito** (`cognito`) as `preview` entry in `frontend/src/data/servicesCatalog.json`.
- [x] Support dual JSON + Query wire proxy for CloudWatch (`GraniteServiceVersion20100801.*` + `2010-08-01`), `Logs_20140328.*`, `secretsmanager.*`, `AmazonSSM.*` (with `SecureString` masking & CMK `kms:Decrypt`), and CloudFormation Query `2010-05-15` (with `_CfnSafeLoader` `yaml.SafeLoader` subclass + 256 KB cap).
- [x] Register all 4 Wave 3 services in `GET /api/health` (**17 services**), `GET /api/dashboard`, and `GET /api/search`.
- [x] Update `frontend/src/data/servicesCatalog.json` to **`16 live / 4 modeled / 21 preview` (41 total)**.
- [x] Add `backend/tests/test_wave3_services.py` (6 integration test functions).

### Deep Wave 1 Wizard Polish
- [x] `Ec2LaunchWizard.tsx`: Quick Start OS radio cards (`Amazon Linux` / `Ubuntu` available; `macOS` / `Windows` / `Red Hat` / `Debian` `Preview`) + sticky right-hand **Summary** panel.
- [x] `S3BucketsPage.tsx`: Create Bucket modal radio cards for **Bucket type** and **Namespace**.
- [x] `VpcPage.tsx`: **Filter by VPC** dropdown across VPC sub-resource tabs.
- [x] Finalize post-fix v1.2.0 verification counts in `docs/testing-and-audits.md` (`47 passed in 46.76s`, `18/18` Playwright routes, `4/4` + `5/5` CLI parity).

---

## Completed v1.3.0 Milestones (Wave 4 — Route 53, RDS, ECR, ECS, Cognito)

### Wave 4 Services & Wire-Protocol Proxy
- [x] Promote **Route 53** (`route53`, `global: true`) and **Amazon Cognito** (`cognito`) to `live` (`backend/app/routers/{route53,cognito}.py` + `frontend/src/pages/{route53,cognito}/`).
- [x] Promote **RDS** (`rds`), **ECR** (`ecr`), and **ECS** (`ecs`) to `modeled` (`backend/app/routers/{rds,ecr,ecs}.py` + `frontend/src/pages/{rds,ecr,ecs}/`).
- [x] Add wire-proxy routing and cross-service guards for `route53` (REST XML `/2013-04-01/`), `rds` (Query `Version=2014-10-31`), `ecr` (`AmazonEC2ContainerRegistry_V20150921`), `ecs` (`AmazonEC2ContainerServiceV20141113`), and `cognito-idp` (`AWSCognitoIdentityProviderService`).
- [x] Implement Moto `5.2.7` workarounds in `ecs.py` (container `memory`/`cpu`/`essential` defaults + Fargate auto-subnet selection) and `cognito.py` (`USER_PASSWORD_AUTH` routed to `initiate_auth()` + server-side HMAC-SHA256 `SECRET_HASH`).
- [x] Enforce secret redaction for RDS `masterUserPassword` and Cognito passwords/`ClientSecret`/`SECRET_HASH`/tokens across CloudTrail and `/api/search`.
- [x] Register all 5 Wave 4 services in `GET /api/health` (**22 backend services**), `GET /api/dashboard`, and `GET /api/search`.
- [x] Bump backend FastAPI version to `1.3.0` and update `frontend/src/data/servicesCatalog.json` to **`18 live / 7 modeled / 16 preview` (41 total)**.
- [x] Add `backend/tests/test_wave4_services.py` (8 test functions after security hardening; 55 passed in `v1.3.0`).
- [x] Stamp final post-fix `v1.3.0` verification counts in `docs/testing-and-audits.md` (`55 passed in 60.08s`, `18/18` Playwright routes, `4/4` + `5/5` CLI parity).

---

## Completed v1.4.0 Milestones (Wave 5 — Deep Core Parity & Full-Page Wizards)

### Deep Core Console Extensions
- [x] **IAM User Groups** (`/iam/groups`, `/iam/groups/:groupName`, `/api/services/iam/groups/*`) — CRUD, user membership, attached & inline group policies, real inheritance + explicit deny override in `iam_collector.py`, and dashboard `iamGroups` count.
- [x] **S3 Account-Level BPA & Bucket Lifecycle** — `/s3/settings` (`GET`/`PUT /api/services/s3/account-bpa` via native Moto `5.2.7` `s3control` + `_strip_s3control_account_prefix` host-rewrite hook in `moto_client.py`), and `Management` tab lifecycle rules (`GET`/`PUT`/`DELETE /api/services/s3/buckets/{bucket}/lifecycle`).
- [x] **EC2 Dashboard, EBS Snapshots & Elastic IPs** — `/ec2/dashboard`, `/ec2/snapshots` (owner-filtered to `123456789012` by default to work around Moto `5.2.7` ignoring `OwnerIds`), and `/ec2/elastic-ips`.
- [x] **VPC Dashboard, NAT Gateways & Peering** — `/vpc/dashboard`, `/vpc/nat-gateways` (public & private), and `/vpc/peering` (create/accept/delete).
- [x] **CloudTrail Trails** — `/cloudtrail/trails` (`GET`/`POST`/`DELETE /api/services/cloudtrail/trails`, `POST .../{name}/logging`; modeled trail metadata in Moto while event history stays in SQLite).
- [x] Wire-proxy mappings for `?lifecycle`, `/v20180820/configuration/publicAccessBlock`, IAM `GroupName`, and CloudTrail `Name`.
- [x] Bump FastAPI backend version to **`1.4.0`** (`/api/health` = **22 services**; catalog = **41 total: `18 live / 7 modeled / 16 preview`**).

### 4 Full-Page Multi-Step Creation Wizards
- [x] `/iam/users/create` (`IamCreateUserWizard.tsx`, 3 steps).
- [x] `/iam/roles/create` (`IamCreateRoleWizard.tsx`, 3 steps).
- [x] `/iam/policies/create` (`IamCreatePolicyWizard.tsx`, 2 steps w/ Visual ↔ JSON editor toggle).
- [x] `/kms/keys/create` (`KmsCreateKeyWizard.tsx`, 4 steps).

### Tests & Verification
- [x] Add `backend/tests/test_wave5_deep_parity.py` and Wave 5 security hardening (paginated IAM `?scope=All`, real account-level S3 BPA enforcement, `_enforce_ec2` on VPC sibling routes).
- [x] Stamp final post-fix `v1.4.0` verification counts in `docs/testing-and-audits.md` (`68 passed in 119.51s`, `18/18` Playwright routes, `4/4` CLI parity).

---

## Completed v1.5.0 Milestones (Wave 6 — 12 Practice Labs, v1.5 Snapshots & UX Polish)

- [x] Author 7 new declarative practice labs (`06`–`12` in `backend/scenarios/`) bringing total built-in labs to **12** across Waves 1–5 services.
- [x] Add 6 new scenario check types (`sns_sqs_subscription`, `apigw_method_lambda_integration`, `apigw_stage_exists`, `cw_alarm_exists`, `s3_account_bpa_flag`, `iam_user_has_group_permission`), `iam_access.expectIn`, and Waves 2–5 seeders in `backend/app/scenarios.py`.
- [x] Upgrade `backend/app/snapshots.py` to **`schemaVersion: "1.5"`** covering Waves 1–5 core resources with strict validation caps, `v1.0` backward compatibility, and honest `securityMetadata` / `excludedSensitiveItems` redaction.
- [x] Bump FastAPI backend version to **`1.5.0`** (`backend/app/main.py`).
- [x] Polish `ScenariosPage.tsx` (text search, difficulty `SegmentedControl`, empty-state clear button, **Reveal Solution** error handling) and `SnapshotsPage.tsx` (`v1.5` badge & scope alert).
- [x] Verify backend pytest suite: **`76 passed in 113.63s`** across **8 test files**.
- [x] Final live Playwright & E2E checks for `v1.5.0` stamped in `docs/testing-and-audits.md` (`PASS`, `0` `pageerror`/`console.error`).

---

## Completed v1.6.0 Milestones (Wave 7 — Deep EC2 Console Parity)

- [x] Build 8 new EC2 & Networking pages in `frontend/src/pages/ec2/` (from 122 EC2 reference screenshots): `Instance types`, `Launch templates`, `AMIs`, `Placement groups`, `Network interfaces`, `Load balancers` (+ 3-card `/create` Compare & select LB type with orange-accent SVG diagrams + listener delete), `Target groups` (optional `vpcId`/`protocol`/`port` for `targetType="lambda"`, composite `trackBy`), and `Auto Scaling groups` (merged capacity bounds validation, order-preserving AZ dedupe).
- [x] Add `elbv2` and `autoscaling` routers (`backend/app/routers/elbv2.py`, `autoscaling.py`) to reach **`24` backend services**; bump FastAPI version to **`1.6.0`**.
- [x] Update `Ec2DashboardPage` to **14** resource tiles with honest `ok`/`denied`/`error` states and clickable `"Access denied"` pills linking to `/iam/simulator`; reorganize `ConsoleShell.tsx` EC2 sidebar into 2026 sentence-case groups (`Dashboard`, `Instances`, `Images`, `Elastic Block Store`, `Network & Security`, `Load Balancing`, `Auto Scaling`).
- [x] Add SQLite `ec2_placement_groups` table (wiped on `/api/reset`, `sqlite3.IntegrityError` handling) and native SigV4 XML wire-proxy interception for `Create/Describe/DeletePlacementGroup` (`saxutils.escape`, per-ARN scoping).
- [x] Apply Wave 7 security & IAM hardening: `aws_proxy.py` `form_all` (`keep_blank_values=True`) duplicate/blank key rejection (`400 InvalidParameterValue`), canonical ELBv2 Name → ARN resolution, singular + `.member.*` mixing preservation, `ec2.py` per-ARN placement-group filtering & 300s `describe_instance_types()` TTL cache, `system.py` fail-closed IAM gating on `/api/dashboard` and `/api/search` (`q` `max_length=128`, keyword match `len(q) >= 3`), `elbv2.py` `_ELB_PROTOCOL` `Literal` & `_validate_elbv2_arn`, `autoscaling.py` merged bounds validation, and `cloudtrail.py` `"userdata"` redaction.
- [x] Add `backend/tests/test_wave7_ec2_deep.py` (`13` tests) — full suite **`89 passed in 136.46s (0:02:16)`**; frontend build **`3.84s` (`1441` modules)**; `e2e_verify.py` (`4/4` CLI, `18` routes, `0` errors); live Wave 7 QA & **56-screenshot** UI gallery (`45`–`54` added) verified.

---

## Completed v1.7.0 Milestones (Wave 8 — Deep VPC Console Parity)

- [x] Build 7 new VPC pages in `frontend/src/pages/vpc/` (from 202 VPC reference screenshots; skipped unimplemented Lattice/Verified Access/Network Firewall stubs): `DHCP option sets` (`/vpc/dhcp-options`, w/ `associatedVpcs`), `Managed prefix lists` (`/vpc/prefix-lists`, owner-filtered + curated toggle + per-ARN `ec2:GetManagedPrefixListEntries`), `VPC endpoints` (`/vpc/endpoints`, Gateway default `com.amazonaws.{region}.s3` preserved) & `Endpoint services` (`/vpc/endpoint-services`), `Egress-only internet gateways` (`/vpc/egress-only-igws`, canonical `egressOnlyInternetGatewayId`), `Transit gateways` (`/vpc/transit-gateways`, `transitGatewayArn` + 5 options), `VPN` (`/vpc/customer-gateways`, `/vpc/vpn-gateways` w/ canonical `vpcAttachments`, `/vpc/vpn-connections` w/ `staticRoutesOnly` + VGW/TGW mutual exclusivity), and `Flow logs` (`/vpc/flow-logs`, `iam:PassRole` + ARN/prefix validation).
- [x] Upgrade `VpcDashboardPage.tsx` to authentic 2-column 2026 layout with **16** honest `ok`/`denied`/`error` resource tiles + right rail (`Service health`, `Sandbox attributes`) and clickable *Access denied* pill → `/iam/simulator`.
- [x] Upgrade `VpcPage.tsx` with lifecycle deletes (`VPCs`, `Subnets`, `Route tables`, `IGWs`, `Security groups`, `Network ACLs`), `Create route table`, ownership-verified `Disassociate subnet`, IGW attach/detach, Create SG + Outbound rules tab, full Network ACL create + Inbound/Outbound rule add/delete, IGW `TextFilter`, table `loading` state, actual `tags` tab, `trackBy` on nested tables, and zero `any` types across `frontend/src/pages/vpc/`.
- [x] Reorganize `ConsoleShell.tsx` VPC sidebar into 2026 sentence-case groups (`VPC dashboard`, `Virtual private cloud` incl. `Elastic IPs` cross-link, `Security`, `PrivateLink and Lattice`, `Virtual private network (VPN)`, `Transit gateways`, `Observability`); update `frontend/src/api/client.ts` to parse FastAPI `422` validation `detail` arrays.
- [x] Bump FastAPI backend version to **`1.7.0`** (`backend/app/main.py`; **`24` backend services**, **`41` catalog entries: `18 live / 7 modeled / 16 preview`**).
- [x] Apply Wave 8 security & IAM hardening: `aws_proxy.py` 14 singular VPC ID keys + 14 plural prefixes + `_EC2_VPC_RESOURCE_MAP` multi-member loop; `vpc.py` per-ARN `ec2:GetManagedPrefixListEntries`, `disassociate_route_table` ownership check, dual attach/detach/associate checks, `create_igw` `AttachInternetGateway` audit log, `create_flow_log` validation + `iam:PassRole`, private ASN/SG/endpoint checks, `_raise_vpc_err` across legacy routes; `system.py` 7 fail-closed VPC dashboard counts, 6 new search entries, and Moto tombstone filtering.
- [x] Add `backend/tests/test_wave8_vpc_deep.py` (`7` tests) — full suite **`96 passed in 163.59s (0:02:43)`** across 10 files; frontend build **`4.21s` (`1448` modules)**; security sign-off **`PASS WITH FINDINGS` (0 Critical, 0 High, 0 Medium; 3 non-blocking LOW notes)**; live Wave 8 QA (`8/8` CLI parity, explicit-deny CLI/REST, `0` errors) & **68-screenshot** UI gallery (`55`–`66` added) verified.

---

## Completed v1.8.0 Milestones (Wave 9 — Deep S3 Console Parity)

- [x] Build 3 new S3Control pages in `frontend/src/pages/s3/` (from 87 S3 reference screenshots; skipped unimplemented S3 Files / Table buckets / Vector buckets / Access Grants / Batch Operations stubs): `Access Points` (`/s3/access-points`, Internet & VPC origin, lazy Ace `Permissions` policy editor, `200 hasPolicy: false`), `Multi-Region Access Points` (`/s3/multi-region-access-points`, `us-east-1`), and `Storage Lens` (`/s3/storage-lens`, `us-east-1 (Global)`, JSON config detail pane).
- [x] Upgrade `S3BucketDetailPage.tsx` (modular `BucketPropertiesExtras.tsx` + `BucketPermissionsExtras.tsx` + shared `s3Utils.ts`): Objects (`Show versions` incl. delete markers, `TextFilter`, `Copy`, `Tags`, `Multipart uploads`), Properties (Default encryption `AES256`/`aws:kms`, Bucket tags max 50, Server access logging w/ `grantLogDeliveryAcl`, Static website hosting, Transfer acceleration, Requester pays via SQLite `s3_request_payment` mirror + wire-proxy mirror + delete/reset cleanup), Permissions (Object Ownership + CORS JSON `1..100` rules), Management (Lifecycle rules).
- [x] Reorganize `ConsoleShell.tsx` S3 sidebar into 2026 sentence-case groups (`Buckets`, `Access management and security`, `Storage management and insights`, `Related services`); keep `General purpose buckets` highlighted on `/s3/buckets/:bucket`; zero `any` types across all `frontend/src/pages/s3/`; reset `S3AccountBpaPage.tsx` state on principal switch and `403`.
- [x] Bump FastAPI backend version to **`1.8.0`** (`backend/app/main.py`; **`24` backend services**, **`41` catalog entries: `18 live / 7 modeled / 16 preview`**).
- [x] Apply Wave 9 security & IAM hardening: shared fail-closed `check_s3_public_policy_blocked` (`PutBucketPolicy`, `PutAccessPointPolicy`, `PutMultiRegionAccessPointPolicy`); `_parse_s3_copy_source` enforcing source `s3:GetObject` & rejecting `%2f`/`%5c`/`\`/`..`/duplicate `x-amz-copy-source` (`400`); `_validate_and_normalize_s3_path`; `getlist("x-amz-account-id")` duplicate/missing/mismatch checks; `defusedxml` safe XML parsing for MRAP `<Details>/<Name>`; `get_bucket_detail` fail-closed `_can_read_s3_subresource` gating; `put_bucket_logging` `head_bucket` preconditions; idempotent `delete_bucket_tags`; `_clean_object_key` rejecting leading `/`; `_KMS_KEY_ID_RE`; `copy_object` source `GetObject` audit log; fail-closed `/api/dashboard` & `/api/search` S3Control entries.
- [x] Add `backend/tests/test_wave9_s3_deep.py` (`13` tests) — full suite **`109 passed in 188.41s (0:03:08)`** across 11 files; frontend build **`3.98s` (`1454` modules)**; security sign-off **`PASS WITH FINDINGS` (0 Critical, 0 High, 0 Medium; 3 non-blocking LOW notes)**; live Wave 9 QA & **75-screenshot** UI gallery (`67`–`73` added) verified.

---

## Completed v1.9.0 Milestones (Wave 10 — Deep IAM Console Parity)

- [x] Build 5 new IAM pages in `frontend/src/pages/iam/` (plus shared `iamUtils.ts`, zero TypeScript `any` in Wave 10 `pages/iam/` files; built from 61 IAM reference screenshots, skipping unimplemented preview/Org stubs like Managed delegation, IAM for agents, Credential Broker, Access Analyzer, Organizations SCPs): `Identity providers` (`/iam/identity-providers`, OIDC & SAML CRUD, `defusedxml`, `1000 B–256 KB` bounds, SSRF-hardened `validate_oidc_url`), `Account settings` (`/iam/account-settings`, alias CRUD w/ rollback + password policy full editor + split `aliasDenied`/`policyDenied` alerts), `Credential report` (`/iam/credential-report`, `Generate & refresh`, `<root_account>` row + live UTC timestamp, formula-neutralized CSV download w/ deferred Blob revoke), `Instance profiles` (`/iam/instance-profiles`, CRUD + role attach/remove w/ rollback + `auxLoading` guards), and `MFA devices` (`/iam/mfa-devices`, virtual MFA CRUD w/ one-time `base32StringSeed` reveal modal, wiped on close/unmount/principal switch, `reqRef` race guard).
- [x] Upgrade `IamDashboard.tsx` to 2026 2-column layout (`minmax(0, 1fr) 300px`) with live `Security recommendations` (secondary IAM-gated), 5-tile `IAM resources` strip, parallel `Recent IAM Activity` (CloudTrail `LookupEvents` gated), and right rail (`AWS Account` w/ copyable ID, alias shortcut, single-line ellipsized sign-in URL; `Quick links`; `Tools`).
- [x] Reorganize `ConsoleShell.tsx` IAM sidebar into grouped sections (`Access management`, `Access reports`, `Account settings`, `Tools`) preserving live `Search IAM` filter, `"No matching IAM pages"` empty hint, and normalized `activeHref` for `/iam/users/*`, `/iam/groups/*`, `/iam/roles/*`, `/iam/policies/*`.
- [x] Bump FastAPI backend version to **`1.9.0`** (`backend/app/main.py`; **`24` backend services**, **`41` catalog entries: `18 live / 7 modeled / 16 preview`**).
- [x] Apply Wave 10 security & IAM hardening: `aws_proxy.py` action-gated (`act_l`) IAM parameter precedence blocking decoy `RoleName`/`UserName` bypasses + `_is_valid_iam_path`, `_is_valid_iam_prefixed_arn`, `_validate_iam_wire_params`; `iam.py` secondary `_check_iam_allowed` gating on `GET /account-summary`, `iam:GenerateCredentialReport` check on auto-generate, per-provider `iam:GetOpenIDConnectProvider` gating, specific `oidc-provider/{hostname}{path}` create ARN, SSRF-hardened `validate_oidc_url`, `--` alias rejection + rollback, `_sanitize_csv_cell`, tightened `_validate_iam_path`/`_validate_idp_arn`/`_validate_mfa_serial`; `cloudtrail.py` / `routers/cloudtrail.py` redacting `"base32"`, `"seed"`, `"samlmetadatadocument"` on both `requestParameters` and `responseElements`, enforcing `cloudtrail:LookupEvents` on `GET /api/services/cloudtrail/events`; `system.py` fail-closed `_can_access`-gated `iamIdentityProviders` & `iamInstanceProfiles` in `/api/dashboard` and `/api/search` (`len(query) >= 3`).
- [x] Add `backend/tests/test_wave10_iam_deep.py` (`17` tests) — full suite **`126 passed in 217.38s (0:03:37)`** across 12 files (zero existing tests modified); frontend build **`4.08s`**; security sign-off **`PASS WITH FINDINGS` (0 Critical, 0 High; 1 residual non-blocking `MEDIUM` + 4 `LOW` notes)**; live Wave 10 QA (`5/5` `aws iam` CLI parity, explicit-deny CLI/REST, `0` errors) & **81-screenshot** UI gallery (`74`–`79` added) verified.

---

## Completed v1.10.0 Milestones (Wave 11 — Deep Lambda Console Parity)

- [x] Build 4 new Lambda pages in `frontend/src/pages/lambda/` (plus `LambdaConfigExtras.tsx` + `lambdaUtils.ts`, zero TypeScript `any` in `pages/lambda/`; built from 40 Lambda reference screenshots, skipping unimplemented 2026 preview stubs like MicroVMs, Capacity providers, Network connectors, Web Functions): `Dashboard` (`/lambda/dashboard`, 6-up single-row KPIs w/ `number | null` `"—"` / `"Permission denied"`, runtime distribution table, metadata-only recent invocations), `Create function wizard` (`/lambda/functions/create`, 3-card mode selector, 4 starter blueprints, `x86_64`/`arm64`, IAM role selector w/ `iam:PassRole`, optional timeout/memory/description, single `POST /functions`), `Layers` (`/lambda/layers`, CRUD + split `Versions` pane, safe relative POSIX zip paths), and `Event source mappings` (`/lambda/event-source-mappings`, SQS/DynamoDB/Kinesis CRUD, region-pinned ARN validation, enable/disable toggle).
- [x] Upgrade `LambdaDetailPage.tsx` & `LambdaFunctionsPage.tsx`: Monitor metrics strip, **Versions** tab, **Aliases** tab, **Configuration** `<LambdaConfigExtras />` (Function URL CRUD w/ typed `FunctionUrlCorsConfig` & explicit `cors: {}` clearing, Resource-based policy statements allowlist + duplicate `409`, Reserved concurrency w/ empty-string guard & per-slice reloads, Tags sync w/ `ListTags`/`UntagResource` & locked controls on deny, ESM summary), `LAMBDA_RUNTIMES` select, `Delete function` confirmation modal, safe `decodeURIComponent`, read-time `AccessDeniedAlert`.
- [x] Reorganize `ConsoleShell.tsx` Lambda sidebar into grouped 2026 sentence-case sections (`Dashboard`, `Functions`, `Additional resources`: `Layers`, `Event source mappings`), with normalized `activeHref` for `/lambda/functions/*`.
- [x] Bump FastAPI backend version to **`1.10.0`** (`backend/app/main.py`; **`24` backend services**, **`41` catalog entries: `18 live / 7 modeled / 16 preview`**).
- [x] Apply Wave 11 security & IAM hardening: `aws_proxy.py` fail-closed `400` on malformed/non-UTF-8/non-object JSON for `CreateFunction`/`UpdateFunctionConfiguration`, strict `_ROLE_ARN_RE.fullmatch` & required `FunctionName` (no `function:*` fallback), fail-closed `/2017-03-31/tags/{Resource}` ARN/region/account pinning, `norm_rest_path` forwarding, exact `len(tail)` & API version checks (`/2015-03-31`, `/2017-03-31`, `/2017-10-31`, `/2018-10-31`, `/2019-09-30`, `/2021-10-31`), `iam:PassRole` on wire proxy, `DryRun` `204`; `lambda_svc.py` `upsert_function_url` `Create` OR `Update` pre-check + non-`NotFound` re-raise + strict `FunctionUrlCorsConfig` (`extra="forbid"`) + Moto 5.x `cors: {}` delete+recreate clear, `AddPermissionReq` strict allowlists + duplicate `409`, `\A...\Z` regexes + ESM region match + `Path(pattern=...)`, `sync_function_tags` `lambda:ListTags` pre-check, `DryRun` `204`, strict Pydantic `timeout`/`memorySize` bounds, `_normalize_zip_filename` traversal guard; `db.py` metadata-only `get_lambda_invocation_summary`; `system.py` fail-closed `_can_access`-gated `lambdaLayers` & `lambdaEventSourceMappings` in `/api/dashboard` and `Lambda Layer` in `/api/search` (`len(query) >= 3`).
- [x] Add `backend/tests/test_wave11_lambda_deep.py` (`17` tests) — full suite **`143 passed in 283.01s (0:04:43)`** across 13 files (0 failed); frontend build **`1472` modules, `5.29s`**; security sign-off **`PASS`**; live Wave 11 QA (`4/4` `aws lambda` CLI parity, explicit-deny CLI/REST, `0` errors) & **87-screenshot** UI gallery (`80`–`85` added) verified.

---

## Completed v1.11.0 Milestones (Wave 12 — Deep EBS & CloudFormation Console Parity)

- [x] Deep EBS parity (`/ec2/volumes`, `/ec2/snapshots`; built from 53 EBS & CloudFormation reference screenshots, skipping unimplemented DLM, Drift detection, Stack refactors, IaC generator, Template studio, Hooks, Registry): `POST /volumes` (`encrypted: bool | None = None` inheriting regional default, `kmsKeyId` w/ `kms:GenerateDataKeyWithoutPlaintext`), `PUT /volumes/{volume_id}` (`ec2:ModifyVolume`), `GET/PUT /ebs-encryption-default` toggle bar, `POST /snapshots/{snapshot_id}/copy` (cross-region dual `src_reg` + `dst_reg` IAM checks), `GET/PUT /snapshots/{snapshot_id}/permissions` (`isPublic` + 12-digit shared account IDs + `permLoadFailed` safety); `Ec2ResourcesPage.tsx` (`setCreatedKey(null)` on switch, `auxReqRef` on dismiss, strict volume/IOPS/throughput/tag validation, single-line `available`/`completed`).
- [x] Deep CloudFormation parity (`/cloudformation/*`): 2 new pages (`CfnStackSetsPage.tsx` `/cloudformation/stacksets` w/ `CAPABILITY_IAM` + `CAPABILITY_NAMED_IAM` + read-only lazy Ace viewer; `CfnExportsPage.tsx` `/cloudformation/exports` w/ side-by-side `Copy name`/`Copy value`), new `CfnChangeSetsTab.tsx` (full lifecycle, auto-selects created row, `Changes` diff table, cross-stack ownership check `404`), upgraded `CloudFormationPage.tsx` (`Change sets` tab, `loading={deleting}`, inline `updateError`, `trackBy`, zero `any`), grouped 2026 sentence-case sidebar (`Stacks`, `StackSets`, `Exports`) + `activeHref` normalization.
- [x] Bump FastAPI backend version to **`1.11.0`** (`backend/app/main.py`; **`24` backend services**, **`41` catalog entries: `18 live / 7 modeled / 16 preview`**).
- [x] Apply Wave 12 security & IAM hardening: `aws_proxy.py` CFN decoy param bypass guards (`_CFN_STACK_NAME_IGNORED_ACTIONS`, `_CFN_STACK_SET_NAME_IGNORED_ACTIONS`, `_CFN_CHANGESET_ACTIONS`), `_is_valid_cfn_arn`, dual `stack` + `changeSet` evaluation, `TemplateURL` `400 ValidationError`, `_safe_parse_template` extended to `CreateChangeSet`/`CreateStackSet`/`UpdateStackSet`, EC2 `_EC2_RESOURCE_ACTION_ALLOWLIST` & `_EC2_ACCOUNT_LEVEL_ACTIONS`, `CreateVolume` → `volume/*`, plural EBS prefixes (`volumeid.`, `snapshotid.`, `sourcesnapshotid.`), cross-region `CopySnapshot` dual `(src_arn, src_reg)` + `(dst_arn, dst_reg)` check; `cloudformation.py` `_CFN_NAME_RE`, `_validate_cfn_arn`, `_validate_stack_ref`, `_changeset_matches_stack`, bounded `ChangeSetParam` (`max_length=100`); `ec2.py` `kms:GenerateDataKeyWithoutPlaintext` + regional default encryption + dual-region snapshot copy; `system.py` fail-closed `_can_access`-gated `cfnStackSets` & `cfnExports` in `/api/dashboard` and `CloudFormation StackSet` in `/api/search` (`len(query) >= 3`).
- [x] Add `backend/tests/test_wave12_ebs_cfn_deep.py` (`11` tests) — full suite **`154 passed in 280.36s (0:04:40)`** across 14 files (0 failed); frontend build **`1475` modules, `built in 7.33s`** (zero `any` in Wave 12 files); security sign-off **`PASS WITH FINDINGS` (`0 Critical, 0 High`; 1 residual non-blocking `MEDIUM`: `"sourceregion"` missing from `_RESOURCE_EXACT_KEYS` + 4 `LOW` notes)**; live Wave 12 QA (`1440x900`, isolated `:18000`, `0` errors) & **92-screenshot** UI gallery (`86`–`90` added) verified.

---

## Completed v1.12.0 Milestones (Wave 13 — Deep CloudWatch Console Parity)

- [x] Build 3 new CloudWatch pages (`CloudWatchOverviewPage.tsx`, `CloudWatchDashboardsPage.tsx` w/ lazy Ace JSON editor & widget cards, `CloudWatchLogsInsightsPage.tsx` w/ lazy Ace query editor) + shared `cloudwatchUtils.ts` (zero TypeScript `any` across `frontend/src/pages/cloudwatch/`).
- [x] Upgrade `CloudWatchPage.tsx`: Alarms `Set state` & `Tags` modals (`State` `175px` / `Actions` `230px`, single-line `ALARM`/`INSUFFICIENT_DATA`/`OK`), Metrics view-scoped time-range strip, Log groups retention (22 options incl. `Never expire` + 7 missing durations), `Filter events` (`logStreamName` + `ingestionTime`, isolated `filterReqRef`), metric filters CRUD (`metricFilterCount` enrichment), subscription filters, log stream delete, and tag sync w/ fail-closed `lgTagsStatus` tag-wipe guard.
- [x] Group CloudWatch sidebar in `ConsoleShell.tsx` (`Overview`, `Dashboards`, `Alarms`, `Metrics`, collapsible `Logs` → `Log groups`, `Logs Insights`); add `cwDashboards` to `/api/dashboard` and direct `/cloudwatch/logs` & `/cloudwatch/alarms` & `/cloudwatch/dashboards` hrefs in `/api/search`.
- [x] Add SQLite `cw_insights_queries` table (`backend/app/db.py`, cleared on reset) for cross-principal Logs Insights isolation (incl. fail-closed `StartQuery` save, `_logs_arn_from_entry`, and `rec is None` `logs:StartQuery` fallback).
- [x] Bump FastAPI backend version to **`1.12.0`** (`backend/app/main.py`; **`24` backend services**, **`41` catalog entries: `18 live / 7 modeled / 16 preview`**).
- [x] Apply Wave 13 security & IAM hardening: close Wave 12 residual `"sourceregion"` duplicate-param guard in `aws_proxy.py`; strict op/action gating, `ResourceARN` tagging extraction, `"resourcearn"`/`"loggroupnames.member."` duplicate/blank guards, and fail-closed `400` JSON parsing across `GraniteServiceVersion20100801`, `Logs_20140328`, and Query `monitoring`; enforce `logs:PutRetentionPolicy` on `POST /log-groups` with `retentionInDays`; tag-sync `400` whitespace/duplicate keys + `ListTags*` before diffing + minimal `Tag*`/`Untag*`.
- [x] Add `backend/tests/test_wave13_cloudwatch_deep.py` (`16` tests) — full suite **`170 passed in 444.53s (0:07:24)`** across 15 files (pre-final 2-file hardening patch); post-patch targeted Wave 13 re-run **`16 passed in 40.94s`**; frontend build **`built in 7.26s`** (lazy `AceEditorInner-DSvWT-UF.js`); live QA **`14/14` `PASS`**; security audit initial `FAIL` (3H/2M/3L) → re-audit **`PASS WITH FINDINGS` (`0C/0H/2M/3L`)** → both residual `MEDIUM` edges patched & re-verified; **97-screenshot** UI gallery (`91`–`95` added) verified.

---

## Completed v1.13.0 Milestones (Wave 14 — Deep Amazon Aurora & RDS Console Parity, 40 Full-Page Create Flows, Action Persistence & 15 Practice Labs) — `DONE`

- [x] **Deep Amazon Aurora & RDS parity (`backend/app/routers/rds.py`, `frontend/src/pages/rds/`):** `GET /overview`, `PUT /instances/{db_id}`, `GET`/`PUT /instances/{db_id}/tags`, Aurora DB clusters CRUD, snapshot `copy`+`restore`+`tags`, DB subnet groups CRUD, DB parameter groups CRUD + inline parameter editing, DB proxies CRUD w/ `iam:PassRole`, Events & Event subscriptions CRUD, grouped 2026 `Aurora and RDS` sidebar, and **6 new pages/flows** (`RdsDashboardPage`, `RdsTakeSnapshotPage`, `RdsSubnetGroupsPage`, `RdsParameterGroupsPage`, `RdsProxiesPage`, `RdsEventsPage` + shared `RdsTagEditor` & `rdsUtils`) plus upgraded `RdsPage` & `RdsCreateDatabasePage`.
- [x] **40 full-page Create flows/wizards (`53` total `*/create` + `/ec2/launch` routes across 18 services):** Upgraded full-page AWS Console Create pages incl. `VpcCreatePage` (`VPC only` & `VPC and more` live resource map), S3 Create bucket, EC2/EBS/ELB, CloudWatch 4-step alarm wizard, IAM Create user group, SQS, SNS, DynamoDB, RDS, Route 53, CloudTrail, Lambda, CloudFormation, Cognito, API Gateway, EventBridge, ECR, ECS, and SSM.
- [x] **13 real Moto-supported action/persistence fixes:** VPC endpoint `policyDocument`; peering/NAT/SG/subnet/RTB/NACL/snapshot/key-pair/ENI `tags`/`name`; ENI `privateIpAddress`; TGW 6 options; ELBv2 target group health checks; CW log group `kmsKeyId` + `tags`; DynamoDB `tags` + `GET`/`PUT /tables/{name}/tags`; S3 AP `publicAccessBlock`.
- [x] **15 Practice Labs & `Close lab`:** Added Labs `13`–`15` (`13-eventbridge-sqs-routing`, `14-cloudwatch-logs-metric-filter-alarm`, `15-cloudformation-s3-sqs-stack`), 7 new grader check types (`19` total), `POST /api/scenarios/close`, and `Close lab` / `Close & reset environment` buttons.
- [x] **Wave 14 security & UI hardening:** `_normalize_snapshot_arn`, wire-proxy `rds:AddTagsToResource` tag parity, dual DB+snapshot ARN checks (`CreateDBSnapshot`/`RestoreDBInstanceFromDBSnapshot`), fail-closed `CreateDBProxy` `RoleArn` (`400`), RDS tag `ResourceName` validation (`400`), `clustersnapshot` exclusion, `_SNS_ARN_RE` supported-region check, `GET /snapshots?dbInstanceIdentifier=` validation, `/api/search` cluster `href` (`/rds/databases?tab=clusters`), RDS UI clipping fixes (`Recent events` compact `Time` + `DB instances` compact `Modify` + `⋮` dropdown), stale UI array clearing on context switch/`403`, `clusterMasterPass` clear on `403`, and `paramGroupReqRef` guard.
- [x] **Bump version to `1.13.0` (`backend/app/main.py`; `24` Moto-backed service routers, `41` catalog entries: `18 live / 7 modeled / 16 preview`, `325` OpenAPI paths).**
- [x] **Verified checks & UI gallery:** `test_wave14_rds_deep.py` **`10 passed in 25.06s`**, `test_wave3/4/api_cli_parity -k rds` **`4 passed in 10.96s`**, `test_action_persistence.py` **`7 passed in 9.25s`** (+ `38 passed in 88.31s` regression), `test_action_persistence_data.py` **`3 passed in 5.36s`** (+ `39 passed in 76.57s` regression), `test_vpc_create_wizard.py` **`7 passed in 8.64s`**, `test_scenarios_e2e_and_parity.py` **`4 passed in 18.58s`** + `test_close_active_scenario_keep_and_reset` **`1 passed in 4.11s`**, frontend build **`1540` modules / `built in 4.83s` / `ZERO_ANY_OK`**, Wave 14 security re-audit **`PASS WITH FINDINGS` (`0C/0H/0M/3L` optional)**, live QA & `40/40` Create route smoke checks **`PASS`**, **`112`-screenshot** UI gallery (`96`–`110` added).

---

## Completed v1.14.0 Milestones (Wave 15 — Deep Amazon SQS & SNS Console Parity) — `DONE`
- [x] **Deep Amazon SQS parity (`backend/app/routers/sqs.py`, `frontend/src/pages/sqs/`):** Added `PUT /queues/{name}` (`SetQueueAttributes`), `GET`/`PUT /queues/{name}/tags`, `GET /queues/{name}/dead-letter-sources`, `POST /queues` long polling (`receiveMessageWaitTimeSeconds`) + `policy` + `tags` (`sqs:TagQueue` pre-check & CloudTrail log), and upgraded `SqsDetailPage.tsx` & `SqsCreateQueuePage.tsx`.
- [x] **Deep Amazon SNS parity (`backend/app/routers/sns.py`, `frontend/src/pages/sns/`):** Added `GET /overview`, `PUT /topics/{name}`, `GET`/`PUT /topics/{name}/tags`, `POST /topics` (`kmsMasterKeyId`, `policy`, `tags` w/ `sns:TagResource` pre-check & CloudTrail log), global `GET /subscriptions`, `GET`/`PUT /subscriptions/attributes` (`FilterPolicy` + `RawMessageDelivery`), `GET`/`POST`/`DELETE /platform-applications` (credentials redacted), grouped 2026 SNS sidebar (`Dashboard`, `Topics`, `Subscriptions`, `Mobile → Push notifications`), 3 new SNS pages (`SnsDashboardPage`, `SnsSubscriptionsPage`, `SnsPlatformAppsPage`), and upgraded `SnsDetailPage` & `SnsCreateTopicPage`.
- [x] **Wave 15 security & UI hardening:** Action-gated `_extract_sqs_resource` (`isinstance(..., str)`, decoy `QueueName` blocked, `_iterative_unquote` rejects `%252e%252e`); `_redact_sns_platform_app_xml` (`defusedxml`, strips `PlatformCredential`/`PlatformPrincipal`, fails closed `500` on malformed XML); SNS Query action gating (`endpointarn` duplicate/blank guard, endpoint ops, `_SNS_TOPIC_SCOPED_ACTIONS`, `Publish` rejects `TargetArn`+`TopicArn` `400`); secondary read gating on `GET /queues` & `GET /topics`; path validation on all `{queue_name}`/`{topic_name}` routes; `400` on out-of-range `POST /queues` values; trimmed duplicate tag-key validation; table-clipping fixes (`wrapLines`, column budgets `<= 1040px`, `1153 == 1153` on all 4 views); context-switch clearing (`setQueues([])`/`setTopics([])`); null-display polish (`'-'`).
- [x] **Bump version to `1.14.0` (`backend/app/main.py`; `24` Moto-backed service routers, `41` catalog entries: `18 live / 7 modeled / 16 preview`, `332` OpenAPI paths / `508` operations).**
- [x] **Verified checks & UI gallery:** `test_wave15_sqs_sns_deep.py` **`8 passed in 11.08s`** (post-fix), `test_wave2_services.py` **`10 passed in 16.85s`**, frontend build **`1545` modules / `built in 4.68s` / `ZERO_TS_ANY` / lazy `AceEditorInner`**, Wave 15 security initial `FAIL` (1H/2M/3L) → re-audit **`PASS WITH FINDINGS` (`0C/0H`; null-display UX polish subsequently fixed)**, live QA & recapture **`PASS`** (`table.scrollWidth == wrapper.clientWidth == 1153`, `PlatformCredential` stripped on CLI & REST), **`117`-screenshot** UI gallery (`111`–`115` added).

---

## Completed v1.15.0 Milestones (Wave 16 — Deep Amazon DynamoDB Console Parity) — `DONE`
- [x] **Deep Amazon DynamoDB parity (`backend/app/routers/dynamodb.py`, `frontend/src/pages/dynamodb/`):** Added `GET /overview`, `PUT /tables/{name}/capacity`, `PUT /tables/{name}/streams`, `GET`/`PUT /tables/{name}/ttl`, `GET /tables/{name}/backups-config`, `PUT /tables/{name}/pitr`, `POST /tables/{name}/indexes` & `DELETE /tables/{name}/indexes/{index_name}` (merging existing `AttributeDefinitions` to avoid Moto `5.2.7` restore crash), `GET`/`POST`/`DELETE /backups`, `POST /backups/restore`, `GET`/`PUT`/`DELETE /tables/{name}/policy`, `POST /partiql`, grouped 2026 DynamoDB sidebar (`Dashboard`, `Tables`, `Explore items`, `PartiQL editor`, `Backups`), 4 new pages (`DynamoDbDashboardPage`, `DynamoDbExploreItemsPage`, `DynamoDbPartiqlPage` w/ lazy SQL-mode `PartiqlAceEditor`, `DynamoDbBackupsPage`), and upgraded `DynamoDbDetailPage`.
- [x] **Wave 16 security & UI hardening:** Single-pass PartiQL lexer (`_tokenize_partiql`, `_extract_table_from_tokens`) closing double-quoted identifier `FROM` bypass (`SELECT "FROM allowed " FROM secret`); `BatchExecuteStatement` & `ExecuteTransaction` per-statement PartiQL IAM enforcement; `RestoreTableToPointInTime` op-gated dual-ARN enforcement; `CreateTable` with `Tags` enforcing `dynamodb:TagResource`; lowercased `_DDB_MULTI_TABLE_OPS`; pre-parse 256 KB policy check & `allow_nan=False`; `GET /tables` gating `describe_table` on `dynamodb:DescribeTable`; frontend context-switch reset (PITR/TTL/modals/errors), removed unsupported `INCLUDE` GSI projection, `setDenied(null)` in `runScan`, safe `decodeURIComponent`, and null display (`'-'`).
- [x] **Bump version to `1.15.0` (`backend/app/main.py`; `24` Moto-backed service routers, `41` catalog entries: `18 live / 7 modeled / 16 preview`, `344` OpenAPI paths / `525` operations).**
- [x] **Verified checks & UI gallery:** `test_wave16_dynamodb_deep.py` **`14 passed in 14.71s`** (post-fix), regression slice (`test_wave2_services.py`, `test_action_persistence_data.py`, `test_wave15_sqs_sns_deep.py`) **`21 passed in 30.69s`**, frontend build **`1553` modules / `built in 4.83s` / `ZERO_ANY_OK` / lazy `PartiqlAceEditor` (`6.26 kB`)**, Wave 16 security initial `FAIL` (3H/1M/7L) → re-audit **`PASS WITH FINDINGS` (0C/0H/0M/2 optional L + 1 info)**, live QA **`PASS`** (API + `aws dynamodb` CLI parity, PartiQL deny, malformed JSON `400`, decoy `TableName` on `RestoreTableFromBackup`, `0` clipping/overflow/console/page errors, `116`–`119` visually confirmed), **`121`-screenshot** UI gallery (`116`–`119` added).

---

## Completed v1.16.0 Milestones (Wave 17 — AWS Billing & Cost Management) — `DONE`
- [x] **Billing & Cost Management router (`backend/app/routers/billing.py`, prefix `/api/services/billing`):** Added `GET /overview` (fail-closed `_can_access` + per-budget filtering, 10-row `serviceSupportMatrix`), `GET`/`POST /budgets`, `GET`/`DELETE /budgets/{budget_name}`, `POST`/`DELETE /budgets/{budget_name}/notifications` (JSON body, `require_non_empty=True`, `ParamValidationError` → `400`), `POST /cost-explorer/query` (Moto `ce.get_cost_and_usage`, zero-cost honest simulator response), `GET /bills` (`$0.00` monthly summary, IAM-gated `activeResourcesSummary` returning `null` per denied service), and `GET`/`PUT /preferences` (SQLite `sim_meta` key `billing_preferences_json`, `localOnly: true`, cleared via `LIKE 'billing\_%' ESCAPE '\'` on `reset_runtime_tables`).
- [x] **Billing & Cost Management Console UI (`frontend/src/pages/billing/`, `ConsoleShell.tsx`, `App.tsx`, `servicesCatalog.json`, `ServiceIcon.tsx`, `styles.css`):** Authentic 2026 sidebar (`Home`, `Dashboards`, **Billing and Payments**, **Cost and Usage Analysis**, **Cost Organization**, **Savings and Commitments**, **Preferences and Settings**), `Global` region indicator, 8 page components + `billingUtils.ts` + `types.ts` (zero TypeScript `any`), and post-recapture Status column widening (`minWidth: 130`, `whiteSpace: 'nowrap'`).
- [x] **Wire-proxy & client IAM hardening (`aws_proxy.py`, `client.ts`, `ConsoleContext.tsx`):** `AWSBudgetServiceGateway` (`budgets`, global `us-east-1`, strict `AccountId`, `_BUDGETS_SCOPED_OPS`, `_BUDGETS_TAG_OPS` requiring `ResourceARN`, `DescribeBudgets` per-budget response filtering fail-closed `502`, 256 KB cap & `parse_constant=_reject_json_constant`); `AWSInsightsIndexService` (`ce`, global `us-east-1`, 256 KB cap & strict JSON, exact `tp_l == "ce"` in `_json_access_denied`); fixed **fail-open IAM reload race** via synchronous `localStorage` read + `setApiContext` before child `useEffect`s fire; residual LOWs/INFOs patched post-reaudit.
- [x] **Bump version to `1.16.0` (`backend/app/main.py`; `/api/health` = `26` services adding `budgets` & `ce`, catalog = `42` entries: `18 live / 8 modeled / 16 preview`, `351` OpenAPI paths / `536` operations).**
- [x] **Verified checks & UI gallery:** `test_wave17_billing_deep.py` **`8 passed in 17.87s`**, `test_wave16_dynamodb_deep.py` **`14 passed in 14.80s`** (post security patch), frontend **`1604` modules** built cleanly (zero `any` in Billing pages & modified client/context files), Wave 17 security initial `FAIL` (2H/5M/4L-I) → re-audit **`PASS WITH FINDINGS` (0C/0H/0M/2L/4I)** + residual LOWs/INFOs patched, live QA & recapture **`PASS`** (6/6 reverify checks incl. hard reload `X-Sim-Principal-Arn`), **`127`-screenshot** UI gallery (`120`–`124` added).

---

## Post-v1.16.0 Roadmap (Optional Next Items)

### Packaging, Snapshot Parity & Remaining Preview Services
- [ ] Rebuild Docker Compose images for `v1.16.0` (`docker compose up --build`).
- [ ] Expand snapshot export/import to Wave 7 resources (`ec2_placement_groups`, Launch Templates, ENIs, Load Balancers, Target Groups, Auto Scaling groups), Wave 8 VPC resources (DHCP option sets, prefix lists, VPC endpoints, egress-only IGWs, Transit Gateways, VPN resources, Flow Logs), Wave 9 S3/S3Control resources (Access Points, MRAP, Storage Lens, `s3_request_payment`, bucket CORS/ownership/encryption/logging/website/accelerate), Wave 10 IAM resources (account alias, password policy, OIDC/SAML identity providers, instance profiles, virtual MFA metadata without seeds), Wave 11 Lambda resources (versions, aliases, Function URL configs, layers, event source mappings, resource-based policies), Wave 12 EBS/CloudFormation resources (regional EBS encryption default, snapshot permissions, StackSets, exports), Wave 13 CloudWatch resources (dashboards, metric filters, retention policies, `cw_insights_queries`), Wave 14 RDS resources (clusters, subnet groups, parameter groups, proxies, event subscriptions), Wave 15 SQS/SNS extended metadata (queue/topic tags, policies, redrive policies, SNS subscription attributes, platform app metadata without credentials), Wave 16 DynamoDB extended metadata (backups, TTL, PITR, stream specs, resource policies), Wave 17 Billing resources (budgets, notifications, local `billing_preferences_json`), plus remaining non-secret service metadata (API Gateway, EventBridge, CloudFormation stacks, ECS, Cognito pool metadata, EBS snapshots/EIPs, NAT gateways/peering, CloudTrail trails).
- [ ] Promote remaining **16 `preview` services** (e.g., **CloudFront** modeled, **Step Functions**, **EFS**, **ElastiCache**, etc.).

### Labs & Networking Depth
- [ ] Author additional declarative practice labs covering Secrets Manager rotation policies, Route 53/RDS/ECS/Cognito workflows, EventBridge pattern dispatch, Wave 7 EC2/ELBv2/ASG tasks, Wave 8 VPC TGW/VPN/Endpoint/Flow Log tasks, Wave 9 S3 Access Points/CORS/Encryption/Replication tasks, Wave 10 IAM Identity Providers/Instance Profiles/Password Policy/Credential Report tasks, and Wave 11 Lambda Layers/Aliases/Function URLs/Event Source Mappings tasks.
- [ ] Collect Lambda resource-based policies (`AddPermission`) inside `iam_collector.py` so they participate in live IAM evaluation alongside identity/bucket/key policies.
- [x] Override `compose_node` / `compose_alias` / `flatten_mapping` in `_CfnSafeLoader` (`backend/app/routers/cloudformation.py`) to reject YAML anchors (`&`), aliases (`*`), and merge keys (`<<`) with HTTP `400` (completed in `v1.2.0`).
- [ ] Enhance VPC reachability analyzer UI (interactive path trace from subnet/instance → route table → IGW/NACL/SG).
- [x] Intersect **S3 Account-Level Block Public Access** (`s3control`) inside `iam_collector.py` and `PutBucketPolicy` checks alongside bucket-level BPA (completed in `v1.4.0` post-fix).
- [x] Add Moto paginator loop to `GET /api/services/iam/policies` (completed in `v1.4.0` post-fix; `1,645` policies verified).
- [x] Support **EC2 Launch Templates** (completed in `v1.6.0`).
- [ ] Support **EBS volume attach/detach workflows** in Console UI + wire proxy.
- [x] Support **EBS snapshots** and **S3 Object Lifecycle rules** in Console UI + wire proxy (completed in `v1.4.0`).
- [ ] Add optional SigV4 signature verification toggle for learners studying AWS request signing internals.

### Multi-Account Governance, IaC Depth & CI Automation
- [ ] Simulate **AWS Organizations / SCPs** and **Resource Control Policies (RCPs)** as a second policy evaluation layer above single-account IAM.
- [ ] Expand **CloudFormation** with stack drift & template practice labs (plus Terraform/OpenTofu compatibility guide targeting `AWS_ENDPOINT_URL=http://127.0.0.1:8000`).
- [ ] Add CI workflow running `./scripts/verify.sh`, live `docker compose up --build` smoke checks, and Playwright visual/E2E regression checks automatically.
- [ ] Fix non-blocking residual MEDIUM/LOW hygiene items noted in v1/Wave 8/Wave 9/Wave 10/Wave 12 audits:
  - **Wave 12 MEDIUM (closed in Wave 13 `v1.12.0`):** `"sourceregion"` added to `_RESOURCE_EXACT_KEYS` in `backend/app/aws_proxy.py` (4 non-blocking Wave 12 `LOW` notes remain).
  - **Wave 10 MEDIUM:** Tighten decoy ARN precedence on `Create*` / user-binding `*MFADevice` IAM wire-proxy calls in `backend/app/aws_proxy.py`.
  - **Wave 10 LOW (4):** Achieve OIDC SSRF blocklist parity in `aws_proxy.py` `_validate_iam_wire_params`; gate sibling CloudTrail `/traces` and `/stats` routes; neutralize leading whitespace / `\n` edge case in `_sanitize_csv_cell`; bump `reqRef` on unmount in `IamMfaDevicesPage.tsx`.
  - Pass `iam_action` directly into `_should_enforce_strict_root_deny` in `backend/app/aws_proxy.py`.
  - Filter `State != "deleted"` inside `GET /api/services/vpc/endpoints` (`list_endpoints`).
  - Add exact singular `"groupid"` to `_RESOURCE_EXACT_KEYS` in `backend/app/aws_proxy.py`.
  - Align `delete_egress_only_igw` response key (`egressOnlyIgwId` → `egressOnlyInternetGatewayId`).
  - Gate `get_bucket_detail` versioning field behind `_can_read_s3_subresource(..., "s3:GetBucketVersioning", ...)`.
  - Enforce `_clean_object_key` (reject leading `/`) on legacy `put_object_text` in `backend/app/routers/s3.py`.
  - Tighten `_extract_xml_field` in `backend/app/aws_proxy.py` to avoid fallback outside `<Details>` when `prefer_parent="Details"` is specified.
