# Testing, Verification & Audit Report

## 1. Exact Verification Commands

### All Static & Unit Checks
```bash
cd /home/aclies/aws-console-sim
./scripts/verify.sh
```
Or run each step individually:

```bash
# Backend pytest suite (runs all test files under backend/tests/)
cd /home/aclies/aws-console-sim/backend
./.venv/bin/python -m pytest -v

# Frontend TypeScript check + Vite production build
cd /home/aclies/aws-console-sim/frontend
npx tsc --noEmit && npm run build

# Docker Compose configuration validation
cd /home/aclies/aws-console-sim
docker compose config -q && echo "DOCKER_COMPOSE_CONFIG_OK"
```

### Live AWS CLI Parity & Headless Playwright E2E
```bash
# Requires running backend (:8000), Moto (:5000), and frontend (:5173) via ./scripts/start.sh
cd /home/aclies/aws-console-sim
python3 scripts/e2e_verify.py
```

### Live Security Smoke Checks
```bash
# Percent-encoded /moto-api traversal block (must return HTTP 403)
curl --path-as-is -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/moto%2Dapi/reset

# Unauthenticated read of private BPA-protected bucket object (must return HTTP 403)
curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/sim-welcome-assets-123456789012/README.txt
```

---

## 2. v1.16.0 (Wave 17 — AWS Billing & Cost Management) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.16.0"` (`backend/app/main.py`); `/api/health` = **`26`** services (adding `budgets` and `ce`); catalog = **`42` entries (`18 live / 8 modeled / 16 preview`)**; OpenAPI paths = **`351`** (`536` operations).
- **Verified Backend `pytest` runs:**
  - `test_wave17_billing_deep.py`: **`8 passed in 17.87s`**
  - `test_wave16_dynamodb_deep.py`: **`14 passed in 14.80s`** (post security patch)
- **Frontend build:** **`1604` modules** built cleanly; zero TypeScript `any` in Billing pages (`frontend/src/pages/billing/`) and modified `client.ts` / `ConsoleContext.tsx`.
- **Wave 17 Security Audit:** initial `FAIL` (`2H/5M/4L-I`) → re-audit **`PASS WITH FINDINGS`** (**`0C/0H/0M/2L/4I`**); residual LOWs (`_BUDGETS_TAG_OPS` required `ResourceARN`, `_EMAIL_RE` domain exclusions) and INFOs (`_validate_limit_amount` huge-int guard, `LIKE 'billing\_%' ESCAPE '\'`, post-create `KeyError`) patched afterward.
- **Wave 17 Live QA & Recapture:** **`PASS`** (all 6 reverify checks incl. hard reload fail-open IAM race verified with `X-Sim-Principal-Arn: ...user/qa-restricted` on first request, empty subscribers `400`, 10-row feature matrix, full `monthly-sandbox-budget` heading, `1153/1153` tables, `0` console/page/unexpected network errors). Post-recapture polish widened `Status` column in `BillingHomePage.tsx` (`minWidth: 110 → 130`, `whiteSpace: 'nowrap'`) to avoid `Modele/d` mid-word wrap.
- **Screenshots & gallery:** **`127` PNGs** verified in `e2e-screenshots/gallery.html` (added Wave 17 Billing `120`–`124`).

---

## 3. v1.15.0 (Wave 16 — Deep Amazon DynamoDB Console Parity) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.15.0"` (`backend/app/main.py`); `/api/health` = **`24`** Moto-backed service routers; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**; OpenAPI paths = **`344`** (`525` operations).
- **Verified Backend `pytest` runs:**
  - `test_wave16_dynamodb_deep.py`: **`14 passed in 14.71s`** (post-fix)
  - Regression slice (`test_wave2_services.py`, `test_action_persistence_data.py`, `test_wave15_sqs_sns_deep.py`): **`21 passed in 30.69s`**
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0`, **`1553` modules**, **`built in 4.83s`**, **`ZERO_ANY_OK`**, lazy **`PartiqlAceEditor` (`6.26 kB`)**.
- **Wave 16 Security Audit:** initial `FAIL` (`3H/1M/7L`) → re-audit **`PASS WITH FINDINGS`** (**`0C/0H/0M/2 optional L + 1 info`**).
- **Wave 16 Live QA:** **`PASS`** (API + `aws dynamodb` CLI parity, PartiQL deny, malformed JSON `400`, decoy `TableName` on `RestoreTableFromBackup`, `0` clipping/overflow/console/page errors, `116`–`119` visually confirmed).
- **Screenshots & gallery:** **`121` PNGs** verified in `e2e-screenshots/gallery.html` (added Wave 16 DynamoDB `116`–`119`).

---

## 4. v1.14.0 (Wave 15 — Deep Amazon SQS & SNS Console Parity) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.14.0"` (`backend/app/main.py`); `/api/health` = **`24`** Moto-backed service routers; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**; OpenAPI paths = **`332`** (`508` operations).
- **Verified Backend `pytest` runs:**
  - `test_wave15_sqs_sns_deep.py`: **`8 passed in 11.08s`** (post-fix)
  - `test_wave2_services.py`: **`10 passed in 16.85s`**
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0`, **`1545` modules**, **`built in 4.68s`**, **`ZERO_TS_ANY`**, lazy `AceEditorInner`.
- **Wave 15 Security Audit:** initial `FAIL` (`1H/2M/3L`) → re-audit **`PASS WITH FINDINGS`** (**`0C/0H`**; null-display UX polish subsequently fixed).
- **Wave 15 Live QA & Recapture:** **`PASS`** (`table.scrollWidth == wrapper.clientWidth == 1153`, `0` clipping/truncation/overflow/console/page errors across all 4 recaptured tables + `PlatformCredential` stripped from both `aws sns list-platform-applications` and REST API).
- **Screenshots & gallery:** **`117` PNGs** verified in `e2e-screenshots/gallery.html` (added Wave 15 SQS & SNS `111`–`115`).

---

## 5. v1.13.0 (Wave 14 — Deep Amazon Aurora & RDS, 40 Full-Page Create Flows, Action Persistence & 15 Practice Labs) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.13.0"` (`backend/app/main.py`); `/api/health` = **`24`** Moto-backed service routers; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**; OpenAPI paths = **`325`** (`308+`).
- **Verified Backend `pytest` runs:**
  - `test_wave14_rds_deep.py`: **`10 passed in 25.06s`** (after security fixes)
  - `test_wave3/4/api_cli_parity -k rds`: **`4 passed in 10.96s`**
  - `test_action_persistence.py`: **`7 passed in 9.25s`** (+ **`38 passed in 88.31s`** regression)
  - `test_action_persistence_data.py`: **`3 passed in 5.36s`** (+ **`39 passed in 76.57s`** regression)
  - `test_vpc_create_wizard.py`: **`7 passed in 8.64s`**
  - `test_scenarios_e2e_and_parity.py`: **`4 passed in 18.58s`** + `test_close_active_scenario_keep_and_reset`: **`1 passed in 4.11s`** (+ direct official `boto3` + raw Moto parity check passed)
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0`, **`1540` modules**, **`built in 4.83s`**, **`ZERO_ANY_OK`**.
- **Wave 14 Security Audit:** initial `FAIL` (`1H/3M/4L`) → re-audit **`PASS WITH FINDINGS`** (**`0C/0H/0M/3L` optional**).
- **Wave 14 Live QA & Recapture:** **`PASS`** (`table.scrollWidth == clientWidth`, `0` clipping/overflow/console/page errors, `Actions` dropdown verified).
- **Live `40/40` Full-Page Create Route Smoke Checks:** **`PASS`** (`0` errors, `0` overflow).
- **Screenshots & gallery:** **`112` screenshots** verified in `e2e-screenshots/gallery.html` (added Full-Page Create Wizards `96`–`105` and Wave 14 Aurora & RDS `106`–`110`).

---

## 6. v1.12.0 (Wave 13 — Deep CloudWatch Console Parity) — Verified (`PASS WITH FINDINGS` → Hardened)

- **Backend version:** FastAPI `version="1.12.0"` (`backend/app/main.py`); `/api/health` = **`24` services**; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**.
- **Backend `pytest`:**
  - Full suite (pre-final 2-file hardening patch): **`170 passed in 444.53s (0:07:24)`** across **15 test files** (0 failed):
    - `test_api_and_cli_parity.py`: `8`
    - `test_cloudtrail_and_snapshots.py`: `4`
    - `test_iam_engine.py`: `13`
    - `test_scenarios.py`: `13`
    - `test_wave2_services.py`: `10`
    - `test_wave3_services.py`: `7`
    - `test_wave4_services.py`: `8`
    - `test_wave5_deep_parity.py`: `13`
    - `test_wave7_ec2_deep.py`: `13`
    - `test_wave8_vpc_deep.py`: `7`
    - `test_wave9_s3_deep.py`: `13`
    - `test_wave10_iam_deep.py`: `17`
    - `test_wave11_lambda_deep.py`: `17`
    - `test_wave12_ebs_cfn_deep.py`: `11`
    - `test_wave13_cloudwatch_deep.py`: `16`
  - Post-patch targeted Wave 13 re-run (after final 2-file hardening patch): **`16 passed in 40.94s`**.
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0`, **`built in 7.26s`**; zero TypeScript `any` in `pages/cloudwatch/`; lazy Ace chunk **`AceEditorInner-DSvWT-UF.js`**.
- **Live QA re-verification:** **`14/14` `PASS`** (`metricFilterCount=1`, `filter-events` returning `logStreamName` + `ingestionTime`, `/api/search` deep-link hrefs `/cloudwatch/logs` & `/cloudwatch/alarms`, decoy-param Query `403` & JSON `400`, malformed JSON `400`, `ALARM`/`INSUFFICIENT_DATA`/`OK` single-line `19px`, `Set state`/`Tags` `yDiff=0px`, `Save tags` disabled on `ListTagsLogGroup` deny, `0` `console.error` / `pageerror` / `overflowX`, `POST /api/reset` clean).
- **Security & IAM audit (`helium-security-auditor`):** initial **`FAIL`** (`3H/2M/3L`) → re-audit **`PASS WITH FINDINGS`** (`0C/0H/2M/3L`) → both residual `MEDIUM` hardening edges (`_logs_arn_from_entry`, fail-closed `save_cw_insights_query` & `rec is None` `logs:StartQuery` fallback) patched and re-verified (`16 passed in 40.94s`).
- **Screenshots & gallery:** **5 fresh Wave 13 screenshots** verified and synced in `e2e-screenshots/gallery.html` (`91-cw-overview.png` through `95-cw-logs-insights.png`; gallery total **`97`** PNGs).

---

## 7. v1.11.0 (Wave 12 — Deep EBS & CloudFormation Console Parity) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.11.0"` (`backend/app/main.py`); `/api/health` = **`24` services**; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**.
- **Backend `pytest`:** **`154 passed in 280.36s (0:04:40)`** across **14 test files** (full suite after Wave 12 fixes, 0 failed):
  - `test_api_and_cli_parity.py`: `8`
  - `test_cloudtrail_and_snapshots.py`: `4`
  - `test_iam_engine.py`: `13`
  - `test_scenarios.py`: `13`
  - `test_wave2_services.py`: `10`
  - `test_wave3_services.py`: `7`
  - `test_wave4_services.py`: `8`
  - `test_wave5_deep_parity.py`: `13`
  - `test_wave7_ec2_deep.py`: `13`
  - `test_wave8_vpc_deep.py`: `7`
  - `test_wave9_s3_deep.py`: `13`
  - `test_wave10_iam_deep.py`: `17`
  - `test_wave11_lambda_deep.py`: `17`
  - `test_wave12_ebs_cfn_deep.py`: `11`
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (**`1475` modules, `built in 7.33s`**); zero TypeScript `any` in Wave 12 files.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**`0` Critical, `0` High**; 1 residual non-blocking `MEDIUM` note: `"sourceregion"` missing from `_RESOURCE_EXACT_KEYS` + 4 `LOW` notes).
- **Live Wave 12 QA (`1440x900`, isolated `:18000`):**
  - All EBS & CFN CLI parity verified.
  - Exact-ARN `Deny` verified (`ModifyVolume`, `CopySnapshot` incl. cross-region).
  - Decoy `StackName` / `VolumeId` bypass probes denied (`403`).
  - `TemplateURL` rejected (`400 ValidationError`); YAML anchor/alias rejected (`400`).
  - `POST /api/reset` clean, **`0` `pageerror`**, **`0` `console.error`**, **`0` horizontal overflow**.
  - **5 fresh Wave 12 screenshots** added to `e2e-screenshots/` (`86-ebs-volumes-wave12.png` through `90-cfn-exports.png`; gallery total **`92`** screenshots).

---

## 8. v1.10.0 (Wave 11 — Deep Lambda Console Parity) — Verified (`PASS`)

- **Backend version:** FastAPI `version="1.10.0"` (`backend/app/main.py`); `/api/health` = **`24` services**; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**.
- **Backend `pytest`:** **`143 passed in 283.01s (0:04:43)`** across **13 test files** (full suite after Wave 11 fixes, 0 failed):
  - `test_api_and_cli_parity.py`: `8`
  - `test_cloudtrail_and_snapshots.py`: `4`
  - `test_iam_engine.py`: `13`
  - `test_scenarios.py`: `13`
  - `test_wave2_services.py`: `10`
  - `test_wave3_services.py`: `7`
  - `test_wave4_services.py`: `8`
  - `test_wave5_deep_parity.py`: `13`
  - `test_wave7_ec2_deep.py`: `13`
  - `test_wave8_vpc_deep.py`: `7`
  - `test_wave9_s3_deep.py`: `13`
  - `test_wave10_iam_deep.py`: `17`
  - `test_wave11_lambda_deep.py`: `17`
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (**`1472` modules, `built in 5.29s`**); zero TypeScript `any` in `frontend/src/pages/lambda/`.
- **Security sign-off (`helium-security-auditor`):** **`PASS`** (all Wave 11 findings verified fixed in source; minor non-blocking defense-in-depth notes documented).
- **Live Wave 11 QA (`1440x900`, isolated `:18000`):**
  - `4/4` `aws lambda` CLI parity verified.
  - Explicit-deny CLI & REST verified (`lambda:ListLayers`, `iam:PassRole`).
  - Malformed `POST /2015-03-31/functions` verified returning `400`.
  - Metadata-only dashboard `recentInvocations` verified (no `requestPayload`, `responsePayload`, or `logOutput`).
  - Empty concurrency guard + preserved typed `5` verified.
  - 6-up single-row dashboard KPI tiles and single `100%` Share label verified.
  - `POST /api/reset` clean, **`0` `pageerror`**, **`0` `console.error`**, **`0` horizontal overflow**.
  - **6 fresh Wave 11 screenshots** added to `e2e-screenshots/` (`80-lambda-dashboard.png` through `85-lambda-event-source-mappings.png`; gallery total **`87`** screenshots).

---

## 9. v1.9.0 (Wave 10 — Deep IAM Console Parity) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.9.0"` (`backend/app/main.py`); `/api/health` = **`24` services**; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**.
- **Backend `pytest`:** **`126 passed in 217.38s (0:03:37)`** across **12 test files** (full suite after Wave 10 fixes, zero existing tests modified):
  - `test_api_and_cli_parity.py`: `8`
  - `test_cloudtrail_and_snapshots.py`: `4`
  - `test_iam_engine.py`: `13`
  - `test_scenarios.py`: `13`
  - `test_wave2_services.py`: `10`
  - `test_wave3_services.py`: `7`
  - `test_wave4_services.py`: `8`
  - `test_wave5_deep_parity.py`: `13`
  - `test_wave7_ec2_deep.py`: `13`
  - `test_wave8_vpc_deep.py`: `7`
  - `test_wave9_s3_deep.py`: `13`
  - `test_wave10_iam_deep.py`: `17`
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (**`built in 4.08s`**); zero TypeScript `any` in Wave 10 `frontend/src/pages/iam/` files.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**`0` Critical, `0` High**; 1 residual non-blocking `MEDIUM` note: decoy ARN precedence on `Create*` / user-binding `*MFADevice` wire calls + 4 `LOW` notes: wire-proxy OIDC SSRF blocklist parity, ungated sibling CloudTrail `/traces`/`/stats`, CSV `\n`/leading-whitespace edge case, unmount `reqRef` bump in `IamMfaDevicesPage`).
- **Live Wave 10 QA (`1440x900`, isolated `:18000`):**
  - `5/5` `aws iam` CLI parity verified.
  - Explicit-deny CLI & REST verified (including `DeleteSAMLProvider` with decoy `RoleName=dev-role` → `403`, and least-privilege `GET /account-summary` → `null`/`[]`).
  - All 6 IAM routes verified (`/iam`, `/iam/identity-providers`, `/iam/account-settings`, `/iam/credential-report`, `/iam/instance-profiles`, `/iam/mfa-devices`).
  - Alias & password-policy reload persistence verified.
  - `Credential report` shows `<root_account>` + `alice-dev` with live `2026` UTC timestamp (replacing Moto `5.2.7`'s static `2015-02-02`).
  - `base32StringSeed` confirmed absent from DOM after modal close & redacted from CloudTrail.
  - Single-line ellipsis verified on right-rail sign-in URL.
  - `POST /api/reset` clean, **`0` `pageerror`**, **`0` `console.error`**, **`0` horizontal overflow**.
  - **6 fresh Wave 10 screenshots** added to `e2e-screenshots/` (`74-iam-dashboard-wave10.png` through `79-iam-mfa-devices.png`; gallery total **`81`** screenshots).

---

## 10. v1.8.0 (Wave 9 — Deep S3 Console Parity) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.8.0"` (`backend/app/main.py`); `/api/health` = **`24` services**; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**.
- **Backend `pytest`:** **`109 passed in 188.41s (0:03:08)`** across **11 test files** (full suite after Wave 9 fixes):
  - `test_api_and_cli_parity.py`: `8`
  - `test_cloudtrail_and_snapshots.py`: `4`
  - `test_iam_engine.py`: `13`
  - `test_scenarios.py`: `13`
  - `test_wave2_services.py`: `10`
  - `test_wave3_services.py`: `7`
  - `test_wave4_services.py`: `8`
  - `test_wave5_deep_parity.py`: `13`
  - `test_wave7_ec2_deep.py`: `13`
  - `test_wave8_vpc_deep.py`: `7`
  - `test_wave9_s3_deep.py`: `13`
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (**`1454` modules**, **`built in 3.98s`**); zero `any` types in `frontend/src/pages/s3/`.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**`0` Critical, `0` High, `0` Medium**; 3 non-blocking `LOW` hygiene notes: `get_bucket_detail` versioning gating, legacy `put_object_text` leading `/`, `_extract_xml_field` fallback outside `<Details>`).
- **Live Wave 9 QA (`1440x900`, isolated `:18000`):**
  - `s3api` parity and `boto3` S3Control parity verified (raw `aws s3control` CLI fails DNS on IP literals without a `before-send.s3-control.*` host-strip hook).
  - `copy_object` explicit-deny verified (IAM user, bucket policy, `%73ecret.txt`).
  - `PutAccessPointPolicy` `BlockPublicPolicy` enforcement (`403`).
  - Object Tags Save `200` (`0` `422` / `console.error`), unclipped `Show versions` (`1153 == 1153`), `Storage Lens` `us-east-1 (Global)`, `Requester` persistence post-reload.
  - `POST /api/reset` clean (`s3_request_payment` `1 -> 0`), **`0` `pageerror`**, **`0` horizontal overflow**.
  - **7 fresh Wave 9 screenshots** added to `e2e-screenshots/` (`67-s3-access-points.png` through `73-s3-buckets-sidebar.png`; gallery total **`75`** screenshots).
- **Known upstream Moto `5.2.7` S3/S3Control note:**
  - `GetBucketRequestPayment` returns empty `<RequestPaymentConfiguration/>` XML — requester-pays state is mirrored in SQLite `s3_request_payment` (REST + wire proxy; wiped on `DeleteBucket` and `POST /api/reset`).

---

## 11. v1.7.0 (Wave 8 — Deep VPC Console Parity) — Verified (`PASS WITH FINDINGS`)

- **Backend version:** FastAPI `version="1.7.0"` (`backend/app/main.py`); `/api/health` = **`24` services**; catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**.
- **Backend `pytest`:** **`96 passed in 163.59s (0:02:43)`** across **10 test files** (full suite after Wave 8 fixes):
  - `test_api_and_cli_parity.py`: `8`
  - `test_cloudtrail_and_snapshots.py`: `4`
  - `test_iam_engine.py`: `13`
  - `test_scenarios.py`: `13`
  - `test_wave2_services.py`: `10`
  - `test_wave3_services.py`: `7`
  - `test_wave4_services.py`: `8`
  - `test_wave5_deep_parity.py`: `13`
  - `test_wave7_ec2_deep.py`: `13`
  - `test_wave8_vpc_deep.py`: `7`
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (**`1448` modules**, **`built in 4.21s`**); zero `any` types in `frontend/src/pages/vpc/`.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**`0` Critical, `0` High, `0` Medium**; 3 non-blocking `LOW` hygiene notes: `list_endpoints` deleted filter, exact `groupid` in `_RESOURCE_EXACT_KEYS`, `delete_egress_only_igw` response key name).
- **Live Wave 8 QA (`1440x900`, isolated `:18000` backend):**
  - `8/8` `aws` CLI parity cmds verified.
  - Explicit-deny CLI & REST verified (`DeleteVpc`, `DescribeVpcEndpoints`, `CreateTransitGateway`, `GetManagedPrefixListEntries`).
  - 16-tile `VpcDashboardPage` (`ok`/`denied`/`error` + right rail + clickable *Access denied* pill → `/iam/simulator`).
  - DHCP option sets `associatedVpcs`, Gateway endpoint S3 default (`com.amazonaws.{region}.s3`) + unclipped `Status`, TGW `transitGatewayArn` + 5 options, VGW zero crash, EIGW create/delete, single `Endpoint services` fetch.
  - `POST /api/reset` clean (`0` across all Wave 8 counts), **`0` `pageerror`**, **`0` `console.error`**.
  - **12 fresh Wave 8 screenshots** added to `e2e-screenshots/` (`55-vpc-dashboard-wave8.png` through `66-vpc-egress-only-igws.png`; gallery total **`68`** screenshots).
- **Known upstream Moto `5.2.7` VPC notes:**
  - `create_dhcp_options` ignores `TagSpecifications` (explicit `create_tags`).
  - `delete_managed_prefix_list` crashes `500 AttributeError` on missing ID (pre-checked `404`).
  - `get_managed_prefix_list_entries` ignores `MaxResults` (sliced server-side).
  - `create_flow_logs` needs `DeliverLogsPermissionArn` for CloudWatch Logs (defaults to synthetic role `arn:aws:iam::123456789012:role/vpc-flow-logs-role`).
  - `describe_vpn_connections` omits `Options.StaticRoutesOnly` (defaults to `False`).
  - `describe_vpc_endpoint_services` nests `ServiceType` (flattened).

---

## 12. v1.6.0 (Wave 7 — Deep EC2 Console Parity) — Verified (`PASS`)

- **Backend version:** FastAPI `version="1.6.0"` (`backend/app/main.py`); `/api/health` = **`24` services** (`+elbv2`, `+autoscaling`); catalog = **`41` entries (`18 live / 7 modeled / 16 preview`)**.
- **Backend `pytest`:** **`89 passed in 136.46s (0:02:16)`** across **9 test files** (full suite after final security hardening patch):
  - `test_api_and_cli_parity.py`: `8`
  - `test_cloudtrail_and_snapshots.py`: `4`
  - `test_iam_engine.py`: `13`
  - `test_scenarios.py`: `13`
  - `test_wave2_services.py`: `10`
  - `test_wave3_services.py`: `7`
  - `test_wave4_services.py`: `8`
  - `test_wave5_deep_parity.py`: `13`
  - `test_wave7_ec2_deep.py`: `13`
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (**`built in 3.84s`**, **`1441` modules**).
- **Docker Compose config (`docker compose config -q`):** exit `0`.
- **Regression E2E (`scripts/e2e_verify.py`):** **CLI parity `4/4`, `18` routes, `0` `pageerror`/`console.error`**.
- **Live Wave 7 QA (`1440x900`, isolated `:18000` backend due to unrelated host process on `:8000`):**
  - All 8 new EC2/Networking routes verified (`/ec2/instance-types`, `/ec2/launch-templates`, `/ec2/amis`, `/ec2/placement-groups`, `/ec2/network-interfaces`, `/ec2/load-balancers`, `/ec2/target-groups`, `/ec2/auto-scaling-groups`) plus `/ec2/dashboard` (**14** resource tiles) and 3-card `/ec2/load-balancers/create` compare flow.
  - Listener delete (`DELETE /api/services/elbv2/load-balancers/listeners`), placement group CLI CRUD, duplicate/blank wire-proxy `400 InvalidParameterValue`, and `POST /api/reset` (`ec2_placement_groups` `2 -> 0`) verified.
  - **`0` `pageerror`**, **`0` `console.error`**, **`0` horizontal overflow**.
  - **10 fresh Wave 7 screenshots** added to `e2e-screenshots/` (`45-ec2-dashboard-wave7.png` through `54-ec2-auto-scaling-groups.png`; gallery total **`56`** screenshots).
- **Security & IAM hardening closed in Wave 7:**
  - `aws_proxy.py`: `form_all` (`keep_blank_values=True`) rejects duplicate/blank resource-identifying & security-critical keys (`400 InvalidParameterValue`), canonical ELBv2 Name → ARN resolution via Moto (`describe_load_balancers`/`describe_target_groups`) so `--names` honors exact-ARN explicit `Deny`, singular + `.member.*` mixing preserved, native EC2 `Create/Describe/DeletePlacementGroup` XML interception with `placement-group/{name}` ARN scoping and `saxutils.escape`.
  - `ec2.py`: per-ARN filtering on `GET /api/services/ec2/placement-groups`, strict name validation, 300s per-region TTL cache for Moto `describe_instance_types()`.
  - `system.py`: fail-closed IAM gating on `/api/dashboard` and `/api/search` (zero count/name/ID/ARN leakage when denied), `q` `max_length=128`, keyword match threshold `len(q) >= 3`.
  - `elbv2.py`: `_ELB_PROTOCOL` `Literal`, `_validate_elbv2_arn` region/account/kind check, query-param `GET/DELETE /load-balancers/listeners`.
  - `autoscaling.py`: merged `minSize <= desiredCapacity <= maxSize` bounds validation, strict name validation, order-preserving AZ dedupe.
  - `cloudtrail.py`: `"userdata"` added to `_REDACTED_KEY_SUBSTRINGS`.
  - `db.py`: `ec2_placement_groups` wiped on `/api/reset`, `sqlite3.IntegrityError` handling.
- **Known upstream Moto `5.2.7` notes:**
  - `ec2.*_placement_group` actions raise `NotImplementedError` — worked around via SQLite `ec2_placement_groups` and intercepted in both Console REST API and SigV4 XML wire proxy.
  - `ec2.describe_instance_types` ignores CLI `--max-results` — Console REST endpoint bounds properly via `maxResults` (`1..200`) and returns dynamic `totalCount`.

---

## 13. v1.5.0 (Wave 6 — 12 Practice Labs, v1.5 Snapshots & UX Polish) — Verified (`PASS`)

- **Backend version:** FastAPI `version="1.5.0"` (`backend/app/main.py`); `/api/health` remains **22 services**.
- **Backend `pytest`:** **`76 passed in 113.63s`** across **8 test files**:
  - `test_api_and_cli_parity.py`: `8`
  - `test_cloudtrail_and_snapshots.py`: `4`
  - `test_iam_engine.py`: `13`
  - `test_scenarios.py`: `13`
  - `test_wave2_services.py`: `10`
  - `test_wave3_services.py`: `7`
  - `test_wave4_services.py`: `8`
  - `test_wave5_deep_parity.py`: `13`
- **Health endpoint (`GET http://127.0.0.1:8000/api/health`):** HTTP `200`, `motoReachable: true`, `sqliteOk: true`, **`22` services**, OpenAPI `info.version: "1.5.0"`.
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (`4.45s`).
- **Docker Compose config (`docker compose config -q`):** exit `0`.
- **`scripts/e2e_verify.py`:** CLI parity **`4/4` PASS**; Playwright **`18/18` routes PASS**, **`0` `pageerror`**, **`0` `console.error`**.
- **Wave 6 live Playwright checks (`1440x900` dark, `0` `pageerror`, `0` `console.error`):**
  - `/scenarios`: **`Practice Labs (12)`**, difficulty filters (`Beginner: 4`, `Intermediate: 6`, `Advanced: 2`), search `"ECR"` matches `11-ecr-repo-policy-lockdown`, loading `12-iam-group-account-bpa` opens Active Lab Checklist in SplitPanel (`43-scenarios-12-labs-dark.png`).
  - `/cloudtrail/trails`: **`table.scrollWidth (1153) <= wrapper.clientWidth (1153)`** — zero internal horizontal scroll (`38-cloudtrail-trails-dark.png`).
  - `/iam/groups`: `Filter policies...` filters all `1,645` paginated policies live (`"SimDeveloper"` → `SimDeveloperReadOnly`).
  - `/snapshots`: `Snapshot scope` + `v1.5` badge, export returns `schemaVersion: "1.5"` + `securityMetadata` (`44-snapshots-v15-dark.png`).
- **Final baseline reset (`POST /api/reset`):** HTTP `200` (`reset: true, seeded: true`); clean baseline restored.

---

## 14. v1.4.0 (Wave 5 — Deep Core Parity & Full-Page Wizards) — Verified (`PASS`)

- **Health endpoint (`GET http://127.0.0.1:8000/api/health`):** HTTP `200`, `status: "ok"`, `motoReachable: true`, `sqliteOk: true`, **22 services**; OpenAPI `info.version: "1.4.0"`.
- **Backend `pytest`:** **`68 passed in 119.51s`** across **8 files** (incl. all Wave 5 security/IAM/pagination/BPA regression tests).
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (`1414` modules transformed, built in `6.45s`).
- **Docker Compose config (`docker compose config -q`):** exit `0`.
- **`scripts/e2e_verify.py`:** CLI parity **`4/4` PASS**; Playwright **`18/18` routes PASS**, **`0` `pageerror`**, **`0` `console.error`**.
- **Wave 5 post-fix live verification (`PASS`):**
  - `GET /api/services/iam/policies?scope=All`: HTTP `200`, **`1,645` policies** paginated (`SimDeveloperReadOnly` customer-managed sorted `#1`; `AdministratorAccess` & `ReadOnlyAccess` present).
  - S3 Account-level BPA: enabling `BlockPublicPolicy: true` via `PUT /api/services/s3/account-bpa` (`moto-s3control`) blocks wildcard public bucket policies (`HTTP 403` `EXPLICIT_DENY`) even when bucket-level BPA is all `false`.
  - Encoded `/v20180820/configuration/%70ublicAccessBlock` (`GET` & `PUT`) returns **`HTTP 400 InvalidRequest`** (no S3 bucket fallback).
  - `/cloudtrail/trails` UI (`1440x900`): `Logging status` fully visible (`x=761..902`), document overflow `0` (`38-cloudtrail-trails-dark.png`).
  - `/iam/policies/create` UI: JSON → Visual switch with `Condition` blocked with inline warning alert preserving `Condition`.
  - `/iam/groups` UI: Attach Policy dropdown lists all `1,645` policies with `SimDeveloperReadOnly (Customer managed)` `#1`, `0` `pageerror`, `0` `console.error`.
  - All 9 Wave 5 screenshots (`34`–`42`) captured cleanly.
- **Final baseline reset (`POST /api/reset`):** HTTP `200` (`seed: true, keepSnapshots: true`); `account-bpa.configured: false`, `trails: []`, `groups: []`, `buckets: ["sim-welcome-assets-123456789012"]`.

---

## 15. v1.3.0 (Wave 4 — Route 53, RDS, ECR, ECS, Cognito) — Verified (`PASS`)

- **Health endpoint (`GET http://127.0.0.1:8000/api/health`):** HTTP `200`, `motoReachable: true`, `sqliteOk: true`, **22 services** (`iam, sts, s3, vpc, ec2, kms, lambda, dynamodb, apigateway, sqs, sns, events, cloudwatch, secretsmanager, ssm, cloudformation, route53, rds, ecr, ecs, cognito-idp, cloudtrail`; FastAPI version `1.3.0`).
- **Backend `pytest`:** **`55 passed in 60.08s`** across 7 files (`test_api_and_cli_parity.py`, `test_cloudtrail_and_snapshots.py`, `test_iam_engine.py`, `test_scenarios.py`, `test_wave2_services.py`, `test_wave3_services.py`, `test_wave4_services.py` incl. ECR repo-policy enforcement, Cognito `AdminSetUserPassword` & `InitiateAuth`, ECR traversal/policy bounds, Route 53 `AAAA` alias, ECS `DescribeTaskDefinition`, RDS `16.4` default, wire-proxy plural arrays & fail-closed JSON, and recursive CloudTrail secret redaction).
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0`; `dist/index.html` preloads only `index` + `cloudscape` (no `xterm`/`AceEditorInner` preload).
- **Docker Compose config (`docker compose config -q`):** exit `0`.
- **`scripts/e2e_verify.py`:** CLI parity **`4/4` PASS**; Playwright **`18/18` routes PASS**, **`0` `pageerror`**, **`0` `console.error`**.
- **Wave 4 real `aws` CLI parity (`:8000`):** **`5/5` PASS** (`route53` zones+records, `rds` instance+snapshot, `ecr` repo+image+explicit-deny, `ecs` cluster+task-def, `cognito-idp` pool+user).
- **Wave 4 post-fix interactive browser checks (`PASS`):**
  - ECR missing policy returns HTTP `200` (`hasPolicy: false`) → `0` `console.error`, `0` `pageerror`, `0` `>=400` responses.
  - ECR repository policy explicit `Deny` blocks both `aws ecr describe-images` (exit `254`, `AccessDeniedException`) and Console `GET .../images` (HTTP `403`); removing policy restores access.
  - ECS Tasks table shows short role names with full ARN `title` tooltips (`tableScrollWidth` reduced `1686px` → `1239px`).
  - Route 53 `AAAA (ALIAS)` and `A` with TTL `0` persist identically across API & CLI.
  - RDS PostgreSQL defaults `engineVersion` to `16.4` when omitted.
  - Route 53 modal closes on `403` (`alice-dev`) and displays `<AccessDeniedAlert />` with trace ID.
  - All 6 secret/password clearing checks verified (`rdsPasswordClearedOnCancel/Submit`, `cognitoTempPasswordCleared`, `cognitoClientSecretClearedOnClose`, `cognitoAuthPasswordClearedOnSubmit`, `cognitoClaimsClearedOnTabSwitch`).
- **Final baseline reset (`POST /api/reset`):** HTTP `200` (`reset: true, seeded: true`); all 5 Wave 4 services confirmed empty.

---

## 16. v1.2.0 (Wave 3 & Deep Wizard Polish) — Verified (`PASS`)

- **Health endpoint:** `GET http://127.0.0.1:8000/api/health` → HTTP `200`, `motoReachable: true`, `sqliteOk: true`, **17 services** (`iam, sts, s3, vpc, ec2, kms, lambda, dynamodb, apigateway, sqs, sns, events, cloudwatch, secretsmanager, ssm, cloudformation, cloudtrail`).
- **Backend `pytest`:** **`47 passed in 46.76s`** across 6 files (`test_api_and_cli_parity.py`, `test_cloudtrail_and_snapshots.py`, `test_iam_engine.py`, `test_scenarios.py`, `test_wave2_services.py`, `test_wave3_services.py` incl. `test_wave3_security_regressions`).
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0` (`4.11s`); `dist/index.html` preloads only `index` + `cloudscape`; `AceEditorInner` (incl. `yaml`), `CloudShellPanel`, and `xterm` remain lazy chunks.
- **Docker Compose config (`docker compose config -q`):** exit `0`.
- **`scripts/e2e_verify.py`:** CLI parity **`4/4` PASS**; Playwright **`18/18` routes PASS**, **`0` `pageerror`**, **`0` `console.error`**.
- **Wave 3 real `aws` CLI parity (`:8000`):** **`5/5` PASS** (`logs`, `cloudwatch`, `secretsmanager`, `ssm`, `cloudformation`) + live `aws ssm get-parameter --no-with-decryption` returns `"[encrypted]"` (never plaintext `kms:...`).
- **Post-fix interactive checks (`PASS`):**
  - Secrets Manager reveal clears immediately on IAM principal switch (`0` DOM plaintext matches).
  - SSM Create `SecureString` modal clears `pValue` on both Cancel and Submit (`0` hidden DOM matches).
  - CloudFormation deleted stack opens cleanly via `?stackId=` (`200 OK`, `DELETE_COMPLETE`).
  - EC2 Launch Wizard clears stale subnet/SG on region switch & empty region.
  - CloudWatch `rangeId` switches (`3h` → `1d` → `1w`) re-query statistics cleanly.
  - Deep Wave 1 wizard polish (`Ec2LaunchWizard` OS cards + sticky Summary, `S3` radio cards, `VPC` Filter by VPC) verified cleanly (`0` overflow).
- **Security hardening confirmed:** `_CfnSafeLoader` rejects YAML anchors (`&`), aliases (`*`), and merge keys (`<<`) with HTTP `400` in both Console API and wire proxy; SSM wire proxy redacts `SecureString` on `WithDecryption != True`; SSM & Secrets Manager enforce `kms:Decrypt` for CMKs (fail closed).
- **Baseline reset:** `POST /api/reset` (`seed: true, keepSnapshots: true`) → HTTP `200`.

---

## 17. v1.1.0 Verified Wave 2 & 2026 Visual Refresh Results (`PASS`)

- **Health endpoint:** `GET http://127.0.0.1:8000/api/health` → HTTP `200`, `motoReachable: true`, `sqliteOk: true`, **13 services** (`iam, sts, s3, vpc, ec2, kms, lambda, dynamodb, apigateway, sqs, sns, events, cloudtrail`).
- **SPA reload fix:** `GET http://127.0.0.1:5173/apigateway/apis` → HTTP `200 OK` (`Content-Type: text/html`, no longer routed to S3 proxy).
- **Frontend build & lazy chunks:** `npx tsc --noEmit && npm run build` → exit `0` (`3.55s`); `dist/index.html` preloads only `index` + `cloudscape`. Separate lazy chunks: `CloudShellPanel` (`2.60 kB`), `xterm` (`291.26 kB`), `AceEditorInner` (`522.66 kB`, includes `json`/`python`/`javascript`/`text`).
- **Docker Compose config:** `docker compose config -q` → exit `0`.
- **Backend `pytest`:** **`40 passed in 34.52s`** across 5 files (including 6 Wave 2 security regression tests: cross-service wire-proxy `400`, `X-Sim-Region` ignored on wire proxy, DynamoDB Batch/Transact per-table explicit deny, SNS `http`/`https` protocol block `400`, `eu-north-1` parity, Lambda AST null-byte/deep-nesting safety, and EC2 read-route denies `403`).
- **`scripts/e2e_verify.py`:** CLI parity **`4/4` PASS**; Playwright **`18/18` routes PASS**, **`0` `pageerror`**, **`0` `console.error`**.
- **Wave 2 interactive browser verification (`1440x900`):**
  - Lambda: Invocation history `requestId` populated; long `Handler` wraps cleanly (`handlerRight: 1092 <= memLeft: 1152`, `60px` gap, verified in `e2e-screenshots/13-lambda-long-handler-fixed.png`).
  - DynamoDB: numeric (`N`) PK table creation + PutItem + Query (`42` → `shipped`) PASS.
  - API Gateway: method switching resets integration fields cleanly (no stale `MOCK` leak) PASS.
  - EventBridge: `Rules` tab updates URL `/eventbridge/rules` and breadcrumb `Amazon EventBridge / Rules` PASS.
  - CloudShell: lazy chunk loads on click, connects (`Connected (Isolated Shell)`), zero clipping (`226<=226`) PASS.
  - `AccessDeniedAlert`: renders cleanly on `/iam/policies` and `/iam/roles` as `alice-dev` PASS.
  - `eu-north-1` (`Europe (Stockholm)`): honored end-to-end across Console API, wire proxy, and CloudTrail PASS.
- **Wave 2 real `aws` CLI parity:** **`6/6` PASS** (`sqs`, `dynamodb`, `sns`, `lambda`, `apigateway`, `events` against `http://127.0.0.1:8000`).
- **Baseline reset:** `POST /api/reset` (`seed: true, keepSnapshots: true`) restored clean seeded baseline (`200 OK`).

---

## 18. v1.0.0 Verified Baseline Results

### `helium-tester`: **`PASS`** (v1.0.0 baseline)
- **Health endpoint:** `GET http://127.0.0.1:8000/api/health` → HTTP `200`:
  ```json
  {"status":"ok","motoReachable":true,"sqliteOk":true,"accountId":"123456789012","defaultRegion":"us-east-1","endpointUrl":"http://127.0.0.1:8000","services":["iam","sts","s3","vpc","ec2","kms","cloudtrail"]}
  ```
- **Seeded S3 bucket:** `GET http://127.0.0.1:8000/api/services/s3/buckets` → HTTP `200`, returned `sim-welcome-assets-123456789012` (`bpaAllEnabled:true`, `hasPublicPolicy:false`).
- **Port bindings (`ss -tlnp`):** all 3 strictly on `127.0.0.1` (`5000` `moto_server`, `8000` python/FastAPI, `5173` Vite).
- **Backend `pytest`:** **`30 passed in 22.11s`**
  - `test_api_and_cli_parity.py`: `8/8`
  - `test_cloudtrail_and_snapshots.py`: `3/3`
  - `test_iam_engine.py`: `13/13`
  - `test_scenarios.py`: `6/6`
- **Frontend `npx tsc --noEmit && npm run build`:** exit `0`, built in `4.08s` (`7` assets in `dist/`, lazy `AceEditorInner` chunk separated from main bundle).
- **`docker compose config -q`:** exit `0` (`DOCKER_COMPOSE_CONFIG_OK`).
- **`python3 scripts/e2e_verify.py`:** exit `0` (`17s`)
  - `[1] Real AWS CLI Parity Check`: **`PASS`** (`4/4`: API → `aws s3 ls`, `aws s3 mb` → API, real `aws` CLI IAM `AccessDenied`, CloudTrail recorded CLI `AccessDenied` trace)
  - `[2] Headless Playwright Browser E2E`: **`PASS`** (`routesChecked: 18`, `pageErrors: 0`, `consoleErrors: 0`; Light/Dark toggle, Services mega-menu + honest Preview page, Policy Simulator trace, S3 detail + lazy Ace editor, CloudShell WebSocket PTY connect/resize/unmount, Switch Role modal)
- **Live security smokes:**
  - `GET /moto%2Dapi/reset` (`--path-as-is`) → **`403`**
  - Unauthenticated `GET /sim-welcome-assets-123456789012/README.txt` → **`403`**
- **Screenshots saved** in `/home/aclies/aws-console-sim/e2e-screenshots/` (8 PNGs):
  - `01-home-light.png`
  - `02-home-dark.png`
  - `03-services-menu.png`
  - `04-policy-simulator.png`
  - `05-s3-permissions-ace.png`
  - `06-cloudshell.png`
  - `07-scenarios-narrow.png`
  - `08-switch-role-modal.png`

### `helium-security-auditor`: **`PASS`**
- Verified all critical/high/medium items resolved:
  - **C-1:** `X-Sim-Principal-Arn` removed/ignored on wire proxy (and stripped before forwarding).
  - **C-2:** Fail-closed missing/invalid auth and expired/unknown STS tokens resolve to `anonymous`.
  - **H-1:** CloudShell WebSocket CSWSH `Origin` + `principal` validation (`1008` close before `accept()`).
  - **H-2:** `moto_net` internal network isolation + `backend/Dockerfile.moto` (`moto[server]==5.2.7`) + `cap_drop: [ALL]` + `no-new-privileges:true` on `cloudshell`.
  - **H-3:** `/moto-api` iterative URL-decode/`normpath`/traversal block (`403`).
  - **H-4 / R-1:** S3-first wire proxy routing immune to `Action=` override smuggling.
  - **R-2:** `NoSuchBucketPolicy` / `NoSuchPublicAccessBlockConfiguration` fail-closed handling on S3 bucket listing/detail/policy writes.
  - **M-1..M-8:** Fixed (active MIME `nosniff`/`attachment`, `413` upload cap + CSRF check, snapshot validate-before-reset + size/object caps, `is_s3_statement_public` across `AWS`/`Federated`/`CanonicalUser`/`Service`, `match_resource` fail-closed omission rule, `is_direct_principal` boundary rule, `NotIpAddress` fail-closed CIDR parsing, `allow_account_delegation` root delegation rule).
- **Remaining findings:** Zero `CRITICAL`, `HIGH`, or `MEDIUM` findings remain; `1` non-blocking `LOW` note (`_should_enforce_strict_root_deny` in `backend/app/aws_proxy.py` passes `event_name` instead of `iam_action`, which fails closed).

### `helium-code-reviewer`: **`PASS`**
- Verified real behavior (zero stubs), honest Preview tier (`30` preview services, zero fake Create/Mutate buttons), lazy `ace-builds` chunk, `tsc --noEmit` exit `0`, dark/light WCAG contrast tokens (`#546170` light / `#b8c2cc` dark + Cloudscape `text-body-secondary`).
- Verified component fixes: `IamUsersPage` modal close & URL encoding, `SnapshotsPage` principal reset & error surfacing, `S3`/`VPC` modal close & IGW filter, `LabChecklistPanel` `loadedAt` hint reset, `CloudShellPanel` `disposed` guard.
- **Remaining findings:** Only minor non-blocking `LOW` polish notes remain.
