# Changelog

## [1.16.0] (Wave 17 — AWS Billing & Cost Management)
Adds **AWS Billing & Cost Management** (`billing`, global `us-east-1`, `modeled`) with live Moto `5.2.7` Budgets, honest `$0.00` Cost Explorer/bills, local SQLite billing preferences, SigV4 JSON 1.1 wire-proxy handlers for `budgets` & `ce`, and fixes a **fail-open IAM reload race** in the frontend API client/context. Bumps FastAPI version to **`1.16.0`**, `/api/health` to **`26` services** (adding `budgets` and `ce`), catalog to **`42` entries (`18 live / 8 modeled / 16 preview`)**, and OpenAPI to **`351` paths (`536` operations)**.

### Added
- **Billing & Cost Management REST router (`backend/app/routers/billing.py`, prefix `/api/services/billing`):**
  - `GET /overview` (fail-closed `_can_access` + per-budget filtering, 10-row `serviceSupportMatrix` with `{feature, status, api, notes}`).
  - `GET`/`POST /budgets`, `GET`/`DELETE /budgets/{budget_name}`, `POST`/`DELETE /budgets/{budget_name}/notifications` (JSON body; required subscriber `require_non_empty=True`, `ParamValidationError` → `400`).
  - `POST /cost-explorer/query` (Moto `ce.get_cost_and_usage`, zero-cost honest simulator response).
  - `GET /bills` (`$0.00` monthly summary, IAM-gated `activeResourcesSummary` returning `null` per denied service).
  - `GET`/`PUT /preferences` (SQLite `sim_meta` key `billing_preferences_json`, `localOnly: true`, cleared via `LIKE 'billing\_%' ESCAPE '\'` on `reset_runtime_tables`).
- **Billing & Cost Management Console UI (`frontend/src/pages/billing/`, `ConsoleShell.tsx`, `App.tsx`, `servicesCatalog.json`, `ServiceIcon.tsx`, `styles.css`):**
  - Authentic 2026 sidebar (`Home`, `Dashboards`, **Billing and Payments**, **Cost and Usage Analysis**, **Cost Organization**, **Savings and Commitments**, **Preferences and Settings**) with `Global` region indicator.
  - 8 page components (`BillingHomePage`, `BillingBudgetsPage`, `BillingCreateBudgetPage`, `BillingBudgetDetailPage`, `BillingCostExplorerPage`, `BillingBillsPage`, `BillingPreferencesPage`, `BillingPreviewSectionPage`) plus `billingUtils.ts` and `types.ts` (zero TypeScript `any`).
  - Post-recapture polish: widened `Status` column in `BillingHomePage.tsx` (`minWidth: 110 → 130`, `whiteSpace: 'nowrap'`) to prevent mid-word wrapping.
- **Tests:** Added `backend/tests/test_wave17_billing_deep.py` (`8` tests).

### Fixed / Hardened
- **Wire-proxy `budgets` & `ce` (`backend/app/aws_proxy.py`):**
  - `AWSBudgetServiceGateway` (`budgets`, global `region = "us-east-1"`, strict `AccountId == settings.account_id`, `_BUDGETS_SCOPED_OPS` incl. `UpdateBudget` `NewBudget.BudgetName` & `CreateBudget` `Budget.BudgetName`, `_BUDGETS_TAG_OPS` requiring `ResourceARN`, `DescribeBudgets` per-budget response filtering fail-closed `502`, 256 KB body cap & `parse_constant=_reject_json_constant`).
  - `AWSInsightsIndexService` (`ce`, global `region = "us-east-1"`, 256 KB body cap & strict JSON parsing, exact `tp_l == "ce"` check in `_json_access_denied`).
- **Fail-open IAM reload race (`frontend/src/api/client.ts`, `frontend/src/state/ConsoleContext.tsx`):** Synchronous `localStorage` read + `setApiContext` before child `useEffect`s fire so hard reloads immediately transmit the stored `X-Sim-Principal-Arn` on the very first request.
- **Post-reaudit LOW/INFO hardening (`billing.py`, `aws_proxy.py`, `db.py`):** Required `ResourceARN` on `_BUDGETS_TAG_OPS`, tightened `_EMAIL_RE` domain validation, `_validate_limit_amount` huge-int guard, SQLite `LIKE 'billing\_%' ESCAPE '\'` reset clause, and post-create `KeyError` guard.

### Tests & Verification
- `test_wave17_billing_deep.py`: **`8 passed in 17.87s`**.
- `test_wave16_dynamodb_deep.py`: **`14 passed in 14.80s`** (post security patch).
- **Frontend:** **`1604` modules** built cleanly; zero TypeScript `any` in Billing pages and modified client/context files.
- **Wave 17 Security Audit:** initial `FAIL` (2H/5M/4L-I) → re-audit **`PASS WITH FINDINGS` (0C/0H/0M/2L/4I)**, residual LOWs/INFOs patched afterward.
- **Wave 17 Live QA & Recapture:** **`PASS`** (all 6 reverify checks incl. hard reload fail-open IAM race verified with `X-Sim-Principal-Arn: ...user/qa-restricted` on first request, empty subscribers `400`, 10-row feature matrix, full `monthly-sandbox-budget` heading, `1153/1153` tables, `0` console/page/unexpected network errors).
- **UI Gallery:** Updated to **`127` screenshots** (Wave 17 Billing `120`–`124`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.15.0] (Wave 16 — Deep Amazon DynamoDB Console Parity)
Brings deep Amazon DynamoDB console parity, a single-pass PartiQL lexer with exact `dynamodb:PartiQL*` IAM enforcement, table capacity/streams/TTL/PITR/GSI/backup/resource-policy controls, and wire-proxy hardening. Keeps **`24` Moto-backed service routers** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**, with **`344` OpenAPI paths (`525` operations)**. Backend FastAPI version bumps to **`1.15.0`**.

### Added
- **Deep Amazon DynamoDB parity (`backend/app/routers/dynamodb.py`, `frontend/src/pages/dynamodb/`):**
  - `GET /api/services/dynamodb/overview` (region table count + secondary IAM-gated `backupsCount`).
  - `PUT /api/services/dynamodb/tables/{table_name}/capacity` (`PAY_PER_REQUEST` / `PROVISIONED`), `PUT /api/services/dynamodb/tables/{table_name}/streams` (`KEYS_ONLY`, `NEW_IMAGE`, `OLD_IMAGE`, `NEW_AND_OLD_IMAGES`), `GET`/`PUT /api/services/dynamodb/tables/{table_name}/ttl`.
  - `GET /api/services/dynamodb/tables/{table_name}/backups-config`, `PUT /api/services/dynamodb/tables/{table_name}/pitr`.
  - `POST /api/services/dynamodb/tables/{table_name}/indexes` and `DELETE /api/services/dynamodb/tables/{table_name}/indexes/{index_name}` (merging existing `AttributeDefinitions` on `update_table` to avoid Moto `5.2.7` restore crash).
  - `GET`/`POST`/`DELETE /api/services/dynamodb/backups` and `POST /api/services/dynamodb/backups/restore` (dual backup-ARN + target-table-ARN IAM enforcement).
  - `GET`/`PUT`/`DELETE /api/services/dynamodb/tables/{table_name}/policy` (`256 KB` pre-parse cap & `allow_nan=False`).
  - `POST /api/services/dynamodb/partiql` (single-pass PartiQL lexer + exact `dynamodb:PartiQLSelect`/`PartiQLInsert`/`PartiQLUpdate`/`PartiQLDelete` IAM enforcement).
  - Grouped 2026 DynamoDB sidebar (`Dashboard`, `Tables`, `Explore items`, `PartiQL editor`, `Backups`) in `ConsoleShell.tsx`.
  - **4 new pages:** `DynamoDbDashboardPage.tsx`, `DynamoDbExploreItemsPage.tsx`, `DynamoDbPartiqlPage.tsx` (with lazy SQL-mode `PartiqlAceEditor.tsx`, `6.26 kB` chunk), and `DynamoDbBackupsPage.tsx`, plus upgraded `DynamoDbDetailPage.tsx`.
- **Tests:** Added `backend/tests/test_wave16_dynamodb_deep.py` (`14` tests).

### Fixed / Hardened
- **Single-pass PartiQL lexer (`dynamodb.py`):** Implemented `_tokenize_partiql` and `_extract_table_from_tokens` (lexing single-quoted literals and double-quoted identifiers separately, rejecting comments, `;`, unbalanced parens/quotes, subqueries/joins/set-ops), closing the double-quoted identifier `FROM` bypass (`SELECT "FROM allowed " FROM secret`).
- **Wire-proxy DynamoDB & PartiQL hardening (`aws_proxy.py`):** Added per-statement PartiQL IAM enforcement for `BatchExecuteStatement` (`Statements`) and `ExecuteTransaction` (`TransactStatements`) via `extra_iam_checks`; op-gated dual-ARN (`source_arn`, `target_arn`) enforcement on `RestoreTableToPointInTime`; `CreateTable` with `Tags` enforcing `dynamodb:TagResource`; and lowercased `_DDB_MULTI_TABLE_OPS`.
- **Policy validation & secondary read gating (`dynamodb.py`):** Added pre-parse `256 KB` byte-length check and `allow_nan=False` in `_validate_policy_json`; gated `describe_table` calls in `GET /tables` behind `dynamodb:DescribeTable` (returning `{"tableName": n}` only when denied).
- **Frontend state & UX hygiene (`frontend/src/pages/dynamodb/`):** Added context-switch reset for PITR/TTL/modals/errors, removed unsupported `INCLUDE` GSI projection, cleared stale denial banner via `setDenied(null)` in `runScan`, added safe `decodeURIComponent`, and standardized null display (`'-'`).

### Tests & Verification
- `test_wave16_dynamodb_deep.py`: **`14 passed in 14.71s`** (post-fix).
- Regression slice (`test_wave2_services.py`, `test_action_persistence_data.py`, `test_wave15_sqs_sns_deep.py`): **`21 passed in 30.69s`**.
- **Frontend:** **`npx tsc --noEmit && npm run build`** exit `0`, **`1553` modules**, **`built in 4.83s`**, `ZERO_ANY_OK`, lazy `PartiqlAceEditor` (`6.26 kB`).
- **Wave 16 Security Audit:** initial `FAIL` (3H/1M/7L) → re-audit **`PASS WITH FINDINGS` (0C/0H/0M/2 optional L + 1 info)**.
- **Wave 16 Live QA:** **`PASS`** (API + `aws dynamodb` CLI parity, PartiQL deny, malformed JSON `400`, decoy `TableName` on `RestoreTableFromBackup`, `0` clipping/overflow/console/page errors, `116`–`119` visually confirmed).
- **UI Gallery:** Updated to **`121` screenshots** (Wave 16 DynamoDB `116`–`119`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.14.0] (Wave 15 — Deep Amazon SQS & SNS Console Parity)
Brings deep Amazon SQS and Amazon SNS console parity, credential redaction on SNS platform application XML/REST responses, action-gated SQS/SNS wire-proxy hardening, and table-layout polish. Keeps **`24` Moto-backed service routers** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**, with **`332` OpenAPI paths (`508` operations)**. Backend FastAPI version bumps to **`1.14.0`**.

### Added
- **Deep Amazon SQS parity (`backend/app/routers/sqs.py`, `frontend/src/pages/sqs/`):**
  - `PUT /api/services/sqs/queues/{queue_name}` (`SetQueueAttributes`), `GET`/`PUT /api/services/sqs/queues/{queue_name}/tags`, and `GET /api/services/sqs/queues/{queue_name}/dead-letter-sources`.
  - Extended `POST /api/services/sqs/queues` with long polling (`receiveMessageWaitTimeSeconds`), `policy`, and `tags` (`sqs:TagQueue` pre-check).
  - Upgraded `SqsDetailPage.tsx` and `SqsCreateQueuePage.tsx` (attribute editing, tag editor, DLQ source queues).
- **Deep Amazon SNS parity (`backend/app/routers/sns.py`, `frontend/src/pages/sns/`):**
  - `GET /api/services/sns/overview`, `PUT /api/services/sns/topics/{topic_name}`, `GET`/`PUT /api/services/sns/topics/{topic_name}/tags`, and `POST /api/services/sns/topics` with `kmsMasterKeyId`, `policy`, and `tags` (`sns:TagResource` pre-check).
  - Global `GET /api/services/sns/subscriptions`, `GET`/`PUT /api/services/sns/subscriptions/attributes` (`FilterPolicy` + `RawMessageDelivery`), and `GET`/`POST`/`DELETE /api/services/sns/platform-applications` (credentials redacted; `PlatformCredential` and `PlatformPrincipal` stripped from responses and CloudTrail).
  - Grouped 2026 SNS sidebar (`Dashboard`, `Topics`, `Subscriptions`, `Mobile → Push notifications`) in `ConsoleShell.tsx`.
  - **3 new SNS pages:** `SnsDashboardPage.tsx`, `SnsSubscriptionsPage.tsx`, and `SnsPlatformAppsPage.tsx`, plus upgraded `SnsDetailPage.tsx` and `SnsCreateTopicPage.tsx`.
- **Tests:** Added `backend/tests/test_wave15_sqs_sns_deep.py` (`8` tests).

### Fixed / Hardened
- **Action-gated `_extract_sqs_resource` (`aws_proxy.py`):** Eliminates decoy `QueueName` override (forbids `QueueUrl` on `CreateQueue`/`GetQueueUrl`, forbids `QueueName` on all other queue ops), enforces `isinstance(..., str)` on `QueueUrl`/`QueueName`, and uses `_iterative_unquote` to reject double-encoded traversal sequences such as `%252e%252e`.
- **SNS XML credential redaction (`aws_proxy.py`):** `_redact_sns_platform_app_xml` parses responses with `defusedxml`, strips `PlatformCredential` and `PlatformPrincipal` `<entry>` elements on `ListPlatformApplications` / `GetPlatformApplicationAttributes`, and fails closed with HTTP `500` `InternalFailure` on malformed XML.
- **SNS Query action gating (`aws_proxy.py`):** Added `"endpointarn"` duplicate/blank guard (`_RESOURCE_EXACT_KEYS`), endpoint op gating (`getendpointattributes`, `setendpointattributes`, `deleteendpoint`), `_SNS_TOPIC_SCOPED_ACTIONS`, and mutual-exclusivity check rejecting `Publish` specifying both `TargetArn` and `TopicArn` (`400`).
- **Secondary read gating & validation (`sqs.py`, `sns.py`):** Gated secondary reads on `GET /queues` (`sqs:GetQueueAttributes`) and `GET /topics` (`sns:GetTopicAttributes` / `sns:ListSubscriptionsByTopic`); enforced path validation on all `{queue_name}` / `{topic_name}` routes; returned `400` on out-of-range `POST /queues` numeric values; recorded `TagQueue` / `TagResource` CloudTrail logs on create; validated trimmed duplicate tag keys (`400`).
- **UI table layout & state hygiene (`frontend/src/pages/sqs/`, `frontend/src/pages/sns/`):** Fixed table clipping (`wrapLines`, tightened column budgets `<= 1040px`, `1153 == 1153` on all 4 recaptured views), cleared stale arrays on context switch (`setQueues([])` / `setTopics([])`), and polished null displays (`'-'` instead of `"null"` / `"nulls"` / `"0"`).

### Tests & Verification
- `test_wave15_sqs_sns_deep.py`: **`8 passed in 11.08s`** (post-fix).
- `test_wave2_services.py`: **`10 passed in 16.85s`**.
- **Frontend:** **`npx tsc --noEmit && npm run build`** exit `0`, **`1545` modules**, **`built in 4.68s`**, `ZERO_TS_ANY`, lazy `AceEditorInner`.
- **Wave 15 Security Audit:** initial `FAIL` (1H/2M/3L) → re-audit **`PASS WITH FINDINGS` (`0C/0H`; null-display UX polish subsequently fixed)**.
- **Wave 15 Live QA & Recapture:** **`PASS`** (`table.scrollWidth == wrapper.clientWidth == 1153`, `0` clipping/truncation/overflow/console/page errors across all 4 recaptured tables + `PlatformCredential` stripped from both `aws sns list-platform-applications` and REST API).
- **UI Gallery:** Updated to **`117` screenshots** (Wave 15 SQS & SNS `111`–`115`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.13.0] (Wave 14 — Deep Amazon Aurora & RDS Console Parity, 40 Full-Page Create Flows, Action Persistence & 15 Practice Labs)
Brings deep Amazon Aurora & RDS console parity, 40 newly upgraded full-page Create pages/wizards across 18 services (`53` total `*/create` + `/ec2/launch` routes), 13 real Moto-supported action/persistence fixes, 3 new multi-service Practice Labs (`15` total) with `Close lab` workflow, and security hardening. Keeps **`24` Moto-backed service routers** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**, with **`325` OpenAPI paths**. Backend FastAPI version bumps to **`1.13.0`**.

### Added
- **Wave 14 — Deep Amazon Aurora & RDS Console Parity (`backend/app/routers/rds.py`, `frontend/src/pages/rds/`):**
  - `GET /api/services/rds/overview` (alarm/resource counts with secondary IAM gating), `PUT /api/services/rds/instances/{db_id}`, and `GET`/`PUT /api/services/rds/instances/{db_id}/tags`.
  - Aurora DB clusters CRUD (`GET`/`POST /clusters`, `DELETE /clusters/{cluster_id}`).
  - DB snapshot `copy` (`POST /snapshots/{snapshot_id}/copy`), `restore` (`POST /snapshots/{snapshot_id}/restore`), and creation/copy tag support.
  - DB subnet groups CRUD (`GET`/`POST /subnet-groups`, `DELETE /subnet-groups/{name}`).
  - DB parameter groups CRUD (`GET`/`POST /parameter-groups`, `DELETE /parameter-groups/{name}`) + inline parameter editing (`GET`/`PUT /parameter-groups/{name}/parameters`).
  - DB proxies CRUD (`GET`/`POST /proxies`, `DELETE /proxies/{name}`) with `iam:PassRole` pre-check.
  - Events & Event subscriptions CRUD (`GET /events`, `GET`/`POST /event-subscriptions`, `DELETE /event-subscriptions/{name}`).
  - Grouped 2026 **`Aurora and RDS`** sidebar (`ConsoleShell.tsx`), **6 new pages/flows** (`RdsDashboardPage.tsx`, `RdsTakeSnapshotPage.tsx`, `RdsSubnetGroupsPage.tsx`, `RdsParameterGroupsPage.tsx`, `RdsProxiesPage.tsx`, `RdsEventsPage.tsx` + shared `RdsTagEditor.tsx` & `rdsUtils.ts`), plus upgraded `RdsPage.tsx` & `RdsCreateDatabasePage.tsx`.
- **40 Full-Page AWS Console Create Pages / Wizards (across 18 services; `46+` flows / `53` total `*/create` + `/ec2/launch` routes):**
  - `VpcCreatePage` with **`VPC only`** & **`VPC and more`** live resource map; S3 Create bucket; EC2 / EBS / ELB create wizards; CloudWatch 4-step alarm wizard; IAM Create user group; plus full-page create routes across SQS, SNS, DynamoDB, RDS, Route 53, CloudTrail, Lambda, CloudFormation, Cognito, API Gateway, EventBridge, ECR, ECS, and SSM.
- **13 Real Moto-Supported Action / Persistence Fixes:**
  - VPC endpoint `policyDocument` (dict & JSON string persistence + validation); peering, NAT gateway, SG, subnet, route table, NACL, EBS snapshot, key pair, and ENI `tags`/`name`; ENI `privateIpAddress`; Transit Gateway 6 options; ELBv2 target group health checks; CloudWatch log group `kmsKeyId` + `tags`; DynamoDB `tags` + **`GET`/`PUT /api/services/dynamodb/tables/{table_name}/tags`**; and S3 Access Point `publicAccessBlock`.
- **3 New Multi-Service Practice Labs (`15` total) & `Close lab` Workflow:**
  - Added `13-eventbridge-sqs-routing`, `14-cloudwatch-logs-metric-filter-alarm`, and `15-cloudformation-s3-sqs-stack` (`backend/scenarios/`).
  - Added **7 new declarative grader check types** in `backend/app/scenarios.py` (`19` total): `eventbridge_rule_pattern`, `eventbridge_rule_target_sqs`, `cw_metric_filter_exists`, `cw_log_group_retention`, `cfn_stack_complete`, `s3_bucket_exists`, and `sqs_queue_exists`.
  - Added **`POST /api/scenarios/close`** (`{ "resetEnv": bool }`) plus **`Close lab`** / **`Close & reset environment`** buttons in `ScenariosPage.tsx` and `LabChecklistPanel.tsx`.

### Fixed / Hardened
- **Snapshot ARN normalization (`rds.py`, `aws_proxy.py`):** Added `_normalize_snapshot_arn` preventing double-wrapping and supporting cross-region `CopyDBSnapshot` dual `(src_arn, src_reg)` + `(tgt_arn, region)` checks.
- **Wire-proxy IAM hardening (`aws_proxy.py`):** `rds:AddTagsToResource` tag parity on `CreateDBInstance`/`CreateDBCluster`/`CreateDBSnapshot`/`CopyDBSnapshot`; dual DB + snapshot ARN checks on `CreateDBSnapshot` and `RestoreDBInstanceFromDBSnapshot`; fail-closed `CreateDBProxy` `RoleArn` (`400`) + `iam:PassRole`; RDS tag `ResourceName` validation (`400`); `clustersnapshot` exclusion from instance snapshot / cluster heuristics.
- **RDS validation & search parity (`rds.py`, `system.py`):** `_SNS_ARN_RE` supported-region check on event subscriptions; `GET /snapshots?dbInstanceIdentifier=` identifier validation; `/api/search` cluster `href` updated to `/rds/databases?tab=clusters`.
- **RDS UI clipping & state hygiene (`frontend/src/pages/rds/`):** Compact `Time` column in `Recent events`, compact `Modify` + `⋮` dropdown in `DB instances` (`table.scrollWidth == clientWidth`, zero clipping), stale UI array clearing on context switch / `403`, `clusterMasterPass` cleared on `403`/cancel/context switch, and `paramGroupReqRef` race guard.

### Tests & Verification
- `test_wave14_rds_deep.py`: **`10 passed in 25.06s`** (after security fixes).
- `test_wave3/4/api_cli_parity -k rds`: **`4 passed in 10.96s`**.
- `test_action_persistence.py`: **`7 passed in 9.25s`** (+ **`38 passed in 88.31s`** regression).
- `test_action_persistence_data.py`: **`3 passed in 5.36s`** (+ **`39 passed in 76.57s`** regression).
- `test_vpc_create_wizard.py`: **`7 passed in 8.64s`**.
- `test_scenarios_e2e_and_parity.py`: **`4 passed in 18.58s`** + `test_close_active_scenario_keep_and_reset`: **`1 passed in 4.11s`** (+ direct official `boto3` + raw Moto parity check passed).
- **Frontend:** **`npx tsc --noEmit && npm run build`** exit `0`, **`1540` modules**, **`built in 4.83s`**, `ZERO_ANY_OK`.
- **Wave 14 Security Audit:** initial `FAIL` (1H/3M/4L) → re-audit **`PASS WITH FINDINGS` (`0C/0H/0M/3L` optional)**.
- **Wave 14 Live QA & Recapture:** **`PASS`** (`table.scrollWidth == clientWidth`, `0` clipping/overflow/console/page errors, `Actions` dropdown verified).
- **Live 40/40 Full-Page Create Route Smoke Checks:** **`PASS`** (`0` errors, `0` overflow).
- **UI Gallery:** Updated to **`112` screenshots** (Full-Page Create Wizards `96`–`105` and Wave 14 Aurora & RDS `106`–`110`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.12.0] (Wave 13 — Deep CloudWatch Console Parity)
Brings deep CloudWatch and CloudWatch Logs console parity while keeping **`24` backend services** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**. Backend FastAPI version bumps to **`1.12.0`**.

### Added
- **CloudWatch Overview & Dashboards (`backend/app/routers/cloudwatch.py`, `frontend/src/pages/cloudwatch/`):**
  - `GET /api/services/cloudwatch/overview` — Alarm state breakdown (`total`, `ok`, `alarm`, `insufficientData`), `recentAlarms` (latest 5), and secondary IAM-gated `dashboardsCount`, `logGroupsCount`, and `metricNamespacesCount` (`null` when denied).
  - Dashboards CRUD (`/api/services/cloudwatch/dashboards`, `GET`/`PUT`/`DELETE /dashboards/{dashboard_name}`) with regionless ARN scoping (`arn:aws:cloudwatch::123456789012:dashboard/{name}`), `^[a-zA-Z0-9_-]{1,255}$` name validation, and 256 KB body cap.
  - `CloudWatchOverviewPage.tsx` (`/cloudwatch`, `/cloudwatch/overview`) and `CloudWatchDashboardsPage.tsx` (`/cloudwatch/dashboards`) with lazy Ace JSON editor (`AceEditorInner-DSvWT-UF.js`) and widget summary cards.
- **Alarms deep parity:**
  - `POST /api/services/cloudwatch/alarms/{alarm_name}/state` (`cloudwatch:SetAlarmState`) with `OK` | `ALARM` | `INSUFFICIENT_DATA` validation and secondary `DescribeAlarms` gating.
  - `GET`/`PUT /api/services/cloudwatch/alarms/{alarm_name}/tags` (`cloudwatch:ListTagsForResource`, `TagResource`, `UntagResource`).
- **Logs & Logs Insights deep parity:**
  - `PUT /api/services/cloudwatch/log-groups/retention` (`logs:PutRetentionPolicy` / `logs:DeleteRetentionPolicy`).
  - `GET /api/services/cloudwatch/log-groups/filter-events` (returns `logStreamName` and `ingestionTime`, optional `logStreamName`, `startTime`/`endTime`, substring consistency filter).
  - Metric filters CRUD (`GET`/`POST`/`DELETE /api/services/cloudwatch/log-groups/metric-filters`) with enriched `metricFilterCount` on `GET /log-groups`.
  - Subscription filters listing (`GET /api/services/cloudwatch/log-groups/subscription-filters`).
  - Log group tags sync (`GET`/`PUT /api/services/cloudwatch/log-groups/tags`).
  - Log stream delete (`DELETE /api/services/cloudwatch/log-groups/streams`).
  - Logs Insights query routes (`POST /api/services/cloudwatch/insights/query`, `GET /api/services/cloudwatch/insights/query/{query_id}` with clean `404` on missing `queryId`).
  - SQLite table `cw_insights_queries` (`backend/app/db.py`, cleared on `POST /api/reset`) with `save_cw_insights_query` and `get_cw_insights_query`.
  - `CloudWatchLogsInsightsPage.tsx` (`/cloudwatch/logs/insights`) with lazy Ace query editor and up to 20 selected log groups.
- **Navigation, Dashboard & Search:** Grouped CloudWatch sidebar in `ConsoleShell.tsx` (`Overview`, `Dashboards`, `Alarms`, `Metrics`, collapsible `Logs` → `Log groups`, `Logs Insights`), `cwDashboards` count in `/api/dashboard`, and `/api/search` deep links (`/cloudwatch/logs`, `/cloudwatch/alarms`, `/cloudwatch/dashboards`).
- **Tests:** Added `backend/tests/test_wave13_cloudwatch_deep.py` (**`16` tests**).

### Fixed / Hardened
- **Wave 12 residual closed:** Added `"sourceregion"` to `_RESOURCE_EXACT_KEYS` in `backend/app/aws_proxy.py` (duplicate/blank guard on `ec2:CopySnapshot`).
- **Wire-proxy IAM bypass hardening (`aws_proxy.py`):** Closed decoy-parameter bypasses across `GraniteServiceVersion20100801`, `Logs_20140328`, and Query `monitoring` with strict op/action gating, `ResourceARN` tagging extraction, `"resourcearn"` and `"loggroupnames.member."` duplicate/blank guards, and fail-closed `400` on malformed/non-object JSON or singular+plural parameter mixing.
- **Cross-principal Logs Insights isolation (`db.py`, `cloudwatch.py`, `aws_proxy.py`):** Enforced per-log-group `logs:StartQuery` checks on `GetQueryResults` via SQLite `cw_insights_queries`, fail-closed `StartQuery` persistence (`500` on wire-proxy save failure), `_logs_arn_from_entry` ARN normalization, and `rec is None` `logs:StartQuery` fallback for non-root callers.
- **Retention & metric-filter gating (`cloudwatch.py`):** Enforced `logs:PutRetentionPolicy` when `POST /log-groups` includes `retentionInDays`; enriched `metricFilterCount` only when `logs:DescribeMetricFilters` is allowed.
- **Tag-sync hardening (`cloudwatch.py`):** Rejected blank/whitespace-only and duplicate tag keys (`400`), enforced `ListTags*` before diffing, and invoked `Tag*`/`Untag*` only when non-empty.
- **Frontend fixes (`CloudWatchPage.tsx`, `cloudwatchUtils.ts`, `styles.css`):** Added fail-closed `lgTagsStatus` tag-wipe guard (`Save tags` disabled until loaded) and isolated `filterReqRef`; widened Alarms `State`/`Actions` columns (`175px`/`230px`) with single-line status badges; added view-scoped fetching + stale-state clearing on `403`; view-scoped time-range strip; modal busy/inline-error/validation parity; theme CSS variables; `useConsole().accountId`; 7 previously missing retention durations in `RETENTION_OPTIONS` (22 total incl. `Never expire`); `.sim-kpi-tile:hover:not(:disabled)`. Zero TypeScript `any` across `frontend/src/pages/cloudwatch/`.

### Tests & Verification
- **Backend `pytest`:** **`170 passed in 444.53s (0:07:24)`** across **15 test files** (pre-final 2-file hardening patch); post-patch targeted Wave 13 re-run: **`16 passed in 40.94s`**.
- **Frontend:** **`npx tsc --noEmit && npm run build` exit `0` (`built in 7.26s`)**; zero `any` in `pages/cloudwatch/`; lazy `AceEditorInner-DSvWT-UF.js`.
- **Live QA re-verification:** **`14/14` `PASS`** (`metricFilterCount=1`, `filter-events` `logStreamName` + `ingestionTime`, `/api/search` hrefs, decoy-param Query `403` & JSON `400`, malformed JSON `400`, `ALARM`/`INSUFFICIENT_DATA`/`OK` single-line `19px`, `Set state`/`Tags` `yDiff=0px`, `Save tags` disabled on `ListTagsLogGroup` deny, `0` `console.error`/`pageerror`/`overflowX`, `POST /api/reset` clean).
- **Security & IAM audit:** Initial `FAIL` (3H/2M/3L) → re-audit **`PASS WITH FINDINGS`** (`0C/0H/2M/3L`) → both residual `MEDIUM` hardening edges (`_logs_arn_from_entry`, fail-closed `save_cw_insights_query` & `rec is None` `logs:StartQuery` fallback) patched and verified (`16 passed in 40.94s`).
- **UI Gallery:** Updated to **97 screenshots** (`91-cw-overview.png`–`95-cw-logs-insights.png`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.11.0] (Wave 12 — Deep EBS & CloudFormation Console Parity)
Brings deep EBS and CloudFormation console parity built from 53 reference screenshots (real Moto `5.2.7` APIs only; skipped unimplemented DLM, Drift detection, Stack refactors, IaC generator, Template studio, Hooks, and Registry). Backend FastAPI version bumps to **`1.11.0`**, keeping **`24` backend services** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**.

### Deep EBS Parity (`/ec2/volumes`, `/ec2/snapshots`)
- **`POST /api/services/ec2/volumes` (new):** Supports `encrypted: bool | None = None` (inheriting regional EBS encryption default when omitted), `kmsKeyId` with `kms:GenerateDataKeyWithoutPlaintext` check, `tags`, `iops`, and `throughput`.
- **`PUT /api/services/ec2/volumes/{volume_id}` (`ec2:ModifyVolume`):** Resize, volume type, IOPS, and throughput modification.
- **`GET/PUT /api/services/ec2/ebs-encryption-default`:** Regional toggle bar in the Volumes view.
- **`POST /api/services/ec2/snapshots/{snapshot_id}/copy`:** Cross-region copy with dual `src_reg` + `dst_reg` IAM checks.
- **`GET/PUT /api/services/ec2/snapshots/{snapshot_id}/permissions`:** `isPublic` and 12-digit shared AWS account IDs with `permLoadFailed` safety guard.
- **`Ec2ResourcesPage.tsx`:** `setCreatedKey(null)` on switch, `auxReqRef` on dismiss, strict volume/IOPS/throughput/tag validation, and single-line `available`/`completed` status indicators (zero `any` in Wave 12 files).

### Deep CloudFormation Parity (`/cloudformation/*`)
- **2 new pages (`frontend/src/pages/cloudformation/`):**
  - **StackSets (`/cloudformation/stacksets`, `CfnStackSetsPage.tsx`):** CRUD with `CAPABILITY_IAM` + `CAPABILITY_NAMED_IAM` checkboxes and read-only lazy Ace template viewer.
  - **Exports (`/cloudformation/exports`, `CfnExportsPage.tsx`):** Cross-stack export listing with side-by-side `Copy name` / `Copy value` actions.
- **New `CfnChangeSetsTab.tsx`:** Full Change sets lifecycle (`list`/`create`/`describe`/`execute`/`delete`), auto-selects newly created row, `Changes` diff table, and cross-stack ownership check (`404`).
- **Upgraded `CloudFormationPage.tsx`:** Added `Change sets` tab, `loading={deleting}`, inline `updateError`, `trackBy` on detail sub-tables, and zero `any`.
- **Grouped 2026 sentence-case CloudFormation sidebar (`ConsoleShell.tsx`):** `Stacks`, `StackSets`, `Exports`, with normalized `activeHref` (`/cloudformation/stacks/*` → `/cloudformation/stacks`).

### Security & IAM Hardening
- **`aws_proxy.py`:** CloudFormation decoy parameter bypass guards (`_CFN_STACK_NAME_IGNORED_ACTIONS`, `_CFN_STACK_SET_NAME_IGNORED_ACTIONS`, `_CFN_CHANGESET_ACTIONS`), `_is_valid_cfn_arn`, dual `stack` + `changeSet` evaluation, `TemplateURL` rejected with `400 ValidationError`, `_safe_parse_template` extended to `CreateChangeSet`/`CreateStackSet`/`UpdateStackSet`; EC2 `_EC2_RESOURCE_ACTION_ALLOWLIST` and `_EC2_ACCOUNT_LEVEL_ACTIONS`, `CreateVolume` → `volume/*`, plural EBS prefixes (`volumeid.`, `snapshotid.`, `sourcesnapshotid.`); cross-region `CopySnapshot` dual `(src_arn, src_reg)` + `(dst_arn, dst_reg)` check.
- **`cloudformation.py`:** `_CFN_NAME_RE`, `_validate_cfn_arn`, `_validate_stack_ref`, `_changeset_matches_stack`, and bounded `ChangeSetParam` (`max_length=100`).
- **`ec2.py`:** `POST /volumes` `kms:GenerateDataKeyWithoutPlaintext` + `encrypted: bool | None` inheriting regional default; `copy_snapshot` dual `src_reg` + `dst_reg` check.
- **`system.py`:** Fail-closed `_can_access`-gated `cfnStackSets` & `cfnExports` in `/api/dashboard` and `CloudFormation StackSet` in `/api/search` (`len(query) >= 3`).

### Tests & Verification
- Added `backend/tests/test_wave12_ebs_cfn_deep.py` (`11` tests).
- **Backend `pytest`:** **`154 passed in 280.36s (0:04:40)`** across **14 test files** (0 failed).
- **Frontend:** **`npx tsc --noEmit && npm run build` exit `0` (`1475` modules, `built in 7.33s`)**; zero `any` in Wave 12 files.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**0 Critical, 0 High**; 1 residual non-blocking `MEDIUM` note: `"sourceregion"` missing from `_RESOURCE_EXACT_KEYS` + 4 `LOW` notes).
- **Live Wave 12 QA (`1440x900`, isolated `:18000`):** All EBS & CFN CLI parity, exact-ARN `Deny` (`ModifyVolume`, `CopySnapshot` incl. cross-region), decoy `StackName`/`VolumeId` `403`, `TemplateURL` `400`, YAML anchor/alias `400`, `POST /api/reset` clean, `0` `pageerror`/`console.error`, `0` horizontal overflow. UI gallery updated to **92 screenshots** (`86-ebs-volumes-wave12.png`–`90-cfn-exports.png`).
- **Known Moto `5.2.7` notes:** `modify_snapshot_attribute` ignores dict form (uses `OperationType`/`GroupNames`/`UserIds`); `list_change_sets` ignores `StackName` (filtered explicitly); `execute`/`delete_change_set` raise `UnboundLocalError` on missing CS and `delete_stack_set` returns `200` on missing SS (pre-checked `404`); `create_volume` ignores regional default when `Encrypted` omitted (checked explicitly). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.10.0] (Wave 11 — Deep Lambda Console Parity)
Brings deep Lambda console parity built from 40 Lambda reference screenshots (real Moto `5.2.7` Lambda APIs + Docker-free static AST invoke; skipped unimplemented 2026 preview stubs such as MicroVMs, Capacity providers, Network connectors, and Web Functions). Backend FastAPI version bumps to **`1.10.0`**, keeping **`24` backend services** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**.

### New & Upgraded Lambda Console Pages (`frontend/src/pages/lambda/`)
- **4 new Lambda pages** (plus `LambdaConfigExtras.tsx` and `lambdaUtils.ts`; zero TypeScript `any` in `frontend/src/pages/lambda/`):
  - **Dashboard (`/lambda/dashboard`):** 6-up single-row KPI tiles (`Functions`, `Total code size`, `Layers`, `Event source mappings`, `Total invocations`, `Errors`; `number | null` rendering `"—"` / `"Permission denied"` when denied), runtime distribution table, and metadata-only recent invocations.
  - **Create function wizard (`/lambda/functions/create`):** Full-page 2026 wizard with 3-card mode selector (*Author from scratch* / *Use a blueprint* / *Container image* metadata note), 4 starter blueprints (`python-hello-api`, `python-sqs-consumer`, `nodejs-hello-http`, `python-error-demo`), `x86_64`/`arm64`, IAM role selector (`iam:PassRole`), optional timeout/memory/description, and single `POST /functions`.
  - **Layers (`/lambda/layers`):** Layer CRUD, split detail pane `Versions` table, and safe relative POSIX zip paths (e.g. `python/helpers.py`; path traversal blocked with `400`).
  - **Event source mappings (`/lambda/event-source-mappings`):** SQS/DynamoDB/Kinesis ESM CRUD, region-pinned ARN validation, and enable/disable toggle.
- **Upgraded `LambdaDetailPage.tsx` & `LambdaFunctionsPage.tsx`:** Added **Monitor** metrics strip, **Versions** tab, **Aliases** tab, **Configuration** `<LambdaConfigExtras />` (Function URL CRUD w/ typed `FunctionUrlCorsConfig` & explicit `cors: {}` clearing, Resource-based policy statements allowlist + duplicate `409`, Reserved concurrency w/ empty-string guard & per-slice reloads, Tags sync w/ `ListTags`/`UntagResource` & locked controls on deny, ESM summary), `LAMBDA_RUNTIMES` select, `Delete function` confirmation modal, safe `decodeURIComponent`, and read-time `AccessDeniedAlert`.
- **Grouped 2026 sentence-case Lambda sidebar (`ConsoleShell.tsx`):** `Dashboard`, `Functions`, `Additional resources` (`Layers`, `Event source mappings`), with normalized `activeHref` for `/lambda/functions/*`.

### Security & IAM Hardening
- **`aws_proxy.py`:** Fail-closed `400` on malformed/non-UTF-8/non-object JSON for `CreateFunction`/`UpdateFunctionConfiguration`; strict `_ROLE_ARN_RE.fullmatch` & required `FunctionName` (no `function:*` fallback); fail-closed `/2017-03-31/tags/{Resource}` ARN/region/account pinning; `norm_rest_path` forwarding; exact `len(tail)` & API version checks (`/2015-03-31`, `/2017-03-31`, `/2017-10-31`, `/2018-10-31`, `/2019-09-30`, `/2021-10-31`); `iam:PassRole` on wire proxy; `DryRun` returns HTTP `204`.
- **`lambda_svc.py`:** `upsert_function_url` pre-checks `Create` OR `Update` before probing Moto + re-raises non-`NotFound` errors + strict `FunctionUrlCorsConfig` (`extra="forbid"`) + Moto 5.x `cors: {}` delete+recreate clear; `AddPermissionReq` strict allowlists (`principal`, `action`, `sourceArn`); `\A...\Z` regexes + ESM region match + `Path(pattern=...)`; `sync_function_tags` `lambda:ListTags` pre-check; `DryRun` `204`; strict Pydantic `timeout`/`memorySize` bounds; `_normalize_zip_filename` traversal guard.
- **`db.py`:** `get_lambda_invocation_summary` returns metadata only (no `requestPayload`, `responsePayload`, or `logOutput`).
- **`system.py`:** Fail-closed `_can_access`-gated `lambdaLayers` & `lambdaEventSourceMappings` in `/api/dashboard` and `Lambda Layer` in `/api/search` (`len(query) >= 3`).

### Tests & Verification
- Added `backend/tests/test_wave11_lambda_deep.py` (`17` tests).
- **Backend `pytest`:** **`143 passed in 283.01s (0:04:43)`** across **13 test files** (0 failed).
- **Frontend:** **`npx tsc --noEmit && npm run build` exit `0` (`1472` modules, `built in 5.29s`)**; zero `any` in `frontend/src/pages/lambda/`.
- **Security sign-off (`helium-security-auditor`):** **`PASS`** (all Wave 11 findings verified fixed in source; minor non-blocking defense-in-depth notes documented).
- **Live Wave 11 QA (`1440x900`, isolated `:18000`):** `4/4` `aws lambda` CLI parity, explicit-deny CLI & REST (`lambda:ListLayers`, `iam:PassRole`), malformed `POST /2015-03-31/functions` `400`, metadata-only dashboard `recentInvocations`, empty concurrency guard + preserved typed `5`, 6-up single-row dashboard, single `100%` Share label, `POST /api/reset` clean, `0` `pageerror`/`console.error`, `0` horizontal overflow. UI gallery updated to **87 screenshots** (`80-lambda-dashboard.png`–`85-lambda-event-source-mappings.png`).
- **Known Moto `5.2.7` Lambda notes:** `FunctionUrlConfig.update` ignores empty `Cors={}` (delete+recreate workaround regenerates URL UUID on clear); `add_permission` allows duplicate `StatementId` (backend returns `409`); resource-based policy added via `AddPermission` is stored/displayed as metadata only (not yet collected in `iam_collector.py`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.9.0] (Wave 10 — Deep IAM Console Parity)
Brings deep IAM console parity built from 61 IAM reference screenshots (real Moto `5.2.7` IAM APIs only; skipped unimplemented preview/Org stubs such as Managed delegation, IAM for agents, Credential Broker, Access Analyzer, and Organizations SCPs). Backend FastAPI version bumps to **`1.9.0`**, keeping **`24` backend services** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**.

### New & Upgraded IAM Console Pages (`frontend/src/pages/iam/`)
- **5 new IAM pages** (plus shared `iamUtils.ts`; zero TypeScript `any` in Wave 10 `pages/iam/` files):
  - **Identity providers (`/iam/identity-providers`):** OIDC & SAML CRUD, `defusedxml` safe XML parsing + `<!DOCTYPE`/`<!ENTITY` block + `1000 B–256 KB` metadata bounds, SSRF-hardened `validate_oidc_url`, per-provider `iam:GetOpenIDConnectProvider` gating, and specific `oidc-provider/{hostname}{path}` create ARN.
  - **Account settings (`/iam/account-settings`):** Account alias CRUD (`--` rejected, `DeleteAccountAlias` fail-closed + rollback on replace) and full Password policy editor (`6–128`, complexity rules, max age, reuse prevention, hard expiry, `200 configured: false`), with split `aliasDenied`/`policyDenied` alerts.
  - **Credential report (`/iam/credential-report`):** `Generate & refresh` (auto-generate checks `iam:GenerateCredentialReport`), interactive CSV table including synthesized `<root_account>` row + live UTC timestamp (replacing Moto's static `2015-02-02`), and formula-neutralized CSV download (deferred Blob URL revoke).
  - **Instance profiles (`/iam/instance-profiles`):** CRUD + attach/remove roles (`iam:AddRoleToInstanceProfile` pre-checked + rollback, `iam:RemoveRoleFromInstanceProfile` on delete) and `auxLoading` submit guards.
  - **MFA devices (`/iam/mfa-devices`):** Virtual MFA CRUD with **one-time** `base32StringSeed` reveal modal (wiped on close/unmount/principal switch, `reqRef` race guard, never returned by `GET`, redacted from CloudTrail).
- **Upgraded `IamDashboard.tsx`:** 2026 2-column layout (`minmax(0, 1fr) 300px`) with live `Security recommendations` (secondary IAM-gated), 5-tile `IAM resources` strip, parallel `Recent IAM Activity` (CloudTrail `LookupEvents` gated), and right rail (`AWS Account` w/ copyable ID, alias shortcut, single-line ellipsized sign-in URL; `Quick links`; `Tools`).
- **Grouped IAM sidebar (`ConsoleShell.tsx`):** Organized into `Access management`, `Access reports`, `Account settings`, and `Tools` while preserving live `Search IAM` filter, `"No matching IAM pages"` empty hint, and normalized `activeHref` for `/iam/users/*`, `/iam/groups/*`, `/iam/roles/*`, and `/iam/policies/*`.

### Security & IAM Hardening
- **`aws_proxy.py`:** Action-gated (`act_l`) IAM parameter precedence (`samlprovider`, `openidconnectprovider`, `virtualmfadevice`/`mfadevice`, `instanceprofile`, `accountalias`, `policy`, `group`, `role`, `user`) blocking decoy `RoleName`/`UserName` bypasses; added `_is_valid_iam_path`, `_is_valid_iam_prefixed_arn`, and `_validate_iam_wire_params`.
- **`iam.py`:** Secondary `_check_iam_allowed` gating on `GET /account-summary` (returns `null`/omits recommendations when denied); `iam:GenerateCredentialReport` check on auto-generate; per-provider `iam:GetOpenIDConnectProvider` gating; specific `oidc-provider/{hostname}{path}` create ARN; SSRF-hardened `validate_oidc_url` (blocks query/fragment, internal hosts, and private/loopback/link-local/reserved IPs); `--` alias rejection + rollback; `_sanitize_csv_cell`; tightened `_validate_iam_path`, `_validate_idp_arn`, and `_validate_mfa_serial`.
- **`cloudtrail.py` / `routers/cloudtrail.py`:** Added `"base32"`, `"seed"`, and `"samlmetadatadocument"` to `_REDACTED_KEY_SUBSTRINGS`; applied `_redact_sensitive` to `responseElements` (in addition to `requestParameters`); enforced `cloudtrail:LookupEvents` on `GET /api/services/cloudtrail/events`.
- **`system.py`:** Fail-closed `_can_access`-gated `iamIdentityProviders` and `iamInstanceProfiles` in `/api/dashboard` and `/api/search` (`len(query) >= 3`).

### Tests & Verification
- Added `backend/tests/test_wave10_iam_deep.py` (`17` tests).
- **Backend `pytest`:** **`126 passed in 217.38s (0:03:37)`** across **12 test files** (zero existing tests modified).
- **Frontend:** **`npx tsc --noEmit && npm run build` exit `0` (`built in 4.08s`)**; zero `any` in Wave 10 `pages/iam/` files.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**0 Critical, 0 High**; 1 residual non-blocking `MEDIUM` note: decoy ARN precedence on `Create*` / user-binding `*MFADevice` wire calls + 4 `LOW` notes: wire-proxy OIDC SSRF blocklist parity, ungated sibling CloudTrail `/traces`/`/stats`, CSV `\n`/leading-whitespace edge case, unmount `reqRef` bump in `IamMfaDevicesPage`).
- **Live Wave 10 QA (`1440x900`, isolated `:18000`):** `5/5` `aws iam` CLI parity, explicit-deny CLI & REST (incl. `DeleteSAMLProvider` decoy `RoleName=dev-role` → `403`, least-privilege `account-summary` → `null`/`[]`), all 6 IAM routes, alias & password-policy reload persistence, `Credential report` `<root_account>` + `alice-dev` (`2026` timestamp), `base32StringSeed` absent from DOM & CloudTrail, single-line ellipsis sign-in URL, `POST /api/reset` clean, `0` `pageerror`/`console.error`, `0` horizontal overflow. UI gallery updated to **81 screenshots** (`74-iam-dashboard-wave10.png`–`79-iam-mfa-devices.png`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.8.0] (Wave 9 — Deep S3 Console Parity)
Brings deep S3 & S3Control console parity built from 87 S3 reference screenshots (real Moto `5.2.7` S3/S3Control APIs only; skipped unimplemented stubs such as S3 Files, Table buckets, Vector buckets, Access Grants, and Batch Operations). Backend FastAPI version bumps to **`1.8.0`**, keeping **`24` backend services** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**.

### New & Upgraded S3 Console Pages (`frontend/src/pages/s3/`)
- **3 new S3Control pages:**
  - **Access Points (`/s3/access-points`):** Regional Internet & VPC origin CRUD, lazy Ace `Permissions` policy editor, and `200 hasPolicy: false` when absent.
  - **Multi-Region Access Points (`/s3/multi-region-access-points`):** `us-east-1` multi-bucket create/list/delete.
  - **Storage Lens (`/s3/storage-lens`):** `us-east-1 (Global)` dashboard configurations with JSON config detail pane.
- **Upgraded `S3BucketDetailPage.tsx`** (modular `BucketPropertiesExtras.tsx`, `BucketPermissionsExtras.tsx`, and shared `s3Utils.ts`):
  - **Objects tab:** `Show versions` toggle (incl. delete markers), `TextFilter`, `Copy` modal (`folder/a.txt` → `folder/copy-of-a.txt`), `Tags` modal (`PUT { key, tags }`), and `Multipart uploads` table.
  - **Properties tab:** Default encryption (`AES256` / `aws:kms` + validated `kmsMasterKeyId`), Bucket tags (max 50), Server access logging (explicit `grantLogDeliveryAcl` boolean, target `s3:PutBucketAcl`, `head_bucket` preconditions), Static website hosting, Transfer acceleration, and Requester pays (SQLite `s3_request_payment` mirror + wire-proxy mirror + delete/reset cleanup).
  - **Permissions tab:** Existing BPA + Bucket policy + new Object Ownership (`BucketOwnerEnforced` / `BucketOwnerPreferred` / `ObjectWriter`) + CORS JSON editor (`1..100` rules validated).
  - **Management tab:** Existing Lifecycle rules.
- **Grouped 2026 sentence-case S3 sidebar (`ConsoleShell.tsx`):** `Buckets`, `Access management and security`, `Storage management and insights`, `Related services`; `/s3/buckets/:bucket` keeps `General purpose buckets` highlighted. Zero `any` types across all `frontend/src/pages/s3/`.
- **`S3AccountBpaPage.tsx`:** Resets `bpa`/`draft`/`configured` on principal switch and `403`.

### Security & IAM Hardening
- **`iam_collector.py` / `s3.py` / `aws_proxy.py`:** Added shared `check_s3_public_policy_blocked` enforcing account + underlying bucket `BlockPublicPolicy` (fail-closed) on `PutBucketPolicy`, `PutAccessPointPolicy`, and `PutMultiRegionAccessPointPolicy` (runs strictly after IAM check on wire proxy).
- **`aws_proxy.py`:** `_parse_s3_copy_source` enforces `s3:GetObject` on copy source and rejects `%2f`/`%5c`/`\`/`..`/duplicate `x-amz-copy-source` (`400`); `_validate_and_normalize_s3_path` rejects `%2f`/`%5c`/`\`/`..` and collapses `//`; `getlist("x-amz-account-id")` rejects duplicates/missing/mismatch; `defusedxml` safe XML parsing rejects `<!DOCTYPE`/`<!ENTITY` for MRAP `<Details>/<Name>` ARN scoping; `s3_request_payment` wire-proxy `GET`/`PUT` XML mirror + `DeleteBucket` cleanup; added `_infer_s3control_operation` and extended `_infer_s3_operation`.
- **`s3.py`:** `get_bucket_detail` gates `publicAccessBlock`, `bucketPolicy`, `encryption`, and `tags` behind fail-closed `_can_read_s3_subresource`; `put_bucket_logging` validates source/target `head_bucket` before `put_bucket_acl`; idempotent `delete_bucket_tags`; `_clean_object_key` rejects leading `/`; `_KMS_KEY_ID_RE` validation; `copy_object` emits source `GetObject` audit log.
- **`system.py`:** Fail-closed `_can_access`-gated `s3AccessPoints` & `s3StorageLens` in `/api/dashboard` and `S3 Access Point` in `/api/search` (`len(query) >= 3` threshold).

### Moto `5.2.7` & CLI Notes
- Moto `5.2.7` returns empty `<RequestPaymentConfiguration/>` on `GetBucketRequestPayment` — mirrored in SQLite `s3_request_payment` (both REST and wire proxy; wiped on `/api/reset` and `DeleteBucket`).
- Raw `aws s3control` CLI rewrites IP literals to `http://123456789012.127.0.0.1:8000/v20180820/...` (fails DNS); works via `boto3` with a `before-send.s3-control.*` host-strip hook.

### Tests & Verification
- Added `backend/tests/test_wave9_s3_deep.py` (`13` tests).
- **Backend `pytest`:** **`109 passed in 188.41s (0:03:08)`** across **11 test files**.
- **Frontend:** **`npx tsc --noEmit && npm run build` exit `0` (`1454` modules, `built in 3.98s`)**; zero `any` types in `frontend/src/pages/s3/`.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**0 Critical, 0 High, 0 Medium**; 3 non-blocking LOW hygiene notes: `get_bucket_detail` versioning gating, legacy `put_object_text` leading `/`, `_extract_xml_field` fallback outside `<Details>`).
- **Live Wave 9 QA (`1440x900`, isolated `:18000`):** `s3api` parity, `boto3` S3Control parity, `copy_object` explicit-deny (IAM user, bucket policy, `%73ecret.txt`), `PutAccessPointPolicy` `BlockPublicPolicy` `403`, Object Tags Save `200` (`0` 422/`console.error`), unclipped `Show versions` (`1153 == 1153`), `Storage Lens` `us-east-1 (Global)`, `Requester` persistence post-reload, `POST /api/reset` (`s3_request_payment` `1 -> 0`), `0` `pageerror`, `0` horizontal overflow. UI gallery updated to **75 screenshots** (`67-s3-access-points.png`–`73-s3-buckets-sidebar.png`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.7.0] (Wave 8 — Deep VPC Console Parity)
Brings deep VPC networking console parity built from 202 VPC reference screenshots (real Moto `5.2.7` networking only; skipped unimplemented Lattice/Verified Access/Network Firewall stubs). Backend FastAPI version bumps to **`1.7.0`**, keeping **`24` backend services** and **`41` catalog entries (`18 live / 7 modeled / 16 preview`)**.

### New & Upgraded VPC Console Pages (`frontend/src/pages/vpc/`)
- **7 new VPC pages:**
  - **DHCP option sets (`/vpc/dhcp-options`):** Full CRUD, VPC association, and `associatedVpcs` column.
  - **Managed prefix lists (`/vpc/prefix-lists`):** Owner-filtered (`123456789012`) by default with curated AWS toggle and per-ARN `ec2:GetManagedPrefixListEntries` enforcement.
  - **VPC endpoints & Endpoint services (`/vpc/endpoints`, `/vpc/endpoint-services`):** Gateway/Interface endpoint CRUD (Gateway default `com.amazonaws.{region}.s3` preserved) and searchable endpoint service catalog exposing `acceptanceRequired`, `privateDnsName`, and flattened `serviceType`.
  - **Egress-only internet gateways (`/vpc/egress-only-igws`):** CRUD using canonical `egressOnlyInternetGatewayId`.
  - **Transit gateways (`/vpc/transit-gateways`):** CRUD exposing `transitGatewayArn` and 5 TGW options (`dnsSupport`, `vpnEcmpSupport`, `defaultRouteTableAssociation`, `defaultRouteTablePropagation`, `autoAcceptSharedAttachments` alongside `amazonSideAsn`).
  - **VPN (`/vpc/customer-gateways`, `/vpc/vpn-gateways`, `/vpc/vpn-connections`):** Customer gateways CRUD, VPN gateways with canonical `vpcAttachments` + attach/detach, and Site-to-Site VPN connections with `staticRoutesOnly` and VGW/TGW mutual exclusivity.
  - **Flow logs (`/vpc/flow-logs`):** CloudWatch Logs and S3 flow log CRUD with `iam:PassRole` and ARN/prefix validation.
- **Upgraded `VpcDashboardPage.tsx`:** Authentic 2-column 2026 layout with **16** honest `ok`/`denied`/`error` resource tiles plus right rail (`Service health`, `Sandbox attributes`) and clickable *Access denied* pill linking to `/iam/simulator`.
- **Upgraded `VpcPage.tsx`:** Lifecycle deletes (`VPCs`, `Subnets`, `Route tables`, `IGWs`, `Security groups`, `Network ACLs`), `Create route table`, ownership-verified `Disassociate subnet`, IGW attach/detach, Create SG + Outbound rules tab, full Network ACL create + Inbound/Outbound rule add/delete, IGW `TextFilter`, table `loading` state, actual `tags` tab, `trackBy` on nested tables, and zero `any` types across `frontend/src/pages/vpc/`.
- **Grouped 2026 sentence-case VPC sidebar (`ConsoleShell.tsx`):** `VPC dashboard`, `Virtual private cloud` (incl. `Elastic IPs` cross-link), `Security`, `PrivateLink and Lattice`, `Virtual private network (VPN)`, `Transit gateways`, `Observability`.
- **API client (`frontend/src/api/client.ts`):** Parses FastAPI `422` validation `detail` arrays into readable UI messages.

### Security & IAM Hardening
- **`aws_proxy.py`:** Added 14 singular VPC ID keys to `_RESOURCE_EXACT_KEYS` and 14 plural prefixes (`vpcid.` … `flowlogid.`) to `_RESOURCE_KEY_PREFIXES`; added `_EC2_VPC_RESOURCE_MAP` (14 VPC keys + `groupid`) and multi-member EC2 loop so wire-proxy CLI ops enforce resource-scoped ARNs (preserving non-wildcard singular ARNs while leaving ID-less `Describe*` as `:*`).
- **`vpc.py`:** Enforced per-ARN `ec2:GetManagedPrefixListEntries` inside `GET /prefix-lists` (returns `entries: []` + CloudTrail deny when denied); `disassociate_route_table` verifies `associationId` belongs to `route_table_id` (`404 InvalidAssociationID.NotFound` otherwise); dual resource + parent `vpc/`/`subnet/` checks on attach/detach/associate; `create_igw` logs `AttachInternetGateway`; `create_flow_log` validates `resourceId` prefix, `arn:aws:s3:::` destination, `^arn:aws:iam::123456789012:role/.+$`, and enforces `iam:PassRole`; private ASN checks (`64512–65534` / `4200000000–4294967294`), SG protocol/port/CIDR checks, endpoint ID list checks, and `_raise_vpc_err` across legacy routes.
- **`system.py`:** Added 7 fail-closed `_can_access`-gated VPC dashboard counts (`egressOnlyIgws`, `dhcpOptions`, `prefixLists`, `vpcEndpoints`, `transitGateways`, `vpnConnections`, `flowLogs`), 6 new search entries, and Moto tombstone filtering (`delete-complete`/`deleted`, incl. `vpcEndpoints`).

### Moto `5.2.7` VPC Workarounds
- `create_dhcp_options` ignores `TagSpecifications` (tags applied explicitly via `create_tags`).
- `delete_managed_prefix_list` raises `500 AttributeError` on missing ID (pre-checked `404`).
- `get_managed_prefix_list_entries` ignores `MaxResults` (sliced server-side).
- `create_flow_logs` requires `DeliverLogsPermissionArn` for CloudWatch Logs (defaults to synthetic `arn:aws:iam::123456789012:role/vpc-flow-logs-role`).
- `describe_vpn_connections` omits `Options.StaticRoutesOnly` (defaults to `False`).
- `describe_vpc_endpoint_services` nests `ServiceType` (flattened to string list).

### Tests & Verification
- Added `backend/tests/test_wave8_vpc_deep.py` (`7` tests).
- **Backend `pytest`:** **`96 passed in 163.59s (0:02:43)`** across **10 test files**.
- **Frontend:** **`npx tsc --noEmit && npm run build` exit `0` (`1448` modules, `built in 4.21s`)**; zero `any` types in `frontend/src/pages/vpc/`.
- **Security sign-off (`helium-security-auditor`):** **`PASS WITH FINDINGS`** (**0 Critical, 0 High, 0 Medium**; 3 non-blocking LOW hygiene notes: `list_endpoints` deleted filter, exact `groupid` in `_RESOURCE_EXACT_KEYS`, `delete_egress_only_igw` response key name).
- **Live Wave 8 QA (`1440x900`, isolated `:18000` backend):** `8/8` `aws` CLI parity cmds, explicit-deny CLI & REST (`DeleteVpc`, `DescribeVpcEndpoints`, `CreateTransitGateway`, `GetManagedPrefixListEntries`), 16-tile dashboard, DHCP `associatedVpcs`, Gateway endpoint S3 default + unclipped `Status`, TGW `transitGatewayArn` + 5 options, VGW zero crash, EIGW create/delete, single `Endpoint services` fetch, `POST /api/reset` clean (`0` across all Wave 8 counts), `0` `pageerror`/`console.error`. UI gallery updated to **68 screenshots** (`55-vpc-dashboard-wave8.png`–`66-vpc-egress-only-igws.png`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## [1.6.0] (Wave 7 — Deep EC2 Console Parity)
Brings deep EC2 & Networking console parity (built from 122 EC2 reference screenshots), adds **2** new backend services (`elbv2`, `autoscaling`) to reach **`24` backend services** (catalog remains **41 entries: `18 live / 7 modeled / 16 preview`**), and hardens wire-proxy/dashboard/search IAM enforcement. Backend FastAPI version bumps to **`1.6.0`**.

### New EC2 & Networking Pages (`frontend/src/pages/ec2/`)
- **Instance types (`/ec2/instance-types`):** Dynamic `totalCount`, prefix filter, and 300s per-region TTL cache over Moto `describe_instance_types()`.
- **Launch templates (`/ec2/launch-templates`):** Launch template CRUD, version inspection with decoded `UserData`, and `resetCreateForm()`.
- **AMIs (`/ec2/amis`):** Account-owned filter (`123456789012`) by default with curated starter AMI toggle (`?includeAws=true`).
- **Placement groups (`/ec2/placement-groups`):** SQLite-backed (`ec2_placement_groups`, wiped on `/api/reset`, `sqlite3.IntegrityError` handling) with native SigV4 XML wire-proxy interception for `Create/Describe/DeletePlacementGroup` (working around Moto `5.2.7` raising `NotImplementedError`).
- **Network interfaces (`/ec2/network-interfaces`):** Create, attach, detach, and delete ENIs.
- **Load balancers (`/ec2/load-balancers`, `/ec2/load-balancers/create`):** 3-card *Compare and select load balancer type* (ALB / NLB / GWLB with orange-accent SVG diagrams) and listener management (`GET/DELETE /api/services/elbv2/load-balancers/listeners`).
- **Target groups (`/ec2/target-groups`):** Optional `vpcId`/`protocol`/`port` for `targetType="lambda"`, composite `trackBy`, and target register/deregister/health checks.
- **Auto Scaling groups (`/ec2/auto-scaling-groups`):** Merged `minSize <= desiredCapacity <= maxSize` bounds validation, strict name validation, and order-preserving AZ dedupe.
- **EC2 Dashboard & Sidebar:** Updated `Ec2DashboardPage` to **14** resource tiles with honest `ok`/`denied`/`error` states and clickable `"Access denied"` pills linking to `/iam/simulator`. Grouped 2026 sentence-case EC2 sidebar in `ConsoleShell.tsx` (`Dashboard`, `Instances`, `Images`, `Elastic Block Store`, `Network & Security`, `Load Balancing`, `Auto Scaling`).

### Security & IAM Hardening
- **`aws_proxy.py`:** `form_all` parsed with `keep_blank_values=True` rejecting duplicate or blank resource-identifying & security-critical keys (`protocol`, `templatebody`, `externalid`, `path`, `version`, and ELBv2/ASG/EC2 member keys) with `400 InvalidParameterValue`; canonical ELBv2 Name → ARN resolution via Moto (`describe_load_balancers`/`describe_target_groups`) so `--names` honors exact-ARN explicit `Deny`; singular + `.member.*` mixing preservation; native EC2 `Create/Describe/DeletePlacementGroup` wire-proxy interception with `placement-group/{name}` ARN scoping and `saxutils.escape`.
- **`ec2.py`:** Per-ARN filtering on `GET /api/services/ec2/placement-groups`; strict name validation; per-region TTL cache (300s) for Moto's `describe_instance_types()`.
- **`system.py`:** Fail-closed IAM gating on `/api/dashboard` and `/api/search` (zero count/name/ID/ARN leakage when denied), `q` `max_length=128`, keyword match threshold `len(q) >= 3`, Wave 7 resources (`amis`, `placementGroups`, `networkInterfaces`, plus `launchTemplates`, `loadBalancers`, `targetGroups`, `autoScalingGroups`) indexed.
- **`elbv2.py`:** `_ELB_PROTOCOL` `Literal`, `_validate_elbv2_arn` region/account/kind check, query-param `GET/DELETE /load-balancers/listeners`.
- **`autoscaling.py`:** Merged `minSize <= desiredCapacity <= maxSize` bounds validation, strict name validation, order-preserving AZ dedupe.
- **`cloudtrail.py`:** Added `"userdata"` to `_REDACTED_KEY_SUBSTRINGS`.
- **`db.py`:** `ec2_placement_groups` table wiped on `/api/reset`, `sqlite3.IntegrityError` handling.

### Tests & Verification
- Added `backend/tests/test_wave7_ec2_deep.py` (`13` tests).
- **Backend `pytest`:** **`89 passed in 136.46s (0:02:16)`** across **9 test files**.
- **Frontend:** **`npx tsc --noEmit && npm run build` exit `0` (`built in 3.84s`, `1441` modules)**.
- **Docker Compose:** **`docker compose config -q` exit `0`**.
- **Regression E2E (`scripts/e2e_verify.py`):** **CLI parity `4/4`, `18` routes, `0` `pageerror`/`console.error`**.
- **Live Wave 7 QA (`1440x900`, isolated `:18000` backend):** All 8 routes + 3-card LB compare + listener delete + placement group CLI CRUD + duplicate/blank wire-proxy `400` + `POST /api/reset` (`ec2_placement_groups` `2 -> 0`), `0` `pageerror`, `0` `console.error`, `0` horizontal overflow. UI gallery updated to **56 screenshots** (`45-ec2-dashboard-wave7.png`–`54-ec2-auto-scaling-groups.png`). See [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## v1.5.0 (Wave 6 — 12 Practice Labs, v1.5 Snapshots & Polish)
Expands built-in hands-on labs from **5** to **12** covering Waves 1–5 services, upgrades JSON Snapshot Export/Import to **`schemaVersion: "1.5"`** with Waves 1–5 core resource coverage and honest sensitive-value redaction, and adds UX polish to Practice Labs & Snapshots. Backend FastAPI version bumps to **`1.5.0`**. `/api/health` remains **22 services** and catalog remains **41 total (`18 live / 7 modeled / 16 preview`)**.

### 12 Practice Labs (`backend/scenarios/01..12`)
- Added **7 new declarative labs** (`06`–`12`):
  - `06-sns-sqs-fanout` — **Wire Up SNS-to-SQS Fan-Out** (`Beginner`, SNS + SQS, 10 min)
  - `07-lambda-api-gateway` — **Integrate Lambda with API Gateway** (`Intermediate`, Lambda + API Gateway + IAM, 15 min)
  - `08-dynamodb-least-privilege` — **Scope DynamoDB IAM Least Privilege** (`Intermediate`, DynamoDB + IAM, 15 min)
  - `09-ssm-cmk-secrets-access` — **Fix SSM SecureString & KMS Decrypt Access** (`Intermediate`, SSM + KMS + IAM, 15 min)
  - `10-cloudwatch-alarm-incident` — **Create a Checkout Error Alarm** (`Beginner`, CloudWatch, 10 min)
  - `11-ecr-repo-policy-lockdown` — **Fix & Lock Down an ECR Repository Policy** (`Advanced`, ECR + IAM, 20 min)
  - `12-iam-group-account-bpa` — **IAM Group Access & Account S3 BPA** (`Intermediate`, IAM + S3, 15 min)
- Added **6 new declarative check types** in `backend/app/scenarios.py`: `sns_sqs_subscription`, `apigw_method_lambda_integration`, `apigw_stage_exists`, `cw_alarm_exists`, `s3_account_bpa_flag`, and `iam_user_has_group_permission`, plus `iam_access.expectIn` (accepting a list of expected decisions such as `["IMPLICIT_DENY", "EXPLICIT_DENY"]`).
- Extended `_apply_seed()` with Waves 2–5 seeders (`groups`/`iamGroups`, `users[].Groups`, `s3AccountBpa`, `sqsQueues`, `snsTopics`, `snsSubscriptions`, `lambdaFunctions`, `apiGateways`, `dynamoTables`, `ssmParameters`, `cwLogGroups`, `cwAlarms`, `ecrRepos`/`ecrRepositories`, `ecrRepoPolicy`).

### `v1.5` Snapshot Export/Import (`backend/app/snapshots.py`)
- Upgraded `export_snapshot()` to emit `"schemaVersion": "1.5"` while `validate_snapshot_payload()` and `import_snapshot()` remain **backward compatible with `schemaVersion: "1.0"`**.
- Added Waves 2–5 resource sections alongside Wave 1 (`iam`, `s3`, `kms`, `networkCompute`): `iamGroups` (deduplicated with `iam.groups` on import), `s3AccountBpa`, `s3Lifecycles`, `sqsQueues`, `snsTopics`, `lambdaFunctions` (metadata + non-sensitive env vars; stub ZIP on restore unless `CodeZipBase64` supplied), `dynamoTables` (schema + items), `cwLogGroups`, `cwAlarms`, `ssmParameters` (non-secret values), `route53Zones` (skips apex `NS`/`SOA`), and `ecrRepositories` (metadata + policy + synthetic image manifests on restore).
- Enforced strict validate-before-reset caps (S3 `500` objects / `50 MB`; `iamGroups`/`s3Lifecycles`/`sqsQueues`/`snsTopics`/`cwLogGroups`/`cwAlarms` `200`; `lambdaFunctions`/`dynamoTables`/`route53Zones`/`ecrRepositories` `100`; Lambda ZIP `5 MB`; DynamoDB items/table `200`; SSM parameters `500`; Route 53 records/zone `500`; ECR images/repo `100`).
- Added honest secret redaction reporting:
  - Export includes `securityMetadata` (`excludedServices` noting Secrets Manager secret values, RDS master passwords, Cognito user passwords, and IAM access key secrets; `ssmSecureStringsExcluded`; `lambdaEnvKeysRedacted` via `_SENSITIVE_KEY_RE`; `lambdaCodeExported: false`).
  - SSM `SecureString` entries are exported metadata-only (`valueExcluded: true`) and skipped on import, surfaced in `excludedSensitiveItems`.

### UX Polish
- **Practice Labs (`ScenariosPage.tsx`):** Added text search (`TextFilter` matching title, service, or category), difficulty `SegmentedControl` (`All difficulties` / `Beginner` / `Intermediate` / `Advanced`), empty-state **Clear filters** button, and explicit error flash handling on **Reveal Solution**.
- **Snapshots (`SnapshotsPage.tsx`):** Updated header description and scope alert with **`v1.5`** badge accurately documenting Waves 1–5 coverage and sensitive-value exclusions.

### Verification Status
- **Backend `pytest`:** **`76 passed in 113.63s`** across **8 test files** (`test_api_and_cli_parity.py`: 8, `test_cloudtrail_and_snapshots.py`: 4, `test_iam_engine.py`: 13, `test_scenarios.py`: 13, `test_wave2_services.py`: 10, `test_wave3_services.py`: 7, `test_wave4_services.py`: 8, `test_wave5_deep_parity.py`: 13).
- **Live Playwright & final E2E checks:** **`PASS`** — `tsc --noEmit && npm run build` exit `0` (`4.45s`), `docker compose config -q` exit `0`, `e2e_verify.py` (`4/4` CLI, `18/18` routes, `0` `pageerror`/`console.error`), `/scenarios` (`12` labs + filters + SplitPanel), `/cloudtrail/trails` zero horizontal scroll (`1153 <= 1153`), `/iam/groups` `1,645`-policy filter, `/snapshots` `v1.5` export & `securityMetadata` — see [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## v1.4.0 (Wave 5 — Deep Core Parity & Full-Page Wizards)
Deepens Waves 1 core consoles (`IAM`, `S3`, `EC2`, `VPC`, `CloudTrail`) with full resource parity and replaces modal-only core creation flows with **4 full-page multi-step AWS creation wizards**. Backend FastAPI version bumps to **`1.4.0`**. `/api/health` remains **22 services** and catalog remains **41 total (`18 live / 7 modeled / 16 preview`)**.

### Wave 5 Deep Core Console Extensions
- **IAM User Groups (`/iam/groups`, `/iam/groups/:groupName`, `/api/services/iam/groups/*`):**
  - Full group CRUD, membership add/remove, managed policy attach/detach, and inline group policy inspection.
  - Real group-policy inheritance in `iam_collector.py` (`policy_type="group"` for both attached and inline group policies, with group explicit `Deny` overriding `Allow`).
  - `GET /api/dashboard` now includes `iamGroups`.
  - `GET /api/services/iam/policies?scope=All` paginates Moto `list_policies` (`1,645` policies returned, `Local` customer-managed sorted first ahead of AWS managed).
- **S3 Account-Level Block Public Access & Bucket Lifecycle:**
  - **Account BPA (`/s3/settings`, `GET`/`PUT /api/services/s3/account-bpa`):** Backed by native Moto `5.2.7` `s3control` via the local-allowlisted host-rewrite hook (`_strip_s3control_account_prefix` in `moto_client.py`). Wire proxy normalizes `/v20180820/configuration/publicAccessBlock`, validates `x-amz-account-id`, and maps to `s3:GetAccountPublicAccessBlock` / `s3:PutAccountPublicAccessBlock`. Enforced alongside bucket-level BPA (`BlockPublicPolicy` & `RestrictPublicBuckets`).
  - **Bucket Lifecycle Rules (`Management` tab on `/s3/buckets/:bucket`, `GET`/`PUT`/`DELETE /api/services/s3/buckets/{bucket}/lifecycle`):** Create, list, and delete expiration rules with prefix filter and status (`Enabled`/`Disabled`). Wire proxy maps `?lifecycle` query operations to `s3:GetLifecycleConfiguration` / `s3:PutLifecycleConfiguration`.
- **EC2 Dashboard, EBS Snapshots & Elastic IPs:**
  - **EC2 Dashboard (`/ec2`, `/ec2/dashboard`):** AWS-style 2-column dashboard with live resource counters (graceful per-metric `Access denied` pills), Launch instance CTA, Service health, EC2 cost (`$0.00`), and Account attributes.
  - **EBS Snapshots (`/ec2/snapshots`, `GET`/`POST`/`DELETE /api/services/ec2/snapshots`):** Owner-filtered to `123456789012` by default to work around Moto `5.2.7` ignoring `OwnerIds=["self"]` (which otherwise returns ~1,365 default AWS AMI snapshots; opt-in via `?includeAwsSnapshots=true`).
  - **Elastic IPs (`/ec2/elastic-ips`, `GET`/`POST`/`DELETE /api/services/ec2/elastic-ips`, `POST .../associate`, `POST .../disassociate`):** Full VPC/standard EIP lifecycle.
- **VPC Dashboard, NAT Gateways & Peering Connections:**
  - **VPC Dashboard (`/vpc`, `/vpc/dashboard`):** 8-tile *Resources by Region* overview covering VPCs, Subnets, Route tables, Internet gateways, NAT gateways, Peering connections, Security groups, and Network ACLs (per-tile `Access denied` pills).
  - **NAT Gateways (`/vpc/nat-gateways`, `GET`/`POST`/`DELETE /api/services/vpc/nat-gateways`):** Public (with `allocationId`) and private NAT gateway support.
  - **Peering Connections (`/vpc/peering`, `GET`/`POST`/`DELETE /api/services/vpc/peering`, `POST .../accept`):** Create, accept, and delete VPC peering connections.
- **CloudTrail Trails (`/cloudtrail/trails`, `GET`/`POST`/`DELETE /api/services/cloudtrail/trails`, `POST .../{name}/logging`):** Modeled trail metadata & start/stop logging in Moto `cloudtrail`, while audit event history remains in SQLite (`cloudtrail_events`). Wire proxy extracts `Name` into `arn:aws:cloudtrail:{region}:{account}:trail/{name}`.

### 4 Full-Page Multi-Step Creation Wizards
- **`/iam/users/create` (`IamCreateUserWizard.tsx`, 3 steps):** *Specify user details* → *Set permissions* (`Add user to group` vs `Attach policies directly` via `?scope=All`) → *Review and create* (reports partial assignment errors cleanly).
- **`/iam/roles/create` (`IamCreateRoleWizard.tsx`, 3 steps):** *Select trusted entity* (`AWS service` [EC2/Lambda/ECS Tasks], `AWS account` w/ optional `sts:ExternalId`, `Custom trust policy` JSON) → *Add permissions* (`?scope=All`) → *Name, review, and create*.
- **`/iam/policies/create` (`IamCreatePolicyWizard.tsx`, 2 steps):** *Specify permissions* (**Visual ↔ JSON** mode toggle with statement builder, Sid, Effect, Actions, quick presets, Resources) → *Review and create* (summary table).
- **`/kms/keys/create` (`KmsCreateKeyWizard.tsx`, 4 steps):** *Configure key* (`Symmetric` + `Encrypt and decrypt` active; `Asymmetric` & `Generate and verify MAC` disabled `Preview`) → *Add labels* (auto `alias/` prefix) → *Edit key policy* (JSON editor) → *Review & finish*.

### Tests
- Added `backend/tests/test_wave5_deep_parity.py` + security hardening (`iam` paginated `?scope=All`, custom-path group ARNs & `delete_group` cascade checks, `s3control` normalization & `x-amz-account-id` check, real account-level S3 BPA enforcement, fail-closed group policy collector, `_enforce_ec2` on all 6 sibling VPC list routes). Total test suite: **68 test functions across 8 files**.

### Verification Status
- **`PASS`** — `68 passed in 119.51s` (`pytest`), `tsc --noEmit && npm run build` exit `0` (`6.45s`, `1414` modules), `docker compose config -q` exit `0`, `e2e_verify.py` (`4/4` CLI, `18/18` routes, `0` `pageerror`/`console.error`), live `1,645`-policy pagination, live S3 account BPA blocking public bucket policy (`403`), encoded `/v20180820` rejected (`400`), `IamCreatePolicyWizard` `Condition` guard, `/cloudtrail/trails` `Logging status` visible, and all 9 Wave 5 screenshots (`34`–`42`) verified — see [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## v1.3.0 (Wave 4 — Route 53, RDS, ECR, ECS, Cognito)
Promotes 5 Wave 4 networking, database, container, and identity services from `preview` (`2 live` + `3 modeled`), shifting catalog counts from `16 live / 4 modeled / 21 preview` to **`18 live / 7 modeled / 16 preview` (41 total)**, and bumps FastAPI backend version to **`1.3.0`**.

### Wave 4 Services & Wire-Protocol Proxy
- **Promoted to `live` (2):**
  - **Route 53** (`/api/services/route53/*`, `/route53/hosted-zones`, `/route53/hosted-zones/:zoneId`, `/route53/zones/:zoneId`) — Global (`global: true`, pinned to `us-east-1` internally). Hosted zones & record sets (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`, `SOA`, `SRV`, `PTR`, `ALIAS`; local metadata only, no live DNS server on `:53`). Wire proxy handles REST XML under `/2013-04-01/hostedzone...` with SigV4 cross-service routing guards and fail-closed mapping.
  - **Amazon Cognito** (`/api/services/cognito/*`, `/cognito/user-pools`, `/cognito/user-pools/:poolId`) — User pools, app clients, users, groups, group memberships, and JWT sign-in simulation (`ADMIN_USER_PASSWORD_AUTH`, `USER_PASSWORD_AUTH`). Wire proxy handles `X-Amz-Target: AWSCognitoIdentityProviderService.*`.
- **Promoted to `modeled` (3):**
  - **RDS** (`/api/services/rds/*`, `/rds/databases`, `/rds/snapshots`) — State-modeled DB instances (create, describe, start, stop, reboot, delete with `skipFinalSnapshot` validation) and manual DB snapshots CRUD (metadata only — no live database engine/VM). Wire proxy handles Query `Version=2014-10-31`.
  - **ECR** (`/api/services/ecr/*`, `/ecr/repositories`, `/ecr/repositories/*`) — Repositories CRUD, synthetic Docker v2 image manifests (`PutImage`/`DescribeImages`), and validated repository policy JSON CRUD (no live Docker registry). Wire proxy handles `X-Amz-Target: AmazonEC2ContainerRegistry_V20150921.*`.
  - **ECS** (`/api/services/ecs/*`, `/ecs/clusters`, `/ecs/task-definitions`) — Clusters, task definitions (`executionRoleArn` / `taskRoleArn` support), services CRUD, and simulated task run/stop (no container execution). Wire proxy handles `X-Amz-Target: AmazonEC2ContainerServiceV20141113.*`.
- **Moto `5.2.7` Workarounds (Verified in Routers):**
  - **ECS (`ecs.py`):** `register_task_definition` defaults omitted/`None` container `memory`/`cpu` (falling back to task-level values or `512`/`256`) and `essential=True` to avoid Moto `5.2.7`'s `TypeError` in `_calculate_task_resource_requirements`; `run_task` auto-selects the first available EC2 subnet when `launchType == "FARGATE"` and no subnets are passed.
  - **Cognito (`cognito.py`):** `test_auth` routes `USER_PASSWORD_AUTH` to `initiate_auth()` (Moto `5.2.7` rejects it on `admin_initiate_auth()`) and computes HMAC-SHA256 `SECRET_HASH` server-side for confidential app clients.
- **Secret Redaction & Search Hygiene:**
  - **RDS:** `masterUserPassword` is stripped from CloudTrail (`hasPassword: True` logged instead), never returned by describe/list APIs, and never indexed in `/api/search`.
  - **Cognito:** Keys matching `password`, `secret`, `token`, or `hash` (`temporaryPassword`, `password`, `ClientSecret`, `SECRET_HASH`, tokens) are stripped from CloudTrail; `list_app_clients` omits `clientSecret` (`create_app_client` returns it once on creation); `test_auth` returns decoded JWT claims + boolean `hasIdToken`/`hasAccessToken`/`hasRefreshToken` flags rather than raw tokens; none are indexed in `/api/search`.
- **Health, Dashboard & Search:** `GET /api/health` now exposes **22 backend services** (`iam`, `sts`, `s3`, `vpc`, `ec2`, `kms`, `lambda`, `dynamodb`, `apigateway`, `sqs`, `sns`, `events`, `cloudwatch`, `secretsmanager`, `ssm`, `cloudformation`, `route53`, `rds`, `ecr`, `ecs`, `cognito-idp`, `cloudtrail`). `GET /api/dashboard` adds `hostedZones`, `rdsInstances`, `ecrRepos`, `ecsClusters`, and `cognitoPools`; `GET /api/search` indexes all 5 Wave 4 resource types.
- **Snapshot & Reset Scope:** `POST /api/reset` resets Moto (clearing all Wave 1–4 Moto resources) and all SQLite runtime tables (`cloudtrail_events`, `iam_traces`, `sts_sessions`, `iam_boundaries`, `lambda_sources`, `lambda_invocations`, `scenario_state`). `export_snapshot` / `import_snapshot` continue to serialize **Wave 1 IAM, S3, KMS, EC2, and VPC state only** (Wave 2–4 resources are not yet serialized in JSON snapshots).
- **Tests:** Updated `backend/tests/test_wave4_services.py` + security hardening (`iam_collector.py` ECR resource policy enforcement, Cognito `AdminSetUserPassword` & `InitiateAuth`, ECR traversal/policy bounds + `200 hasPolicy: false`, Route 53 `AAAA` alias, ECS `DescribeTaskDefinition` check, RDS `16.4` default, wire-proxy plural arrays & fail-closed JSON, recursive CloudTrail secret redaction; **`55`** total pytest functions across 7 files).

### Verification Status
- **`PASS`** — `55 passed in 60.08s` (`pytest`), `tsc --noEmit && npm run build` exit `0`, `docker compose config -q` exit `0`, `e2e_verify.py` (`4/4` CLI, `18/18` routes, `0` `pageerror`/`console.error`), Wave 4 CLI parity `5/5`, live ECR repo-policy explicit-deny + `200 hasPolicy: false` + Route 53 `AAAA` alias/TTL `0` + RDS `16.4` + modal close on `403` + all 6 secret/password clearing checks verified — see [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## v1.2.0 (Wave 3 & Deep Wizard Polish)
Expands the simulator with 4 Wave 3 observability, secrets, configuration, and IaC services plus **Amazon Cognito** (`preview`), bringing catalog counts from `12 live / 4 modeled / 24 preview` (40 total) to **`16 live / 4 modeled / 21 preview` (41 total)**, and polishes the Wave 1 EC2, S3, and VPC Console workflows.

### Wave 3 Services & Wire-Protocol Proxy
- **Promoted to `live` (4):**
  - **CloudWatch** (`/api/services/cloudwatch/*`, `/cloudwatch`, `/cloudwatch/logs`, `/cloudwatch/alarms`, `/cloudwatch/metrics`) — Log groups/streams/events/filter, custom metrics + statistics, and alarms CRUD + `SetAlarmState`. Wire proxy supports `logs` (`Logs_20140328.*`) and **dual-protocol** `monitoring` (JSON `GraniteServiceVersion20100801.*` + Query `Version=2010-08-01`).
  - **Secrets Manager** (`/api/services/secretsmanager/*`, `/secretsmanager`, `/secretsmanager/create`) — Secret CRUD, explicit value reveal (`GetSecretValue` redacts `SecretString`/`SecretBinary` from CloudTrail), simulated rotation (`RotateImmediately=False`, zero external Lambda call), and `secretsmanager.*` wire-proxy support.
  - **Systems Manager Parameter Store** (`/api/services/ssm/*`, `/ssm/parameters`) — `String`/`StringList`/`SecureString` CRUD, path query, history, `SecureString` masking (`"[encrypted]"` when `withDecryption=False` to prevent Moto `5.2.7` plaintext leakage), **`kms:Decrypt` enforcement** on CMK-backed `SecureString` reads (Console API & wire proxy), and `AmazonSSM.*` wire-proxy support.
  - **CloudFormation** (`/api/services/cloudformation/*`, `/cloudformation/stacks`, `/cloudformation/stacks/create`, `/cloudformation/stacks/:name`) — Template validation and stack CRUD/resources/events/outputs using `_CfnSafeLoader` (`yaml.SafeLoader` subclass, 256 KB max template cap, CloudFormation intrinsic short tags; rejects unsafe Python tags and explicitly blocks YAML anchors `&`, aliases `*`, and merge keys `<<` with HTTP `400` in both Console API and wire proxy), plus Query `Version=2010-05-15` wire-proxy support.
- **Added as `preview` (1):**
  - **Amazon Cognito** (`cognito`, `iamPrefix: "cognito-idp"`, `/services/cognito`).
- **Health, Dashboard & Search:** `GET /api/health` now exposes **17 services** (`iam`, `sts`, `s3`, `vpc`, `ec2`, `kms`, `lambda`, `dynamodb`, `apigateway`, `sqs`, `sns`, `events`, `cloudwatch`, `secretsmanager`, `ssm`, `cloudformation`, `cloudtrail`); `GET /api/dashboard` and `GET /api/search` index log groups, alarms, secrets, SSM parameters, and CloudFormation stacks.
- **Snapshot & Reset Honesty:** `POST /api/reset` wipes Moto and all SQLite runtime tables (`cloudtrail_events`, `iam_traces`, `sts_sessions`, `iam_boundaries`, `lambda_sources`, `lambda_invocations`, `scenario_state`). `export_snapshot` / `import_snapshot` continue to cover **Wave 1 IAM, S3, KMS, EC2, and VPC state only**.
- **Tests:** Added `backend/tests/test_wave3_services.py` (6 integration test functions).

### Deep Wave 1 Wizard Polish
- **EC2 Launch Wizard (`Ec2LaunchWizard.tsx`):** Quick Start OS radio cards (`Amazon Linux` and `Ubuntu` available; `macOS`, `Windows`, `Red Hat`, `Debian` disabled `Preview`) and sticky right-hand **Summary** panel (`1–5` instances, AMI, instance type, security group, subnet).
- **S3 Create Bucket Modal (`S3BucketsPage.tsx`):** Radio cards for **Bucket type** (`General purpose` active vs `Directory` `Preview`) and **Namespace** (`Global namespace` active vs `Account regional` `Preview`).
- **VPC Filter by VPC (`VpcPage.tsx`):** Combined text filter + **Filter by VPC** dropdown across VPC resource tabs.

### Verification Status
- **`PASS`** — `47 passed in 46.76s` (`pytest`, 6 files incl. Wave 3 security regressions), `tsc --noEmit && npm run build` exit `0` (`4.11s`), `docker compose config -q` exit `0`, Wave 1 CLI parity `4/4` + Wave 3 CLI parity `5/5` (incl. live `ssm --no-with-decryption` redaction), Playwright `18/18` routes (`0` `pageerror`/`console.error`), all post-fix interactive & Deep Wave 1 wizard checks verified — see [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## v1.1.0 (Wave 2 & 2026 Console Visual Refresh)
Expands the simulator with 6 Wave 2 services (promoting catalog counts from `8 live / 2 modeled / 30 preview` to **`12 live / 4 modeled / 24 preview`**) and introduces the 2026 AWS Management Console dark charcoal Visual Refresh redesign.

### Wave 2 Services & Wire-Protocol Proxy
- **Promoted to `live` (4):**
  - **DynamoDB** (`/api/services/dynamodb/*`, `/dynamodb/tables`) — Table CRUD, GSIs, `scan`, `query`, `put`/`delete` items with Python↔AttributeValue serialization and `DynamoDB_*` wire-proxy support.
  - **SQS** (`/api/services/sqs/*`, `/sqs/queues`) — Standard/FIFO queues, DLQ redrive policy, send/receive (peek or delete)/delete/purge messages, `AmazonSQS.*` JSON and `2012-11-05` Query wire-proxy support.
  - **SNS** (`/api/services/sns/*`, `/sns/topics`) — Standard/FIFO topics, subscribe/unsubscribe (incl. SNS→SQS fan-out), publish, and `2010-03-31` Query wire-proxy support.
  - **EventBridge** (`/api/services/events/*`, `/eventbridge`) — Event buses, rules CRUD/enable/disable, targets CRUD, `PutEvents` with local JSON pattern matching (`prefix`, `exists`, `anything-but`) and dispatch to SQS, SNS, and simulated Lambda (avoiding duplicate SQS delivery), plus `AWSEvents.*` wire-proxy support.
- **Promoted to `modeled` (2):**
  - **Lambda** (`/api/services/lambda/*`, `/lambda/functions`) — Function CRUD, config/code updates, static Python AST syntax/handler validation (**no Docker runtime, no host `exec()`**), simulated responses & logs stored in SQLite (`lambda_sources`, `lambda_invocations`), and `/2015-03-31/functions/*` wire-proxy interception.
  - **API Gateway** (`/api/services/apigateway/*`, `/apigateway/apis`) — REST APIs, resources, methods, integrations (`MOCK`, `AWS`/`AWS_PROXY`, `HTTP`/`HTTP_PROXY`), deployments/stages, local simulated `test-invoke` (preventing SSRF on `HTTP`/`HTTP_PROXY`), and `/restapis/*` wire-proxy support.
- **Health, Dashboard & Search:** `GET /api/health` now advertises all 13 backend services (`iam`, `sts`, `s3`, `vpc`, `ec2`, `kms`, `lambda`, `dynamodb`, `apigateway`, `sqs`, `sns`, `events`, `cloudtrail`); `GET /api/dashboard` and `GET /api/search` index all 6 Wave 2 services.
- **Reset & Snapshot Honesty:** `reset_runtime_tables()` clears `lambda_sources` and `lambda_invocations` alongside Wave 1 runtime tables; `export_snapshot` / `import_snapshot` currently cover Wave 1 IAM/S3/KMS/EC2/VPC state only.
- **Tests:** Added `backend/tests/test_wave2_services.py` (4 integration tests covering CRUD, simulated execution, IAM enforcement, CloudTrail, fan-out, wire proxy, and dashboard/search indexing).

### 2026 Visual Refresh Redesign & UX
- **Dark Mode Default:** Enabled `Theme.VisualRefresh` defaulting to deep neutral charcoal Dark mode (`#0a0a0a` canvas, `#161616` cards/surfaces, `#0f0f0f` topbar/footer, `#f2f2f2` primary text, `#5ea8ff` links) with crisp Light mode toggle.
- **`AccessDeniedAlert` Diagnostic Card:** Replaced plain denial alerts with a 2026 IAM diagnostic card (`User`, `Action`, `On resource`, `Context`, `Policy`, `Trace ID`, copy button, **Inspect Trace**, and pre-filled **Open Policy Simulator**).
- **Bottom Inspector Panes:** Added multi-select tables and bottom detail inspector tabs on EC2 Instances, VPC (all 6 sub-tabs), KMS, and CloudTrail.
- **Region Picker Update:** Added `eu-north-1` (`Europe (Stockholm)`) across both `frontend/src/constants/services.ts` and backend `SUPPORTED_REGIONS` (`backend/app/config.py`) — verified end-to-end on Console API, wire proxy, and CloudTrail.

### Verification Status
- **`PASS`** — `40 passed in 34.52s` (`pytest` incl. 6 security regression tests), `tsc --noEmit && npm run build` exit `0` (`3.55s`), `docker compose config -q` exit `0`, CLI parity `4/4` (Wave 1) + `6/6` (Wave 2), Playwright `18/18` routes (`0` `pageerror`/`console.error`), all Wave 2 interactive UI checks + Lambda long-handler wrap verified cleanly — see [docs/testing-and-audits.md](file:///home/aclies/aws-console-sim/docs/testing-and-audits.md).

---

## v1.0.0 (2026-12-23)
Initial hardened release of the local AWS Management Console Simulator.

### Core Platform & Services
- **Frontend:** React 18 + TypeScript + Vite + AWS Cloudscape Design System, lazy-loaded `ace-builds` JSON policy editor (`AceEditorInner` chunk), embedded `@xterm/xterm` CloudShell, Light/Dark mode (`applyMode`) with WCAG contrast tokens (`#546170` light / `#b8c2cc` dark + Cloudscape `text-body-secondary`), Services mega-menu, unified search, region switcher, Switch Role modal, and data-driven **40-service catalog** (`8 live`, `2 modeled`, `30 honest preview`).
- **Backend:** FastAPI Orchestrator & IAM-enforcing AWS wire-protocol proxy over pinned **`moto[server]==5.2.7`** (`Apache-2.0`), strict single-account IAM evaluation engine with `matched` flags on step-by-step traces, STS `AssumeRole` + session policies (`durationSeconds` `900..43200`), S3 Block Public Access enforcement, SQLite `iam_boundaries` sidecar for Moto `5.2.7`, synthetic CloudTrail recording, portable v1.0 JSON snapshot export/import (preserving route tables, SGs, IGWs, and instances with validate-before-reset), deterministic reset, and isolated WebSocket CloudShell PTY.
- **Practice Labs:** 5 declarative live-state-graded scenarios (`01-lock-down-public-s3`, `02-least-privilege-iam`, `03-debug-explicit-deny`, `04-vpc-sg-connectivity`, `05-kms-cross-role-access`).
- **Infrastructure:** Added minimal **`backend/Dockerfile.moto`** (`moto[server]==5.2.7`), isolated **`moto_net`** (`internal: true`) vs **`app_net`** Docker Compose networks, `127.0.0.1`-only host bindings, non-root `simuser` / `cloudshell-user`, and `cap_drop: [ALL]` + `no-new-privileges:true` on `cloudshell`.

### Security Hardening Sprint
- **C-1:** Removed/ignored `X-Sim-Principal-Arn` on the AWS wire proxy and stripped it before forwarding to Moto.
- **C-2:** Fail-closed principal resolution for missing, inactive, expired, or unknown access keys and STS tokens (`anonymous`).
- **H-1:** CloudShell WebSocket CSWSH hardening — strict `Origin` + `principal` ARN validation closing with code **`1008`** before `accept()`; no silent escalation to Root.
- **H-2:** Network isolation (`moto_net` internal vs `app_net`), `Dockerfile.moto`, `cap_drop: [ALL]`, `no-new-privileges:true`.
- **H-3:** Iterative URL-decode + backslash/slash normalization + `posixpath.normpath` blocking `/moto-api` and traversal variants (`403`).
- **H-4 / R-1:** S3-first wire proxy service routing immune to `Action=` parameter smuggling; duplicate `Action=` rejected (`400`).
- **R-2:** Fail-closed S3 BPA/policy checks handling only `NoSuchPublicAccessBlockConfiguration` / `NoSuchBucketPolicy` as absent.
- **M-1..M-8:** `10 MB` S3 upload cap (`413`) + CSRF check, `X-Content-Type-Options: nosniff` + `Content-Disposition: attachment` for active MIME types, snapshot validation-before-reset (`500` objects / `50 MB` cap), `is_s3_statement_public` across `AWS`/`Federated`/`CanonicalUser`/`Service`, `match_resource` omission guard, `is_direct_principal` boundary rule, `NotIpAddress` fail-closed parsing, `allow_account_delegation` root delegation rule, and `kms:DisableKey` without root recovery override.

### Frontend Polish & Final Verification
- Fixed `IamUsersPage` modal close & URL encoding, `SnapshotsPage` principal reset & error surfacing, `S3`/`VPC` modal close & IGW filter, `LabChecklistPanel` `loadedAt` hint reset, and `CloudShellPanel` `disposed` guard.
- **Final Results:**
  - `helium-tester`: **`PASS`** — `pytest` **`30/30` passed (`22.11s`)**, `npx tsc --noEmit && npm run build` exit `0` (`4.08s`), `docker compose config -q` exit `0`, `python3 scripts/e2e_verify.py` exit `0` (`4/4` CLI parity + **`18/18` Playwright routes**, `0` page errors, `0` console errors, `8` screenshots), live security smokes returned `403`.
  - `helium-security-auditor`: **`PASS`** (zero CRITICAL/HIGH/MEDIUM findings; 1 non-blocking LOW fail-closed note).
  - `helium-code-reviewer`: **`PASS`** (zero stubs, honest Preview tier, lazy Ace chunk, WCAG contrast verified).
- **Documentation:** All 9 docs verified and finalized (`README.md`, `CHANGELOG.md`, `docs/design.md`, `docs/plan.md`, `docs/api-reference.md`, `docs/iam-engine.md`, `docs/scenarios-guide.md`, `docs/service-catalog.md`, `docs/testing-and-audits.md`).
