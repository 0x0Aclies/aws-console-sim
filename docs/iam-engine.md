# IAM Policy Evaluation Engine

Implemented in `backend/app/iam_engine.py` (pure logic) and `backend/app/iam_collector.py` (live Moto + SQLite policy collection).

## 1. Single-Account Evaluation Precedence
Every request is evaluated strictly in this order, recording full matches (`matched: true`) and near-misses (`matched: false`) in `matchedStatements` for trace transparency:

1. **Default Decision:** `IMPLICIT_DENY`.
2. **Explicit Deny Check:** All applicable policies are evaluated — identity managed/inline, group managed/inline, resource-based (S3 bucket policy, KMS key policy), permissions boundary, and STS session policy. Any matching `Effect: "Deny"` returns `EXPLICIT_DENY` immediately.
3. **Account Root Implicit Allow:** If the caller is `arn:aws:iam::123456789012:root` and no explicit `Deny` matched (and `allow_root_implicit=True`), returns `ALLOWED`.
4. **Permissions Boundary Intersection (if attached):** Identity-based `Allow` only applies when the boundary also explicitly grants `Allow`. Only a **direct** same-account resource-based policy `Allow` naming the exact IAM principal ARN (`is_direct_principal`) bypasses the boundary (AWS rule exception), noted explicitly in the trace.
5. **STS Session Policy Intersection (if assumed role with session policy):** Effective permissions strictly require an explicit `Allow` in the session policy (returning `IMPLICIT_DENY` if omitted, even when a resource policy allows).
6. **Allow Check:** At least one effective identity-based OR same-account resource-based `Allow` → `ALLOWED`.
7. **Fallback:** `IMPLICIT_DENY` with `missingRequirements` populated.

## 2. Matching Semantics
- **`Action` / `NotAction`:** Case-insensitive glob matching (`*`, `?`). Supports single string or list.
- **`Resource` / `NotResource` (`match_resource`):** Case-sensitive glob matching (`*`, `?`). Crucial AWS rule preserved: `arn:aws:s3:::my-bucket/*` does **NOT** match `arn:aws:s3:::my-bucket`. Only `policy_type in ("resource", "trust")` may omit `Resource` (implicitly targeting the resource); identity/group/boundary/session statements omitting `Resource` return `False` (fail-closed).
- **`Principal` / `NotPrincipal`:** Evaluated for resource-based and trust policies (`"*"`, `{"AWS": "*"}`, account ID, account root ARN, IAM user/role ARN, assumed-role equivalence preserving full role path, wildcard ARNs, and `.amazonaws.com` service principals).
- **Root Delegation Rule (`allow_account_delegation`):** Same-account bare account ID (`123456789012`) or account root ARN (`arn:aws:iam::123456789012:root`) matches non-root IAM users/roles **only** when `allow_account_delegation=True` (i.e., `policy_type == "trust"`) or when the caller **is** root. On resource-based policies (KMS key policy, S3 bucket policy), listing `:root` does **not** independently grant access to IAM users/roles without an identity-based `Allow`.
- **Direct Principal Rule (`is_direct_principal`):** Returns `True` **only** when `NotPrincipal` is absent, `Principal` is a `dict`, and `Principal.AWS` contains an exact ARN match equal to `principal_arn` with no `*` or `?` wildcards. Governs the same-account resource-policy exception to permissions boundaries.

## 3. Supported Condition Operators
- **String:** `StringEquals`, `StringNotEquals`, `StringEqualsIgnoreCase`, `StringNotEqualsIgnoreCase`, `StringLike`, `StringNotLike`
- **ARN:** `ArnEquals`, `ArnNotEquals`, `ArnLike`, `ArnNotLike`
- **Boolean:** `Bool`
- **Numeric:** `NumericEquals`, `NumericNotEquals`, `NumericLessThan`, `NumericLessThanEquals`, `NumericGreaterThan`, `NumericGreaterThanEquals`
- **Network:** `IpAddress`, `NotIpAddress` (IPv4/IPv6 CIDR via Python `ipaddress.ip_address` / `ip_network(..., strict=False)`)
  - **`NotIpAddress` fail-closed:** Invalid IP/CIDR values return `False` on `ValueError` (never default to matching). Negated operators require `all(...)` expected CIDRs to succeed, and missing context keys fail unless `IfExists` is used (or `ForAllValues:` over an empty set).
- **Existence:** `Null`
- **Modifiers / Quantifiers:** `ForAnyValue:`, `ForAllValues:`, `IfExists`

## 4. Trust Policies (`sts:AssumeRole`)
Evaluated independently via `evaluate_trust_policy` against the target role's `AssumeRolePolicyDocument` (`policy_type="trust"`, `allow_root_implicit=False`, `allow_account_delegation=True`), honoring caller principal ARN and condition keys such as `sts:ExternalId`.

## 5. S3 Block Public Access (BPA) & `is_s3_statement_public`
- **`is_s3_statement_public(stmt)`:** Treats any `Effect: "Allow"` statement with `NotPrincipal` as public, and checks `Principal == "*"` as well as wildcard (`*` or `?`) entries across **all four principal keys**: `"AWS"`, `"Federated"`, `"CanonicalUser"`, and `"Service"`. Only positive exact equality operators (`StringEquals`, `ArnEquals`) on restrictive keys (`aws:sourceaccount`, `aws:principalorgid`, `aws:sourcevpc`, `aws:sourcevpce`, `aws:sourcearn`) with concrete non-empty, non-wildcard string values mark such a statement non-public.
- **`BlockPublicPolicy`:** Blocks `PutBucketPolicy` calls (via Console API and CLI wire proxy) containing any statement where `is_bucket_policy_public` is `True`. Both paths fail closed on unexpected BPA errors.
- **`RestrictPublicBuckets`:** Causes statements where `is_s3_statement_public` is `True` to be ignored for anonymous/external callers during policy evaluation, surfacing `"Ignored by S3 Block Public Access (RestrictPublicBuckets=true)"` with `matched: false` in the decision trace.

## 6. SQLite `iam_boundaries` Sidecar (Moto `5.2.7`)
Permissions boundaries are stored in the SQLite `iam_boundaries` table (`principal_arn TEXT PRIMARY KEY, policy_arn TEXT NOT NULL` in `backend/app/db.py`) as a sidecar because Moto `5.2.7` does not reliably persist/return `PermissionsBoundary` metadata on IAM users and roles across calls. `iam_collector.py` checks `get_boundary_arn(principal_arn)` first (falling back to Moto's `PermissionsBoundary`), and both `full_reset()` and snapshot export/import maintain `iam_boundaries` cleanly.

## 7. Wave 7 Enforcement & Wire-Proxy Hardening
- **`form_all` duplicate/blank parameter rejection (`aws_proxy.py`):** Non-S3 query/form requests are parsed with `keep_blank_values=True` into `form_all`. Duplicate or blank values for any resource-identifying or security-critical key (`_RESOURCE_EXACT_KEYS` including `protocol`, `templatebody`, `externalid`, `path`, `version`, and `_RESOURCE_KEY_PREFIXES` for ELBv2, Auto Scaling, CloudWatch alarms, and EC2 placement group/instance lists) are rejected with HTTP `400 InvalidParameterValue` before policy evaluation. When a request mixes singular and `.member.*` keys, both are merged and evaluated individually so no resource bypasses policy checks.
- **Canonical ELBv2 Name → ARN resolution (`_resolve_elbv2_name_arn`):** For ELBv2 wire-proxy calls specifying `Name` or `names.member.*`, the proxy queries Moto (`describe_load_balancers` / `describe_target_groups`) to resolve the canonical ARN (`arn:aws:elasticloadbalancing:{region}:{account}:loadbalancer/...` or `targetgroup/...`) so `--names` honors exact-ARN explicit `Deny` statements. Synthetic wildcard ARNs are used only when Moto returns `LoadBalancerNotFound` / `TargetGroupNotFound`; unexpected Moto errors propagate and fail closed (`403 AccessDenied`).
- **Placement group per-ARN filtering (`ec2.py`, `aws_proxy.py`):** `GET /api/services/ec2/placement-groups` and intercepted `DescribePlacementGroups` XML calls filter every returned placement group against `ec2:DescribePlacementGroups` on `arn:aws:ec2:{region}:{account}:placement-group/{groupName}` (and `DescribePlacementGroups` by `GroupId` explicitly evaluates and denies unauthorized IDs).
- **Dashboard & search fail-closed IAM gating (`system.py`):** `GET /api/dashboard` and `GET /api/search` gate every service/resource aggregation through `_can_access(...)` (`record_trace=False`, fail-closed on exception), guaranteeing zero count, name, ID, or ARN leakage for denied principals.

## 8. Wave 8 VPC Enforcement & Wire-Proxy Hardening
- **Resource-scoped VPC wire-proxy ARNs (`aws_proxy.py`):** Added 14 singular VPC ID keys to `_RESOURCE_EXACT_KEYS` (`vpcid`, `subnetid`, `routetableid`, `internetgatewayid`, `egressonlyinternetgatewayid`, `networkaclid`, `dhcpoptionsid`, `prefixlistid`, `vpcendpointid`, `transitgatewayid`, `customergatewayid`, `vpngatewayid`, `vpnconnectionid`, `flowlogid`) and 14 matching plural prefixes (`vpcid.` … `flowlogid.`) to `_RESOURCE_KEY_PREFIXES`. `_EC2_VPC_RESOURCE_MAP` (those 14 keys + `groupid` → `security-group`) and a multi-member EC2 loop evaluate every referenced ID against its resource-scoped ARN (`arn:aws:ec2:{region}:{account}:{type}/{id}`), preserving non-wildcard singular ARNs while leaving ID-less `Describe*` calls at `:*`.
- **Per-ARN `ec2:GetManagedPrefixListEntries` (`vpc.py`):** Inside `GET /api/services/vpc/prefix-lists`, each prefix list checks `ec2:GetManagedPrefixListEntries` against its own `prefixListArn`. When denied, the prefix list metadata still lists (if `DescribeManagedPrefixLists` succeeded), `entries` returns `[]`, and a CloudTrail `AccessDenied` event is recorded.
- **`disassociate_route_table` ownership check (`vpc.py`):** `POST /route-tables/{route_table_id}/disassociate` calls `describe_route_tables(RouteTableIds=[route_table_id])` and confirms `associationId` belongs to that route table before calling Moto, returning `404 InvalidAssociationID.NotFound` otherwise.
- **Dual resource + parent checks on attach/detach/associate (`vpc.py`):** `associate_route_table` checks both `route-table/` and `subnet/`; `create_igw` (when `attachVpcId` is set) checks `CreateInternetGateway` on `internet-gateway/*` and `AttachInternetGateway` on `vpc/{attachVpcId}` (and logs `AttachInternetGateway`); `attach_igw`, `detach_igw`, `attach_vpn_gateway`, `detach_vpn_gateway`, and `associate_dhcp_options` enforce both the child resource ARN and the parent `vpc/{vpcId}` ARN.
- **`iam:PassRole` on Flow Logs (`vpc.py`):** `POST /api/services/vpc/flow-logs` for `cloud-watch-logs` destinations validates `deliverLogsPermissionArn` against `^arn:aws:iam::123456789012:role/.+$` (defaulting to `arn:aws:iam::123456789012:role/vpc-flow-logs-role`) and enforces `iam:PassRole` on the target role ARN.
- **Non-blocking Wave 8 security hygiene notes (`helium-security-auditor`):** `list_endpoints` does not yet filter `State == "deleted"` tombstones (unlike `system.py` dashboard/search); exact singular `"groupid"` is not yet in `_RESOURCE_EXACT_KEYS` (only prefix `"groupid."` is listed); `delete_egress_only_igw` returns `egressOnlyIgwId` rather than canonical `egressOnlyInternetGatewayId`.

## 9. Wave 9 S3 & S3Control Enforcement & Wire-Proxy Hardening
- **Shared `check_s3_public_policy_blocked` (`iam_collector.py`, `s3.py`, `aws_proxy.py`):** Evaluates account-level `BlockPublicPolicy` and (for bucket policies and regional Access Points resolved via `s3control.get_access_point`) the underlying bucket's `BlockPublicPolicy` on `s3:PutBucketPolicy`, `s3:PutAccessPointPolicy`, and `s3:PutMultiRegionAccessPointPolicy`. Fails closed on invalid policy JSON or lookup errors and runs strictly after IAM evaluation on the wire proxy.
- **CopyObject source authorization (`aws_proxy.py`, `s3.py`):** `_parse_s3_copy_source` rejects duplicate `x-amz-copy-source` headers and ambiguous `%2f`/`%5c`/`\`/`..` sequences (`400 InvalidArgument`), and appends an explicit `s3:GetObject` IAM check against `arn:aws:s3:::{src_bucket}/{src_key}`. Console `copy_object` enforces both source `s3:GetObject` and destination `s3:PutObject`, and emits a source `GetObject` CloudTrail audit log.
- **S3 path confusion guard (`aws_proxy.py`):** `_validate_and_normalize_s3_path` iteratively URL-decodes paths, rejects `%2f`, `%5c`, `\`, and `..` segments (`400 InvalidURI`), and collapses duplicate `//` before operation inference.
- **`x-amz-account-id` validation (`aws_proxy.py`):** Uses `request.headers.getlist("x-amz-account-id")` to reject duplicate or mismatched account IDs across requests (`403 AccessDenied`) and missing header on `s3-control` requests (`403 AccessDenied`).
- **`defusedxml` safe XML parsing for MRAP (`aws_proxy.py`):** Rejects `<!DOCTYPE` and `<!ENTITY` declarations and parses XML via `defusedxml.ElementTree` to extract `<Details>/<Name>` for resource-scoped `arn:aws:s3::{account}:accesspoint/{name}` MRAP ARNs (and `Payer` on `PutBucketRequestPayment`).
- **`get_bucket_detail` sub-resource gating (`s3.py`):** Gates `publicAccessBlock`, `bucketPolicy`, `encryption`, and `tags` behind fail-closed `_can_read_s3_subresource(...)` (`record_trace=False`).
- **Logging, KMS & dashboard gating (`s3.py`, `system.py`):** `put_bucket_logging` validates source/target `head_bucket` before optional `grantLogDeliveryAcl` (`s3:PutBucketAcl` on target); `_KMS_KEY_ID_RE` validates `kmsMasterKeyId`; `_clean_object_key` rejects leading `/`; `/api/dashboard` (`s3AccessPoints`, `s3StorageLens`) and `/api/search` (`S3 Access Point`, `len(query) >= 3`) are fail-closed via `_can_access`.
- **Non-blocking Wave 9 security hygiene notes (`helium-security-auditor`):** `get_bucket_detail` does not yet gate the `versioning` field behind `_can_read_s3_subresource(..., "s3:GetBucketVersioning", ...)`; legacy `put_object_text` does not yet enforce `_clean_object_key` (leading `/`); `_extract_xml_field` falls back to scanning outside `<Details>` if `prefer_parent="Details"` finds no match.

## 10. Wave 10 IAM Enforcement & Wire-Proxy Hardening
- **Action-gated IAM wire-proxy parameter precedence (`aws_proxy.py`):** `_extract_resource_from_query_form` now branches strictly by `action.lower()` (`samlprovider`, `openidconnectprovider`, `virtualmfadevice`/`mfadevice`, `instanceprofile`, `accountalias` + account-summary/password-policy/credential-report, `policy`, `group`, `role`, `user`) so decoy parameters (e.g. `RoleName=dev-role` on `DeleteSAMLProvider`) cannot hijack resource ARN resolution or bypass explicit denies.
- **IAM wire-proxy validation (`aws_proxy.py`):** Added `_is_valid_iam_path`, `_is_valid_iam_prefixed_arn`, and `_validate_iam_wire_params` rejecting malformed `Path`, wrong-account/wrong-prefix `OpenIDConnectProviderArn`/`SAMLProviderArn`/`SerialNumber`, duplicate/blank `url`/`policyname`, and invalid OIDC `Url` values (`400`). Added `accountalias`, `openidconnectproviderarn`, `samlproviderarn`, `instanceprofilename`, and `virtualmfadevicename` to `_RESOURCE_EXACT_KEYS`.
- **Secondary IAM gating (`iam.py`, `system.py`):**
  - `GET /api/services/iam/account-summary` checks secondary actions via `_check_iam_allowed` (`iam:ListAccountAliases`, `iam:GetAccountPasswordPolicy`, `iam:ListOpenIDConnectProviders`, `iam:ListSAMLProviders`, `iam:ListInstanceProfiles`, `iam:ListUsers`, `iam:ListVirtualMFADevices`, `iam:ListMFADevices`, `iam:ListAccessKeys`) and returns `null` / omits recommendations when denied.
  - `GET /api/services/iam/credential-report` enforces `iam:GenerateCredentialReport` before auto-generating a missing/expired report.
  - `GET /api/services/iam/identity-providers` gates each OIDC provider's detail fetch behind `iam:GetOpenIDConnectProvider` on that provider's ARN; `POST /identity-providers/oidc` enforces `iam:CreateOpenIDConnectProvider` against the specific `oidc-provider/{hostname}{path}` ARN.
  - `POST /api/services/iam/instance-profiles` pre-checks `iam:AddRoleToInstanceProfile` (with rollback on attach failure) and `DELETE` enforces `iam:RemoveRoleFromInstanceProfile` for each attached role.
  - `GET /api/dashboard` (`iamIdentityProviders`, `iamInstanceProfiles`) and `GET /api/search` (`IAM Identity Provider`, `IAM Instance Profile`, `len(query) >= 3`) are fail-closed via `_can_access`.
- **SSRF, XML, CSV & secret redaction (`iam.py`, `cloudtrail.py`, `routers/cloudtrail.py`):**
  - `validate_oidc_url` enforces `https://`, rejects credentials/query/fragment/control chars, blocks `localhost`, `moto`, `backend`, `frontend`, `cloudshell`, `*.localhost`, and blocks private/loopback/link-local/reserved/multicast/unspecified IPs.
  - SAML metadata parsing uses `defusedxml` with `<!DOCTYPE`/`<!ENTITY` rejection and `1000 B–256 KB` bounds.
  - `_sanitize_csv_cell` prefixes `=`, `+`, `-`, `@`, `\t`, `\r` with `'`.
  - `_REDACTED_KEY_SUBSTRINGS` includes `"base32"`, `"seed"`, and `"samlmetadatadocument"`; `_redact_sensitive` is applied to both `requestParameters` and `responseElements`.
  - `GET /api/services/cloudtrail/events` enforces `cloudtrail:LookupEvents` on `*`.
- **Residual non-blocking Wave 10 findings (`helium-security-auditor` — `0 Critical, 0 High`):**
  - **`MEDIUM` (1):** Decoy ARN precedence on `Create*` / user-binding `*MFADevice` IAM wire-proxy calls (`aws_proxy.py`).
  - **`LOW` (4):**
    1. Wire-proxy `_validate_iam_wire_params` lacks full SSRF host/IP blocklist parity with `iam.py`'s `validate_oidc_url`.
    2. Sibling CloudTrail endpoints (`GET /traces`, `GET /stats`) remain ungated (unlike `GET /events` which enforces `cloudtrail:LookupEvents`).
    3. `_sanitize_csv_cell` checks index `0` for `=`, `+`, `-`, `@`, `\t`, `\r` (does not yet catch `\n` or leading-whitespace-prefixed formulas).
    4. `IamMfaDevicesPage.tsx` unmount cleanup could also bump `reqRef`.

## 11. Wave 11 Lambda Enforcement & Wire-Proxy Hardening
- **Wire-proxy JSON, ARN & `iam:PassRole` hardening (`aws_proxy.py`):**
  - Fail-closed `400 InvalidRequest` on empty (`CreateFunction`), malformed, non-UTF-8, or non-object JSON bodies for `CreateFunction` and `UpdateFunctionConfiguration`.
  - Requires valid non-empty `FunctionName` matching `_LAMBDA_FN_NAME_RE` (no `function:*` fallback) and strict `_ROLE_ARN_RE.fullmatch` on `Role`.
  - Appends `("iam:PassRole", role_arn, "iam.amazonaws.com")` to `extra_iam_checks` for `CreateFunction` and `UpdateFunctionConfiguration` (when `Role` is supplied).
  - Pins `/2017-03-31/tags/{Resource}` to `arn:aws:lambda:{region}:{account}:function:.+` (fail-closed on mismatched region, account, or resource type).
  - Forwards normalized `norm_rest_path` with exact `len(tail)` and API version prefix checks (`/2015-03-31`, `/2017-03-31`, `/2017-10-31`, `/2018-10-31`, `/2019-09-30`, `/2021-10-31`).
  - `DryRun` invocations return HTTP `204` with empty body.
- **Console REST hardening (`lambda_svc.py`, `db.py`, `system.py`):**
  - `upsert_function_url` pre-checks `lambda:CreateFunctionUrlConfig` OR `lambda:UpdateFunctionUrlConfig` before probing Moto, re-raises non-`NotFound` errors, validates strict `FunctionUrlCorsConfig` (`extra="forbid"`), and clears empty `cors: {}` via delete+recreate (Moto 5.x quirk).
  - `AddPermissionReq` enforces strict allowlists on `action` (`lambda:<Action>|lambda:*`), `principal` (`*`, `*.amazonaws.com`, 12-digit account ID, or IAM `root`/`user`/`role` ARN), and `sourceArn`, plus duplicate `StatementId` `409`.
  - Uses `\A...\Z` regexes, ESM region-pinned ARN matching, `Path(pattern=...)`, strict Pydantic `timeout`/`memorySize` bounds, and `_normalize_zip_filename` traversal blocking (`..`, leading `/`, `\`, control chars).
  - `sync_function_tags` pre-checks `lambda:ListTags` before calling Moto.
  - `get_lambda_invocation_summary` (`db.py`) returns metadata only (no `requestPayload`, `responsePayload`, or `logOutput`).
  - `GET /api/dashboard` (`lambdaLayers`, `lambdaEventSourceMappings`) and `GET /api/search` (`Lambda Layer`, `len(query) >= 3`) are fail-closed via `_can_access`.
- **Metadata-only `AddPermission` note:** Resource-based policies added via `AddPermission` (`lambda:AddPermission`) are stored in Moto and displayed as metadata only — they are **not yet collected in `iam_collector.py`** and therefore do not grant cross-principal access during live IAM evaluation.

## 12. Wave 12 EBS & CloudFormation Enforcement & Wire-Proxy Hardening
- **CloudFormation decoy parameter guards (`aws_proxy.py`):**
  - `_CFN_STACK_NAME_IGNORED_ACTIONS` (`liststacks`, `listexports`, `validatetemplate`, `gettemplatesummary`), `_CFN_STACK_SET_NAME_IGNORED_ACTIONS` (`liststacksets`), and `_CFN_CHANGESET_ACTIONS` (`createchangeset`, `describechangeset`, `executechangeset`, `deletechangeset`) prevent decoy `StackName` / `StackSetName` parameters from hijacking ARN evaluation.
  - `_is_valid_cfn_arn` validates `stack`, `stackset`, and `changeSet` ARNs (`400 ValidationError` on wildcards, traversal, backslashes, whitespace, or wrong region/account/type).
  - Dual `stack` + `changeSet` evaluation checks both `stack/{sname}/*` and `changeSet/{csname}/*` when both are provided on change set actions.
  - `TemplateURL` is rejected with HTTP **`400 ValidationError`**; `_safe_parse_template` is extended to `CreateChangeSet`, `CreateStackSet`, and `UpdateStackSet`.
- **EC2/EBS action allowlist & dual-region checks (`aws_proxy.py`, `ec2.py`):**
  - `_EC2_RESOURCE_ACTION_ALLOWLIST` ensures each EC2/EBS resource ID key (including `volumeid`, `snapshotid`, `sourcesnapshotid` and plural prefixes `volumeid.`, `snapshotid.`, `sourcesnapshotid.`) only influences ARN scoping for actions allowed for that resource type, blocking decoy `VolumeId` bypasses.
  - `_EC2_ACCOUNT_LEVEL_ACTIONS` (`enableebsencryptionbydefault`, `disableebsencryptionbydefault`, `getebsencryptionbydefault`) always scope to `arn:aws:ec2:{region}:{account}:*`; `CreateVolume` scopes to `arn:aws:ec2:{region}:{account}:volume/*`.
  - `POST /api/services/ec2/volumes` resolves `kmsKeyId` (fail-closed `403` on lookup error) and enforces **`kms:GenerateDataKeyWithoutPlaintext`**; inherits regional default when `encrypted is None`.
  - Both Console REST `copy_snapshot` and wire-proxy `CopySnapshot` enforce dual region-aware IAM checks on `(src_arn, src_reg)` and `(dst_arn, dst_reg)`.
- **CloudFormation Console REST validation (`cloudformation.py`):**
  - `_CFN_NAME_RE`, `_validate_cfn_arn`, `_validate_stack_ref`, `_changeset_matches_stack` (cross-stack ownership `404`), and bounded `ChangeSetParam` (`max_length=100`).
- **Dashboard & search gating (`system.py`):**
  - Fail-closed `_can_access` gating for `cfnStackSets` & `cfnExports` in `/api/dashboard` and `CloudFormation StackSet` in `/api/search` (`len(query) >= 3`).
- **Residual non-blocking Wave 12 findings (`helium-security-auditor` — `PASS WITH FINDINGS`, `0 Critical, 0 High`):**
  - **`MEDIUM` (1 — closed in Wave 13 `v1.12.0`):** `"sourceregion"` added to `_RESOURCE_EXACT_KEYS` in `backend/app/aws_proxy.py` (duplicate/blank check guard on `ec2:CopySnapshot`).
  - **`LOW` (4):** 4 non-blocking defense-in-depth LOW notes recorded in the Wave 12 audit report.

## 13. Wave 13 CloudWatch & Logs Enforcement & Wire-Proxy Hardening
- **Action-gated wire-proxy extraction (`aws_proxy.py`):**
  - Added strict op/action gating across `GraniteServiceVersion20100801` (CloudWatch JSON), `Logs_20140328` (CloudWatch Logs JSON), and Query `monitoring` to eliminate decoy-parameter IAM bypasses (`DashboardName`/`DashboardNames` vs `AlarmName`/`AlarmNames` vs `ResourceARN`).
  - Extracts `ResourceARN` (`resourceArn` for Logs JSON, `ResourceARN` for CloudWatch JSON and Query `monitoring`) for tagging operations (`_CW_TAG_OPS`).
  - Added `"resourcearn"` and `"sourceregion"` to `_RESOURCE_EXACT_KEYS` and `"loggroupnames.member."` to `_RESOURCE_KEY_PREFIXES` for duplicate/blank rejection (`400`).
  - Fails closed with HTTP `400 InvalidRequest` on malformed/non-object JSON bodies or singular+plural mixing (`logGroupName` + `logGroupNames`/`logGroupIdentifiers`, `DashboardName` + `DashboardNames`, `AlarmName` + `AlarmNames`).
- **Regionless dashboard ARN scoping (`cloudwatch.py`, `aws_proxy.py`, `system.py`):**
  - Dashboard operations (`ListDashboards`, `GetDashboard`, `PutDashboard`, `DeleteDashboards`) scope to `arn:aws:cloudwatch::{account}:dashboard/{name}` (or `dashboard/*`).
- **Cross-principal Logs Insights isolation (`db.py`, `cloudwatch.py`, `aws_proxy.py`):**
  - Persists `StartQuery` metadata `(query_id, region, principal_arn, log_groups_json, created_at)` in SQLite `cw_insights_queries` (cleared on `POST /api/reset`).
  - Wire-proxy `StartQuery` fails closed with HTTP `500` if `save_cw_insights_query` fails.
  - `GetQueryResults` checks `logs:StartQuery` against every recorded log group normalized via `_logs_arn_from_entry`, and falls back to `logs:StartQuery` on `arn:aws:logs:{region}:{account}:*` when `rec is None` for non-root callers.
- **Retention, tag-sync & overview gating (`cloudwatch.py`):**
  - `POST /api/services/cloudwatch/log-groups` enforces `logs:PutRetentionPolicy` whenever `retentionInDays` is specified.
  - Tag-sync endpoints (`PUT /alarms/{alarm_name}/tags`, `PUT /log-groups/tags`) reject blank/whitespace-only and duplicate keys (`400`), enforce `ListTagsForResource` / `ListTagsLogGroup` before diffing, and enforce/call `Tag*`/`Untag*` only when the corresponding diff set is non-empty.
  - `GET /api/services/cloudwatch/overview` returns `null` for `dashboardsCount`, `logGroupsCount`, and `metricNamespacesCount` whenever secondary IAM checks fail; `GET /log-groups` enriches `metricFilterCount` only when `logs:DescribeMetricFilters` is allowed.

## 14. Wave 14 Aurora & RDS Enforcement & Wire-Proxy Hardening
- **Snapshot ARN normalization (`rds.py`, `aws_proxy.py`):**
  - `_normalize_snapshot_arn` validates ARN format and region against `_VALID_REGIONS`, prevents double-wrapping existing snapshot ARNs, and resolves `(src_arn, src_reg)` + `(tgt_arn, region)` for cross-region `CopyDBSnapshot` dual-region evaluation.
- **Dual DB + snapshot ARN enforcement (`aws_proxy.py`, `rds.py`):**
  - `CreateDBSnapshot` evaluates `region_eval_targets = [(db_arn, region), (snap_arn, snap_reg)]`.
  - `RestoreDBInstanceFromDBSnapshot` evaluates `region_eval_targets = [(snap_arn, snap_reg), (db_arn, region)]`.
  - Cluster snapshots (`"clustersnapshot"`) are explicitly excluded from `_RDS_SNAPSHOT_OPS` / `_RDS_CLUSTER_OPS` heuristic matching.
- **Tag-permission & `ResourceName` hardening (`aws_proxy.py`, `rds.py`):**
  - Tag ops (`AddTagsToResource`, `RemoveTagsFromResource`, `ListTagsForResource`) require valid `ResourceName` matching `arn:aws:rds:{region}:{account}:<resource-type>:<id>` (rejecting blank/invalid values with HTTP `400`).
  - `CreateDBInstance`, `CreateDBCluster`, `CreateDBSnapshot`, and `CopyDBSnapshot` with `Tags.Tag.*` / `Tags.Member.*` enforce `rds:AddTagsToResource` on the target resource ARN.
- **Fail-closed `CreateDBProxy` `RoleArn` & `iam:PassRole` (`aws_proxy.py`, `rds.py`):**
  - Rejects missing or malformed `RoleArn` with HTTP `400 InvalidParameterValue` before enforcing `iam:PassRole` against the exact role ARN.
- **Event subscription & snapshot query validation (`rds.py`):**
  - `_SNS_ARN_RE` pins `snsTopicArn` to `SUPPORTED_REGIONS` and account `123456789012`.
  - `GET /api/services/rds/snapshots?dbInstanceIdentifier=` validates `dbInstanceIdentifier` when supplied.
- **Wave 14 Security Audit Result:** initial `FAIL` (`1H/3M/4L`) → re-audit **`PASS WITH FINDINGS`** (**`0C / 0H / 0M / 3L` optional**).

## 15. Wave 15 SQS & SNS Enforcement & Wire-Proxy Hardening
- **Action-gated `_extract_sqs_resource` (`aws_proxy.py`):**
  - Enforces `isinstance(..., str)` on JSON `QueueUrl` and `QueueName`.
  - Rejects `QueueUrl` on `CreateQueue`/`GetQueueUrl` (`QueueName` only) and rejects `QueueName` on all other queue operations (`QueueUrl` only), preventing decoy `QueueName` parameter overrides.
  - Applies `_iterative_unquote` across queue names and URL path segments, rejecting double-encoded traversal (`%252e%252e`), `..`, `/`, `\`, `*`, whitespace, and cross-account URLs.
- **SNS XML credential redaction (`aws_proxy.py`):**
  - `_redact_sns_platform_app_xml` parses `ListPlatformApplications` and `GetPlatformApplicationAttributes` responses with `defusedxml` and strips `PlatformCredential` and `PlatformPrincipal` `<entry>` elements.
  - Fails closed with HTTP `500` `InternalFailure` if the XML response is malformed.
- **SNS Query action gating (`aws_proxy.py`):**
  - `"endpointarn"` added to `_RESOURCE_EXACT_KEYS` duplicate/blank guard.
  - Endpoint operations (`getendpointattributes`, `setendpointattributes`, `deleteendpoint`) validate `EndpointArn` via `_is_valid_sns_arn(..., "endpoint")`.
  - `_SNS_TOPIC_SCOPED_ACTIONS` requires valid region- and account-pinned `TopicArn` on `gettopicattributes`, `settopicattributes`, `deletetopic`, `listsubscriptionsbytopic`, `subscribe`, `addpermission`, `removepermission`, `confirmsubscription`, `publishbatch`, `getdataprotectionpolicy`, and `putdataprotectionpolicy`.
  - `Publish` rejects requests specifying both `TargetArn` and `TopicArn` (`400`).
- **Secondary read gating & tag/input validation (`sqs.py`, `sns.py`):**
  - `GET /api/services/sqs/queues` gates secondary `sqs:GetQueueAttributes` per queue ARN; `GET /api/services/sns/topics` gates secondary `sns:GetTopicAttributes` and `sns:ListSubscriptionsByTopic` per topic ARN (returning `null` for denied fields).
  - `GET /api/services/sns/overview` gates secondary `sns:ListSubscriptions` and `sns:ListPlatformApplications` (`null` when denied).
  - `POST /queues` enforces `sqs:TagQueue` pre-check when tags are supplied and `400` on out-of-range numeric values; `POST /topics` enforces `sns:TagResource` pre-check when tags are supplied; tag endpoints reject trimmed duplicate keys (`400`).
  - All `{queue_name}` / `{topic_name}` routes validate resource names against traversal/wildcard/whitespace characters.
- **Wave 15 Security Audit Result:** initial `FAIL` (`1H/2M/3L`) → re-audit **`PASS WITH FINDINGS`** (**`0C / 0H`**; null-display UX polish subsequently fixed).

## 16. Wave 16 DynamoDB & PartiQL Enforcement & Wire-Proxy Hardening
- **Single-pass PartiQL lexer (`dynamodb.py`):**
  - `_tokenize_partiql` lexes single-quoted string literals (`'...'`, escaped `''`) and double-quoted identifiers (`"..."`, escaped `""`) in a single pass, rejecting unclosed quotes, SQL comments (`--`, `/*`, `*/`), `;`, and unbalanced parentheses.
  - `_extract_table_from_tokens` enforces top-level identifier extraction and forbids unquoted hyphens, comma joins, and invalid table names — closing the double-quoted identifier `FROM` bypass (`SELECT "FROM allowed " FROM secret`).
  - `parse_partiql_statement` maps `SELECT`/`INSERT`/`UPDATE`/`DELETE` strictly to `dynamodb:PartiQLSelect`, `PartiQLInsert`, `PartiQLUpdate`, and `PartiQLDelete` on `table/{name}` (max `8192` chars; rejects subqueries/joins/set-ops via `_PARTIQL_FORBIDDEN_KEYWORDS`).
- **Wire-proxy DynamoDB hardening (`aws_proxy.py`):**
  - `ExecuteStatement` enforces exact `dynamodb:PartiQL*` on the lexed table ARN; `BatchExecuteStatement` (`Statements`) and `ExecuteTransaction` (`TransactStatements`) parse every entry and enforce deduplicated per-statement `(action, table_arn)` checks via `extra_iam_checks`.
  - Lowercased `_DDB_MULTI_TABLE_OPS` (`batchgetitem`, `batchwriteitem`, `transactgetitems`, `transactwriteitems`) enforces every referenced table ARN.
  - `RestoreTableToPointInTime` requires `TargetTableName` and exactly one of `SourceTableName` or `SourceTableArn` (region- and account-pinned) and enforces both `source_arn` and `target_arn`.
  - `RestoreTableFromBackup` enforces both `BackupArn` and `target_arn` (decoy `TableName` ignored).
  - `CreateTable` with non-empty `Tags` appends `dynamodb:TagResource` to `extra_iam_checks` (matched in REST `POST /api/services/dynamodb/tables`).
- **REST policy validation & secondary read gating (`dynamodb.py`):**
  - `_validate_policy_json` enforces pre-parse `256 KB` byte cap (`MAX_DDB_POLICY_BYTES`) and `allow_nan=False`.
  - `GET /api/services/dynamodb/tables` gates `describe_table` per table on `dynamodb:DescribeTable` (returning `{"tableName": n}` only when denied); `GET /overview` gates `backupsCount` on `dynamodb:ListBackups`.
- **Wave 16 Security Audit Result:** initial `FAIL` (`3H/1M/7L`) → re-audit **`PASS WITH FINDINGS`** (**`0C / 0H / 0M / 2 optional L + 1 info`**).

## 17. Wave 17 AWS Billing, Budgets, Cost Explorer & Client Reload-Race Fix
- **`AWSBudgetServiceGateway` (`budgets`, global `us-east-1` in `aws_proxy.py`):**
  - Enforces 256 KB body limit (`_MAX_BILLING_BODY_BYTES`) and strict JSON parsing (`parse_constant=_reject_json_constant`), failing closed with `400 AccessDeniedException` on invalid bodies or non-object payloads.
  - Enforces strict `AccountId == settings.account_id` on non-tag operations (and whenever `AccountId` is present on tag ops).
  - Scopes `_BUDGETS_SCOPED_OPS` (`CreateBudget` via `Budget.BudgetName`, `UpdateBudget` via `NewBudget.BudgetName`, and other budget/notification/action ops via `BudgetName`) strictly to `arn:aws:budgets::123456789012:budget/{name}`, rejecting invalid names and `..` traversal.
  - Requires a valid account-scoped budget `ResourceARN` on `_BUDGETS_TAG_OPS` (`listtagsforresource`, `tagresource`, `untagresource`).
  - Filters `DescribeBudgets` responses per budget ARN (`budgets:ViewBudget`, `record_trace=False`), failing closed with HTTP `502 InternalFailure` if Moto returns invalid JSON.
  - Unrecognized Budgets operations fail closed with `400 AccessDeniedException`.
- **`AWSInsightsIndexService` (`ce`, global `us-east-1` in `aws_proxy.py`):**
  - Maps `ce:{op}` onto `arn:aws:ce:us-east-1:123456789012:*` with the same 256 KB body cap and `parse_constant=_reject_json_constant` strict JSON check.
  - `_json_access_denied` matches `tp_l == "ce"` exactly instead of bare `"ce"` substring matching.
- **REST router IAM gating & validation (`backend/app/routers/billing.py`):**
  - `GET /overview` checks `budgets:ViewBudget` and `ce:GetCostAndUsage` fail-closed and filters returned budgets per budget ARN.
  - `GET /bills` enforces `aws-portal:ViewBilling` and gates each `activeResourcesSummary` count independently (`s3:ListAllMyBuckets`, `ec2:DescribeInstances`, `rds:DescribeDBInstances`, `dynamodb:ListTables`, `sqs:ListQueues`, `sns:ListTopics`, `lambda:ListFunctions`), returning `null` for any denied service.
  - `GET`/`PUT /preferences` enforce `aws-portal:ViewAccount` / `aws-portal:ModifyAccount`.
  - Required non-empty subscribers (`require_non_empty=True`), `ParamValidationError` → `400`, tightened `_EMAIL_RE` domain validation, `_validate_limit_amount` huge-int guard (`len(s) > 40` + `ValueError` catch), and post-create `KeyError` guard.
- **Fail-open IAM reload race fix (`frontend/src/api/client.ts`, `frontend/src/state/ConsoleContext.tsx`):**
  - Previously, child `useEffect` requests on hard reload could fire before `ConsoleContext`'s effect synced `localStorage`'s `sim-principal` into the API client module, briefly defaulting to `AccountRoot`.
  - `client.ts` now reads `sim-principal` / `sim-region` synchronously from `localStorage`, and `ConsoleContext.tsx` invokes `setApiContext(activePrincipal.arn, region)` synchronously during initialization before child effects execute. Verified live on hard reload with `X-Sim-Principal-Arn: ...user/qa-restricted` on the first request.
- **Wave 17 Security Audit Result:** initial `FAIL` (`2H/5M/4L-I`) → re-audit **`PASS WITH FINDINGS`** (**`0C / 0H / 0M / 2L / 4I`**); residual LOWs (`_BUDGETS_TAG_OPS` required `ResourceARN`, `_EMAIL_RE` domain exclusions) and INFOs (`_validate_limit_amount` huge-int guard, `LIKE` escape, post-create `KeyError`) patched afterward.

## 18. Known Fidelity Boundaries
- **Single-account model (`123456789012`):** AWS Organizations SCPs and RCPs are out of scope for v1.
- **Root recovery scope:** Only `s3:PutBucketPolicy`, `s3:DeleteBucketPolicy`, `s3:PutBucketPublicAccessBlock`, `kms:PutKeyPolicy`, and `kms:EnableKey` allow `AccountRoot` recovery override so learners cannot permanently lock themselves out. **`kms:DisableKey` has no root recovery override**, and data-plane explicit Denies remain enforced.
- **Non-blocking audit note (wire proxy):** In `backend/app/aws_proxy.py`, `_should_enforce_strict_root_deny(service, event_name)` passes `event_name` instead of `iam_action` (`f"{service}:{action}"` comparison), which fails closed by strictly enforcing explicit root denials on the wire proxy.
- **STS session expiration & fail-closed keys:** `resolve_principal_from_access_key` checks `is_session_expired(expiration)` and maps missing, inactive, expired, or unrecognized credentials to `anonymous`.
- **No cryptographic SigV4 rejection:** Moto runs with auth disabled internally; principal identity is resolved from SigV4 `Credential=` and `X-Amz-Security-Token` with fail-closed fallback to `anonymous`.
