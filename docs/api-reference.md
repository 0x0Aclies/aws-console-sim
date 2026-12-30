# API Reference — AWS Management Console Simulator

All Console UI endpoints live under `http://127.0.0.1:8000/api/*` (or proxied via Vite `:5173` / nginx `:8080`). External `aws` CLI and `boto3` traffic targets `http://127.0.0.1:8000` directly and is handled by the AWS wire-protocol proxy fallback.

## Common Request Headers (Console REST API `/api/*` ONLY)
| Header | Default | Purpose |
|---|---|---|
| `X-Sim-Principal-Arn` | `arn:aws:iam::123456789012:root` | Active IAM user, role, or assumed-role ARN evaluated by the IAM Policy Engine on `/api/*` |
| `X-Sim-Region` | `us-east-1` | Active AWS region code for regional services (VPC, EC2, KMS, bucket creation default) |

> **Security note:** On the **AWS Wire-Protocol Proxy** (`/*`), `X-Sim-Principal-Arn` is **never honored** and both `X-Sim-Principal-Arn` and `X-Sim-Region` are stripped from headers forwarded to Moto. Wire-proxy principals are resolved exclusively from SigV4 `Authorization` (`Credential=<accessKey>/...`) and `X-Amz-Security-Token`, failing closed to `anonymous`.

## Error & `AccessDenied` Contract
When the IAM Policy Engine denies a Console REST request, the backend returns HTTP `403`:
```json
{
  "detail": {
    "code": "AccessDenied",
    "message": "User: arn:aws:iam::123456789012:user/ro-user is not authorized to perform: s3:DeleteObject on resource: arn:aws:s3:::my-bucket/file.txt",
    "decision": "IMPLICIT_DENY",
    "trace": {
      "traceId": "tr-a1b2c3d4e5f6",
      "timestamp": "2026-12-23T20:00:00Z",
      "principalArn": "arn:aws:iam::123456789012:user/ro-user",
      "action": "s3:DeleteObject",
      "resourceArn": "arn:aws:s3:::my-bucket/file.txt",
      "decision": "IMPLICIT_DENY",
      "matchedStatements": [
        {
          "policyName": "ReadOnlyPolicy",
          "policyType": "identity",
          "statementSid": "AllowGetOnly",
          "effect": "Allow",
          "matched": false,
          "matchedAction": true,
          "matchedResource": false,
          "matchedPrincipal": true,
          "matchedConditions": true,
          "reason": "Resource arn:aws:s3:::other-bucket/* did not match arn:aws:s3:::my-bucket/file.txt"
        }
      ],
      "missingRequirements": ["No identity-based or resource-based policy explicitly allowed s3:DeleteObject on arn:aws:s3:::my-bucket/file.txt"],
      "notes": []
    }
  }
}
```
Notice `matchedStatements[].matched` is `true` for full matches and `false` for near-misses (resource/condition mismatch or ignored by S3 BPA).

On the **AWS Wire-Protocol Proxy**, denials return authentic AWS formats:
- **S3** (`403 application/xml`): `<Error><Code>AccessDenied</Code><Message>...</Message><RequestId>...</RequestId></Error>`
- **IAM / STS / EC2 / ELBv2 / Auto Scaling / SQS (Query) / SNS / CloudFormation (Query) / RDS (Query) / Route 53 (REST XML)** (`403 application/xml`): `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>...</Message></Error><RequestId>{traceId}</RequestId></ErrorResponse>`
- **KMS / SQS (JSON) / EventBridge / CloudWatch Logs / CloudWatch Monitoring (JSON) / Secrets Manager / SSM / ECR / ECS / Cognito IDP** (`400 application/x-amz-json-1.1`): `{"__type": "AccessDeniedException", "message": "...", "Message": "..."}` (`AccessDenied` for non-exception targets)
- **DynamoDB** (`400 application/x-amz-json-1.1`): `{"__type": "com.amazon.coral.service#AccessDeniedException", "message": "...", "Message": "..."}`
- **Lambda / API Gateway** (`403 application/x-amz-json-1.1`): `{"__type": "AccessDeniedException", "message": "...", "Message": "..."}`

---

## System, Search, Reset & Snapshots
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Returns `{ status, version, motoReachable, sqliteOk, accountId, defaultRegion, endpointUrl, services }` (**`version: "1.16.0"`**, **`26` services**: `iam`, `sts`, `s3`, `vpc`, `ec2`, `elbv2`, `autoscaling`, `kms`, `lambda`, `dynamodb`, `apigateway`, `sqs`, `sns`, `events`, `cloudwatch`, `secretsmanager`, `ssm`, `cloudformation`, `route53`, `rds`, `ecr`, `ecs`, `cognito-idp`, `budgets`, `ce`, `cloudtrail`) |
| `GET` | `/api/meta` | Returns regions (`9` incl. `eu-north-1`), curated AMIs, instance types, CLI env snippet, active principal/region, active scenario, CloudTrail stats |
| `GET` | `/api/dashboard` | Fail-closed IAM-gated resource counts across all **24** backend services (incl. `iamGroups`, `iamIdentityProviders`, `iamInstanceProfiles`, `s3AccessPoints`, `s3StorageLens`, `lambdaLayers`, `lambdaEventSourceMappings`, `cfnStackSets`, `cfnExports`, `cwDashboards`, `launchTemplates`, `amis`, `placementGroups`, `networkInterfaces`, `loadBalancers`, `targetGroups`, `autoScalingGroups`, `egressOnlyIgws`, `dhcpOptions`, `prefixLists`, `vpcEndpoints`, `transitGateways`, `vpnConnections`, `flowLogs`, `hostedZones`, `rdsInstances`, `ecrRepos`, `ecsClusters`, `cognitoPools`) + recent traces + CloudTrail stats — zero count leakage when denied (skips Moto `delete-complete`/`deleted` tombstones) |
| `GET` | `/api/search?q=` | Fail-closed IAM-gated search (`q` `max_length=128`, keyword match threshold `len(q) >= 3`; zero name/ID/ARN leakage when denied) across IAM users/groups/roles/policies/identity providers/instance profiles, S3 buckets/access points, VPCs, DHCP option sets, prefix lists, VPC endpoints, transit gateways, VPN connections, flow logs, EC2 instances/launch templates/AMIs/placement groups/network interfaces, Load Balancers, Target Groups, Auto Scaling groups, KMS aliases, Lambda functions/layers (`Lambda Layer`), DynamoDB tables, API Gateways, SQS queues, SNS topics, EventBridge rules, CloudWatch log groups (`href: /cloudwatch/logs`), alarms (`href: /cloudwatch/alarms`), & dashboards (`href: /cloudwatch/dashboards`), Secrets Manager secrets, SSM parameters, CloudFormation stacks & StackSets (`CloudFormation StackSet`), Route 53 hosted zones, RDS DB instances, ECR repositories, ECS clusters, Cognito user pools (never indexes secrets or passwords) |
| `POST` | `/api/reset` | Body `{ "seed": true, "keepSnapshots": true }` — resets Moto (`/moto-api/reset`) + **all** SQLite runtime tables (`cloudtrail_events`, `iam_traces`, `sts_sessions`, `iam_boundaries`, `lambda_sources`, `lambda_invocations`, `ec2_placement_groups`, `s3_request_payment`, `cw_insights_queries`, `scenario_state`) plus `sim_meta` keys matching `billing\_%` (`ESCAPE '\'`) |
| `GET` | `/api/snapshots` | Lists saved snapshots metadata |
| `POST` | `/api/snapshots/export` | Body `{ "name", "description", "save": true }` — exports portable JSON snapshot |
| `GET` | `/api/snapshots/{snapshot_id}` | Retrieves saved snapshot payload |
| `DELETE` | `/api/snapshots/{snapshot_id}` | Deletes a saved snapshot |
| `POST` | `/api/snapshots/import` | Body `{ "snapshot": {...} }` or `{ "snapshotId": "snap-..." }` — **validates strictly before resetting**, then restores state |

### Snapshot JSON Schema (`schemaVersion: "1.5"`, backward compatible with `"1.0"`)
`export_snapshot` returns `{ "snapshotId", "schemaVersion": "1.5", "securityMetadata", "snapshot" }`. `import_snapshot` accepts both `"1.0"` and `"1.5"` and returns `{ "imported": true, "schemaVersion", "name", "excludedSensitiveItems", "timestamp" }`.

```json
{
  "schemaVersion": "1.5",
  "accountId": "123456789012",
  "exportedAt": "2026-12-24T10:30:00Z",
  "name": "checkpoint",
  "description": "",
  "iam": { "users": [], "groups": [], "roles": [], "localPolicies": [] },
  "iamGroups": [],
  "s3": [{ "Name": "", "Region": "", "Policy": null, "PublicAccessBlock": null, "Versioning": "", "Objects": [] }],
  "s3AccountBpa": { "BlockPublicAcls": false, "IgnorePublicAcls": false, "BlockPublicPolicy": false, "RestrictPublicBuckets": false },
  "s3Lifecycles": [{ "Bucket": "", "Region": "us-east-1", "Rules": [] }],
  "kms": [{ "Region": "", "Description": "", "KeyUsage": "ENCRYPT_DECRYPT", "Enabled": true, "Policy": null, "Aliases": [] }],
  "networkCompute": {
    "vpcs": [
      {
        "Region": "us-east-1",
        "Name": "",
        "CidrBlock": "10.0.0.0/16",
        "Subnets": [{ "CidrBlock": "", "AvailabilityZone": "", "Name": "" }],
        "SecurityGroups": [{ "GroupName": "", "Name": "", "Description": "", "IpPermissions": [], "IpPermissionsEgress": [] }],
        "RouteTables": [{ "Name": "", "IsMain": false, "Routes": [{ "DestinationCidrBlock": "", "GatewayId": "" }], "SubnetAssociations": [{ "CidrBlock": "", "Name": "" }] }],
        "HasIgw": false,
        "IgwName": ""
      }
    ],
    "instances": [
      {
        "Region": "us-east-1",
        "ImageId": "",
        "InstanceType": "t3.micro",
        "Name": "",
        "VpcCidr": "",
        "VpcName": "",
        "SubnetCidr": "",
        "SubnetName": "",
        "SecurityGroupNames": []
      }
    ]
  },
  "sqsQueues": [{ "QueueName": "", "Region": "us-east-1", "Attributes": {} }],
  "snsTopics": [{ "Name": "", "Region": "us-east-1", "Attributes": {}, "Subscriptions": [] }],
  "lambdaFunctions": [{ "FunctionName": "", "Region": "us-east-1", "Runtime": "python3.12", "Handler": "lambda_function.lambda_handler", "Role": "", "Environment": {}, "EnvironmentRedactedKeys": [], "CodeExported": false }],
  "dynamoTables": [{ "TableName": "", "Region": "us-east-1", "AttributeDefinitions": [], "KeySchema": [], "BillingMode": "PAY_PER_REQUEST", "Items": [] }],
  "cwLogGroups": [{ "LogGroupName": "", "Region": "us-east-1" }],
  "cwAlarms": [{ "AlarmName": "", "Region": "us-east-1", "Namespace": "", "MetricName": "", "Statistic": "Sum", "Period": 60, "EvaluationPeriods": 1, "Threshold": 1.0, "ComparisonOperator": "GreaterThanOrEqualToThreshold", "ActionsEnabled": true }],
  "ssmParameters": [{ "Name": "", "Region": "us-east-1", "Type": "String", "Value": "", "valueExcluded": false }],
  "route53Zones": [{ "Name": "", "PrivateZone": false, "Comment": "", "Records": [] }],
  "ecrRepositories": [{ "RepositoryName": "", "Region": "us-east-1", "ImageTagMutability": "MUTABLE", "Policy": null, "Images": [] }],
  "securityMetadata": {
    "excludedServices": [
      "secretsmanager (secret values excluded for security)",
      "rds (master passwords excluded for security)",
      "cognito-idp (user passwords excluded for security)",
      "iam (access key secrets excluded for security)"
    ],
    "ssmSecureStringsExcluded": [],
    "lambdaEnvKeysRedacted": [],
    "lambdaCodeExported": false
  }
}
```
**Validation-before-reset (`validate_snapshot_payload`):** Executed strictly before `reset_moto()` / `reset_runtime_tables()`. Invalid payloads return HTTP `400` without wiping existing state. Enforced schema versions (`"1.0"`, `"1.5"`), caps, and rules:
- **S3:** max **`500`** total objects and max **`50 MB`** (`50 * 1024 * 1024` bytes) total decoded object bytes; strict bucket regex (`^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$`); supported AWS regions only; strict base64 decoding; object keys must be non-empty and reject leading `/`, `\`, or `..` path segments.
- **Wave 2–5 caps:** `iamGroups` (`200`), `s3Lifecycles` (`200`), `sqsQueues` (`200`), `snsTopics` (`200`), `lambdaFunctions` (`100`, optional `CodeZipBase64` max **`5 MB`**), `dynamoTables` (`100`, max **`200`** items/table), `cwLogGroups` (`200`), `cwAlarms` (`200`), `ssmParameters` (`500`, `Type` in `String`/`StringList`/`SecureString`), `route53Zones` (`100`, max **`500`** records/zone), `ecrRepositories` (`100`, valid repo regex without `..`, max **`100`** images/repo, `Policy` object or JSON string).
- **`s3AccountBpa`:** boolean values strictly limited to `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`.
- **IAM groups & boundaries:** `iam.groups` and top-level `iamGroups` are merged cleanly without duplication on import; IAM permissions boundaries are preserved in snapshot `users`/`roles` entries and restored into SQLite `iam_boundaries`.
- **Sensitive-value redaction & exclusions:**
  - SSM `SecureString` entries are exported metadata-only (`valueExcluded: true`, `redactionReason` set, `KeyId` preserved, no `Value`); on import they are skipped and listed in `excludedSensitiveItems`.
  - Lambda environment variable keys matching `(secret|password|passwd|token|api[_-]?key|private[_-]?key|credential)` (case-insensitive) are stripped and listed in `EnvironmentRedactedKeys` and `securityMetadata.lambdaEnvKeysRedacted`. Lambda code is not exported (`CodeExported: false`); import restores a synthetic stub ZIP unless `CodeZipBase64` is supplied.
  - Route 53 export skips Moto auto-generated apex `NS`/`SOA` records; ECR import synthesizes Docker v2 manifests when `ImageManifest` is omitted.
  - Services omitted from `v1.5` snapshots (cleared by `POST /api/reset` only): `secretsmanager` values, `rds` instances/passwords, `cognito-idp` pools/users/passwords, `iam` access key secrets, plus API Gateway, EventBridge, CloudFormation, ECS, EBS snapshots/EIPs, NAT gateways/peering, and CloudTrail trails.

## IAM (`/api/services/iam`)
- `GET /principals` — Lists `AccountRoot`, IAM users, and IAM roles
- `GET /users`, `POST /users`, `GET /users/{username}`, `DELETE /users/{username}`
- `POST /users/{username}/access-keys` — Creates synthetic IAM user access key pair for CLI IAM tests
- `POST /users/{username}/policies/attach`, `POST /users/{username}/policies/detach`
- `PUT /users/{username}/inline-policies`, `DELETE /users/{username}/inline-policies/{policy_name}`
- `PUT /users/{username}/boundary` — Sets or clears permissions boundary ARN (stored in SQLite `iam_boundaries` sidecar)
- `GET /roles`, `POST /roles`, `GET /roles/{role_name}`, `DELETE /roles/{role_name}`
- `PUT /roles/{role_name}/trust-policy` — Updates `AssumeRolePolicyDocument`
- `POST /roles/{role_name}/policies/attach`, `POST /roles/{role_name}/policies/detach`
- `PUT /roles/{role_name}/inline-policies`
- `GET /policies?scope=Local|AWS|All&search=`, `GET /policies/document?policyArn=`, `POST /policies`, `PUT /policies/document` *(paginated via `iam.get_paginator("list_policies")`, `1,645` policies verified for `scope=All`)*
- `GET /groups` (`iam:ListGroups`), `POST /groups` (`iam:CreateGroup`), `GET /groups/{group_name}` (`iam:GetGroup`, plus conditional `ListAttachedGroupPolicies`/`ListGroupPolicies`), `DELETE /groups/{group_name}` (`iam:DeleteGroup` — detaches policies & removes users cleanly)
- `POST /groups/{group_name}/users` (`iam:AddUserToGroup`), `DELETE /groups/{group_name}/users/{user_name}` (`iam:RemoveUserFromGroup`)
- `POST /groups/{group_name}/policies` (`iam:AttachGroupPolicy`), `DELETE /groups/{group_name}/policies?policyArn=` (`iam:DetachGroupPolicy`)
- `GET /account-summary` (`iam:GetAccountSummary`) — Secondary `_check_iam_allowed` gating for `alias` (`iam:ListAccountAliases`), `hasPasswordPolicy` (`iam:GetAccountPasswordPolicy`), `identityProvidersCount` (`iam:ListOpenIDConnectProviders` + `iam:ListSAMLProviders`), `instanceProfilesCount` (`iam:ListInstanceProfiles`), and `recommendations` (`iam:ListUsers`, `iam:ListVirtualMFADevices`, `iam:ListMFADevices`, `iam:ListAccessKeys`). Returns `null` / omits recommendations when secondary permissions are denied.
- `GET /account-alias` (`iam:ListAccountAliases`), `PUT /account-alias` (`iam:CreateAccountAlias`, rejects `--` in alias; enforces `iam:DeleteAccountAlias` fail-closed before replacing and rolls back old alias on create failure), `DELETE /account-alias` (`iam:DeleteAccountAlias`)
- `GET /password-policy` (`iam:GetAccountPasswordPolicy`; returns `200 { configured: false, policy: null }` on `NoSuchEntity`), `PUT /password-policy` (`iam:UpdateAccountPasswordPolicy`; `MinimumPasswordLength` `6..128`, complexity flags, `MaxPasswordAge` `1..1095`, `PasswordReusePrevention` `1..24`, `HardExpiry`), `DELETE /password-policy` (`iam:DeleteAccountPasswordPolicy`)
- `POST /credential-report` (`iam:GenerateCredentialReport`), `GET /credential-report` (`iam:GetCredentialReport`; auto-generate checks `iam:GenerateCredentialReport`, synthesizes `<root_account>` row, replaces Moto `5.2.7`'s static `2015-02-02` `GeneratedTime` with live UTC ISO-8601 timestamp, neutralizes CSV formula prefixes via `_sanitize_csv_cell`)
- `GET /identity-providers` (`iam:ListOpenIDConnectProviders`, `iam:ListSAMLProviders`, plus per-provider `iam:GetOpenIDConnectProvider` gating for OIDC details), `POST /identity-providers/oidc` (`iam:CreateOpenIDConnectProvider` on specific `oidc-provider/{hostname}{path}` ARN; SSRF-hardened `validate_oidc_url` rejecting non-`https://`, credentials, query/fragment, internal hosts `localhost`/`moto`/`backend`/`frontend`/`cloudshell`/`*.localhost`, and private/loopback/link-local/reserved/multicast/unspecified IPs; 40-hex thumbprints), `POST /identity-providers/saml` (`iam:CreateSAMLProvider`; `defusedxml` parsing, blocks `<!DOCTYPE`/`<!ENTITY`, `1000 B..256 KB` bounds), `DELETE /identity-providers?arn=` (`iam:DeleteOpenIDConnectProvider` / `iam:DeleteSAMLProvider`, validated via `_validate_idp_arn`)
- `GET /instance-profiles` (`iam:ListInstanceProfiles`), `POST /instance-profiles` (`iam:CreateInstanceProfile`; if `roleName` supplied, pre-checks `iam:AddRoleToInstanceProfile` and rolls back instance profile on attach failure), `POST /instance-profiles/{name}/role` (`iam:AddRoleToInstanceProfile`), `DELETE /instance-profiles/{name}/role?roleName=` (`iam:RemoveRoleFromInstanceProfile`), `DELETE /instance-profiles/{name}` (`iam:DeleteInstanceProfile`; enforces `iam:RemoveRoleFromInstanceProfile` for each attached role before delete)
- `GET /mfa-devices` (`iam:ListVirtualMFADevices` — **never** returns `base32StringSeed`), `POST /mfa-devices` (`iam:CreateVirtualMFADevice` — returns `base32StringSeed` **once** on creation; redacted from CloudTrail), `DELETE /mfa-devices?serialNumber=` (`iam:DeleteVirtualMFADevice`, validated via `_validate_mfa_serial`)
- `POST /simulate` — Evaluates access or `sts:AssumeRole` with full decision trace recorded to SQLite (includes inherited attached & inline group policies via `iam_collector.py`)

## STS (`/api/services/sts`)
- `GET /caller-identity` — Returns `account`, `arn`, `userId`, `principalType`
- `POST /assume-role` — Validates `durationSeconds` (`900..43200`) and role trust policy (`sts:ExternalId`, caller ARN); issues simulated temporary credentials + optional session policy stored in SQLite `sts_sessions`
- `GET /sessions` — Lists up to 50 recent simulated STS sessions (omits secret keys & session tokens)

## S3 (`/api/services/s3`)
- `GET /buckets`, `POST /buckets`, `GET /buckets/{bucket}`, `DELETE /buckets/{bucket}?force=false` (paginated object + version/delete-marker cleanup when `force=true`)
  - `GET /buckets` and `GET /buckets/{bucket}` fail closed (`403`) on unexpected BPA/policy errors (only `NoSuchPublicAccessBlockConfiguration` / `NoSuchBucketPolicy` treated as absent).
- `GET /buckets/{bucket}/objects?prefix=`
- `POST /buckets/{bucket}/objects` — Text/JSON put; rejects keys with leading `/`, `\`, or `..`
- `POST /buckets/{bucket}/upload` — Multipart file upload:
  - Enforces **10 MB cap** (`_MAX_UPLOAD_BYTES = 10 * 1024 * 1024`); returns HTTP **`413`** if exceeded.
  - CSRF defense: requires `X-Sim-Principal-Arn` header or matching local `Origin` (HTTP `403` otherwise).
  - Validates filename and `prefix` against `.` / `..` / `\` traversal.
- `GET /buckets/{bucket}/object?key=` — Metadata + safe text preview (up to 512 KB)
- `GET /buckets/{bucket}/object/download?key=` — Forces `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename="..."`, and `X-Content-Type-Options: nosniff`
- `DELETE /buckets/{bucket}/object?key=`
- `PUT /buckets/{bucket}/public-access-block` (root recovery override enabled)
- `PUT /buckets/{bucket}/policy` — Enforces `BlockPublicPolicy` (fails closed `403` on unexpected BPA errors; root recovery override enabled)
- `DELETE /buckets/{bucket}/policy` (root recovery override enabled)
- `PUT /buckets/{bucket}/versioning`
- `GET /account-bpa` (`s3:GetAccountPublicAccessBlock`), `PUT /account-bpa` (`s3:PutAccountPublicAccessBlock`, root recovery override enabled) — Native Moto `5.2.7` `s3control` via local host-rewrite hook (`_strip_s3control_account_prefix` in `moto_client.py`). Enforced alongside bucket-level BPA (`BlockPublicPolicy` & `RestrictPublicBuckets`) during `PutBucketPolicy`, `PutAccessPointPolicy`, `PutMultiRegionAccessPointPolicy`, and IAM evaluation.
- `GET /buckets/{bucket}/lifecycle` (`s3:GetLifecycleConfiguration`), `PUT /buckets/{bucket}/lifecycle` (`s3:PutLifecycleConfiguration`), `DELETE /buckets/{bucket}/lifecycle` (`s3:PutLifecycleConfiguration`) — Bucket lifecycle expiration rules (`1..100` rules per call; `Status`: `Enabled` | `Disabled`).
- **Wave 9 — Bucket Detail Gating & Properties:**
  - `GET /buckets/{bucket}` gates `publicAccessBlock`, `bucketPolicy`, `encryption`, and `tags` behind fail-closed `_can_read_s3_subresource`.
  - `GET`/`PUT`/`DELETE /buckets/{bucket}/website` (`s3:GetBucketWebsite` / `s3:PutBucketWebsite` / `s3:DeleteBucketWebsite`) — Static website hosting.
  - `GET`/`PUT /buckets/{bucket}/encryption` (`s3:GetEncryptionConfiguration` / `s3:PutEncryptionConfiguration`) — `AES256` or `aws:kms` with validated `kmsMasterKeyId` (`_KMS_KEY_ID_RE`, rejects `..`).
  - `GET`/`PUT`/`DELETE /buckets/{bucket}/tags` (`s3:GetBucketTagging` / `s3:PutBucketTagging`) — Up to `50` bucket tags; `DELETE` is idempotent on `NoSuchTagSet`.
  - `GET`/`PUT /buckets/{bucket}/logging` (`s3:GetBucketLogging` / `s3:PutBucketLogging`) — Validates source & target `head_bucket` before optional `grantLogDeliveryAcl` (explicit boolean, default `true`; enforces `s3:PutBucketAcl` on target bucket).
  - `GET`/`PUT /buckets/{bucket}/accelerate` (`s3:GetAccelerateConfiguration` / `s3:PutAccelerateConfiguration`) — Transfer acceleration (`Enabled` | `Suspended`).
  - `GET`/`PUT /buckets/{bucket}/request-payment` (`s3:GetBucketRequestPayment` / `s3:PutBucketRequestPayment`) — `BucketOwner` | `Requester` mirrored in SQLite `s3_request_payment` (works around Moto `5.2.7` empty `<RequestPaymentConfiguration/>` XML; cleaned up on `DeleteBucket` and `POST /api/reset`).
- **Wave 9 — Bucket Permissions:**
  - `GET`/`PUT`/`DELETE /buckets/{bucket}/cors` (`s3:GetBucketCORS` / `s3:PutBucketCORS`) — `1..100` CORS rules (`AllowedMethods` in `GET`/`PUT`/`HEAD`/`POST`/`DELETE`, non-empty `AllowedOrigins`).
  - `GET`/`PUT /buckets/{bucket}/ownership` (`s3:GetBucketOwnershipControls` / `s3:PutBucketOwnershipControls`) — `BucketOwnerEnforced` | `BucketOwnerPreferred` | `ObjectWriter`.
- **Wave 9 — Objects Deep Operations:**
  - `GET /buckets/{bucket}/versions?prefix=` (`s3:ListBucketVersions`) — Object versions and delete markers (`isDeleteMarker`).
  - `GET /buckets/{bucket}/multipart-uploads` (`s3:ListBucketMultipartUploads`) — In-progress multipart uploads.
  - `POST /buckets/{bucket}/copy` (`s3:GetObject` on source + `s3:PutObject` on destination; emits source `GetObject` audit log) — Body `{ sourceBucket, sourceKey, destinationKey }`; `_clean_object_key` rejects leading `/`, `\`, or `..`.
  - `GET /buckets/{bucket}/object/tags?key=` (`s3:GetObjectTagging`), `PUT /buckets/{bucket}/object/tags` (`s3:PutObjectTagging`) — Body `{ key, tags }` (max `10` tags; empty list deletes tags).
- **Wave 9 — S3Control: Access Points (regional), MRAP (`us-east-1`), Storage Lens (`us-east-1`):**
  - `GET /access-points` (`s3:ListAccessPoints`), `POST /access-points` (`s3:CreateAccessPoint`, `networkOrigin`: `Internet` | `VPC` w/ `vpcId`), `DELETE /access-points/{name}` (`s3:DeleteAccessPoint`).
  - `GET /access-points/{name}/policy` (`s3:GetAccessPointPolicy`, returns `200 { name, policy: null, hasPolicy: false }` when absent), `PUT /access-points/{name}/policy` (`s3:PutAccessPointPolicy`, enforces `check_s3_public_policy_blocked` against account + underlying bucket BPA), `DELETE /access-points/{name}/policy` (`s3:DeleteAccessPointPolicy`).
  - `GET /multi-region-access-points` (`s3:ListMultiRegionAccessPoints`), `POST /multi-region-access-points` (`s3:CreateMultiRegionAccessPoint`, `1..20` buckets), `DELETE /multi-region-access-points/{name}` (`s3:DeleteMultiRegionAccessPoint`).
  - `GET /storage-lens` (`s3:ListStorageLensConfigurations`), `GET /storage-lens/{config_id}` (`s3:GetStorageLensConfiguration`), `PUT /storage-lens/{config_id}` (`s3:PutStorageLensConfiguration`, validates `includeRegions` & matching `id`), `DELETE /storage-lens/{config_id}` (`s3:DeleteStorageLensConfiguration`).
  - **`s3control` CLI note:** Raw `aws s3control` CLI rewrites IP literals to `http://123456789012.127.0.0.1:8000/v20180820/...` (fails DNS). For direct wire-proxy S3Control calls, use `boto3` with a `before-send.s3-control.*` host-strip hook (matching `moto_client.py`'s `_strip_s3control_account_prefix`).

## VPC (`/api/services/vpc`)
All EC2 ID path/body fields are validated (`^[a-zA-Z0-9-]{1,64}$`), and `_raise_vpc_err` preserves `404` on `*NotFound*` errors across both legacy and Wave 8 routes. FastAPI `422` validation `detail` arrays are parsed into readable messages by `frontend/src/api/client.ts`.

- **Core lifecycle:**
  - `GET /vpcs`, `POST /vpcs`, `DELETE /vpcs/{vpc_id}` (`ec2:DeleteVpc`)
  - `GET /subnets`, `POST /subnets`, `DELETE /subnets/{subnet_id}` (`ec2:DeleteSubnet`)
  - `GET /route-tables`, `POST /route-tables` (`ec2:CreateRouteTable`), `DELETE /route-tables/{route_table_id}` (`ec2:DeleteRouteTable`), `POST /route-tables/{route_table_id}/routes`, `DELETE /route-tables/{route_table_id}/routes?destinationCidrBlock=`, `POST /route-tables/{route_table_id}/associate` (dual check: `route-table/{id}` + `subnet/{subnetId}`), `POST /route-tables/{route_table_id}/disassociate` (`ec2:DisassociateRouteTable`; verifies `associationId` belongs to `route_table_id`, else `404 InvalidAssociationID.NotFound`)
  - `GET /internet-gateways`, `POST /internet-gateways` (when `attachVpcId` is set, also enforces & logs `ec2:AttachInternetGateway` on `vpc/{attachVpcId}`), `POST /internet-gateways/{igw_id}/attach` (dual `internet-gateway/` + `vpc/`), `POST /internet-gateways/{igw_id}/detach` (dual `internet-gateway/` + `vpc/`), `DELETE /internet-gateways/{igw_id}` (`ec2:DeleteInternetGateway`)
  - `GET /security-groups`, `POST /security-groups`, `DELETE /security-groups/{group_id}` (`ec2:DeleteSecurityGroup`), `POST /security-groups/{group_id}/ingress`, `DELETE /security-groups/{group_id}/ingress`, `POST /security-groups/{group_id}/egress` (`ec2:AuthorizeSecurityGroupEgress`), `DELETE /security-groups/{group_id}/egress` (`ec2:RevokeSecurityGroupEgress`) — SG protocol/port/CIDR validated via `_validate_sg_rule`
  - `GET /network-acls`, `POST /network-acls` (`ec2:CreateNetworkAcl`), `DELETE /network-acls/{nacl_id}` (`ec2:DeleteNetworkAcl`), `POST /network-acls/{nacl_id}/entries` (`ec2:CreateNetworkAclEntry`; `ruleNumber` `1..32766`, `ruleAction`: `allow` | `deny`, `egress`, IPv4/IPv6 CIDR, optional `fromPort`/`toPort`), `DELETE /network-acls/{nacl_id}/entries?ruleNumber=&egress=` (`ec2:DeleteNetworkAclEntry`)
- **NAT Gateways & Peering:**
  - `GET /nat-gateways` (`ec2:DescribeNatGateways`), `POST /nat-gateways` (`ec2:CreateNatGateway`; public w/ `allocationId` or private), `DELETE /nat-gateways/{nat_gateway_id}` (`ec2:DeleteNatGateway`)
  - `GET /peering` (`ec2:DescribeVpcPeeringConnections`), `POST /peering` (`ec2:CreateVpcPeeringConnection`), `POST /peering/{peering_id}/accept` (`ec2:AcceptVpcPeeringConnection`), `DELETE /peering/{peering_id}` (`ec2:DeleteVpcPeeringConnection`)
- **Egress-only Internet Gateways (Wave 8):**
  - `GET /egress-only-igws` (`ec2:DescribeEgressOnlyInternetGateways`), `POST /egress-only-igws` (`ec2:CreateEgressOnlyInternetGateway`; canonical `egressOnlyInternetGatewayId`), `DELETE /egress-only-igws/{eigw_id}` (`ec2:DeleteEgressOnlyInternetGateway`; returns `egressOnlyIgwId`)
- **DHCP Option Sets (Wave 8):**
  - `GET /dhcp-options` (`ec2:DescribeDhcpOptions`; includes `associatedVpcs` derived from VPCs), `POST /dhcp-options` (`ec2:CreateDhcpOptions`; applies `Name` tag explicitly because Moto `5.2.7` ignores `TagSpecifications`; requires at least one of `domainName`, `domainNameServers`, `ntpServers`), `POST /dhcp-options/{dopt_id}/associate` (dual `dhcp-options/` + `vpc/`), `DELETE /dhcp-options/{dopt_id}` (`ec2:DeleteDhcpOptions`)
- **Managed Prefix Lists (Wave 8):**
  - `GET /prefix-lists?includeAws=false` (`ec2:DescribeManagedPrefixLists`; owner-filtered to `123456789012` by default, skips `delete-complete`, **enforces per-ARN `ec2:GetManagedPrefixListEntries`** — returns `entries: []` + CloudTrail deny when denied; slices `MaxResults` server-side), `POST /prefix-lists` (`ec2:CreateManagedPrefixList`; `addressFamily`: `IPv4` | `IPv6`, `maxEntries` `1..100`), `DELETE /prefix-lists/{pl_id}` (`ec2:DeleteManagedPrefixList`; pre-checked `404` against Moto `5.2.7` `500 AttributeError`)
- **VPC Endpoints & Endpoint Services (Wave 8):**
  - `GET /endpoints` (`ec2:DescribeVpcEndpoints`), `POST /endpoints` (`ec2:CreateVpcEndpoint`; `vpcEndpointType`: `Gateway` | `Interface`, validates `serviceName` and EC2 ID lists; UI defaults Gateway to `com.amazonaws.{region}.s3`), `DELETE /endpoints/{vpce_id}` (`ec2:DeleteVpcEndpoints`)
  - `GET /endpoint-services?maxResults=50&search=` (`ec2:DescribeVpcEndpointServices`; `maxResults` `1..200`, returns `totalCount`, `acceptanceRequired`, `privateDnsName`, and flattened `serviceType` list)
- **Transit Gateways (Wave 8):**
  - `GET /transit-gateways` (`ec2:DescribeTransitGateways`; skips `deleted`, exposes `transitGatewayArn`, `amazonSideAsn`, and 5 TGW options: `dnsSupport`, `vpnEcmpSupport`, `defaultRouteTableAssociation`, `defaultRouteTablePropagation`, `autoAcceptSharedAttachments`), `POST /transit-gateways` (`ec2:CreateTransitGateway`; private ASN `64512–65534` or `4200000000–4294967294`), `DELETE /transit-gateways/{tgw_id}` (`ec2:DeleteTransitGateway`)
- **VPN (Wave 8):**
  - `GET /customer-gateways`, `POST /customer-gateways` (`ipAddress` IPv4, `bgpAsn` `1..2147483647`, `type`: `ipsec.1`), `DELETE /customer-gateways/{cgw_id}`
  - `GET /vpn-gateways` (canonical `vpcAttachments`), `POST /vpn-gateways` (`type`: `ipsec.1`, private ASN validated), `POST /vpn-gateways/{vgw_id}/attach` (dual `vpn-gateway/` + `vpc/`), `POST /vpn-gateways/{vgw_id}/detach` (dual `vpn-gateway/` + `vpc/`), `DELETE /vpn-gateways/{vgw_id}`
  - `GET /vpn-connections` (skips `deleted`; `staticRoutesOnly` defaults to `false` when Moto omits `Options.StaticRoutesOnly`), `POST /vpn-connections` (requires **exact mutual exclusivity** between `vpnGatewayId` and `transitGatewayId`; `staticRoutesOnly` defaults `true`), `DELETE /vpn-connections/{vpn_id}`
- **Flow Logs (Wave 8):**
  - `GET /flow-logs` (`ec2:DescribeFlowLogs`), `POST /flow-logs` (`ec2:CreateFlowLogs` + **`iam:PassRole`** on `deliverLogsPermissionArn` for `cloud-watch-logs` destinations; validates `resourceId` prefix matches `resourceType` [`vpc-`/`subnet-`/`eni-`], `arn:aws:s3:::` for `s3`, `^arn:aws:iam::123456789012:role/.+$` for role ARN; defaults role to `arn:aws:iam::123456789012:role/vpc-flow-logs-role` for Moto `5.2.7`), `DELETE /flow-logs/{fl_id}` (`ec2:DeleteFlowLogs`)

## EC2 (`/api/services/ec2`)
- `GET /catalog` — Curated AMIs and instance types
- `GET /instances`, `POST /instances` (launch wizard), `POST /instances/{instance_id}/{start|stop|reboot|terminate}`
- `GET /instance-types?prefix=&maxResults=50` (`ec2:DescribeInstanceTypes`; `maxResults` `1..200`, returns `{ region, instanceTypes, count, totalCount }`, 300s per-region TTL cache over Moto `describe_instance_types()`)
- `GET /launch-templates` (`ec2:DescribeLaunchTemplates`), `GET /launch-templates/{lt_id}` (`ec2:DescribeLaunchTemplateVersions`), `POST /launch-templates` (`ec2:CreateLaunchTemplate`; base64-encodes `userData`, redacted from CloudTrail via `"userdata"` substring), `DELETE /launch-templates/{lt_id}` (`ec2:DeleteLaunchTemplate`)
- `GET /amis?includeAws=false` (`ec2:DescribeImages`; strictly owner-filtered to `123456789012`, appends curated starter AMIs when `includeAws=true`), `POST /amis` (`ec2:CreateImage`), `DELETE /amis/{image_id}` (`ec2:DeregisterImage`)
- `GET /volumes` (`ec2:DescribeVolumes`)
- `POST /volumes` (`ec2:CreateVolume` on `volume/*`) — Body `{ availabilityZone?, size (1..16384), volumeType (gp2|gp3|io1|io2|st1|sc1|standard), iops? (100..64000), throughput? (125..1000), encrypted: bool | null, kmsKeyId?, tags[] (max 50) }`. When `encrypted` is omitted (`None`), explicitly inherits the regional default via `get_ebs_encryption_by_default()`. Passing `kmsKeyId` with `encrypted=false` returns `400`; otherwise resolves the KMS key ARN (fail-closed `403`) and enforces **`kms:GenerateDataKeyWithoutPlaintext`**.
- `PUT /volumes/{volume_id}` (`ec2:ModifyVolume` on `volume/{volume_id}`) — Resize/type/IOPS/throughput (`size`, `volumeType`, `iops`, `throughput`; requires at least one field, else `400`).
- `GET /ebs-encryption-default` (`ec2:GetEbsEncryptionByDefault` on `:*`), `PUT /ebs-encryption-default` (`{ enabled: bool }`; `ec2:EnableEbsEncryptionByDefault` | `ec2:DisableEbsEncryptionByDefault` on `:*`)
- `GET /snapshots?includeAwsSnapshots=false` (`ec2:DescribeSnapshots`; filters Moto `5.2.7`'s ~1,365 default AWS AMI snapshots to `OwnerId == 123456789012` unless `includeAwsSnapshots=true`), `POST /snapshots` (`ec2:CreateSnapshot`), `DELETE /snapshots/{snapshot_id}` (`ec2:DeleteSnapshot`)
- `POST /snapshots/{snapshot_id}/copy` (`ec2:CopySnapshot`) — Body `{ sourceRegion?, destinationRegion?, description }`. Validates both regions against `SUPPORTED_REGIONS` and enforces dual IAM checks: `ec2:CopySnapshot` on `(src_arn, src_reg)` **and** `(dst_arn, dst_reg)`.
- `GET /snapshots/{snapshot_id}/permissions` (`ec2:DescribeSnapshotAttribute` on `snapshot/{snapshot_id}`) — Returns `{ snapshotId, isPublic, sharedAccountIds }`.
- `PUT /snapshots/{snapshot_id}/permissions` (`ec2:ModifySnapshotAttribute` on `snapshot/{snapshot_id}`) — Body `{ isPublic?, addAccountIds[] (12-digit), removeAccountIds[] (12-digit) }`. Uses `OperationType` / `GroupNames` / `UserIds` (Moto `5.2.7` ignores dict form).
- `GET /elastic-ips` (`ec2:DescribeAddresses`), `POST /elastic-ips` (`ec2:AllocateAddress`, `domain`: `vpc` | `standard`), `POST /elastic-ips/{allocation_id}/associate` (`ec2:AssociateAddress`), `POST /elastic-ips/{allocation_id}/disassociate` (`ec2:DisassociateAddress`), `DELETE /elastic-ips/{allocation_id}` (`ec2:ReleaseAddress`)
- `GET /placement-groups` (`ec2:DescribePlacementGroups`; SQLite `ec2_placement_groups`, **per-ARN filtered**), `POST /placement-groups` (`ec2:CreatePlacementGroup`; `strategy`: `cluster` | `spread` | `partition`, strict name validation, `409` on duplicate), `DELETE /placement-groups/{group_name}` (`ec2:DeletePlacementGroup`)
- `GET /key-pairs`, `POST /key-pairs`, `DELETE /key-pairs/{key_name}`
- `GET /network-interfaces` (`ec2:DescribeNetworkInterfaces`), `POST /network-interfaces` (`ec2:CreateNetworkInterface`), `POST /network-interfaces/{eni_id}/attach` (`ec2:AttachNetworkInterface`), `POST /network-interfaces/{eni_id}/detach` (`ec2:DetachNetworkInterface`), `DELETE /network-interfaces/{eni_id}` (`ec2:DeleteNetworkInterface`)

## ELBv2 (`/api/services/elbv2`) — *Modeled*
Uses `_ELB_PROTOCOL = Literal["HTTP", "HTTPS", "TCP", "TLS", "UDP", "TCP_UDP", "GENEVE"]`, strict 1–32 char name validation, and `_validate_elbv2_arn` (validates region, account `123456789012`, and resource kind prefix).
- `GET /load-balancers` (`elasticloadbalancing:DescribeLoadBalancers`)
- `POST /load-balancers` (`elasticloadbalancing:CreateLoadBalancer`; `type`: `application` | `network` | `gateway`, `scheme`: `internet-facing` | `internal`)
- `DELETE /load-balancers?loadBalancerArn=` (`elasticloadbalancing:DeleteLoadBalancer`)
- `POST /load-balancers/listeners` (`elasticloadbalancing:CreateListener`; `loadBalancerArn`, `protocol`, `port`, `targetGroupArn`)
- `GET /load-balancers/listeners?loadBalancerArn=` and `GET /load-balancers/{lb_arn:path}/listeners` (`elasticloadbalancing:DescribeListeners`)
- `DELETE /load-balancers/listeners?listenerArn=` (`elasticloadbalancing:DeleteListener`)
- `GET /target-groups` (`elasticloadbalancing:DescribeTargetGroups`)
- `POST /target-groups` (`elasticloadbalancing:CreateTargetGroup`; `targetType`: `instance` | `ip` | `lambda`; `vpcId`/`protocol`/`port` optional when `targetType == "lambda"`, required otherwise)
- `DELETE /target-groups?targetGroupArn=` (`elasticloadbalancing:DeleteTargetGroup`)
- `GET /target-groups/health?targetGroupArn=` (`elasticloadbalancing:DescribeTargetHealth`)
- `POST /target-groups/targets/register` (`elasticloadbalancing:RegisterTargets`)
- `POST /target-groups/targets/deregister` (`elasticloadbalancing:DeregisterTargets`)

## Auto Scaling (`/api/services/autoscaling`) — *Modeled*
- `GET /groups` (`autoscaling:DescribeAutoScalingGroups`; order-preserving AZ dedupe via `dict.fromkeys`)
- `POST /groups` (`autoscaling:CreateAutoScalingGroup`; requires `launchTemplateId` or `launchTemplateName`, validates `minSize <= desiredCapacity <= maxSize`, strict name validation)
- `PUT /groups/{name}` (`autoscaling:UpdateAutoScalingGroup`; merges omitted fields with existing Moto ASG before validating `minSize <= desiredCapacity <= maxSize`)
- `DELETE /groups/{name}?forceDelete=true` (`autoscaling:DeleteAutoScalingGroup`)

## KMS (`/api/services/kms`)
- `GET /keys`, `POST /keys`
- `PUT /keys/{key_id}/policy` (root recovery override enabled)
- `POST /keys/{key_id}/toggle` (`kms:EnableKey` has root recovery override; **`kms:DisableKey` has no root recovery override**)
- `POST /keys/{key_id}/encrypt`, `POST /keys/{key_id}/decrypt`

## Lambda (`/api/services/lambda`) — *Modeled*
- `GET /dashboard` — Region dashboard (`lambda:ListFunctions`, plus secondary fail-closed `_can_lambda_secondary` gating returning `layersCount: number | null` and `eventSourceMappingsCount: number | null` for `lambda:ListLayers` / `lambda:ListEventSourceMappings`). Returns runtime distribution and **metadata-only** `recentInvocations` from `get_lambda_invocation_summary` (no `requestPayload`, `responsePayload`, or `logOutput`).
- `GET /blueprints` — Returns the 4 starter blueprints (`python-hello-api`, `python-sqs-consumer`, `nodejs-hello-http`, `python-error-demo`).
- `GET /functions` — Lists functions in active region (`lambda:ListFunctions`)
- `GET /functions/{function_name}` — Returns metadata, `codeSummary` (with `sourceCode`, `executionMode: "simulated"`), and recent invocations (`lambda:GetFunction`)
- `POST /functions` — Creates function in Moto (builds in-memory ZIP via `_normalize_zip_filename` blocking traversal) and saves source in SQLite `lambda_sources`. Enforces `lambda:CreateFunction` **and `iam:PassRole`** (`_ROLE_ARN_RE.fullmatch`); accepts optional `architectures` (`x86_64` | `arm64`), `description` (`<=512`), `timeout` (`1..900`), `memorySize` (`128..10240`).
- `PUT /functions/{function_name}/configuration` — Updates description, runtime, handler, roleArn (enforces `iam:PassRole` when provided), timeout (`1..900`), memorySize (`128..10240`), environment (`lambda:UpdateFunctionConfiguration`)
- `PUT /functions/{function_name}/code` — Replaces ZIP package (validated via `_normalize_zip_filename`) and updates SQLite `lambda_sources` (`lambda:UpdateFunctionCode`)
- `DELETE /functions/{function_name}` — Deletes Moto function and SQLite `lambda_sources` + `lambda_invocations` (`lambda:DeleteFunction`)
- `POST /functions/{function_name}/invoke` — Body `{ "payload", "invocationType": "RequestResponse" | "Event" | "DryRun" }`. Runs static Python AST check (`_inspect_python_handler`, **no Docker runtime, no host `exec()`**), supports `_simulateError` test key, records synthetic CloudWatch-style logs to SQLite `lambda_invocations` (`lambda:InvokeFunction`). **`DryRun` returns HTTP `204` with empty body.**
- `GET /functions/{function_name}/invocations?limit=20` — Lists recent simulated invocations (`lambda:GetFunction`)
- `GET /functions/{function_name}/versions` — Lists published versions (`lambda:ListVersionsByFunction`)
- `POST /functions/{function_name}/versions` — Publishes immutable version (`{ "description" }`, `lambda:PublishVersion`)
- `GET /functions/{function_name}/aliases` — Lists aliases (`lambda:ListAliases`)
- `POST /functions/{function_name}/aliases` — Creates alias (`{ "name", "functionVersion", "description" }`, `lambda:CreateAlias`)
- `PUT /functions/{function_name}/aliases/{alias_name}` — Updates alias (`lambda:UpdateAlias`)
- `DELETE /functions/{function_name}/aliases/{alias_name}` — Deletes alias (`lambda:DeleteAlias`)
- `GET /functions/{function_name}/url` — Returns Function URL config or `200 { configured: false, ... }` (`lambda:GetFunctionUrlConfig`)
- `PUT /functions/{function_name}/url` — Upserts Function URL config (`authType`: `NONE` | `AWS_IAM`, strict typed `cors: FunctionUrlCorsConfig` with `extra="forbid"`). Pre-checks `CreateFunctionUrlConfig` OR `UpdateFunctionUrlConfig` before probing Moto, re-raises non-`NotFound` errors, and works around Moto 5.x ignoring empty `cors: {}` via delete+recreate (regenerates URL UUID on clear).
- `DELETE /functions/{function_name}/url` — Deletes Function URL config (`lambda:DeleteFunctionUrlConfig`)
- `GET /functions/{function_name}/policy` — Returns resource-based policy JSON & statements or `200 { hasPolicy: false, statements: [] }` (`lambda:GetPolicy`)
- `POST /functions/{function_name}/policy/statements` — Adds permission statement (`AddPermissionReq` strict allowlists for `action`, `principal`, `sourceArn`; pre-checks duplicates and returns HTTP **`409`**; `lambda:AddPermission`). *Note: stored/displayed as metadata only (not yet collected in `iam_collector.py`).*
- `DELETE /functions/{function_name}/policy/statements/{statement_id}` — Removes permission statement (`lambda:RemovePermission`)
- `GET /functions/{function_name}/concurrency` — Gets reserved concurrency (`lambda:GetFunctionConcurrency`)
- `PUT /functions/{function_name}/concurrency` — Sets reserved concurrency (`0..1000`, `lambda:PutFunctionConcurrency`)
- `DELETE /functions/{function_name}/concurrency` — Removes reserved concurrency (`lambda:DeleteFunctionConcurrency`)
- `GET /functions/{function_name}/tags` — Lists tags (`lambda:ListTags`)
- `PUT /functions/{function_name}/tags` — Syncs tags (pre-checks `lambda:ListTags`, enforces `lambda:TagResource` / `lambda:UntagResource` as needed)
- `GET /layers` — Lists layers (`lambda:ListLayers`)
- `GET /layers/{layer_name}/versions` — Lists layer versions (`lambda:ListLayerVersions`)
- `POST /layers` — Publishes layer version with safe relative POSIX zip path (`_normalize_zip_filename`, blocks traversal with `400`; `lambda:PublishLayerVersion`)
- `DELETE /layers/{layer_name}/versions/{version_number}` — Deletes layer version (`version_number >= 1`, `lambda:DeleteLayerVersion`)
- `GET /event-source-mappings?functionName=` — Lists event source mappings (`lambda:ListEventSourceMappings`)
- `POST /event-source-mappings` — Creates SQS/DynamoDB/Kinesis ESM (`batchSize`: `1..1000`, `enabled`, region-pinned `_ESM_ARN_RE` validation; `lambda:CreateEventSourceMapping`)
- `PUT /event-source-mappings/{esm_uuid}` — Updates `enabled` / `batchSize` (`lambda:UpdateEventSourceMapping`)
- `DELETE /event-source-mappings/{esm_uuid}` — Deletes event source mapping (`lambda:DeleteEventSourceMapping`)

## DynamoDB (`/api/services/dynamodb`) — *Live*
- `GET /overview` — Returns `{ region, tablesCount, backupsCount }` (`dynamodb:ListTables` on `*`; secondary `dynamodb:ListBackups` gated, `backupsCount: null` when denied)
- `GET /tables` — Lists tables (`dynamodb:ListTables` on `*`; secondary `dynamodb:DescribeTable` gated per table ARN, returning `{"tableName": n}` only when denied)
- `GET /tables/{table_name}`, `POST /tables` (partitionKey, optional sortKey, `PAY_PER_REQUEST`/`PROVISIONED`, optional `globalSecondaryIndexes`, optional `tags` max 50 w/ `dynamodb:TagResource` pre-check & CloudTrail log), `DELETE /tables/{table_name}`
- `PUT /tables/{table_name}/capacity` — Updates `billingMode` (`PAY_PER_REQUEST` | `PROVISIONED`) and throughput (`dynamodb:UpdateTable`)
- `PUT /tables/{table_name}/streams` — Enables/disables stream with `streamViewType` (`KEYS_ONLY`, `NEW_IMAGE`, `OLD_IMAGE`, `NEW_AND_OLD_IMAGES`; `dynamodb:UpdateTable`)
- `GET /tables/{table_name}/ttl` (`dynamodb:DescribeTimeToLive`), `PUT /tables/{table_name}/ttl` (`enabled`, `attributeName`; `dynamodb:UpdateTimeToLive`)
- `GET /tables/{table_name}/backups-config` (`dynamodb:DescribeContinuousBackups`), `PUT /tables/{table_name}/pitr` (`enabled`; `dynamodb:UpdateContinuousBackups`)
- `POST /tables/{table_name}/indexes` — Creates GSI (`indexName`, `partitionKey`, optional `sortKey`, `projectionType`: `ALL` | `KEYS_ONLY`; merges existing `AttributeDefinitions` for Moto `5.2.7` restore compatibility; `dynamodb:UpdateTable`)
- `DELETE /tables/{table_name}/indexes/{index_name}` — Deletes GSI (`dynamodb:UpdateTable`)
- `GET /backups?tableName=` (`dynamodb:ListBackups`), `POST /backups` (`tableName`, `backupName`; `dynamodb:CreateBackup`), `DELETE /backups?backupArn=` (`dynamodb:DeleteBackup`)
- `POST /backups/restore` — Restores backup (`backupArn`, `targetTableName`; dual `dynamodb:RestoreTableFromBackup` check on both backup ARN and target table ARN)
- `GET /tables/{table_name}/policy` (`dynamodb:GetResourcePolicy`), `PUT /tables/{table_name}/policy` (pre-parse `256 KB` cap, `allow_nan=False`; `dynamodb:PutResourcePolicy`), `DELETE /tables/{table_name}/policy` (`dynamodb:DeleteResourcePolicy`)
- `POST /partiql` — Executes single PartiQL statement parsed via single-pass lexer (`_tokenize_partiql`, `_extract_table_from_tokens`; max `8192` chars) with exact `dynamodb:PartiQLSelect` / `PartiQLInsert` / `PartiQLUpdate` / `PartiQLDelete` enforcement on target table ARN
- `GET /tables/{table_name}/tags` (`dynamodb:ListTagsOfResource`)
- `PUT /tables/{table_name}/tags` (`tags` array max 50; `dynamodb:ListTagsOfResource`, `dynamodb:TagResource`, `dynamodb:UntagResource`)
- `POST /tables/{table_name}/scan` — Body `{ "limit", "filterExpression", "expressionAttributeNames", "expressionAttributeValues", "isRaw" }`
- `POST /tables/{table_name}/query` — Body supports `keyConditionExpression` or `partitionKeyName`/`partitionKeyValue` (+ optional sortKey, `indexName`, `scanIndexForward`, `isRaw`)
- `POST /tables/{table_name}/items` — Put item (`{ "item", "isRaw" }`) with Python↔AttributeValue conversion
- `POST /tables/{table_name}/items/delete` — Delete item by key (`{ "key", "isRaw" }`)

## API Gateway (`/api/services/apigateway`) — *Modeled*
- `GET /apis`, `GET /apis/{api_id}`, `POST /apis` (`name`, `description`, `endpointType`), `DELETE /apis/{api_id}`
- `POST /apis/{api_id}/resources` (`parentId`, `pathPart`), `DELETE /apis/{api_id}/resources/{resource_id}`
- `PUT /apis/{api_id}/resources/{resource_id}/methods/{http_method}` (`authorizationType`, `apiKeyRequired`, `statusCode`)
- `PUT /apis/{api_id}/resources/{resource_id}/methods/{http_method}/integration` (`type`: `MOCK` | `AWS` | `AWS_PROXY` | `HTTP` | `HTTP_PROXY`, `uri`, `integrationHttpMethod`, `statusCode`, `responseBody`, `responseHeaders`)
- `POST /apis/{api_id}/deployments` (`stageName`, `description`) — returns generated `invokeUrl`
- `POST /apis/{api_id}/test-invoke` — Local simulated test-invoke working around Moto `5.2.7` `NotImplementedError`:
  - `MOCK`: evaluates `requestTemplates` / `responseTemplates` / `responseParameters` locally.
  - `AWS` / `AWS_PROXY`: invokes target simulated Lambda via `invoke_lambda_simulated()`.
  - `HTTP` / `HTTP_PROXY`: returns strictly simulated JSON (**zero outbound HTTP calls, preventing SSRF**).

## SQS (`/api/services/sqs`) — *Live*
- `GET /queues?prefix=` (secondary read `sqs:GetQueueAttributes` gated per queue ARN; returns `null` for restricted attribute fields when denied)
- `GET /queues/{queue_name}` (validates `{queue_name}`)
- `POST /queues` (`queueName`, `fifo`, `contentBasedDeduplication`, `visibilityTimeout` `0..43200`, `messageRetentionPeriod` `60..1209600`, `delaySeconds` `0..900`, `receiveMessageWaitTimeSeconds` `0..20`, `deadLetterQueueArn`, `maxReceiveCount` `1..1000`, `policy` JSON object/string ≤ 256 KB, `tags` — pre-checks `sqs:TagQueue` & records CloudTrail `TagQueue` when present; returns `400` on out-of-range values or trimmed duplicate tag keys)
- `PUT /queues/{queue_name}` (`sqs:SetQueueAttributes` — updates `visibilityTimeout`, `messageRetentionPeriod`, `delaySeconds`, `receiveMessageWaitTimeSeconds`, `deadLetterQueueArn`, `maxReceiveCount`, `policy`)
- `DELETE /queues/{queue_name}`
- `GET /queues/{queue_name}/tags` (`sqs:ListQueueTags`) & `PUT /queues/{queue_name}/tags` (validates trimmed duplicate tag keys; diffs & enforces `sqs:TagQueue` / `sqs:UntagQueue`)
- `GET /queues/{queue_name}/dead-letter-sources` (`sqs:ListDeadLetterSourceQueues`)
- `POST /queues/{queue_name}/messages` (`messageBody`, `messageAttributes`, `delaySeconds`, `messageGroupId`, `messageDeduplicationId`)
- `GET /queues/{queue_name}/messages?maxMessages=10&visibilityTimeout=0&delete=false` (peek when `delete=false`, consumes when `delete=true` enforcing `sqs:DeleteMessage`)
- `POST /queues/{queue_name}/messages/delete` (`receiptHandle`)
- `POST /queues/{queue_name}/purge`

## SNS (`/api/services/sns`) — *Live*
- `GET /overview` (topic count + secondary IAM-gated `subscriptionsCount` and `platformAppsCount`, returning `null` when denied)
- `GET /topics` (secondary reads `sns:GetTopicAttributes` & `sns:ListSubscriptionsByTopic` gated per topic ARN; returns `null` for denied fields)
- `GET /topics/{topic_name}` (validates `{topic_name}`)
- `POST /topics` (`name`, `displayName`, `fifo`, `kmsMasterKeyId`, `policy` JSON object/string ≤ 256 KB, `tags` — pre-checks `sns:TagResource` & records CloudTrail `TagResource` when present; validates trimmed duplicate tag keys)
- `PUT /topics/{topic_name}` (`sns:SetTopicAttributes` — updates `displayName`, `policy`, `deliveryPolicy`, `kmsMasterKeyId`)
- `DELETE /topics/{topic_name}`
- `GET /topics/{topic_name}/tags` (`sns:ListTagsForResource`) & `PUT /topics/{topic_name}/tags` (validates trimmed duplicate tag keys; diffs & enforces `sns:TagResource` / `sns:UntagResource`)
- `GET /subscriptions` (global regional `sns:ListSubscriptions`)
- `GET /subscriptions/attributes?subscriptionArn=` (`sns:GetSubscriptionAttributes` — returns `filterPolicy`, `rawMessageDelivery`, `attributes`)
- `PUT /subscriptions/attributes` (`sns:SetSubscriptionAttributes` — `subscriptionArn`, `filterPolicy` JSON object/string ≤ 256 KB, `rawMessageDelivery` bool)
- `POST /topics/{topic_name}/subscriptions` (`protocol`, `endpoint` — supports SQS queue ARNs for fan-out)
- `POST /subscriptions/unsubscribe` (`subscriptionArn`)
- `POST /topics/{topic_name}/publish` (`message`, `subject`, `messageAttributes`, `messageGroupId`, `messageDeduplicationId`)
- `GET /platform-applications` (`sns:ListPlatformApplications` — strips `PlatformCredential` & `PlatformPrincipal`, returns `hasCredential` boolean)
- `POST /platform-applications` (`sns:CreatePlatformApplication` — `name`, `platform`, `platformCredential`, optional `platformPrincipal`; omits credentials from response & CloudTrail)
- `DELETE /platform-applications?platformApplicationArn=` (`sns:DeletePlatformApplication`)

## EventBridge (`/api/services/events`) — *Live*
- `GET /buses`
- `GET /rules?eventBusName=default`, `GET /rules/{rule_name}?eventBusName=default`, `POST /rules` (`name`, `eventBusName`, `description`, `eventPattern`, `scheduleExpression`, `state`), `DELETE /rules/{rule_name}?eventBusName=default` (removes targets first)
- `POST /rules/{rule_name}/enable?eventBusName=default`, `POST /rules/{rule_name}/disable?eventBusName=default`
- `GET /rules/{rule_name}/targets?eventBusName=default`, `POST /rules/{rule_name}/targets` (`targets`, `eventBusName`), `POST /rules/{rule_name}/targets/remove` (`ids`, `eventBusName`)
- `POST /events` (`entries`) — Evaluates local JSON event patterns (`prefix`, `exists`, `anything-but`) on `ENABLED` rules and dispatches to SQS, SNS (including SNS→SQS fan-out via Moto), and simulated Lambda (`invocation_type="Event"`), working around Moto `5.2.7` `Rule.send_to_targets` `NotImplementedError` while avoiding duplicate SQS delivery.

## CloudWatch (`/api/services/cloudwatch`) — *Live*
- **Overview & Dashboards (Wave 13):**
  - `GET /overview` (`cloudwatch:DescribeAlarms` primary; returns `{ region, alarms: { total, ok, alarm, insufficientData }, dashboardsCount, logGroupsCount, metricNamespacesCount, recentAlarms }` with secondary counts `null` when denied)
  - `GET /dashboards?prefix=` (`cloudwatch:ListDashboards`; regionless ARN `arn:aws:cloudwatch::123456789012:dashboard/*`)
  - `GET /dashboards/{dashboard_name}` (`cloudwatch:GetDashboard`; returns `dashboardBody` + `rawBody`; `404` if missing)
  - `PUT /dashboards/{dashboard_name}` (`cloudwatch:PutDashboard`; body `{ dashboardBody: dict | str }`, name regex `^[a-zA-Z0-9_-]{1,255}$`, max **`256 KB`**, rejects invalid JSON/non-object with `400`)
  - `DELETE /dashboards/{dashboard_name}` (`cloudwatch:DeleteDashboards`; `404` if missing)
- **Logs:**
  - `GET /log-groups?prefix=` (`logs:DescribeLogGroups`; enriches `metricFilterCount` via `describe_metric_filters` when Moto returns `0` and caller has `logs:DescribeMetricFilters`)
  - `POST /log-groups` (`logGroupName`, optional `retentionInDays`; `logs:CreateLogGroup` + `logs:PutRetentionPolicy` when `retentionInDays` is provided; validates against AWS retention day allowlist)
  - `PUT /log-groups/retention` (`logGroupName`, `retentionInDays: int | null`; `logs:PutRetentionPolicy` when set, `logs:DeleteRetentionPolicy` when `null`)
  - `DELETE /log-groups?logGroupName=` and `DELETE /log-groups/{log_group_name:path}` (`logs:DeleteLogGroup`)
  - `GET /log-groups/streams?logGroupName=&prefix=&limit=50` (`logs:DescribeLogStreams`)
  - `POST /log-groups/streams` (`logGroupName`, `logStreamName`; `logs:CreateLogStream`)
  - `DELETE /log-groups/streams?logGroupName=&logStreamName=` (`logs:DeleteLogStream`)
  - `POST /log-groups/events` (`logGroupName`, `logStreamName`, `events` max `1000`; `logs:PutLogEvents`)
  - `GET /log-groups/events?logGroupName=&logStreamName=&limit=100&startFromHead=true` (`logs:GetLogEvents`)
  - `GET /log-groups/filter?logGroupName=&filterPattern=&logStreamName=&limit=100` (`logs:FilterLogEvents`; applies substring consistency filter when `filterPattern` is non-empty)
  - `GET /log-groups/filter-events?logGroupName=&filterPattern=&logStreamName=&limit=100&startTime=&endTime=` (`logs:FilterLogEvents`, `limit` `1..500`, returns `eventId`, `logStreamName`, `timestamp`, `ingestionTime`, `message`; validates `startTime <= endTime`)
  - `GET /log-groups/metric-filters?logGroupName=` (`logs:DescribeMetricFilters`)
  - `POST /log-groups/metric-filters` (`logGroupName`, `filterName`, `filterPattern`, `metricNamespace`, `metricName`, `metricValue`; `logs:PutMetricFilter`)
  - `DELETE /log-groups/metric-filters?logGroupName=&filterName=` (`logs:DeleteMetricFilter`)
  - `GET /log-groups/subscription-filters?logGroupName=` (`logs:DescribeSubscriptionFilters`)
  - `GET /log-groups/tags?logGroupName=` (`logs:ListTagsLogGroup`)
  - `PUT /log-groups/tags` (`logGroupName`, `tags: [{ Key, Value }]` max `50`; rejects whitespace/duplicate keys `400`, enforces `logs:ListTagsLogGroup` before diffing, calls `logs:UntagLogGroup`/`logs:TagLogGroup` only when non-empty)
- **Logs Insights (Wave 13):**
  - `POST /insights/query` (`logGroupNames` `1..20`, `queryString` `1..10000`, `startTime`, `endTime`; enforces `logs:StartQuery` per normalized log-group ARN; persists query ownership in SQLite `cw_insights_queries`)
  - `GET /insights/query/{query_id}` (`logs:GetQueryResults` + per-log-group `logs:StartQuery` isolation from `cw_insights_queries`, or `logs:StartQuery` fallback when `rec is None` for non-root callers; maps missing Moto query to clean `404`)
- **Metrics:**
  - `GET /metrics?namespace=&metricName=` (`cloudwatch:ListMetrics`)
  - `POST /metrics` (`namespace`, `metricData` max `1000`; `cloudwatch:PutMetricData`)
  - `GET /metrics/statistics?namespace=&metricName=&startTime=&endTime=&period=60&statistics=&dimensions=` (`cloudwatch:GetMetricStatistics`)
- **Alarms:**
  - `GET /alarms?alarmNamePrefix=&stateValue=` (`OK` | `ALARM` | `INSUFFICIENT_DATA`; `cloudwatch:DescribeAlarms`)
  - `POST /alarms` (`alarmName`, `metricName`, `namespace`, `statistic`, `period`, `evaluationPeriods`, `threshold`, `comparisonOperator`, `alarmDescription`, `unit`, `dimensions`, `actionsEnabled`, `alarmActions`, `okActions`, `treatMissingData`; `cloudwatch:PutMetricAlarm`)
  - `POST /alarms/delete` (`alarmNames` — enforces per-alarm `cloudwatch:DeleteAlarms`)
  - `DELETE /alarms/{alarm_name}` (`cloudwatch:DeleteAlarms`)
  - `POST /alarms/{alarm_name}/state` (`stateValue`: `OK` | `ALARM` | `INSUFFICIENT_DATA`, `stateReason`; `cloudwatch:SetAlarmState`; secondary `DescribeAlarms` gating before refresh)
  - `GET /alarms/{alarm_name}/tags` (`cloudwatch:ListTagsForResource`)
  - `PUT /alarms/{alarm_name}/tags` (`tags: [{ Key, Value }]` max `50`; rejects whitespace/duplicate keys `400`, enforces `cloudwatch:ListTagsForResource` before diffing, calls `cloudwatch:UntagResource`/`cloudwatch:TagResource` only when non-empty)

## Secrets Manager (`/api/services/secretsmanager`) — *Live*
- `GET /secrets?includePlannedDeletion=false` (`secretsmanager:ListSecrets`)
- `GET /secrets/detail?secretId=` (`secretsmanager:DescribeSecret`)
- `GET /secrets/value?secretId=&versionId=&versionStage=` — Explicit secret reveal (`secretsmanager:GetSecretValue`); never logs `SecretString` or `SecretBinary` to CloudTrail (`revealed: true` marker only)
- `POST /secrets` (`name`, `description`, `secretString` | `secretKeyValues`, optional `kmsKeyId`, `tags`; `secretsmanager:CreateSecret`)
- `PUT /secrets/value` (`secretId`, `secretString` | `secretKeyValues`; `secretsmanager:PutSecretValue`)
- `POST /secrets/rotate` (`secretId`, optional `automaticallyAfterDays`; `secretsmanager:RotateSecret`) — sets `RotateImmediately=False` to simulate rotation without invoking an external Lambda
- `DELETE /secrets?secretId=&forceDelete=false&recoveryWindowInDays=7` (`secretsmanager:DeleteSecret`)

## Systems Manager Parameter Store (`/api/services/ssm`) — *Live*
- `GET /parameters?prefix=&path=&recursive=true&withDecryption=false` — Uses `ssm:DescribeParameters` (prefix/list mode) or `ssm:GetParametersByPath` (when `path` is set)
- `GET /parameters/value?name=&withDecryption=false` (`ssm:GetParameter`)
- `GET /parameters/history?name=&withDecryption=false` (`ssm:GetParameterHistory`)
- `PUT /parameters` and `POST /parameters` (`name`, `value`, `type`: `String` | `StringList` | `SecureString`, `description`, `overwrite`, optional `keyId`, `tier`; `ssm:PutParameter` — never logs values to CloudTrail)
- `DELETE /parameters?name=` (`ssm:DeleteParameter`)
- **`SecureString` masking:** Returns `"[encrypted]"` whenever `withDecryption=false` (`_mask_if_encrypted` prevents Moto `5.2.7`'s `kms:<key>:<value>` plaintext leak).
- **`kms:Decrypt` enforcement:** When `withDecryption=true` targets a `SecureString` encrypted with a CMK (any `keyId` other than `alias/aws/ssm`), enforces `kms:Decrypt` on the resolved KMS key ARN in addition to `ssm:Get*`.

## CloudFormation (`/api/services/cloudformation`) — *Live*
Names and ARNs are validated with `_CFN_NAME_RE` (`^[a-zA-Z][-a-zA-Z0-9]{0,127}$`), `_validate_cfn_arn`, and `_validate_stack_ref`.
- `POST /templates/validate` (`templateBody`; `cloudformation:ValidateTemplate`)
- `GET /stacks?status=active|all|deleted` (`cloudformation:ListStacks`)
- `GET /stacks/{stack_name}?stackId=` (`cloudformation:DescribeStacks`, `DescribeStackResources`, `DescribeStackEvents`)
- `POST /stacks` (`stackName`, `templateBody`, `parameters`, `capabilities`, `tags`, `disableRollback`; `cloudformation:CreateStack`)
- `PUT /stacks/{stack_name}` (`templateBody`, `parameters`, `capabilities`; `cloudformation:UpdateStack`)
- `DELETE /stacks/{stack_name}` (`cloudformation:DeleteStack`)
- **Change sets (Wave 12):**
  - `GET /stacks/{stack_name}/change-sets` (`cloudformation:ListChangeSets`; filters summaries explicitly with `_changeset_matches_stack` because Moto `5.2.7` ignores `StackName`)
  - `POST /stacks/{stack_name}/change-sets` (`cloudformation:CreateChangeSet`; `changeSetName`, `templateBody`, `description`, `parameters: ChangeSetParam[]` [`max_length=100`], `capabilities`, `changeSetType`: `CREATE` | `UPDATE`)
  - `GET /stacks/{stack_name}/change-sets/{change_set_name}` (`cloudformation:DescribeChangeSet`; returns `changes[]` diff list; cross-stack mismatch returns `404`)
  - `POST /stacks/{stack_name}/change-sets/{change_set_name}/execute` (`cloudformation:ExecuteChangeSet`; pre-checks existence & ownership → `404` to avoid Moto `5.2.7` `UnboundLocalError`)
  - `DELETE /stacks/{stack_name}/change-sets/{change_set_name}` (`cloudformation:DeleteChangeSet`; pre-checks existence & ownership → `404` to avoid Moto `5.2.7` `UnboundLocalError`)
- **StackSets (Wave 12):**
  - `GET /stacksets?status=ACTIVE|DELETED` (`cloudformation:ListStackSets`)
  - `GET /stacksets/{stack_set_name}` (`cloudformation:DescribeStackSet`)
  - `POST /stacksets` (`cloudformation:CreateStackSet`; `stackSetName`, `description`, `templateBody`, `capabilities`)
  - `DELETE /stacksets/{stack_set_name}` (`cloudformation:DeleteStackSet`; pre-checks existence → `404` because Moto `5.2.7` returns `200` on missing StackSet)
- **Exports (Wave 12):**
  - `GET /exports` (`cloudformation:ListExports`)
- **Safe YAML parser (`_CfnSafeLoader`):** Subclasses `yaml.SafeLoader`, enforces a **`256 KB`** (`262144` bytes) max template size, accepts CloudFormation intrinsic short tags (`!Ref`, `!Sub`, `!GetAtt`, `!Join`, `!If`, `!Select`, `!Split`, `!FindInMap`, `!Base64`, `!Equals`, `!And`, `!Or`, `!Not`, `!Condition`, `!Cidr`, `!ImportValue`, `!GetAZs`, `!Transform`), rejects unsafe YAML object tags such as `!!python/object/apply:...`, and explicitly blocks YAML anchors (`&`), aliases (`*`), and merge keys (`<<`) with HTTP `400` on both the Console API and AWS wire proxy. Also converts Moto's `"not used"` validation error into a warning rather than failing validation.
- **Wire proxy `TemplateURL` rejection:** Passing `TemplateURL` to CloudFormation wire-proxy operations returns HTTP **`400 ValidationError`** (`"TemplateURL is not supported in this local simulator; pass TemplateBody instead."`).

## Route 53 (`/api/services/route53`) — *Live (Global)*
Always evaluates IAM and executes against Moto in **`us-east-1`** (`_GLOBAL_REGION = "us-east-1"`; response includes `global: true` and `requestedRegion`). Local DNS metadata only — no live DNS server on `:53`.
- `GET /hosted-zones` (`route53:ListHostedZones`)
- `POST /hosted-zones` (`name`, `comment`, `privateZone`, optional `vpcId`, `vpcRegion`, `callerReference`; `route53:CreateHostedZone`)
- `GET /hosted-zones/{zone_id}` (`route53:GetHostedZone`, `route53:ListResourceRecordSets`)
- `GET /hosted-zones/{zone_id}/records` (`route53:ListResourceRecordSets`)
- `POST /hosted-zones/{zone_id}/records` (`action`: `CREATE` | `UPSERT` | `DELETE`, `name`, `type`: `A` | `AAAA` | `CNAME` | `TXT` | `MX` | `NS` | `SOA` | `SRV` | `PTR` | `ALIAS`, `ttl`, `values`, optional `aliasTarget`, `comment`; `route53:ChangeResourceRecordSets`)
- `DELETE /hosted-zones/{zone_id}` (`route53:DeleteHostedZone`)

## RDS (`/api/services/rds`) — *Modeled* (`23` paths)
State-modeled Amazon Aurora & RDS resources (metadata only — no live database engine/VM).
- `GET /overview` — Dashboard summary counts with secondary IAM gating
- `GET /instances` (`rds:DescribeDBInstances`)
- `GET /instances/{db_id}` (`rds:DescribeDBInstances`)
- `POST /instances` (`dbInstanceIdentifier`, `dbInstanceClass`, `engine`, `masterUsername`, `masterUserPassword` min 8 chars, `allocatedStorage` `5..65536`, `publiclyAccessible`, `storageEncrypted`, optional `kmsKeyId`, `vpcSecurityGroupIds`, `multiAz`, `engineVersion`, `dbName`, `port`, `tags`; `rds:CreateDBInstance`). **Secret redaction:** `masterUserPassword` is stripped from CloudTrail (`hasPassword: true` logged instead), never returned in API responses, and never indexed in `/api/search`.
- `PUT /instances/{db_id}` (`ModifyDBInstanceReq`: `dbInstanceClass`, `allocatedStorage`, `backupRetentionPeriod`, `deletionProtection`, `publiclyAccessible`, `multiAz`, `vpcSecurityGroupIds`, etc.; `rds:ModifyDBInstance`)
- `GET /instances/{db_id}/tags` (`rds:ListTagsForResource`)
- `PUT /instances/{db_id}/tags` (`SyncRdsTagsReq`: `tags`; `rds:ListTagsForResource`, `rds:AddTagsToResource`, `rds:RemoveTagsFromResource`)
- `POST /instances/{db_id}/start` (`rds:StartDBInstance`)
- `POST /instances/{db_id}/stop` (`rds:StopDBInstance`)
- `POST /instances/{db_id}/reboot` (`rds:RebootDBInstance`)
- `DELETE /instances/{db_id}?skipFinalSnapshot=true&finalDBSnapshotIdentifier=` (`rds:DeleteDBInstance`; returns HTTP `400` if `skipFinalSnapshot=false` without `finalDBSnapshotIdentifier`)
- `GET /clusters` (`rds:DescribeDBClusters`)
- `POST /clusters` (`CreateDBClusterReq`: `dbClusterIdentifier`, `engine` default `aurora-postgresql`, optional `engineVersion`, `masterUsername`, `masterUserPassword` min 8 chars, optional `databaseName`, `storageEncrypted`, `deletionProtection`, `tags`; `rds:CreateDBCluster`)
- `DELETE /clusters/{cluster_id}` (`rds:DeleteDBCluster`)
- `GET /snapshots?dbInstanceIdentifier=` (`rds:DescribeDBSnapshots`; validates `dbInstanceIdentifier` when supplied)
- `POST /snapshots` (`dbSnapshotIdentifier`, `dbInstanceIdentifier`, optional `tags`; dual DB+snapshot ARN enforcement for `rds:CreateDBSnapshot`)
- `POST /snapshots/{snapshot_id}/copy` (`CopySnapshotReq`: `targetDBSnapshotIdentifier`, `copyTags`, optional `tags`; `_normalize_snapshot_arn` cross-region dual `(src_arn, src_reg)` + `(target_arn, target_reg)` IAM check for `rds:CopyDBSnapshot`)
- `POST /snapshots/{snapshot_id}/restore` (`RestoreSnapshotReq`: `dbInstanceIdentifier`, optional `dbInstanceClass`, `dbSubnetGroupName`, `publiclyAccessible`, `multiAz`; dual snapshot+DB ARN check for `rds:RestoreDBInstanceFromDBSnapshot`)
- `DELETE /snapshots/{snapshot_id}` (`rds:DeleteDBSnapshot`)
- `GET /subnet-groups` (`rds:DescribeDBSubnetGroups`)
- `POST /subnet-groups` (`CreateSubnetGroupReq`: `dbSubnetGroupName`, `description`, `subnetIds` min 2; `rds:CreateDBSubnetGroup`)
- `DELETE /subnet-groups/{name}` (`rds:DeleteDBSubnetGroup`)
- `GET /parameter-groups` (`rds:DescribeDBParameterGroups`)
- `POST /parameter-groups` (`CreateParameterGroupReq`: `dbParameterGroupName`, `dbParameterGroupFamily`, `description`; `rds:CreateDBParameterGroup`)
- `GET /parameter-groups/{name}/parameters` (`rds:DescribeDBParameters`)
- `PUT /parameter-groups/{name}/parameters` (`ModifyParameterGroupReq`: `parameters` `1..20`; `rds:ModifyDBParameterGroup`)
- `DELETE /parameter-groups/{name}` (`rds:DeleteDBParameterGroup`)
- `GET /proxies` (`rds:DescribeDBProxies`)
- `POST /proxies` (`CreateDBProxyReq`: `dbProxyName`, `engineFamily`, `roleArn`, `vpcSubnetIds`, optional `vpcSecurityGroupIds`, `requireTLS`; fail-closed `roleArn` validation + `iam:PassRole` pre-check before `rds:CreateDBProxy`)
- `DELETE /proxies/{name}` (`rds:DeleteDBProxy`)
- `GET /events` (`rds:DescribeEvents`)
- `GET /event-subscriptions` (`rds:DescribeEventSubscriptions`)
- `POST /event-subscriptions` (`CreateEventSubscriptionReq`: `subscriptionName`, `snsTopicArn` validated by `_SNS_ARN_RE` against `SUPPORTED_REGIONS`, optional `sourceType`, `eventCategories`, `enabled`; `rds:CreateEventSubscription`)
- `DELETE /event-subscriptions/{name}` (`rds:DeleteEventSubscription`)

## ECR (`/api/services/ecr`) — *Modeled*
Container repositories, synthetic image manifests, and validated repository policies (no live Docker registry). Supports nested repo names via `{repo_name:path}`.
- `GET /repositories` (`ecr:DescribeRepositories`)
- `POST /repositories` (`repositoryName`, `imageTagMutability`: `MUTABLE` | `IMMUTABLE`, `scanOnPush`, `encryptionType`: `AES256` | `KMS`, optional `kmsKey`; `ecr:CreateRepository`)
- `GET /repositories/{repo_name:path}/images` (`ecr:DescribeImages`)
- `POST /repositories/{repo_name:path}/images` (`imageTag`, optional `imageManifest`, `imageManifestMediaType`; `ecr:PutImage` — generates a synthetic Docker v2 manifest when `imageManifest` is omitted)
- `GET /repositories/{repo_name:path}/policy` (`ecr:GetRepositoryPolicy`)
- `PUT /repositories/{repo_name:path}/policy` (`policyText` object or JSON string; `ecr:SetRepositoryPolicy` — validates non-empty `Statement[]` with `Effect` in `Allow`/`Deny`, `Action`, and `Principal`/`NotPrincipal`)
- `DELETE /repositories/{repo_name:path}/policy` (`ecr:DeleteRepositoryPolicy`)
- `DELETE /repositories/{repo_name:path}?force=true` (`ecr:DeleteRepository`)

## ECS (`/api/services/ecs`) — *Modeled*
State-modeled clusters, task definitions, services, and tasks (no container execution).
- `GET /clusters` (`ecs:ListClusters`, `ecs:DescribeClusters`)
- `POST /clusters` (`clusterName`, optional `capacityProviders`; `ecs:CreateCluster`)
- `DELETE /clusters/{cluster_name}` (`ecs:DeleteCluster`)
- `GET /task-definitions?familyPrefix=` (`ecs:ListTaskDefinitions`)
- `POST /task-definitions` (`family`, `containerDefinitions`, `cpu`, `memory`, `requiresCompatibilities`, `networkMode`, optional `executionRoleArn`, `taskRoleArn`; `ecs:RegisterTaskDefinition`). **Moto `5.2.7` workaround:** defaults omitted/`None` container `memory`/`cpu` (from task-level values or `512`/`256`) and `essential=True` to avoid `TypeError` in Moto's `_calculate_task_resource_requirements`.
- `GET /task-definitions/{family_or_rev:path}` (`ecs:DescribeTaskDefinition`)
- `DELETE /task-definitions/{family_or_rev:path}` (`ecs:DeregisterTaskDefinition`)
- `GET /clusters/{cluster_name}/services` (`ecs:ListServices`, `ecs:DescribeServices`)
- `POST /clusters/{cluster_name}/services` (`serviceName`, `taskDefinition`, `desiredCount` `0..100`, `launchType`; `ecs:CreateService`)
- `PUT /clusters/{cluster_name}/services/{service_name}` (`desiredCount`, `taskDefinition`; `ecs:UpdateService`)
- `DELETE /clusters/{cluster_name}/services/{service_name}?force=true` (`ecs:DeleteService`)
- `GET /clusters/{cluster_name}/tasks?desiredStatus=` (`ecs:ListTasks`, `ecs:DescribeTasks`)
- `POST /clusters/{cluster_name}/tasks/run` (`taskDefinition`, `count` `1..10`, `launchType`, optional `subnets`, `assignPublicIp`; `ecs:RunTask`). **Moto `5.2.7` workaround:** auto-selects the first available EC2 subnet in the region when `launchType == "FARGATE"` and `subnets` is omitted (Moto forces `networkMode='awsvpc'`).
- `POST /clusters/{cluster_name}/tasks/stop` (`task`, `reason`; `ecs:StopTask`)

## Amazon Cognito (`/api/services/cognito`) — *Live*
User pools, app clients, users, groups, group memberships, and JWT sign-in simulation. **Secret redaction:** `_log_cog` strips any parameter key containing `password`, `secret`, `token`, or `hash` before writing to CloudTrail; none are indexed in `/api/search`.
- `GET /pools` (`cognito-idp:ListUserPools`)
- `POST /pools` (`poolName`, optional `autoVerifiedAttributes`, `policies`; `cognito-idp:CreateUserPool`)
- `GET /pools/{pool_id}` (`cognito-idp:DescribeUserPool`)
- `DELETE /pools/{pool_id}` (`cognito-idp:DeleteUserPool`)
- `GET /pools/{pool_id}/clients` (`cognito-idp:ListUserPoolClients` — never returns `clientSecret`)
- `POST /pools/{pool_id}/clients` (`clientName`, `generateSecret`, `explicitAuthFlows`; `cognito-idp:CreateUserPoolClient` — returns `clientSecret` once on creation when `generateSecret=true`, never logged to CloudTrail)
- `DELETE /pools/{pool_id}/clients/{client_id}` (`cognito-idp:DeleteUserPoolClient`)
- `GET /pools/{pool_id}/users` (`cognito-idp:ListUsers`)
- `POST /pools/{pool_id}/users` (`username`, optional `email`, `temporaryPassword`, `emailVerified`, `permanent`; `cognito-idp:AdminCreateUser`, sets `MessageAction="SUPPRESS"`; optionally calls `admin_set_user_password` when `permanent=true`)
- `POST /pools/{pool_id}/users/{username}/password` (`password`, `permanent`; `cognito-idp:AdminSetUserPassword`)
- `DELETE /pools/{pool_id}/users/{username}` (`cognito-idp:AdminDeleteUser`)
- `GET /pools/{pool_id}/groups` (`cognito-idp:ListGroups`)
- `POST /pools/{pool_id}/groups` (`groupName`, `description`, optional `precedence`; `cognito-idp:CreateGroup`)
- `DELETE /pools/{pool_id}/groups/{group_name}` (`cognito-idp:DeleteGroup`)
- `POST /pools/{pool_id}/groups/{group_name}/users` (`username`; `cognito-idp:AdminAddUserToGroup`)
- `DELETE /pools/{pool_id}/groups/{group_name}/users/{username}` (`cognito-idp:AdminRemoveUserFromGroup`)
- `POST /pools/{pool_id}/auth` (`clientId`, `username`, `password`, `authFlow`: `ADMIN_USER_PASSWORD_AUTH` | `USER_PASSWORD_AUTH`; `cognito-idp:AdminInitiateAuth`). **Moto `5.2.7` workarounds:** routes `USER_PASSWORD_AUTH` to `initiate_auth()` (Moto rejects it in `admin_initiate_auth()`) and computes HMAC-SHA256 `SECRET_HASH` server-side for confidential clients (never returned or logged). Returns decoded JWT claims (`idTokenClaims`, `accessTokenClaims`) plus `hasIdToken`/`hasAccessToken`/`hasRefreshToken` booleans rather than raw tokens (or `challengeName` / `challengeParameters` / `hasSession` when challenged, e.g. `NEW_PASSWORD_REQUIRED`).

## AWS Billing & Cost Management (`/api/services/billing`) — *Modeled (Global `us-east-1`)*
Live Moto `5.2.7` AWS Budgets & notifications paired with modeled `$0.00` Cost Explorer queries, `$0.00` monthly bills, and local SQLite billing preferences (`351` total OpenAPI paths / `536` operations).
- `GET /overview` — Fail-closed `_can_access` check for `budgets:ViewBudget` and `ce:GetCostAndUsage` with per-budget filtering (`arn:aws:budgets::123456789012:budget/{name}`), `$0.00` spend summary, and 10-row `serviceSupportMatrix` (`{ feature, status, api, notes }`).
- `GET /budgets` (`budgets:ViewBudget` on `arn:aws:budgets::123456789012:*`, plus per-budget filtering) — Lists budgets and attached notifications.
- `GET /budgets/{budget_name}` (`budgets:ViewBudget` on `budget/{budget_name}`) — Returns budget details and notifications (`404` when absent).
- `POST /budgets` (`budgets:ModifyBudget` on `budget/{budget_name}`) — Validates budget name, decimal `limitAmount` (huge-int guard), `limitUnit`, `costTypes`, optional `startDate`/`endDate` pair (`<= 731` days), and optional `notifications` (each requiring `>= 1` subscriber); handles `ParamValidationError` → `400`, `DuplicateRecordException` → `409`, and post-create `KeyError` fallback.
- `DELETE /budgets/{budget_name}` (`budgets:ModifyBudget` on `budget/{budget_name}`) — Deletes a budget (`404` when absent).
- `POST /budgets/{budget_name}/notifications` (`budgets:ModifyBudget` on `budget/{budget_name}`) — JSON body `{ notificationType, comparisonOperator, threshold, thresholdType, subscribers }`; requires non-empty `subscribers` (`EMAIL` validated by tightened `_EMAIL_RE`, or region/account-pinned `SNS` topic ARN); `ParamValidationError` → `400`, `DuplicateRecordException` → `409`.
- `DELETE /budgets/{budget_name}/notifications` (`budgets:ModifyBudget` on `budget/{budget_name}`) — JSON body `{ notificationType, comparisonOperator, threshold, thresholdType }`.
- `POST /cost-explorer/query` (`ce:GetCostAndUsage` on `arn:aws:ce:us-east-1:123456789012:*`) — Calls Moto `ce.get_cost_and_usage` (`startDate`, `endDate`, `granularity`, `metrics`, optional `groupByDimension`); returns honest `$0.00` simulator spend (`simulatedZeroCost: true`, `motoBackend: true`).
- `GET /bills` (`aws-portal:ViewBilling` on `arn:aws:aws-portal::123456789012:*`) — Returns 4-month `$0.00` billing summary and IAM-gated `activeResourcesSummary` (`s3Buckets`, `ec2Instances`, `rdsInstances`, `dynamoTables`, `sqsQueues`, `snsTopics`, `lambdaFunctions`; returns `null` per denied service).
- `GET /preferences` (`aws-portal:ViewAccount` on `arn:aws:aws-portal::123456789012:*`) — Reads local SQLite `sim_meta` key `billing_preferences_json` (`localOnly: true`).
- `PUT /preferences` (`aws-portal:ModifyAccount` on `arn:aws:aws-portal::123456789012:*`) — Persists `pdfInvoiceDelivery`, `freeTierAlerts`, `billingAlerts`, `alertEmail` (validated), and `creditSharing` in SQLite `sim_meta` (`localOnly: true`); cleared via `LIKE 'billing\_%' ESCAPE '\'` on `POST /api/reset`.

## CloudTrail (`/api/services/cloudtrail`)
- `GET /events?limit=&eventName=&eventSource=&principal=&decision=&region=&requestSource=&search=` (`cloudtrail:LookupEvents` on `*`, SQLite `cloudtrail_events`; `_redact_sensitive` strips keys matching `password`, `secret`, `token`, `hash`, `userdata`, `base32`, `seed`, `samlmetadatadocument` on both `requestParameters` and `responseElements`)
- `GET /traces?limit=&decision=&principal=` *(ungated sibling route — noted in Wave 10 LOW findings)*
- `GET /traces/{trace_id}`
- `GET /stats` *(ungated sibling route — noted in Wave 10 LOW findings)*
- `GET /trails` (`cloudtrail:DescribeTrails`), `POST /trails` (`cloudtrail:CreateTrail`), `POST /trails/{name}/logging` (`cloudtrail:StartLogging` / `StopLogging`), `DELETE /trails/{name}` (`cloudtrail:DeleteTrail`) — Modeled trail metadata stored in Moto `cloudtrail` while event history stays in SQLite.

## Scenarios (`/api/scenarios`)
- `GET /api/scenarios` — Lists all `15` declarative practice labs + active state
- `GET /api/scenarios/active` — Returns active lab, `loadedAt`, last check result, revealed hint indexes
- `POST /api/scenarios/close` — Body `{ "resetEnv": false }` (optional); closes active lab (optionally resets environment) and records `CloseScenario` in CloudTrail
- `GET /api/scenarios/{scenario_id}` — Returns briefing and objective descriptions (no solution spoilers)
- `POST /api/scenarios/{scenario_id}/load` — Full reset + seeds scenario baseline
- `POST /api/scenarios/{scenario_id}/check` — Grades every objective against live state + IAM Policy Engine
- `GET /api/scenarios/{scenario_id}/hints/{objective_id}?index=` — Progressive hint reveal
- `GET /api/scenarios/{scenario_id}/solution` — Solution notes and steps

## CloudShell WebSocket (`WS /ws/cloudshell`)
Validated strictly **before** `websocket.accept()`:
- `Origin` header must be present and in `_ALLOWED_ORIGINS` (`http://127.0.0.1:5173`, `http://localhost:5173`, `http://127.0.0.1:8080`, `http://localhost:8080`, `http://127.0.0.1:8000`, `http://localhost:8000`); otherwise closes immediately with WebSocket code **`1008`**.
- `principal` query param (defaults to `arn:aws:iam::123456789012:root`) must match `arn:aws:(iam|sts)::[0-9]{12}:(root|user/...|role/...|assumed-role/...)`; otherwise closes immediately with WebSocket code **`1008`**.
- `region` query param must be in `SUPPORTED_REGIONS` (falls back to `us-east-1`).
- Non-root principals without recoverable secret keys or active non-expired STS sessions get `NO_KEY_CONFIGURED` + warning banner (never silently escalated to Root).

Client→Server messages: raw terminal input strings, or JSON resize frame `{"type":"resize","rows":24,"cols":100}` (`rows`/`cols` clamped to `1..500`).
Server→Client messages: UTF-8 PTY output stream.

## AWS Wire-Protocol Proxy (`/*` fallback)
- **Control-path block (`_is_blocked_control_path`):** Iteratively URL-decodes paths (up to 10 passes), converts `\` to `/`, collapses duplicate slashes, runs `posixpath.normpath`, and checks `..` + `moto-api`; blocks `/moto-api` and percent-encoded/traversal variants with HTTP `403 Forbidden: use /api/reset`.
- **Header stripping:** Never honors `X-Sim-Principal-Arn`; strips `X-Sim-Principal-Arn`, `X-Sim-Region`, and hop-by-hop headers before forwarding to Moto.
- **S3-first routing (`Action=` smuggling immunity):** Determines service FIRST from SigV4 `Authorization`, `X-Amz-Target`, REST path prefix (`/2013-04-01/` for `route53`, `/2015-03-31`, `/2017-03-31/tags`, `/2017-10-31/functions`, `/2018-10-31/layers`, `/2019-09-30/functions`, `/2021-10-31/functions` for `lambda`, `/restapis` for `apigateway`), or S3 path heuristic. Rejects cross-service conflicts between SigV4, REST path prefix, `X-Amz-Target`, and query `Version` with HTTP `400 InvalidRequest`. When `service == "s3"`, query/body `Action=` parameters are **never** parsed (except rejecting `Action` + non-S3 `Version` on `/`). On non-S3 requests, duplicate `Action=` parameters return HTTP `400 InvalidParameterValue`.
- **Wave 2 wire-protocol coverage:**
  - `lambda`: REST `/2015-03-31/functions...` (`ListFunctions`, `CreateFunction`, `GetFunction`, `DeleteFunction`, `GetFunctionConfiguration`, `UpdateFunctionConfiguration`, `UpdateFunctionCode`, `Invoke`, `GetPolicy`, `AddPermission`, `RemovePermission`); `POST .../invocations` is intercepted by `invoke_lambda_simulated()` (never invokes Docker).
  - `apigateway`: REST `/restapis...` mapped to `apigateway:{GET|POST|PUT|DELETE|PATCH|HEAD}`.
  - `dynamodb`: `X-Amz-Target: DynamoDB_*` mapped to `dynamodb:{op}` on `table/{TableName}`.
  - `sqs`: `X-Amz-Target: AmazonSQS.*` or Query `Version=2012-11-05` mapped to `sqs:{op}` on queue ARN.
  - `sns`: Query `Version=2010-03-31` mapped to `sns:{op}` on topic/target/subscription ARN.
  - `events`: `X-Amz-Target: AWSEvents.*` mapped to `events:{op}` on rule/event-bus ARN.
- **Wave 3 wire-protocol coverage:**
  - `logs`: `X-Amz-Target: Logs_20140328.*` mapped to `logs:{op}` on `arn:aws:logs:{region}:{account}:log-group:{lg}[:log-stream:{ls}]` (or `*`).
  - `monitoring` (CloudWatch): **dual protocol** — JSON `X-Amz-Target: GraniteServiceVersion20100801.*` AND Query `Version=2010-08-01` mapped to `cloudwatch:{op}` on `alarm:{name}` or `*` (multi-alarm `DeleteAlarms` evaluates every `AlarmNames` / `alarmnames.member.*` entry).
  - `secretsmanager`: `X-Amz-Target: secretsmanager.*` mapped to `secretsmanager:{op}` on resolved secret ARN.
  - `ssm`: `X-Amz-Target: AmazonSSM.*` mapped to `ssm:{op}` on `arn:aws:ssm:{region}:{account}:parameter/{name}` (per-param checks for `GetParameters`). When `WithDecryption` is truthy on CMK-backed `SecureString` parameters (`_ssm_cmk_keys_for_decrypt`), also enforces `kms:Decrypt` on each resolved KMS key ARN.
  - `cloudformation`: Query `Version=2010-05-15` mapped to `cloudformation:{op}` on `arn:aws:cloudformation:{region}:{account}:stack/{name}/*`.
- **Wave 4 wire-protocol coverage:**
  - `route53`: REST XML `/2013-04-01/hostedzone...` (forced to `us-east-1`; `ListHostedZones`, `CreateHostedZone`, `GetHostedZone`, `DeleteHostedZone`, `ListResourceRecordSets`, `ChangeResourceRecordSets` on `arn:aws:route53:::hostedzone/{id}` or `*`; rejects traversal/backslash paths with `400` and unmapped sub-paths fail closed with `403`).
  - `rds`: Query `Version=2014-10-31` mapped to `rds:{op}` on `arn:aws:rds:{region}:{account}:db:{id}` or `snapshot:{id}` (wildcards when omitted).
  - `ecr`: `X-Amz-Target: AmazonEC2ContainerRegistry_V20150921.*` mapped to `ecr:{op}` on `arn:aws:ecr:{region}:{account}:repository/{repositoryName}` (or `*`).
  - `ecs`: `X-Amz-Target: AmazonEC2ContainerServiceV20141113.*` mapped to `ecs:{op}` on `service/{cluster}/{service}`, `task-definition/{td}`, `cluster/{cluster}`, or `*`.
  - `cognito-idp`: `X-Amz-Target: AWSCognitoIdentityProviderService.*` mapped to `cognito-idp:{op}` on `arn:aws:cognito-idp:{region}:{account}:userpool/{UserPoolId}` (or `*`).
- **Wave 5 wire-protocol coverage:**
  - `s3` / `s3-control`: `/v20180820/configuration/publicAccessBlock` mapped to `s3:GetAccountPublicAccessBlock` (`GET`) and `s3:PutAccountPublicAccessBlock` (`PUT`/`DELETE`) on `*`; bucket `?lifecycle` query mapped to `s3:GetLifecycleConfiguration` (`GET`) and `s3:PutLifecycleConfiguration` (`PUT`/`DELETE`).
  - `iam`: `GroupName` query/form param resolves to `arn:aws:iam::{account}:group/{groupName}`.
  - `cloudtrail`: `X-Amz-Target` containing `CloudTrail` resolves `Name` to `arn:aws:cloudtrail:{region}:{account}:trail/{Name}` (or `trail/*`).
- **Wave 7 wire-protocol coverage & hardening:**
  - `form_all` duplicate/blank rejection: Query/form parameters are parsed with `keep_blank_values=True` into `form_all`. Duplicate or blank values on resource-identifying & security-critical keys (`rolename`, `username`, `groupname`, `policyarn`, `rolearn`, `topicarn`, `targetarn`, `subscriptionarn`, `name`, `alarmname`, `stackname`, `dbsnapshotidentifier`, `dbinstanceidentifier`, `loadbalancerarn`, `targetgrouparn`, `listenerarn`, `autoscalinggroupname`, `launchtemplatename`, `launchtemplateid`, `queueurl`, `queuename`, `protocol`, `templatebody`, `externalid`, `path`, `version`, and `.member.` / `groupname.` / `groupid.` / `instanceids.member.` prefixes) return HTTP `400 InvalidParameterValue`. Singular and `.member.*` values are merged (preserving both) during multi-resource evaluation.
  - `elasticloadbalancing` (Query `Version=2015-12-01`): Maps `LoadBalancerArn`/`TargetGroupArn`/`ListenerArn` (and `.member.*`), and resolves `Name` / `names.member.*` to canonical Moto ARNs via `describe_load_balancers` / `describe_target_groups` so `--names` enforces exact-ARN explicit `Deny`. Unexpected Moto errors propagate and fail closed (`403 AccessDenied`).
  - `autoscaling` (Query `Version=2011-01-01`): Maps `AutoScalingGroupName` and `autoscalinggroupnames.member.*` to `arn:aws:autoscaling:{region}:{account}:autoScalingGroup:*:autoScalingGroupName/{name}`.
  - `ec2` Placement Groups (native XML interception): Intercepts `CreatePlacementGroup`, `DescribePlacementGroups` (supports `GroupName.*`, `GroupNames.member.*`, `GroupId.*`, `GroupIds.member.*`, and unfiltered per-ARN filtering), and `DeletePlacementGroup` against SQLite `ec2_placement_groups` with `placement-group/{name}` ARN scoping and `saxutils.escape` on XML output.
- **Wave 8 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - Added 14 singular VPC ID keys to `_RESOURCE_EXACT_KEYS` (`vpcid`, `subnetid`, `routetableid`, `internetgatewayid`, `egressonlyinternetgatewayid`, `networkaclid`, `dhcpoptionsid`, `prefixlistid`, `vpcendpointid`, `transitgatewayid`, `customergatewayid`, `vpngatewayid`, `vpnconnectionid`, `flowlogid`) and 14 corresponding plural prefixes (`vpcid.` … `flowlogid.`) to `_RESOURCE_KEY_PREFIXES`.
  - Added `_EC2_VPC_RESOURCE_MAP` (14 VPC keys + `groupid` → `security-group`) and multi-member EC2 loop so wire-proxy CLI ops enforce resource-scoped ARNs (`arn:aws:ec2:{region}:{account}:{type}/{id}`), preserving non-wildcard singular ARNs while leaving ID-less `Describe*` calls as `:*`.
- **Wave 9 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - Extended `_infer_s3_operation` for `?website`, `?encryption`, `?tagging` (bucket & object), `?logging`, `?accelerate`, `?requestpayment`, `?cors`, `?ownershipcontrols`, `?versions`, and `?uploads`.
  - Added `_infer_s3control_operation` covering `/v20180820/configuration/publicAccessBlock`, `/v20180820/accesspoint/{name}[/policy|/policyStatus]`, `/v20180820/storagelens/{config_id}[/tagging]`, `/v20180820/mrap/instances/{name}[/policy|/policyStatus]`, and `/v20180820/async-requests/mrap/{create|delete|put-policy}` (safe `defusedxml` parsing of `<Details>/<Name>` rejecting `<!DOCTYPE`/`<!ENTITY`).
  - `x-amz-account-id` checked via `getlist("x-amz-account-id")`: rejects duplicates or mismatches (`403 AccessDenied`) and missing header on `s3-control` requests (`403 AccessDenied`).
  - `_validate_and_normalize_s3_path` rejects `%2f`, `%5c`, `\`, and `..` segments (`400 InvalidURI`) and collapses `//`.
  - `_parse_s3_copy_source` rejects duplicate, malformed, or ambiguous `%2f`/`%5c`/`\`/`..` `x-amz-copy-source` headers (`400 InvalidArgument`) and appends `s3:GetObject` check on the copy source ARN.
  - Shared `check_s3_public_policy_blocked` runs strictly after IAM evaluation on `s3:PutBucketPolicy`, `s3:PutAccessPointPolicy`, and `s3:PutMultiRegionAccessPointPolicy` (`403 AccessDenied`, fail-closed).
  - Mirrors `s3_request_payment` on `GET`/`PUT ?requestPayment` XML responses (validating `Payer` via safe XML parsing) and deletes the row on `DeleteBucket`.
- **Wave 10 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - Action-gated (`act_l`) IAM parameter precedence in `_extract_resource_from_query_form`: checks `samlprovider`, `openidconnectprovider`, `virtualmfadevice`/`mfadevice`, `instanceprofile`, `accountalias` / account-summary / password-policy / credential-report, `policy`, `group`, `role`, and `user` strictly by action name so decoy `RoleName`/`UserName` params cannot hijack authorization (e.g., `DeleteSAMLProvider` with decoy `RoleName=dev-role` still evaluates `iam:DeleteSAMLProvider` on `SAMLProviderArn`).
  - Added `_is_valid_iam_path`, `_is_valid_iam_prefixed_arn`, and `_validate_iam_wire_params` (validates `Path`, `OpenIDConnectProviderArn`, `SAMLProviderArn`, `SerialNumber`, duplicate/blank `url`/`policyname`, and OIDC `https://` URL syntax without query/fragment/credentials/whitespace; fails closed with `400`).
  - Added `accountalias`, `openidconnectproviderarn`, `samlproviderarn`, `instanceprofilename`, and `virtualmfadevicename` to `_RESOURCE_EXACT_KEYS` duplicate/blank validation.
- **Wave 11 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - Extended Lambda REST prefixes with exact version checks: `/2015-03-31` (`functions`, `event-source-mappings`), `/2017-03-31/tags/{Resource}`, `/2017-10-31/functions`, `/2018-10-31/layers`, `/2019-09-30/functions`, `/2021-10-31/functions`, forwarded via normalized `norm_rest_path`.
  - Exact `len(tail)` checks across `configuration`, `code`, `invocations`, `versions`, `aliases`, `url`, `concurrency`, `policy`, `layers`, and `event-source-mappings`.
  - Fail-closed `400` on malformed, non-UTF-8, or non-object JSON bodies for `CreateFunction` and `UpdateFunctionConfiguration`; requires valid non-empty `FunctionName` (no `function:*` fallback) and strict `_ROLE_ARN_RE.fullmatch` on `Role`.
  - Enforces **`iam:PassRole`** (`extra_iam_checks`) on `CreateFunction` and `UpdateFunctionConfiguration` (when `Role` is provided).
  - Fail-closed `/2017-03-31/tags/{Resource}` ARN/region/account pinning (`arn:aws:lambda:{region}:{account}:function:{name}`).
  - Intercepted `POST .../invocations` returns HTTP **`204`** with empty body when `X-Amz-Invocation-Type: DryRun`.
- **Wave 12 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - **CloudFormation decoy bypass guards:** Added `_CFN_STACK_NAME_IGNORED_ACTIONS` (`liststacks`, `listexports`, `validatetemplate`, `gettemplatesummary`), `_CFN_STACK_SET_NAME_IGNORED_ACTIONS` (`liststacksets`), and `_CFN_CHANGESET_ACTIONS` (`createchangeset`, `describechangeset`, `executechangeset`, `deletechangeset`), plus `_is_valid_cfn_arn` (`400 ValidationError` on malformed `stack`/`stackset`/`changeSet` ARNs).
  - **Dual `stack` + `changeSet` evaluation:** When a change set operation supplies both `StackName` and `ChangeSetName`, both `stack/{name}/*` and `changeSet/{name}/*` ARNs are evaluated.
  - **`TemplateURL` & `_safe_parse_template`:** Any CloudFormation wire request with `TemplateURL` is rejected with HTTP **`400 ValidationError`**. `_safe_parse_template` now runs on `ValidateTemplate`, `CreateStack`, `UpdateStack`, `CreateChangeSet`, `CreateStackSet`, and `UpdateStackSet`.
  - **EC2/EBS decoy guards & cross-region `CopySnapshot`:** Added `_EC2_RESOURCE_ACTION_ALLOWLIST` and `_EC2_ACCOUNT_LEVEL_ACTIONS` (`enableebsencryptionbydefault`, `disableebsencryptionbydefault`, `getebsencryptionbydefault`), scoped `CreateVolume` to `volume/*`, added singular keys (`volumeid`, `snapshotid`, `sourcesnapshotid`) and plural prefixes (`volumeid.`, `snapshotid.`, `sourcesnapshotid.`), and evaluated cross-region `CopySnapshot` against both `(src_arn, src_reg)` and `(dst_arn, region)`.
- **Wave 15 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - **Action-gated `_extract_sqs_resource`:** Rejects non-string `QueueUrl`/`QueueName`, forbids `QueueUrl` on `CreateQueue`/`GetQueueUrl`, forbids `QueueName` on all other queue ops (eliminating decoy `QueueName` override), and runs `_iterative_unquote` to block double-encoded traversal (`%252e%252e`), cross-account URLs, wildcards, slashes, and whitespace.
  - **SNS XML credential redaction (`_redact_sns_platform_app_xml`):** Uses `defusedxml` on `ListPlatformApplications` and `GetPlatformApplicationAttributes` (`_SNS_REDACT_OPS`) to strip `PlatformCredential` and `PlatformPrincipal` `<entry>` elements; fails closed with HTTP `500` `InternalFailure` on malformed XML.
  - **SNS Query action gating:** Added `"endpointarn"` duplicate/blank guard (`_RESOURCE_EXACT_KEYS`), endpoint op gating (`getendpointattributes`, `setendpointattributes`, `deleteendpoint`), `_SNS_TOPIC_SCOPED_ACTIONS`, and `Publish` check rejecting both `TargetArn` and `TopicArn` (`400`).
- **Wave 16 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - **Lowercased `_DDB_MULTI_TABLE_OPS`:** `batchgetitem`, `batchwriteitem`, `transactgetitems`, `transactwriteitems` fail closed (`400`) on empty/invalid bodies and evaluate every referenced table ARN.
  - **PartiQL single-pass lexer & multi-statement enforcement:** `ExecuteStatement` parses `Statement` via `parse_partiql_statement` (`_tokenize_partiql`, `_extract_table_from_tokens`) and enforces exact `dynamodb:PartiQL*` on `table/{p_table}`. `BatchExecuteStatement` (`Statements`) and `ExecuteTransaction` (`TransactStatements`) parse every entry and append deduplicated per-statement `(action, table_arn)` checks to `extra_iam_checks`.
  - **Op-gated dual-ARN & tag enforcement:** `RestoreTableToPointInTime` requires `TargetTableName` and exactly one of `SourceTableName` or `SourceTableArn` (same account/region) and enforces both `source_arn` and `target_arn`. `RestoreTableFromBackup` enforces both `bk_arn` and `target_arn`. `CreateTable` with non-empty `Tags` appends `dynamodb:TagResource` to `extra_iam_checks`. Malformed or non-object JSON fails closed with `400`.
- **Wave 17 wire-protocol coverage & hardening (`aws_proxy.py`):**
  - **`AWSBudgetServiceGateway` (`budgets`, global `us-east-1`):** Maps write ops to `budgets:ModifyBudget` and read ops to `budgets:ViewBudget`; enforces strict `AccountId == settings.account_id`; scopes `_BUDGETS_SCOPED_OPS` (incl. `CreateBudget` `Budget.BudgetName` and `UpdateBudget` `NewBudget.BudgetName`) to `arn:aws:budgets::123456789012:budget/{name}`; requires `ResourceARN` on `_BUDGETS_TAG_OPS` (`ListTagsForResource`, `TagResource`, `UntagResource`); enforces 256 KB body cap & `parse_constant=_reject_json_constant`; filters `DescribeBudgets` responses per budget ARN (fail-closed `502` on malformed response JSON).
  - **`AWSInsightsIndexService` (`ce`, global `us-east-1`):** Maps `ce:{op}` on `arn:aws:ce:us-east-1:123456789012:*` with 256 KB body cap & strict JSON parsing (`parse_constant=_reject_json_constant`). `_json_access_denied` uses exact `tp_l == "ce"` matching (no bare `"ce"` substring match).
- **Fail-closed mapping & auth:** Unmapped requests return `403` (`AccessDenied`) / `400` (`AccessDeniedException`). Missing, inactive, expired, or unknown access keys/STS tokens resolve to `anonymous`. `sts:GetCallerIdentity` rejects `anonymous` with `403 AccessDenied`.
- **Fail-closed S3 BPA check:** `s3:PutBucketPolicy` rejects invalid policy JSON and fails closed on unexpected BPA lookup errors (only `NoSuchPublicAccessBlockConfiguration` proceeds).
- **Active MIME hardening:** S3 object `GET` responses always include `X-Content-Type-Options: nosniff`, and force `Content-Disposition: attachment` for active MIME types (`text/html`, `image/svg+xml`, `application/xhtml+xml`, `application/javascript`, `text/javascript`, `text/xml`, `application/xml`, `text/xsl`).
- **Root recovery scope:** Only `s3:PutBucketPolicy`, `s3:DeleteBucketPolicy`, `s3:PutBucketPublicAccessBlock`, `kms:PutKeyPolicy`, and `kms:EnableKey` allow root recovery override (`kms:DisableKey` is not included).
- **Tracing & headers:** Records every Allow and Deny event + `traceId` in CloudTrail (`requestSource: "cli"`). Sets response headers `X-Sim-Trace-Id` and `X-Sim-Decision`.
