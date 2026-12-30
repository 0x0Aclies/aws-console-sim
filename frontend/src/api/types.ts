export interface RegionInfo {
  code: string;
  name: string;
}

export interface PrincipalInfo {
  arn: string;
  type: string;
  name: string;
  description?: string;
}

export interface MatchedStatement {
  policyName: string;
  policyType: string;
  statementSid: string;
  effect: string;
  matchedAction: boolean;
  matchedResource: boolean;
  matchedPrincipal?: boolean;
  matchedConditions: boolean;
  matched?: boolean;
  reason: string;
}

export interface EvaluationTrace {
  traceId: string;
  timestamp: string;
  principalArn: string;
  action: string;
  resourceArn: string;
  decision: 'ALLOWED' | 'IMPLICIT_DENY' | 'EXPLICIT_DENY';
  source?: string;
  matchedStatements: MatchedStatement[];
  missingRequirements: string[];
  notes: string[];
}

export interface CloudTrailEvent {
  eventId: string;
  eventTime: string;
  eventSource: string;
  eventName: string;
  awsRegion: string;
  sourceIp: string;
  userAgent: string;
  principalArn: string;
  principalName: string;
  principalType: string;
  resourceArn: string | null;
  decision: 'ALLOWED' | 'IMPLICIT_DENY' | 'EXPLICIT_DENY';
  errorCode: string | null;
  errorMessage: string | null;
  requestSource: string;
  traceId: string | null;
  rawEvent: Record<string, unknown>;
}

export interface CloudTrailStats {
  totalEvents: number;
  allowedEvents: number;
  deniedEvents: number;
  errorEvents: number;
}

export type ScenarioKind = 'lab' | 'challenge';

export interface ScenarioSummary {
  id: string;
  title: string;
  kind?: ScenarioKind;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  category: string;
  estimatedMinutes: number;
  services: string[];
  briefing: string;
  activePrincipal: string;
  region: string;
  objectiveCount: number;
}

export interface ScenarioObjective {
  id: string;
  title: string;
  description: string;
  hintCount: number;
}

export interface ScenarioDetail extends Omit<ScenarioSummary, 'objectiveCount'> {
  objectives: ScenarioObjective[];
  solutionSteps?: string[];
  solutionNotes?: string;
}

export interface ObjectiveCheckResult {
  id: string;
  title: string;
  passed: boolean;
  details: string[];
}

export interface ScenarioCheckResult {
  scenarioId: string;
  allPassed: boolean;
  checkedAt: string;
  objectives: ObjectiveCheckResult[];
}

export interface ActiveScenarioState {
  activeScenarioId: string | null;
  loadedAt?: string | null;
  scenario: ScenarioDetail | null;
  lastCheck: ScenarioCheckResult | null;
  revealedHints: Record<string, number>;
}

export interface AccessDeniedDetail {
  code: string;
  message: string;
  decision: 'IMPLICIT_DENY' | 'EXPLICIT_DENY';
  trace?: EvaluationTrace;
}

export interface DashboardData {
  region: string;
  accountId: string;
  counts: {
    iamUsers: number;
    iamGroups?: number;
    iamRoles: number;
    iamPolicies: number;
    iamIdentityProviders?: number;
    iamInstanceProfiles?: number;
    s3Buckets: number;
    s3AccessPoints?: number;
    s3StorageLens?: number;
    vpcs: number;
    egressOnlyIgws?: number;
    dhcpOptions?: number;
    prefixLists?: number;
    vpcEndpoints?: number;
    transitGateways?: number;
    vpnConnections?: number;
    flowLogs?: number;
    ec2Instances: number;
    ec2Running: number;
    securityGroups: number;
    amis?: number;
    placementGroups?: number;
    networkInterfaces?: number;
    launchTemplates?: number;
    loadBalancers?: number;
    targetGroups?: number;
    autoScalingGroups?: number;
    kmsKeys: number;
    lambdaFunctions?: number;
    lambdaLayers?: number;
    lambdaEventSourceMappings?: number;
    dynamoTables?: number;
    apiGateways?: number;
    sqsQueues?: number;
    snsTopics?: number;
    eventRules?: number;
    logGroups?: number;
    cwAlarms?: number;
    cwDashboards?: number;
    secrets?: number;
    ssmParameters?: number;
    cfnStacks?: number;
    cfnStackSets?: number;
    cfnExports?: number;
    hostedZones?: number;
    rdsInstances?: number;
    ecrRepos?: number;
    ecsClusters?: number;
    cognitoPools?: number;
  };
  cloudtrailStats: CloudTrailStats;
  recentTraces: EvaluationTrace[];
  activeScenario: ActiveScenarioState;
}

export interface IamUser {
  userName: string;
  userId: string;
  arn: string;
  path: string;
  createDate: string;
  attachedPolicies: { PolicyName: string; PolicyArn: string }[];
  inlinePolicyNames?: string[];
  inlinePolicies?: { policyName: string; document: Record<string, unknown> }[];
  groups: string[];
  accessKeys: { accessKeyId: string; status: string; createDate: string }[];
  permissionsBoundary?: string | null;
}

export interface IamRole {
  roleName: string;
  roleId: string;
  arn: string;
  description: string;
  createDate: string;
  assumeRolePolicyDocument: Record<string, unknown>;
  attachedPolicies: { PolicyName: string; PolicyArn: string }[];
  inlinePolicyNames?: string[];
  inlinePolicies?: { policyName: string; document: Record<string, unknown> }[];
  permissionsBoundary?: string | null;
}

export interface IamPolicy {
  policyName: string;
  arn: string;
  policyId: string;
  description: string;
  attachmentCount: number;
  defaultVersionId: string;
  isAwsManaged: boolean;
  createDate: string;
}

export interface S3BucketSummary {
  name: string;
  arn: string;
  region: string;
  creationDate: string;
  accessSummary: string;
  hasPublicPolicy: boolean;
  bpaAllEnabled: boolean;
}

export interface S3BucketDetail {
  name: string;
  arn: string;
  region: string;
  publicAccessBlock: {
    BlockPublicAcls: boolean;
    IgnorePublicAcls: boolean;
    BlockPublicPolicy: boolean;
    RestrictPublicBuckets: boolean;
  };
  bucketPolicy: Record<string, unknown> | null;
  hasPublicPolicy: boolean;
  accessSummary: string;
  versioning: string;
  encryption: Record<string, string> | null;
  tags: { Key: string; Value: string }[];
}

export interface S3ObjectItem {
  key: string;
  size: number;
  lastModified: string;
  etag: string;
  storageClass: string;
}

export interface VpcItem {
  vpcId: string;
  name: string;
  cidrBlock: string;
  state: string;
  isDefault: boolean;
  dhcpOptionsId?: string;
  tags?: { Key: string; Value: string }[];
}

export interface SubnetItem {
  subnetId: string;
  name: string;
  vpcId: string;
  cidrBlock: string;
  availabilityZone: string;
  availableIpAddressCount: number;
  state: string;
  tags?: { Key: string; Value: string }[];
}

export interface RouteTableItem {
  routeTableId: string;
  name: string;
  vpcId: string;
  routes: { destinationCidrBlock: string; target: string; state: string }[];
  associations: { associationId: string; subnetId: string; main: boolean }[];
}

export interface IgwItem {
  internetGatewayId: string;
  name: string;
  attachments: { vpcId: string; state: string }[];
}

export interface SecurityGroupRule {
  IpProtocol: string;
  FromPort?: number;
  ToPort?: number;
  IpRanges?: { CidrIp: string; Description?: string }[];
}

export interface SecurityGroupItem {
  groupId: string;
  groupName: string;
  name: string;
  description: string;
  vpcId: string;
  inboundRules: SecurityGroupRule[];
  outboundRules: SecurityGroupRule[];
}

export interface NaclItem {
  networkAclId: string;
  name: string;
  vpcId: string;
  isDefault: boolean;
  entries: {
    RuleNumber: number;
    Protocol: string;
    RuleAction: string;
    Egress: boolean;
    CidrBlock?: string;
    PortRange?: { From: number; To: number };
  }[];
  associations: string[];
}

export interface Ec2Instance {
  instanceId: string;
  name: string;
  state: string;
  instanceType: string;
  imageId: string;
  availabilityZone: string;
  vpcId: string;
  subnetId: string;
  privateIp: string;
  publicIp: string;
  keyName: string;
  securityGroups: { groupId: string; groupName: string }[];
  launchTime: string | null;
  arn: string;
}

export interface KmsKeyItem {
  keyId: string;
  arn: string;
  description: string;
  keyState: string;
  enabled: boolean;
  keyUsage: string;
  keyManager: string;
  aliases: string[];
  creationDate: string | null;
  policy: Record<string, unknown> | null;
}

export interface SearchResultItem {
  type: string;
  name: string;
  arn: string;
  href: string;
}

export interface Ec2VolumeItem {
  volumeId: string;
  size: number;
  volumeType: string;
  state: string;
  encrypted: boolean;
  availabilityZone: string;
  iops?: number | null;
  throughput?: number | null;
  kmsKeyId?: string | null;
  tags?: { Key: string; Value: string }[];
  arn?: string;
  attachments: { instanceId: string; device: string }[];
  createTime: string | null;
}

/* ==================== Wave 2 Service Types ==================== */

export interface LambdaFunctionSummary {
  functionName: string;
  functionArn: string;
  runtime: string;
  role: string;
  handler: string;
  description: string;
  timeout: number;
  memorySize: number;
  codeSize: number;
  codeSha256: string;
  state: string;
  lastModified: string;
  packageType: string;
  architectures: string[];
  environment: Record<string, string>;
}

export interface LambdaInvocationItem {
  requestId: string;
  region?: string;
  functionName?: string;
  statusCode: number;
  isError: boolean;
  durationMs: number;
  requestPayload: unknown;
  responsePayload: unknown;
  logOutput: string;
  invokedAt?: string;
  createdAt?: string;
}

export interface LambdaFunctionDetail extends LambdaFunctionSummary {
  codeSummary: {
    repositoryType: string;
    codeSize: number;
    codeSha256: string;
    filename: string;
    sourceCode: string;
    updatedAt: string;
    executionMode: string;
  };
  recentInvocations: LambdaInvocationItem[];
}

export interface LambdaInvokeResult {
  statusCode: number;
  functionError: string | null;
  requestId: string;
  executedVersion: string;
  durationMs: number;
  billedDurationMs: number;
  memorySize: number;
  maxMemoryUsed: number;
  payload: unknown;
  logOutput: string;
  executionMode: string;
}

export interface DynamoKeySchemaEntry {
  AttributeName: string;
  KeyType: 'HASH' | 'RANGE' | string;
}

export interface DynamoAttributeDef {
  AttributeName: string;
  AttributeType: 'S' | 'N' | 'B' | string;
}

export interface DynamoGsiItem {
  indexName: string;
  indexArn?: string;
  indexStatus?: string;
  keySchema: DynamoKeySchemaEntry[];
  projection: { ProjectionType?: string; NonKeyAttributes?: string[] };
  itemCount: number;
  indexSizeBytes: number;
}

export interface DynamoStreamSpecification {
  StreamEnabled?: boolean;
  StreamViewType?: 'NEW_IMAGE' | 'OLD_IMAGE' | 'NEW_AND_OLD_IMAGES' | 'KEYS_ONLY' | string;
}

export interface DynamoTableItem {
  tableName: string;
  tableArn: string;
  tableStatus: string;
  itemCount: number;
  tableSizeBytes: number;
  billingMode: string;
  provisionedThroughput?: { ReadCapacityUnits?: number; WriteCapacityUnits?: number };
  keySchema: DynamoKeySchemaEntry[];
  attributeDefinitions: DynamoAttributeDef[];
  globalSecondaryIndexes: DynamoGsiItem[];
  gsiCount: number;
  creationDateTime: string | null;
  streamSpecification?: DynamoStreamSpecification | null;
  latestStreamArn?: string | null;
}

export interface DynamoBackupItem {
  backupArn: string;
  backupName: string;
  backupStatus: string;
  backupType?: string;
  backupCreationDateTime?: string | null;
  backupSizeBytes?: number;
  tableName?: string;
  tableArn?: string;
}

export interface DynamoBackupsResponse {
  region?: string;
  backups: DynamoBackupItem[];
}

export interface DynamoBackupsConfigResponse {
  tableName?: string;
  pointInTimeRecoveryStatus: 'ENABLED' | 'DISABLED' | string;
  earliestRestorableDateTime?: string | null;
  latestRestorableDateTime?: string | null;
}

export interface DynamoTtlResponse {
  tableName?: string;
  timeToLiveStatus: 'ENABLED' | 'DISABLED' | 'ENABLING' | 'DISABLING' | string;
  attributeName?: string | null;
}

export interface DynamoTablePolicyResponse {
  tableName?: string;
  policy: string | null;
  revisionId?: string | null;
}

export interface DynamoPartiqlResponse {
  statement?: string;
  count?: number;
  items: Record<string, unknown>[];
  rawItems?: Record<string, unknown>[];
}

export interface ApiGatewaySummary {
  id: string;
  name: string;
  description: string;
  createdDate: string | null;
  endpointConfiguration: { types?: string[] };
  apiKeySource: string;
  resourceCount: number;
  stageCount: number;
  stages: string[];
}

export interface ApiGatewayMethodDetail {
  httpMethod: string;
  authorizationType: string;
  apiKeyRequired?: boolean;
  methodIntegration?: {
    type?: string;
    uri?: string;
    httpMethod?: string;
    requestTemplates?: Record<string, string>;
    integrationResponses?: Record<string, { responseTemplates?: Record<string, string>; responseParameters?: Record<string, string> }>;
  } | null;
  methodResponses?: Record<string, unknown>;
}

export interface ApiGatewayResourceItem {
  id: string;
  parentId?: string;
  path: string;
  pathPart: string;
  methods: Record<string, ApiGatewayMethodDetail>;
}

export interface ApiGatewayStageItem {
  stageName: string;
  deploymentId: string;
  description: string;
  createdDate: string | null;
  invokeUrl: string;
}

export interface ApiGatewayDeploymentItem {
  id: string;
  description: string;
  createdDate: string | null;
}

export interface ApiGatewayDetail {
  id: string;
  name: string;
  description: string;
  createdDate: string | null;
  endpointConfiguration: { types?: string[] };
  resources: ApiGatewayResourceItem[];
  stages: ApiGatewayStageItem[];
  deployments: ApiGatewayDeploymentItem[];
}

export interface ApiGatewayTestInvokeResult {
  status: number;
  headers: Record<string, string>;
  body: string;
  latencyMs: number;
  log: string;
  integrationType: string;
  path: string;
  httpMethod: string;
}

export interface SqsTagItem {
  Key: string;
  Value: string;
}

export interface SqsDeadLetterSource {
  queueName: string;
  queueUrl: string;
  queueArn: string;
}

export interface SqsQueueItem {
  queueName: string;
  queueUrl: string;
  queueArn: string;
  isFifo: boolean;
  contentBasedDeduplication: boolean;
  approximateNumberOfMessages: number;
  approximateNumberOfMessagesNotVisible: number;
  approximateNumberOfMessagesDelayed: number;
  visibilityTimeout: number;
  messageRetentionPeriod: number;
  delaySeconds: number;
  receiveMessageWaitTimeSeconds?: number;
  policy?: string | null;
  redrivePolicy: { deadLetterTargetArn?: string; maxReceiveCount?: number } | string | null;
  createdTimestamp: string | null;
  attributes: Record<string, string>;
}

export interface SqsMessageItem {
  messageId: string;
  receiptHandle: string;
  body: string;
  md5OfBody?: string;
  attributes: Record<string, string>;
  messageAttributes: Record<string, string>;
  deleted: boolean;
}

export interface SnsTagItem {
  Key: string;
  Value: string;
}

export interface SnsTopicSummary {
  topicName: string;
  topicArn: string;
  displayName: string;
  isFifo: boolean;
  subscriptionCount: number;
  subscriptionsConfirmed: number;
  subscriptionsPending: number;
}

export interface SnsSubscriptionItem {
  subscriptionArn: string;
  topicArn: string;
  protocol: string;
  endpoint: string;
  owner: string;
  status?: string;
  filterPolicy?: string | null;
  rawMessageDelivery?: boolean;
}

export interface SnsSubscriptionAttributesResponse {
  subscriptionArn?: string;
  topicArn?: string;
  protocol?: string;
  endpoint?: string;
  filterPolicy?: string;
  rawMessageDelivery?: boolean;
  attributes: Record<string, string>;
}

export interface SnsPlatformApplicationItem {
  platformApplicationArn: string;
  name?: string;
  platform?: string;
  enabled?: boolean;
  hasCredential?: boolean;
  attributes?: Record<string, string>;
}

export interface SnsTopicDetail {
  topicName: string;
  topicArn: string;
  displayName: string;
  isFifo: boolean;
  policy?: string;
  deliveryPolicy?: string;
  kmsMasterKeyId?: string | null;
  attributes: Record<string, string>;
  subscriptions: SnsSubscriptionItem[];
}

export interface EventBusItem {
  name: string;
  arn: string;
  policy?: string | null;
}

export interface EventRuleTargetItem {
  id: string;
  arn: string;
  input?: string | null;
  inputPath?: string | null;
}

export interface EventRuleItem {
  name: string;
  arn: string;
  state: 'ENABLED' | 'DISABLED' | string;
  description: string;
  eventPattern: Record<string, unknown> | string | null;
  eventPatternRaw?: string | null;
  scheduleExpression?: string | null;
  eventBusName: string;
  targetsCount: number;
  targets: EventRuleTargetItem[];
}

export interface EventDeliveryItem {
  ruleName: string;
  targetId: string;
  targetArn: string;
  targetType: string;
  status: string;
  requestId?: string;
  error?: string;
}

/* ==================== Wave 3 Service Types ==================== */

export interface CwDimension {
  name: string;
  value: string;
}

export interface CwLogGroup {
  logGroupName: string;
  arn: string;
  creationTime: number | null;
  retentionInDays: number | null;
  storedBytes: number;
  metricFilterCount: number;
}

export interface CwLogStream {
  logStreamName: string;
  arn: string;
  creationTime: number | null;
  firstEventTimestamp: number | null;
  lastEventTimestamp: number | null;
  lastIngestionTime: number | null;
  storedBytes: number;
}

export interface CwLogEvent {
  eventId?: string;
  logStreamName?: string;
  timestamp: number | null;
  ingestionTime: number | null;
  message: string;
}

export interface CwMetric {
  namespace: string;
  metricName: string;
  dimensions: CwDimension[];
}

export interface CwMetricDatapoint {
  timestamp: string | null;
  average: number | null;
  maximum: number | null;
  minimum: number | null;
  sum: number | null;
  sampleCount: number | null;
  unit: string | null;
}

export interface CwAlarm {
  alarmName: string;
  alarmArn: string;
  alarmDescription: string;
  stateValue: 'OK' | 'ALARM' | 'INSUFFICIENT_DATA' | string;
  stateReason: string;
  stateUpdatedTimestamp: string | null;
  metricName: string;
  namespace: string;
  statistic: string;
  period: number;
  evaluationPeriods: number;
  threshold: number;
  comparisonOperator: string;
  unit: string | null;
  dimensions: CwDimension[];
  actionsEnabled: boolean;
  alarmActions: string[];
  okActions: string[];
}

export interface SecretMeta {
  arn: string;
  name: string;
  description: string;
  kmsKeyId: string | null;
  rotationEnabled: boolean;
  rotationRules: { AutomaticallyAfterDays?: number } | null;
  lastRotatedDate: string | null;
  lastChangedDate: string | null;
  lastAccessedDate: string | null;
  createdDate: string | null;
  deletedDate: string | null;
  tags: { Key: string; Value: string }[];
  versionIdsToStages: Record<string, string[]>;
}

export interface SecretValue {
  arn: string;
  name: string;
  versionId: string | null;
  versionStages: string[];
  secretString: string | null;
  secretKeyValues: Record<string, unknown> | null;
  createdDate: string | null;
}

export interface SsmParameter {
  name: string;
  arn: string;
  type: 'String' | 'StringList' | 'SecureString' | string;
  value?: string | null;
  encrypted?: boolean;
  decrypted?: boolean;
  description: string;
  keyId: string | null;
  version: number;
  tier: string;
  dataType: string;
  lastModifiedDate: string | null;
}

export interface SsmParameterHistoryItem {
  name: string;
  type: string;
  keyId: string | null;
  description: string;
  value: string | null;
  encrypted: boolean;
  decrypted: boolean;
  version: number;
  tier: string;
  dataType: string;
  lastModifiedDate: string | null;
}

export interface CfnStackSummary {
  stackId: string;
  stackName: string;
  stackStatus: string;
  description: string;
  creationTime: string | null;
  lastUpdatedTime: string | null;
  deletionTime: string | null;
  driftStatus: string | null;
}

export interface CfnStackResource {
  logicalResourceId: string;
  physicalResourceId: string;
  resourceType: string;
  resourceStatus: string;
  resourceStatusReason: string;
  timestamp: string | null;
}

export interface CfnStackEvent {
  eventId: string;
  logicalResourceId: string;
  physicalResourceId: string;
  resourceType: string;
  resourceStatus: string;
  resourceStatusReason: string;
  timestamp: string | null;
}

export interface CfnStackOutput {
  outputKey: string;
  outputValue: string;
  description: string;
  exportName: string | null;
}

export interface CfnStackParam {
  parameterKey: string;
  parameterValue: string;
}

export interface CfnStackDetail {
  stackId: string;
  stackName: string;
  stackStatus: string;
  description: string;
  creationTime: string | null;
  lastUpdatedTime: string | null;
  disableRollback: boolean;
  enableTerminationProtection: boolean;
  parameters: CfnStackParam[];
  outputs: CfnStackOutput[];
  tags: { Key: string; Value: string }[];
  resources: CfnStackResource[];
  events: CfnStackEvent[];
}

export interface CfnTemplateParam {
  parameterKey: string;
  defaultValue?: unknown;
  noEcho: boolean;
  description: string;
  type: string;
}

export interface CfnValidateTemplateResult {
  valid: boolean;
  errors: string[];
  warnings?: string[];
  description: string;
  parameters: CfnTemplateParam[];
  resourceCount?: number;
  resourceTypes: string[];
  capabilities: string[];
}

/* ==================== Wave 4 Service Types ==================== */

export interface Route53HostedZone {
  id: string;
  fullId: string;
  arn: string;
  name: string;
  callerReference: string;
  comment: string;
  privateZone: boolean;
  recordSetCount: number;
}

export interface Route53AliasTarget {
  hostedZoneId: string;
  dnsName: string;
  evaluateTargetHealth: boolean;
}

export interface Route53RecordSet {
  name: string;
  type: string;
  ttl: number | null;
  values: string[];
  aliasTarget: Route53AliasTarget | null;
  isAlias: boolean;
}

export interface Route53HostedZoneDetail {
  region: string;
  requestedRegion?: string;
  global: boolean;
  hostedZone: Route53HostedZone;
  delegationSet?: { NameServers?: string[] } | null;
  vpcs: { VPCId?: string; VPCRegion?: string }[];
  recordSets: Route53RecordSet[];
}

export interface RdsEndpoint {
  address: string;
  port: number | null;
}

export interface RdsInstance {
  dbInstanceIdentifier: string;
  arn: string;
  dbInstanceClass: string;
  engine: string;
  engineVersion: string;
  status: string;
  masterUsername: string;
  allocatedStorage: number;
  storageType: string;
  publiclyAccessible: boolean;
  storageEncrypted: boolean;
  kmsKeyId: string | null;
  multiAz: boolean;
  availabilityZone: string;
  endpoint: RdsEndpoint | null;
  vpcSecurityGroupIds: string[];
  instanceCreateTime: string | null;
  deletionProtection: boolean;
  backupRetentionPeriod: number;
  dbName: string | null;
}

export interface RdsSnapshot {
  dbSnapshotIdentifier: string;
  arn: string;
  dbInstanceIdentifier: string;
  engine: string;
  engineVersion: string;
  status: string;
  snapshotType: string;
  allocatedStorage: number;
  encrypted: boolean;
  kmsKeyId: string | null;
  snapshotCreateTime: string | null;
}

export interface EcrRepository {
  repositoryName: string;
  arn: string;
  registryId: string;
  repositoryUri: string;
  imageTagMutability: 'MUTABLE' | 'IMMUTABLE' | string;
  scanOnPush: boolean;
  encryptionType: string;
  kmsKey: string | null;
  createdAt: string | null;
}

export interface EcrImage {
  registryId: string;
  repositoryName: string;
  imageDigest: string;
  imageTags: string[];
  imageSizeInBytes: number;
  imagePushedAt: string | null;
  imageManifestMediaType: string | null;
}

export interface EcrRepositoryPolicy {
  repositoryName: string;
  registryId: string;
  hasPolicy?: boolean;
  policyText: string | null;
  policy: Record<string, unknown> | null;
}

export interface EcsCluster {
  clusterArn: string;
  clusterName: string;
  status: string;
  registeredContainerInstancesCount: number;
  runningTasksCount: number;
  pendingTasksCount: number;
  activeServicesCount: number;
  capacityProviders: string[];
}

export interface EcsContainerDefinition {
  name: string;
  image: string;
  cpu?: number;
  memory?: number;
  essential?: boolean;
  portMappings?: { containerPort: number; hostPort?: number; protocol?: string }[];
  [key: string]: unknown;
}

export interface EcsTaskDefinition {
  taskDefinitionArn: string;
  family: string;
  revision: number;
  status: string;
  networkMode: string;
  requiresCompatibilities: string[];
  cpu: string | null;
  memory: string | null;
  executionRoleArn: string | null;
  taskRoleArn: string | null;
  containerDefinitions: EcsContainerDefinition[];
  registeredAt: string | null;
}

export interface EcsService {
  serviceArn: string;
  serviceName: string;
  clusterArn: string;
  status: string;
  taskDefinition: string;
  desiredCount: number;
  runningCount: number;
  pendingCount: number;
  launchType: string;
  createdAt: string | null;
}

export interface EcsTask {
  taskArn: string;
  clusterArn: string;
  taskDefinitionArn: string;
  lastStatus: string;
  desiredStatus: string;
  launchType: string;
  cpu: string | null;
  memory: string | null;
  createdAt: string | null;
  stoppedReason: string | null;
}

export interface CognitoUserPool {
  id: string;
  arn: string;
  name: string;
  status: string | null;
  mfaConfiguration: string;
  estimatedNumberOfUsers: number;
  autoVerifiedAttributes: string[];
  creationDate: string | null;
  lastModifiedDate: string | null;
}

export interface CognitoUser {
  username: string;
  email: string | null;
  sub: string | null;
  status: string;
  enabled: boolean;
  attributes: Record<string, string>;
  createDate: string | null;
  lastModifiedDate: string | null;
}

export interface CognitoGroup {
  groupName: string;
  userPoolId: string;
  description: string;
  precedence: number | null;
  creationDate: string | null;
  lastModifiedDate: string | null;
}

export interface CognitoAppClient {
  clientId: string;
  clientName: string;
  userPoolId: string;
}

export interface CognitoAppClientCreated extends CognitoAppClient {
  hasSecret: boolean;
  explicitAuthFlows: string[];
  clientSecret?: string;
}

export interface IamGroupSummary {
  groupName: string;
  groupId: string;
  arn: string;
  path: string;
  createDate: string;
  userCount: number;
  attachedPolicyCount: number;
}

export interface IamGroupMember {
  userName: string;
  userId: string;
  arn: string;
  path: string;
  createDate: string;
}

export interface IamGroupDetail {
  groupName: string;
  groupId: string;
  arn: string;
  path: string;
  createDate: string;
  users: IamGroupMember[];
  attachedPolicies: { PolicyName: string; PolicyArn: string }[];
  inlinePolicies?: { policyName: string; document: Record<string, unknown> }[];
  attachedPoliciesDenied?: boolean;
  inlinePoliciesDenied?: boolean;
}

export interface S3PublicAccessBlockConfig {
  BlockPublicAcls: boolean;
  IgnorePublicAcls: boolean;
  BlockPublicPolicy: boolean;
  RestrictPublicBuckets: boolean;
}

export interface S3AccountBpaResponse {
  accountId: string;
  configured: boolean;
  backend: string;
  publicAccessBlock: S3PublicAccessBlockConfig;
}

export interface S3LifecycleRule {
  ID?: string;
  Status: 'Enabled' | 'Disabled' | string;
  Prefix?: string;
  Filter?: {
    Prefix?: string;
    Tag?: { Key: string; Value: string };
    And?: { Prefix?: string; Tags?: { Key: string; Value: string }[] };
  };
  Expiration?: {
    Days?: number;
    Date?: string;
    ExpiredObjectDeleteMarker?: boolean;
  };
  Transitions?: { Days?: number; Date?: string; StorageClass?: string }[];
  [key: string]: unknown;
}

export interface Ec2SnapshotItem {
  snapshotId: string;
  volumeId: string;
  volumeSize: number;
  state: string;
  progress?: string;
  description: string;
  encrypted: boolean;
  ownerId: string;
  startTime: string | null;
  arn: string;
}

export interface Ec2ElasticIpItem {
  allocationId: string;
  associationId: string | null;
  publicIp: string;
  privateIpAddress: string | null;
  instanceId: string | null;
  networkInterfaceId: string | null;
  domain: string;
  tags: { Key: string; Value: string }[];
  arn: string;
}

export interface VpcNatGatewayItem {
  natGatewayId: string;
  vpcId: string;
  subnetId: string;
  state: string;
  connectivityType: string;
  allocationId: string | null;
  publicIp: string | null;
  privateIp: string | null;
  networkInterfaceId: string | null;
  createTime: string | null;
  tags: { Key: string; Value: string }[];
  arn: string;
}

export interface VpcPeeringConnectionItem {
  vpcPeeringConnectionId: string;
  statusCode: string;
  statusMessage: string;
  requesterVpcId: string;
  requesterCidrBlock: string;
  requesterOwnerId: string;
  accepterVpcId: string;
  accepterCidrBlock: string;
  accepterOwnerId: string;
  tags: { Key: string; Value: string }[];
  arn: string;
}

export interface CloudTrailTrailItem {
  name: string;
  trailArn: string;
  s3BucketName: string;
  s3KeyPrefix?: string;
  homeRegion: string;
  isMultiRegionTrail: boolean;
  includeGlobalServiceEvents: boolean;
  logFileValidationEnabled?: boolean;
  isLogging: boolean;
}

export interface CognitoAuthResult {
  authenticated: boolean;
  authFlow: string;
  challengeName: string | null;
  tokenType?: string;
  expiresIn?: number;
  idTokenClaims?: Record<string, unknown> | null;
  accessTokenClaims?: Record<string, unknown> | null;
  hasIdToken?: boolean;
  hasAccessToken?: boolean;
  hasRefreshToken?: boolean;
  challengeParameters?: Record<string, string>;
  hasSession?: boolean;
}

/* ==================== Wave 7 Deep EC2 / ELBv2 / ASG Types ==================== */

export interface Ec2InstanceTypeItem {
  instanceType: string;
  vCpus: number;
  memoryMiB: number;
  architecture: string;
  architectures: string[];
  networkPerformance: string;
  freeTierEligible: boolean;
  currentGeneration: boolean;
}

export interface Ec2InstanceTypesResponse {
  instanceTypes: Ec2InstanceTypeItem[];
  count: number;
  totalCount?: number;
}

export interface Ec2LaunchTemplateItem {
  launchTemplateId: string;
  launchTemplateName: string;
  defaultVersionNumber: number;
  latestVersionNumber: number;
  createdBy: string;
  createTime: string | null;
  arn: string;
}

export interface Ec2LaunchTemplateVersionItem {
  launchTemplateId: string;
  launchTemplateName: string;
  versionNumber: number;
  versionDescription: string;
  defaultVersion: boolean;
  createdBy: string;
  createTime: string | null;
  launchTemplateData: {
    ImageId?: string;
    InstanceType?: string;
    KeyName?: string;
    SecurityGroupIds?: string[];
    UserData?: string;
    [key: string]: unknown;
  };
}

export interface Ec2AmiItem {
  imageId: string;
  name: string;
  description: string;
  state: string;
  ownerId: string;
  architecture: string;
  platform: string;
  rootDeviceType: string;
  virtualizationType: string;
  creationDate: string | null;
  sourceInstanceId: string | null;
  public: boolean;
  arn: string;
}

export interface Ec2PlacementGroupItem {
  groupId: string;
  groupName: string;
  strategy: 'cluster' | 'spread' | 'partition' | string;
  state: string;
  region: string;
  arn: string;
  createTime?: string | null;
}

export interface Ec2NetworkInterfaceAttachment {
  attachmentId: string;
  instanceId: string;
  deviceIndex: number;
  status: string;
  attachTime: string | null;
}

export interface Ec2NetworkInterfaceItem {
  networkInterfaceId: string;
  subnetId: string;
  vpcId: string;
  availabilityZone: string;
  description: string;
  status: string;
  privateIpAddress: string;
  macAddress: string;
  sourceDestCheck: boolean;
  interfaceType: string;
  groups: { groupId: string; groupName: string }[];
  attachment: Ec2NetworkInterfaceAttachment | null;
  arn: string;
}

export interface ElbLoadBalancerItem {
  loadBalancerArn: string;
  name: string;
  dnsName: string;
  canonicalHostedZoneId: string;
  type: 'application' | 'network' | 'gateway' | string;
  scheme: 'internet-facing' | 'internal' | string;
  state: string;
  vpcId: string;
  availabilityZones: { zoneName: string; subnetId: string }[];
  securityGroups: string[];
  ipAddressType: string;
  createdTime: string | null;
}

export interface ElbListenerItem {
  listenerArn: string;
  loadBalancerArn: string;
  protocol: string;
  port: number;
  sslPolicy?: string | null;
  defaultActions: { type: string; targetGroupArn: string }[];
}

export interface ElbTargetGroupItem {
  targetGroupArn: string;
  name: string;
  protocol: string;
  port: number;
  vpcId: string;
  targetType: 'instance' | 'ip' | 'lambda' | string;
  healthCheckProtocol: string;
  healthCheckPath: string;
  healthCheckEnabled: boolean;
  loadBalancerArns: string[];
}

export interface ElbTargetHealthItem {
  id: string;
  port?: number | null;
  healthCheckPort: string;
  state: string;
  reason?: string | null;
  description?: string | null;
}

export interface AsgLaunchTemplateSpec {
  launchTemplateId: string;
  launchTemplateName: string;
  version: string;
}

export interface AsgInstanceItem {
  instanceId: string;
  availabilityZone: string;
  lifecycleState: string;
  healthStatus: string;
}

export interface AutoScalingGroupItem {
  autoScalingGroupName: string;
  arn: string;
  launchTemplate: AsgLaunchTemplateSpec | null;
  minSize: number;
  maxSize: number;
  desiredCapacity: number;
  availabilityZones: string[];
  vpcZoneIdentifier: string;
  targetGroupArns: string[];
  healthCheckType: string;
  healthCheckGracePeriod: number;
  instances: AsgInstanceItem[];
  createdTime: string | null;
}

/* ==================== Wave 8 Deep VPC Parity Types ==================== */

export interface VpcEgressOnlyIgwItem {
  egressOnlyInternetGatewayId: string;
  name: string;
  attachments: { vpcId: string; state: string }[];
  tags?: { Key: string; Value: string }[];
  arn?: string;
}

export interface VpcDhcpOptionsItem {
  dhcpOptionsId: string;
  name: string;
  domainName?: string;
  domainNameServers?: string[];
  ntpServers?: string[];
  configurations?: { key: string; values: string[] }[];
  associatedVpcs?: string[];
  tags?: { Key: string; Value: string }[];
  arn?: string;
}

export interface VpcPrefixListEntry {
  cidr: string;
  description?: string;
}

export interface VpcPrefixListItem {
  prefixListId: string;
  prefixListName: string;
  addressFamily: 'IPv4' | 'IPv6' | string;
  state: string;
  maxEntries?: number;
  version?: number;
  ownerId: string;
  isAwsManaged?: boolean;
  prefixListArn?: string;
  entries?: VpcPrefixListEntry[];
  tags?: { Key: string; Value: string }[];
}

export interface VpcEndpointItem {
  vpcEndpointId: string;
  name: string;
  vpcId: string;
  serviceName: string;
  vpcEndpointType: 'Gateway' | 'Interface' | string;
  state: string;
  routeTableIds?: string[];
  subnetIds?: string[];
  groups?: { groupId: string; groupName?: string }[];
  securityGroupIds?: string[];
  privateDnsEnabled?: boolean;
  dnsEntries?: { dnsName: string; hostedZoneId?: string }[];
  creationTimestamp?: string | null;
  tags?: { Key: string; Value: string }[];
  arn?: string;
}

export interface VpcEndpointServiceItem {
  serviceName: string;
  serviceId?: string;
  serviceType?: string[];
  owner?: string;
  availabilityZones?: string[];
  vpcEndpointPolicySupported?: boolean;
  acceptanceRequired?: boolean;
  managesVpcEndpoints?: boolean;
  privateDnsName?: string;
  baseEndpointDnsNames?: string[];
}

export interface VpcTransitGatewayItem {
  transitGatewayId: string;
  transitGatewayArn?: string;
  arn?: string;
  name: string;
  description?: string;
  state: string;
  ownerId?: string;
  amazonSideAsn?: number;
  autoAcceptSharedAttachments?: string;
  defaultRouteTableAssociation?: string;
  defaultRouteTablePropagation?: string;
  vpnEcmpSupport?: string;
  dnsSupport?: string;
  creationTime?: string | null;
  tags?: { Key: string; Value: string }[];
}

export interface VpcCustomerGatewayItem {
  customerGatewayId: string;
  name: string;
  state: string;
  type: string;
  ipAddress: string;
  bgpAsn: string | number;
  deviceName?: string;
  tags?: { Key: string; Value: string }[];
  arn?: string;
}

export interface VpcVpnGatewayItem {
  vpnGatewayId: string;
  name: string;
  state: string;
  type: string;
  amazonSideAsn?: number;
  availabilityZone?: string;
  vpcAttachments: { vpcId: string; state: string }[];
  tags?: { Key: string; Value: string }[];
  arn?: string;
}

export interface VpcVpnConnectionItem {
  vpnConnectionId: string;
  name: string;
  state: string;
  type: string;
  category?: string;
  customerGatewayId: string;
  vpnGatewayId?: string;
  transitGatewayId?: string;
  staticRoutesOnly?: boolean;
  tags?: { Key: string; Value: string }[];
  arn?: string;
}

export interface VpcFlowLogItem {
  flowLogId: string;
  name: string;
  resourceId: string;
  resourceType?: string;
  trafficType: 'ACCEPT' | 'REJECT' | 'ALL' | string;
  flowLogStatus?: string;
  deliverLogsStatus?: string;
  logDestinationType: 'cloud-watch-logs' | 's3' | string;
  logGroupName?: string;
  logDestination?: string;
  creationTime?: string | null;
  tags?: { Key: string; Value: string }[];
  arn?: string;
}

export interface S3Tag {
  Key: string;
  Value: string;
}

export interface S3WebsiteConfig {
  enabled: boolean;
  indexDocument: string;
  errorDocument: string | null;
  endpoint: string | null;
}

export interface S3EncryptionConfig {
  sseAlgorithm: 'AES256' | 'aws:kms';
  kmsMasterKeyId: string | null;
}

export interface S3TagsResponse {
  tags: S3Tag[];
}

export interface S3LoggingConfig {
  enabled: boolean;
  targetBucket: string | null;
  targetPrefix: string | null;
}

export interface S3AccelerateConfig {
  status: 'Enabled' | 'Suspended';
}

export interface S3RequestPaymentConfig {
  payer: 'BucketOwner' | 'Requester';
}

export interface S3CorsConfig {
  rules: Record<string, unknown>[];
}

export interface S3OwnershipConfig {
  objectOwnership: 'BucketOwnerEnforced' | 'BucketOwnerPreferred' | 'ObjectWriter';
}

export interface S3ObjectVersionItem {
  key: string;
  versionId: string;
  isLatest: boolean;
  size: number;
  lastModified: string;
  etag: string;
  storageClass: string;
  isDeleteMarker: boolean;
}

export interface S3MultipartUploadItem {
  key: string;
  uploadId: string;
  initiated: string;
  storageClass: string;
}

export interface S3ObjectPreview {
  key: string;
  contentType: string;
  size: number;
  textPreview: string | null;
}

export interface S3AccessPointItem {
  name: string;
  bucket: string;
  networkOrigin: 'Internet' | 'VPC' | string;
  vpcId: string | null;
  accessPointArn: string;
  alias: string;
}

export interface S3AccessPointsResponse {
  region: string;
  accessPoints: S3AccessPointItem[];
}

export interface S3AccessPointPolicyResponse {
  name: string;
  policy: Record<string, unknown> | null;
  hasPolicy: boolean;
}

export interface S3MultiRegionAccessPointRegion {
  bucket: string;
  region: string;
}

export interface S3MultiRegionAccessPointItem {
  name: string;
  alias: string;
  status: string;
  createdAt: string;
  regions: S3MultiRegionAccessPointRegion[];
  arn: string;
}

export interface S3MultiRegionAccessPointsResponse {
  multiRegionAccessPoints: S3MultiRegionAccessPointItem[];
}

export interface S3StorageLensItem {
  id: string;
  storageLensArn: string;
  isEnabled: boolean;
  homeRegion: string;
}

export interface S3StorageLensListResponse {
  configurations: S3StorageLensItem[];
}

export interface S3StorageLensDetailResponse {
  id: string;
  configuration: Record<string, unknown>;
}

/* ==================== Wave 10 Deep IAM Types ==================== */

export interface IamRecommendation {
  id: string;
  severity: 'warning' | 'info' | string;
  title: string;
  description: string;
  actionLabel: string;
  href: string;
}

export interface IamAccountSummaryResponse {
  summary: Record<string, number>;
  alias: string | null;
  hasPasswordPolicy: boolean;
  identityProvidersCount: number;
  instanceProfilesCount: number;
  recommendations: IamRecommendation[];
}

export interface IamAccountAliasResponse {
  alias: string | null;
  aliases: string[];
}

export interface IamPasswordPolicy {
  MinimumPasswordLength: number;
  RequireSymbols: boolean;
  RequireNumbers: boolean;
  RequireUppercaseCharacters: boolean;
  RequireLowercaseCharacters: boolean;
  AllowUsersToChangePassword: boolean;
  MaxPasswordAge?: number | null;
  PasswordReusePrevention?: number | null;
  HardExpiry: boolean;
}

export interface IamPasswordPolicyResponse {
  configured: boolean;
  policy: IamPasswordPolicy | null;
}

export interface IamCredentialReportGenerateResponse {
  state: string;
  description: string;
}

export interface IamCredentialReportResponse {
  generatedTime: string | null;
  reportFormat: string;
  csv: string;
  rows: Record<string, string>[];
}

export interface IamIdentityProviderItem {
  arn: string;
  type: 'OIDC' | 'SAML';
  name: string;
  url: string | null;
  clientIdList: string[];
  thumbprintList: string[];
  createDate: string | null;
}

export interface IamIdentityProvidersResponse {
  providers: IamIdentityProviderItem[];
}

export interface IamInstanceProfileRole {
  roleName: string;
  arn: string;
}

export interface IamInstanceProfileItem {
  instanceProfileId: string;
  name: string;
  arn: string;
  path: string;
  createDate: string | null;
  roles: IamInstanceProfileRole[];
}

export interface IamInstanceProfilesResponse {
  instanceProfiles: IamInstanceProfileItem[];
}

export interface IamMfaDeviceItem {
  serialNumber: string;
  userName: string | null;
  userArn: string | null;
  enableDate: string | null;
}

export interface IamMfaDevicesResponse {
  devices: IamMfaDeviceItem[];
}

export interface IamCreateMfaDeviceResponse {
  serialNumber: string;
  base32StringSeed: string;
}

/* ==================== Wave 11 Deep Lambda Types ==================== */

export interface LambdaRuntimeCount {
  runtime: string;
  count: number;
}

export interface LambdaDashboardResponse {
  region: string;
  functionCount: number;
  totalCodeBytes: number;
  layersCount: number | null;
  eventSourceMappingsCount: number | null;
  runtimes: Record<string, number> | LambdaRuntimeCount[];
  recentInvocations: LambdaInvocationItem[];
  totalInvocations: number;
  errorInvocations: number;
}

export interface LambdaBlueprint {
  id: string;
  name: string;
  runtime: string;
  handler: string;
  description: string;
  filename: string;
  code: string;
}

export interface LambdaBlueprintsResponse {
  blueprints: LambdaBlueprint[];
}

export interface LambdaVersionItem {
  version: string;
  functionArn: string;
  description: string;
  runtime: string;
  handler: string;
  codeSize: number;
  codeSha256: string;
  lastModified: string;
}

export interface LambdaVersionsResponse {
  versions: LambdaVersionItem[];
}

export interface LambdaAliasItem {
  name: string;
  aliasArn: string;
  functionVersion: string;
  description: string;
}

export interface LambdaAliasesResponse {
  aliases: LambdaAliasItem[];
}

export interface LambdaFunctionUrlCors {
  AllowOrigins?: string[];
  AllowMethods?: string[];
  AllowHeaders?: string[];
  ExposeHeaders?: string[];
  MaxAge?: number;
  AllowCredentials?: boolean;
  allowOrigins?: string[];
  allowMethods?: string[];
  allowHeaders?: string[];
  exposeHeaders?: string[];
  maxAge?: number;
  allowCredentials?: boolean;
}

export interface LambdaFunctionUrlResponse {
  configured: boolean;
  functionUrl: string | null;
  authType: 'NONE' | 'AWS_IAM' | string | null;
  cors: LambdaFunctionUrlCors | null;
  creationTime: string | null;
}

export interface LambdaPolicyStatement {
  Sid?: string;
  Effect?: string;
  Principal?: string | Record<string, string | string[]>;
  Action?: string | string[];
  Resource?: string | string[];
  Condition?: Record<string, Record<string, string | string[]>>;
}

export interface LambdaPolicyResponse {
  hasPolicy: boolean;
  policy: Record<string, unknown> | null;
  statements: LambdaPolicyStatement[];
}

export interface LambdaConcurrencyResponse {
  reservedConcurrentExecutions: number | null;
}

export interface LambdaTagItem {
  Key: string;
  Value: string;
}

export interface LambdaTagsResponse {
  tags: LambdaTagItem[];
}

export interface LambdaLayerItem {
  layerName: string;
  layerArn: string;
  latestVersion: number;
  latestVersionArn: string;
  description: string;
  compatibleRuntimes: string[];
  createdDate: string;
}

export interface LambdaLayersResponse {
  layers: LambdaLayerItem[];
}

export interface LambdaLayerVersionItem {
  version: number;
  layerVersionArn: string;
  description: string;
  compatibleRuntimes: string[];
  createdDate: string;
}

export interface LambdaLayerVersionsResponse {
  versions: LambdaLayerVersionItem[];
}

export interface LambdaEventSourceMappingItem {
  uuid: string;
  functionArn: string;
  functionName: string;
  eventSourceArn: string;
  state: string;
  batchSize: number;
  lastModified: string;
}

export interface LambdaEventSourceMappingsResponse {
  eventSourceMappings: LambdaEventSourceMappingItem[];
}

/* ==================== Wave 12 Deep EBS & CloudFormation Types ==================== */

export interface EbsEncryptionDefaultResponse {
  region: string;
  ebsEncryptionByDefault: boolean;
}

export interface Ec2SnapshotCopyResponse {
  snapshotId: string;
  sourceSnapshotId?: string;
  sourceRegion?: string;
  destinationRegion?: string;
  description?: string;
  state?: string;
  arn?: string;
}

export interface Ec2SnapshotPermissionsResponse {
  snapshotId: string;
  isPublic: boolean;
  sharedAccountIds: string[];
}

export interface CfnChangeSetSummary {
  changeSetId: string;
  changeSetName: string;
  executionStatus: string;
  status: string;
  statusReason: string | null;
  description: string | null;
  creationTime: string | null;
}

export interface CfnChangeSetsListResponse {
  stackName: string;
  changeSets: CfnChangeSetSummary[];
}

export interface CfnChangeSetChange {
  action: string;
  logicalResourceId: string;
  resourceType: string;
  physicalResourceId: string | null;
  replacement: string | boolean | null;
}

export interface CfnChangeSetDetail extends CfnChangeSetSummary {
  stackName?: string;
  stackId?: string;
  changes: CfnChangeSetChange[];
}

export interface CfnStackSetSummary {
  stackSetName: string;
  stackSetId: string;
  description: string | null;
  status: string;
  permissionModel: string | null;
}

export interface CfnStackSetsListResponse {
  stackSets: CfnStackSetSummary[];
}

export interface CfnStackSetDetail extends CfnStackSetSummary {
  stackSetArn?: string | null;
  templateBody: string | null;
  parameters: CfnStackParam[];
  capabilities: string[];
}

export interface CfnExportItem {
  name: string;
  value: string;
  exportingStackId: string;
}

export interface CfnExportsListResponse {
  exports: CfnExportItem[];
}

/* ==================== Wave 13 Deep CloudWatch & Logs Types ==================== */

export interface CwTagItem {
  Key: string;
  Value: string;
}

export interface CwTagsResponse {
  tags: CwTagItem[];
}

export interface CwOverviewAlarmCounts {
  total: number;
  ok: number;
  alarm: number;
  insufficientData: number;
}

export interface CwOverviewResponse {
  region: string;
  alarms: CwOverviewAlarmCounts;
  dashboardsCount: number | null;
  logGroupsCount: number | null;
  metricNamespacesCount: number | null;
  recentAlarms: CwAlarm[];
}

export interface CwDashboardSummary {
  dashboardName: string;
  dashboardArn: string;
  lastModified: string | null;
  size: number;
}

export interface CwDashboardsListResponse {
  dashboards: CwDashboardSummary[];
}

export interface CwDashboardWidget {
  type?: string;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  properties?: Record<string, unknown>;
}

export interface CwDashboardBody {
  widgets?: CwDashboardWidget[];
  [key: string]: unknown;
}

export interface CwDashboardDetail {
  dashboardName: string;
  dashboardArn: string;
  dashboardBody: CwDashboardBody | string | null;
  rawBody: string;
}

export interface CwMetricTransformation {
  metricName: string;
  metricNamespace: string;
  metricValue: string;
  defaultValue?: number;
  unit?: string;
}

export interface CwMetricFilterItem {
  filterName: string;
  filterPattern: string;
  metricTransformations: CwMetricTransformation[];
  creationTime: number | null;
}

export interface CwMetricFiltersResponse {
  metricFilters: CwMetricFilterItem[];
}

export interface CwSubscriptionFilterItem {
  filterName: string;
  logGroupName?: string;
  filterPattern: string;
  destinationArn: string;
  roleArn?: string;
  distribution?: string;
  creationTime?: number | null;
}

export interface CwSubscriptionFiltersResponse {
  subscriptionFilters: CwSubscriptionFilterItem[];
}

export interface CwFilterEventsResponse {
  events: CwLogEvent[];
}

export interface CwInsightsStartResponse {
  queryId: string;
}

export interface CwInsightsField {
  field: string;
  value: string;
}

export interface CwInsightsStatistics {
  recordsMatched?: number;
  recordsScanned?: number;
  bytesScanned?: number;
  [key: string]: number | string | undefined;
}

export interface CwInsightsResultResponse {
  queryId: string;
  status: 'Scheduled' | 'Running' | 'Complete' | 'Failed' | 'Cancelled' | 'Timeout' | 'Unknown' | string;
  statistics: CwInsightsStatistics;
  results: CwInsightsField[][];
}

/* ==================== Wave 14 Deep Aurora & RDS Types ==================== */

export interface RdsTagItem {
  Key: string;
  Value: string;
}

export interface RdsTagsResponse {
  arn?: string;
  tags: RdsTagItem[];
}

export interface RdsOverviewResponse {
  region: string;
  dbClustersCount: number | null;
  dbInstancesCount: number | null;
  dbInstancesAvailable?: number;
  snapshotsCount: number | null;
  recentEventsCount: number | null;
  subnetGroupsCount: number | null;
  parameterGroupsCount: number | null;
  proxiesCount: number | null;
  recentEvents: RdsEventItem[];
}

export interface RdsClusterMember {
  dbInstanceIdentifier: string;
  isClusterWriter: boolean;
}

export interface RdsClusterItem {
  dbClusterIdentifier: string;
  arn: string;
  engine: string;
  engineVersion: string;
  engineMode?: string;
  status: string;
  endpoint: string | null;
  readerEndpoint: string | null;
  port: number | null;
  masterUsername: string;
  databaseName: string | null;
  dbSubnetGroupName: string | null;
  dbClusterParameterGroup: string | null;
  vpcSecurityGroupIds: string[];
  availabilityZones: string[];
  backupRetentionPeriod: number;
  storageEncrypted: boolean;
  kmsKeyId: string | null;
  deletionProtection: boolean;
  multiAz: boolean;
  members?: RdsClusterMember[];
  clusterCreateTime: string | null;
  tags?: RdsTagItem[];
}

export interface RdsSubnetEntry {
  subnetIdentifier: string;
  availabilityZone?: string;
  status?: string;
}

export interface RdsSubnetGroupItem {
  dbSubnetGroupName: string;
  arn: string;
  description: string;
  vpcId: string;
  status: string;
  subnetIds: string[];
  subnets: RdsSubnetEntry[];
}

export interface RdsParameterGroupItem {
  dbParameterGroupName: string;
  arn: string;
  dbParameterGroupFamily: string;
  description: string;
}

export interface RdsParameterItem {
  parameterName: string;
  parameterValue: string | null;
  description: string;
  source: string;
  applyType: string;
  dataType: string;
  allowedValues: string;
  isModifiable: boolean;
  applyMethod: string;
}

export interface RdsProxyItem {
  dbProxyName: string;
  arn: string;
  engineFamily: string;
  status: string;
  roleArn: string;
  vpcId?: string;
  vpcSubnetIds: string[];
  vpcSecurityGroupIds: string[];
  requireTLS: boolean;
  idleClientTimeout: number;
  endpoint: string | null;
  debugLogging?: boolean;
  createdDate: string | null;
  updatedDate?: string | null;
}

export interface RdsEventItem {
  sourceIdentifier: string;
  sourceType: string;
  message: string;
  eventCategories: string[];
  date: string | null;
  sourceArn: string | null;
}

export interface RdsEventSubscriptionItem {
  subscriptionName: string;
  arn: string;
  snsTopicArn: string;
  sourceType: string | null;
  sourceIds: string[];
  eventCategories: string[];
  enabled: boolean;
  status: string;
}

export interface RdsInstanceParameterGroupRef {
  dbParameterGroupName: string;
  parameterApplyStatus: string;
}

export interface RdsInstanceExtended extends RdsInstance {
  dbSubnetGroupName?: string | null;
  dbParameterGroups?: RdsInstanceParameterGroupRef[];
  tags?: RdsTagItem[];
}
