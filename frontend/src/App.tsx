import { Navigate, Route, Routes } from 'react-router-dom';
import ConsoleShell from './components/ConsoleShell';
import ConsoleHome from './pages/ConsoleHome';
import IamDashboard from './pages/iam/IamDashboard';
import IamGroupsPage from './pages/iam/IamGroupsPage';
import IamCreateGroupPage from './pages/iam/IamCreateGroupPage';
import IamUsersPage from './pages/iam/IamUsersPage';
import IamCreateUserWizard from './pages/iam/IamCreateUserWizard';
import IamRolesPage from './pages/iam/IamRolesPage';
import IamCreateRoleWizard from './pages/iam/IamCreateRoleWizard';
import IamPoliciesPage from './pages/iam/IamPoliciesPage';
import IamCreatePolicyWizard from './pages/iam/IamCreatePolicyWizard';
import IamIdentityProvidersPage from './pages/iam/IamIdentityProvidersPage';
import IamAccountSettingsPage from './pages/iam/IamAccountSettingsPage';
import IamCredentialReportPage from './pages/iam/IamCredentialReportPage';
import IamInstanceProfilesPage from './pages/iam/IamInstanceProfilesPage';
import IamMfaDevicesPage from './pages/iam/IamMfaDevicesPage';
import PolicySimulatorPage from './pages/iam/PolicySimulatorPage';
import S3BucketsPage from './pages/s3/S3BucketsPage';
import S3CreateBucketPage from './pages/s3/S3CreateBucketPage';
import S3BucketDetailPage from './pages/s3/S3BucketDetailPage';
import S3AccountBpaPage from './pages/s3/S3AccountBpaPage';
import S3AccessPointsPage from './pages/s3/S3AccessPointsPage';
import S3CreateAccessPointPage from './pages/s3/S3CreateAccessPointPage';
import S3MultiRegionAccessPointsPage from './pages/s3/S3MultiRegionAccessPointsPage';
import S3CreateMrapPage from './pages/s3/S3CreateMrapPage';
import S3StorageLensPage from './pages/s3/S3StorageLensPage';
import S3CreateStorageLensPage from './pages/s3/S3CreateStorageLensPage';
import VpcCreatePage from './pages/vpc/VpcCreatePage';
import VpcDashboardPage from './pages/vpc/VpcDashboardPage';
import VpcCreateSubnetPage from './pages/vpc/VpcCreateSubnetPage';
import VpcCreateRouteTablePage from './pages/vpc/VpcCreateRouteTablePage';
import VpcCreateNatGatewayPage from './pages/vpc/VpcCreateNatGatewayPage';
import VpcCreateSecurityGroupPage from './pages/vpc/VpcCreateSecurityGroupPage';
import VpcCreateNaclPage from './pages/vpc/VpcCreateNaclPage';
import VpcDhcpOptionsPage from './pages/vpc/VpcDhcpOptionsPage';
import VpcEgressOnlyIgwsPage from './pages/vpc/VpcEgressOnlyIgwsPage';
import VpcEndpointsPage from './pages/vpc/VpcEndpointsPage';
import VpcCreateEndpointPage from './pages/vpc/VpcCreateEndpointPage';
import VpcFlowLogsPage from './pages/vpc/VpcFlowLogsPage';
import VpcCreateFlowLogPage from './pages/vpc/VpcCreateFlowLogPage';
import VpcPage from './pages/vpc/VpcPage';
import VpcCreatePeeringPage from './pages/vpc/VpcCreatePeeringPage';
import VpcPrefixListsPage from './pages/vpc/VpcPrefixListsPage';
import VpcTransitGatewaysPage from './pages/vpc/VpcTransitGatewaysPage';
import VpcCreateTransitGatewayPage from './pages/vpc/VpcCreateTransitGatewayPage';
import VpcVpnPage from './pages/vpc/VpcVpnPage';
import VpcCreateVpnConnectionPage from './pages/vpc/VpcCreateVpnConnectionPage';
import Ec2DashboardPage from './pages/ec2/Ec2DashboardPage';
import Ec2InstancesPage from './pages/ec2/Ec2InstancesPage';
import Ec2InstanceTypesPage from './pages/ec2/Ec2InstanceTypesPage';
import Ec2LaunchTemplatesPage from './pages/ec2/Ec2LaunchTemplatesPage';
import Ec2CreateLaunchTemplatePage from './pages/ec2/Ec2CreateLaunchTemplatePage';
import Ec2AmisPage from './pages/ec2/Ec2AmisPage';
import Ec2PlacementGroupsPage from './pages/ec2/Ec2PlacementGroupsPage';
import Ec2NetworkInterfacesPage from './pages/ec2/Ec2NetworkInterfacesPage';
import Ec2CreateEniPage from './pages/ec2/Ec2CreateEniPage';
import Ec2CreateSnapshotPage from './pages/ec2/Ec2CreateSnapshotPage';
import Ec2CreateKeyPairPage from './pages/ec2/Ec2CreateKeyPairPage';
import Ec2LoadBalancersPage from './pages/ec2/Ec2LoadBalancersPage';
import Ec2TargetGroupsPage from './pages/ec2/Ec2TargetGroupsPage';
import Ec2CreateTargetGroupPage from './pages/ec2/Ec2CreateTargetGroupPage';
import Ec2CreateVolumePage from './pages/ec2/Ec2CreateVolumePage';
import Ec2AutoScalingGroupsPage from './pages/ec2/Ec2AutoScalingGroupsPage';
import Ec2CreateAsgPage from './pages/ec2/Ec2CreateAsgPage';
import Ec2LaunchWizard from './pages/ec2/Ec2LaunchWizard';
import Ec2ResourcesPage from './pages/ec2/Ec2ResourcesPage';
import KmsPage from './pages/kms/KmsPage';
import KmsCreateKeyWizard from './pages/kms/KmsCreateKeyWizard';
import CloudTrailPage from './pages/cloudtrail/CloudTrailPage';
import CloudTrailTrailsPage from './pages/cloudtrail/CloudTrailTrailsPage';
import CloudTrailCreateTrailPage from './pages/cloudtrail/CloudTrailCreateTrailPage';
import LambdaDashboardPage from './pages/lambda/LambdaDashboardPage';
import LambdaCreateFunctionWizard from './pages/lambda/LambdaCreateFunctionWizard';
import LambdaFunctionsPage from './pages/lambda/LambdaFunctionsPage';
import LambdaDetailPage from './pages/lambda/LambdaDetailPage';
import LambdaLayersPage from './pages/lambda/LambdaLayersPage';
import LambdaCreateLayerPage from './pages/lambda/LambdaCreateLayerPage';
import LambdaEventSourceMappingsPage from './pages/lambda/LambdaEventSourceMappingsPage';
import LambdaCreateEsmPage from './pages/lambda/LambdaCreateEsmPage';
import DynamoDbDashboardPage from './pages/dynamodb/DynamoDbDashboardPage';
import DynamoDbTablesPage from './pages/dynamodb/DynamoDbTablesPage';
import DynamoDbCreateTablePage from './pages/dynamodb/DynamoDbCreateTablePage';
import DynamoDbDetailPage from './pages/dynamodb/DynamoDbDetailPage';
import DynamoDbExploreItemsPage from './pages/dynamodb/DynamoDbExploreItemsPage';
import DynamoDbPartiqlPage from './pages/dynamodb/DynamoDbPartiqlPage';
import DynamoDbBackupsPage from './pages/dynamodb/DynamoDbBackupsPage';
import ApiGatewayPage from './pages/apigateway/ApiGatewayPage';
import ApiGatewayCreateApiPage from './pages/apigateway/ApiGatewayCreateApiPage';
import ApiGatewayDetailPage from './pages/apigateway/ApiGatewayDetailPage';
import SqsQueuesPage from './pages/sqs/SqsQueuesPage';
import SqsCreateQueuePage from './pages/sqs/SqsCreateQueuePage';
import SqsDetailPage from './pages/sqs/SqsDetailPage';
import SnsDashboardPage from './pages/sns/SnsDashboardPage';
import SnsTopicsPage from './pages/sns/SnsTopicsPage';
import SnsCreateTopicPage from './pages/sns/SnsCreateTopicPage';
import SnsDetailPage from './pages/sns/SnsDetailPage';
import SnsSubscriptionsPage from './pages/sns/SnsSubscriptionsPage';
import SnsPlatformAppsPage from './pages/sns/SnsPlatformAppsPage';
import EventBridgePage from './pages/eventbridge/EventBridgePage';
import EventBridgeCreateRulePage from './pages/eventbridge/EventBridgeCreateRulePage';
import CloudWatchPage from './pages/cloudwatch/CloudWatchPage';
import CloudWatchCreateAlarmWizard from './pages/cloudwatch/CloudWatchCreateAlarmWizard';
import CloudWatchCreateLogGroupPage from './pages/cloudwatch/CloudWatchCreateLogGroupPage';
import CloudWatchOverviewPage from './pages/cloudwatch/CloudWatchOverviewPage';
import CloudWatchDashboardsPage from './pages/cloudwatch/CloudWatchDashboardsPage';
import CloudWatchDashboardEditorPage from './pages/cloudwatch/CloudWatchDashboardEditorPage';
import CloudWatchLogsInsightsPage from './pages/cloudwatch/CloudWatchLogsInsightsPage';
import SecretsManagerPage from './pages/secretsmanager/SecretsManagerPage';
import SecretCreateWizard from './pages/secretsmanager/SecretCreateWizard';
import SsmParametersPage from './pages/ssm/SsmParametersPage';
import SsmCreateParameterPage from './pages/ssm/SsmCreateParameterPage';
import CloudFormationPage from './pages/cloudformation/CloudFormationPage';
import CfnExportsPage from './pages/cloudformation/CfnExportsPage';
import CfnStackSetsPage from './pages/cloudformation/CfnStackSetsPage';
import CfnCreateStackSetPage from './pages/cloudformation/CfnCreateStackSetPage';
import StackCreateWizard from './pages/cloudformation/StackCreateWizard';
import Route53Page from './pages/route53/Route53Page';
import Route53CreateHostedZonePage from './pages/route53/Route53CreateHostedZonePage';
import RdsDashboardPage from './pages/rds/RdsDashboardPage';
import RdsPage from './pages/rds/RdsPage';
import RdsCreateDatabasePage from './pages/rds/RdsCreateDatabasePage';
import RdsTakeSnapshotPage from './pages/rds/RdsTakeSnapshotPage';
import RdsSubnetGroupsPage from './pages/rds/RdsSubnetGroupsPage';
import RdsParameterGroupsPage from './pages/rds/RdsParameterGroupsPage';
import RdsProxiesPage from './pages/rds/RdsProxiesPage';
import RdsEventsPage from './pages/rds/RdsEventsPage';
import EcrPage from './pages/ecr/EcrPage';
import EcrCreateRepoPage from './pages/ecr/EcrCreateRepoPage';
import EcsPage from './pages/ecs/EcsPage';
import EcsCreateClusterPage from './pages/ecs/EcsCreateClusterPage';
import CognitoPage from './pages/cognito/CognitoPage';
import CognitoCreateUserPoolPage from './pages/cognito/CognitoCreateUserPoolPage';
import BillingHomePage from './pages/billing/BillingHomePage';
import BillingBudgetsPage from './pages/billing/BillingBudgetsPage';
import BillingCreateBudgetPage from './pages/billing/BillingCreateBudgetPage';
import BillingBudgetDetailPage from './pages/billing/BillingBudgetDetailPage';
import BillingCostExplorerPage from './pages/billing/BillingCostExplorerPage';
import BillingBillsPage from './pages/billing/BillingBillsPage';
import BillingPreferencesPage from './pages/billing/BillingPreferencesPage';
import BillingPreviewSectionPage from './pages/billing/BillingPreviewSectionPage';
import ScenariosPage from './pages/scenarios/ScenariosPage';
import SnapshotsPage from './pages/snapshots/SnapshotsPage';
import ServicePreviewPage from './pages/ServicePreviewPage';

export default function App() {
  return (
    <ConsoleShell>
      <Routes>
        <Route path="/" element={<ConsoleHome />} />
        <Route path="/iam" element={<IamDashboard />} />
        <Route path="/iam/groups" element={<IamGroupsPage />} />
        <Route path="/iam/groups/create" element={<IamCreateGroupPage />} />
        <Route path="/iam/groups/:groupName" element={<IamGroupsPage />} />
        <Route path="/iam/users" element={<IamUsersPage />} />
        <Route path="/iam/users/create" element={<IamCreateUserWizard />} />
        <Route path="/iam/users/:username" element={<IamUsersPage />} />
        <Route path="/iam/roles" element={<IamRolesPage />} />
        <Route path="/iam/roles/create" element={<IamCreateRoleWizard />} />
        <Route path="/iam/roles/:roleName" element={<IamRolesPage />} />
        <Route path="/iam/policies" element={<IamPoliciesPage />} />
        <Route path="/iam/policies/create" element={<IamCreatePolicyWizard />} />
        <Route path="/iam/identity-providers" element={<IamIdentityProvidersPage />} />
        <Route path="/iam/account-settings" element={<IamAccountSettingsPage />} />
        <Route path="/iam/credential-report" element={<IamCredentialReportPage />} />
        <Route path="/iam/instance-profiles" element={<IamInstanceProfilesPage />} />
        <Route path="/iam/mfa-devices" element={<IamMfaDevicesPage />} />
        <Route path="/iam/simulator" element={<PolicySimulatorPage />} />
        <Route path="/s3" element={<Navigate to="/s3/buckets" replace />} />
        <Route path="/s3/buckets" element={<S3BucketsPage />} />
        <Route path="/s3/buckets/create" element={<S3CreateBucketPage />} />
        <Route path="/s3/buckets/:bucket" element={<S3BucketDetailPage />} />
        <Route path="/s3/access-points" element={<S3AccessPointsPage />} />
        <Route path="/s3/access-points/create" element={<S3CreateAccessPointPage />} />
        <Route path="/s3/multi-region-access-points" element={<S3MultiRegionAccessPointsPage />} />
        <Route path="/s3/multi-region-access-points/create" element={<S3CreateMrapPage />} />
        <Route path="/s3/storage-lens" element={<S3StorageLensPage />} />
        <Route path="/s3/storage-lens/create" element={<S3CreateStorageLensPage />} />
        <Route path="/s3/settings" element={<S3AccountBpaPage />} />
        <Route path="/vpc" element={<VpcDashboardPage />} />
        <Route path="/vpc/dashboard" element={<VpcDashboardPage />} />
        <Route path="/vpc/vpcs/create" element={<VpcCreatePage />} />
        <Route path="/vpc/subnets/create" element={<VpcCreateSubnetPage />} />
        <Route path="/vpc/route-tables/create" element={<VpcCreateRouteTablePage />} />
        <Route path="/vpc/nat-gateways/create" element={<VpcCreateNatGatewayPage />} />
        <Route path="/vpc/security-groups/create" element={<VpcCreateSecurityGroupPage />} />
        <Route path="/vpc/network-acls/create" element={<VpcCreateNaclPage />} />
        <Route path="/vpc/egress-only-igws" element={<VpcEgressOnlyIgwsPage />} />
        <Route path="/vpc/dhcp-options" element={<VpcDhcpOptionsPage />} />
        <Route path="/vpc/prefix-lists" element={<VpcPrefixListsPage />} />
        <Route path="/vpc/endpoints" element={<VpcEndpointsPage mode="endpoints" />} />
        <Route path="/vpc/endpoints/create" element={<VpcCreateEndpointPage />} />
        <Route path="/vpc/endpoint-services" element={<VpcEndpointsPage mode="services" />} />
        <Route path="/vpc/customer-gateways" element={<VpcVpnPage mode="customer-gateways" />} />
        <Route path="/vpc/vpn-gateways" element={<VpcVpnPage mode="vpn-gateways" />} />
        <Route path="/vpc/vpn-connections" element={<VpcVpnPage mode="vpn-connections" />} />
        <Route path="/vpc/vpn-connections/create" element={<VpcCreateVpnConnectionPage />} />
        <Route path="/vpc/transit-gateways" element={<VpcTransitGatewaysPage />} />
        <Route path="/vpc/transit-gateways/create" element={<VpcCreateTransitGatewayPage />} />
        <Route path="/vpc/peering/create" element={<VpcCreatePeeringPage />} />
        <Route path="/vpc/flow-logs" element={<VpcFlowLogsPage />} />
        <Route path="/vpc/flow-logs/create" element={<VpcCreateFlowLogPage />} />
        <Route path="/vpc/*" element={<VpcPage />} />
        <Route path="/ec2" element={<Ec2DashboardPage />} />
        <Route path="/ec2/dashboard" element={<Ec2DashboardPage />} />
        <Route path="/ec2/instances" element={<Ec2InstancesPage />} />
        <Route path="/ec2/instance-types" element={<Ec2InstanceTypesPage />} />
        <Route path="/ec2/launch-templates" element={<Ec2LaunchTemplatesPage />} />
        <Route path="/ec2/launch-templates/create" element={<Ec2CreateLaunchTemplatePage />} />
        <Route path="/ec2/launch" element={<Ec2LaunchWizard />} />
        <Route path="/ec2/amis" element={<Ec2AmisPage />} />
        <Route path="/ec2/volumes" element={<Ec2ResourcesPage mode="volumes" />} />
        <Route path="/ec2/volumes/create" element={<Ec2CreateVolumePage />} />
        <Route path="/ec2/snapshots" element={<Ec2ResourcesPage mode="snapshots" />} />
        <Route path="/ec2/snapshots/create" element={<Ec2CreateSnapshotPage />} />
        <Route path="/ec2/elastic-ips" element={<Ec2ResourcesPage mode="elastic-ips" />} />
        <Route path="/ec2/placement-groups" element={<Ec2PlacementGroupsPage />} />
        <Route path="/ec2/key-pairs" element={<Ec2ResourcesPage mode="key-pairs" />} />
        <Route path="/ec2/key-pairs/create" element={<Ec2CreateKeyPairPage />} />
        <Route path="/ec2/network-interfaces" element={<Ec2NetworkInterfacesPage />} />
        <Route path="/ec2/network-interfaces/create" element={<Ec2CreateEniPage />} />
        <Route path="/ec2/load-balancers" element={<Ec2LoadBalancersPage mode="list" />} />
        <Route path="/ec2/load-balancers/create" element={<Ec2LoadBalancersPage mode="create" />} />
        <Route path="/ec2/target-groups" element={<Ec2TargetGroupsPage />} />
        <Route path="/ec2/target-groups/create" element={<Ec2CreateTargetGroupPage />} />
        <Route path="/ec2/auto-scaling-groups" element={<Ec2AutoScalingGroupsPage />} />
        <Route path="/ec2/auto-scaling-groups/create" element={<Ec2CreateAsgPage />} />
        <Route path="/kms" element={<KmsPage />} />
        <Route path="/kms/keys/create" element={<KmsCreateKeyWizard />} />
        <Route path="/cloudtrail" element={<CloudTrailPage />} />
        <Route path="/cloudtrail/trails" element={<CloudTrailTrailsPage />} />
        <Route path="/cloudtrail/trails/create" element={<CloudTrailCreateTrailPage />} />
        <Route path="/lambda" element={<Navigate to="/lambda/functions" replace />} />
        <Route path="/lambda/dashboard" element={<LambdaDashboardPage />} />
        <Route path="/lambda/functions" element={<LambdaFunctionsPage />} />
        <Route path="/lambda/functions/create" element={<LambdaCreateFunctionWizard />} />
        <Route path="/lambda/layers" element={<LambdaLayersPage />} />
        <Route path="/lambda/layers/create" element={<LambdaCreateLayerPage />} />
        <Route path="/lambda/event-source-mappings" element={<LambdaEventSourceMappingsPage />} />
        <Route path="/lambda/event-source-mappings/create" element={<LambdaCreateEsmPage />} />
        <Route path="/lambda/functions/:name" element={<LambdaDetailPage />} />
        <Route path="/dynamodb" element={<DynamoDbDashboardPage />} />
        <Route path="/dynamodb/dashboard" element={<DynamoDbDashboardPage />} />
        <Route path="/dynamodb/tables" element={<DynamoDbTablesPage />} />
        <Route path="/dynamodb/tables/create" element={<DynamoDbCreateTablePage />} />
        <Route path="/dynamodb/tables/:name" element={<DynamoDbDetailPage />} />
        <Route path="/dynamodb/items" element={<DynamoDbExploreItemsPage />} />
        <Route path="/dynamodb/partiql" element={<DynamoDbPartiqlPage />} />
        <Route path="/dynamodb/backups" element={<DynamoDbBackupsPage />} />
        <Route path="/apigateway" element={<Navigate to="/apigateway/apis" replace />} />
        <Route path="/apigateway/apis" element={<ApiGatewayPage />} />
        <Route path="/apigateway/apis/create" element={<ApiGatewayCreateApiPage />} />
        <Route path="/apigateway/apis/:id" element={<ApiGatewayDetailPage />} />
        <Route path="/sqs" element={<Navigate to="/sqs/queues" replace />} />
        <Route path="/sqs/queues" element={<SqsQueuesPage />} />
        <Route path="/sqs/queues/create" element={<SqsCreateQueuePage />} />
        <Route path="/sqs/queues/:name" element={<SqsDetailPage />} />
        <Route path="/sns" element={<SnsDashboardPage />} />
        <Route path="/sns/dashboard" element={<SnsDashboardPage />} />
        <Route path="/sns/topics" element={<SnsTopicsPage />} />
        <Route path="/sns/topics/create" element={<SnsCreateTopicPage />} />
        <Route path="/sns/topics/:name" element={<SnsDetailPage />} />
        <Route path="/sns/subscriptions" element={<SnsSubscriptionsPage />} />
        <Route path="/sns/mobile/push-notifications" element={<SnsPlatformAppsPage />} />
        <Route path="/eventbridge" element={<EventBridgePage />} />
        <Route path="/eventbridge/rules" element={<EventBridgePage />} />
        <Route path="/eventbridge/rules/create" element={<EventBridgeCreateRulePage />} />
        <Route path="/cloudwatch" element={<CloudWatchOverviewPage />} />
        <Route path="/cloudwatch/overview" element={<CloudWatchOverviewPage />} />
        <Route path="/cloudwatch/dashboards" element={<CloudWatchDashboardsPage />} />
        <Route path="/cloudwatch/dashboards/create" element={<CloudWatchDashboardEditorPage />} />
        <Route path="/cloudwatch/dashboards/:name" element={<CloudWatchDashboardEditorPage />} />
        <Route path="/cloudwatch/logs" element={<CloudWatchPage />} />
        <Route path="/cloudwatch/logs/create" element={<CloudWatchCreateLogGroupPage />} />
        <Route path="/cloudwatch/logs/insights" element={<CloudWatchLogsInsightsPage />} />
        <Route path="/cloudwatch/alarms" element={<CloudWatchPage />} />
        <Route path="/cloudwatch/alarms/create" element={<CloudWatchCreateAlarmWizard />} />
        <Route path="/cloudwatch/metrics" element={<CloudWatchPage />} />
        <Route path="/secretsmanager" element={<SecretsManagerPage />} />
        <Route path="/secretsmanager/create" element={<SecretCreateWizard />} />
        <Route path="/ssm" element={<Navigate to="/ssm/parameters" replace />} />
        <Route path="/ssm/parameters" element={<SsmParametersPage />} />
        <Route path="/ssm/parameters/create" element={<SsmCreateParameterPage />} />
        <Route path="/cloudformation" element={<Navigate to="/cloudformation/stacks" replace />} />
        <Route path="/cloudformation/stacks" element={<CloudFormationPage />} />
        <Route path="/cloudformation/stacks/create" element={<StackCreateWizard />} />
        <Route path="/cloudformation/stacks/:name" element={<CloudFormationPage />} />
        <Route path="/cloudformation/stacksets" element={<CfnStackSetsPage />} />
        <Route path="/cloudformation/stacksets/create" element={<CfnCreateStackSetPage />} />
        <Route path="/cloudformation/exports" element={<CfnExportsPage />} />
        <Route path="/route53" element={<Navigate to="/route53/hosted-zones" replace />} />
        <Route path="/route53/hosted-zones" element={<Route53Page />} />
        <Route path="/route53/hosted-zones/create" element={<Route53CreateHostedZonePage />} />
        <Route path="/route53/hosted-zones/:zoneId" element={<Route53Page />} />
        <Route path="/route53/zones/:zoneId" element={<Route53Page />} />
        <Route path="/rds" element={<RdsDashboardPage />} />
        <Route path="/rds/dashboard" element={<RdsDashboardPage />} />
        <Route path="/rds/databases" element={<RdsPage mode="databases" />} />
        <Route path="/rds/databases/create" element={<RdsCreateDatabasePage />} />
        <Route path="/rds/snapshots" element={<RdsPage mode="snapshots" />} />
        <Route path="/rds/snapshots/create" element={<RdsTakeSnapshotPage />} />
        <Route path="/rds/subnet-groups" element={<RdsSubnetGroupsPage mode="list" />} />
        <Route path="/rds/subnet-groups/create" element={<RdsSubnetGroupsPage mode="create" />} />
        <Route path="/rds/parameter-groups" element={<RdsParameterGroupsPage mode="list" />} />
        <Route
          path="/rds/parameter-groups/create"
          element={<RdsParameterGroupsPage mode="create" />}
        />
        <Route path="/rds/proxies" element={<RdsProxiesPage mode="list" />} />
        <Route path="/rds/proxies/create" element={<RdsProxiesPage mode="create" />} />
        <Route path="/rds/events" element={<RdsEventsPage />} />
        <Route path="/ecr" element={<Navigate to="/ecr/repositories" replace />} />
        <Route path="/ecr/repositories" element={<EcrPage />} />
        <Route path="/ecr/repositories/create" element={<EcrCreateRepoPage />} />
        <Route path="/ecr/repositories/*" element={<EcrPage />} />
        <Route path="/ecs" element={<Navigate to="/ecs/clusters" replace />} />
        <Route path="/ecs/clusters" element={<EcsPage mode="clusters" />} />
        <Route path="/ecs/clusters/create" element={<EcsCreateClusterPage />} />
        <Route path="/ecs/task-definitions" element={<EcsPage mode="task-definitions" />} />
        <Route path="/cognito" element={<Navigate to="/cognito/user-pools" replace />} />
        <Route path="/cognito/user-pools" element={<CognitoPage />} />
        <Route path="/cognito/user-pools/create" element={<CognitoCreateUserPoolPage />} />
        <Route path="/cognito/user-pools/:poolId" element={<CognitoPage />} />
        <Route path="/billing" element={<BillingHomePage />} />
        <Route path="/billing/home" element={<BillingHomePage />} />
        <Route path="/billing/budgets" element={<BillingBudgetsPage />} />
        <Route path="/billing/budgets/create" element={<BillingCreateBudgetPage />} />
        <Route path="/billing/budgets/:budgetName" element={<BillingBudgetDetailPage />} />
        <Route path="/billing/cost-explorer" element={<BillingCostExplorerPage />} />
        <Route path="/billing/bills" element={<BillingBillsPage />} />
        <Route path="/billing/credits" element={<BillingBillsPage />} />
        <Route path="/billing/payments" element={<BillingBillsPage />} />
        <Route path="/billing/preferences" element={<BillingPreferencesPage />} />
        <Route
          path="/billing/dashboards"
          element={<BillingPreviewSectionPage section="dashboards" />}
        />
        <Route
          path="/billing/anomaly-detection"
          element={<BillingPreviewSectionPage section="anomaly-detection" />}
        />
        <Route
          path="/billing/data-exports"
          element={<BillingPreviewSectionPage section="data-exports" />}
        />
        <Route
          path="/billing/cost-allocation-tags"
          element={<BillingPreviewSectionPage section="cost-allocation-tags" />}
        />
        <Route
          path="/billing/cost-categories"
          element={<BillingPreviewSectionPage section="cost-categories" />}
        />
        <Route
          path="/billing/cost-optimization-hub"
          element={<BillingPreviewSectionPage section="cost-optimization-hub" />}
        />
        <Route
          path="/billing/savings-plans"
          element={<BillingPreviewSectionPage section="savings-plans" />}
        />
        <Route
          path="/billing/reservations"
          element={<BillingPreviewSectionPage section="reservations" />}
        />
        <Route
          path="/billing/pricing-calculator"
          element={<BillingPreviewSectionPage section="pricing-calculator" />}
        />
        <Route path="/scenarios" element={<ScenariosPage />} />
        <Route path="/snapshots" element={<SnapshotsPage />} />
        <Route path="/services/:serviceId" element={<ServicePreviewPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </ConsoleShell>
  );
}
