import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate, useParams } from 'react-router-dom';
import { SERVICE_CATALOG } from '../constants/services';
import ServiceIcon from '../components/ServiceIcon';

export default function ServicePreviewPage() {
  const { serviceId } = useParams();
  const navigate = useNavigate();
  const svc = SERVICE_CATALOG.find((s) => s.id === serviceId);

  if (!svc) {
    return (
      <ContentLayout header={<Header variant="h1">Service Not Found</Header>}>
        <SpaceBetween size="m">
          <Alert type="warning" header="Unknown service">
            No service entry matched <code>{serviceId}</code>.
          </Alert>
          <Button onClick={() => navigate('/')}>Return to Console Home</Button>
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const exampleAction = `${svc.iamPrefix}:*`;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={svc.fullName}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => navigate('/')}>Console Home</Button>
              <Button
                variant="primary"
                onClick={() =>
                  navigate(
                    `/iam/simulator?action=${encodeURIComponent(exampleAction)}&resource=${encodeURIComponent('*')}`
                  )
                }
              >
                Test {exampleAction} in Policy Simulator
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId={svc.id} category={svc.category} size={28} />
            <span>{svc.name}</span>
            <Badge color="grey">Preview</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Preview only — not emulated locally yet">
          This service is listed in the catalog for console authenticity and IAM policy planning.
          No resources are created or emulated locally for <strong>{svc.fullName}</strong>. You can
          still author and evaluate IAM policies referencing <code>{exampleAction}</code> in the
          IAM Policy Simulator.
        </Alert>

        <Container header={<Header variant="h2">Service Overview</Header>}>
          <KeyValuePairs
            columns={2}
            items={[
              { label: 'Service Name', value: svc.fullName },
              { label: 'Category', value: svc.category },
              { label: 'IAM Action Prefix', value: <code>{svc.iamPrefix}:*</code> },
              { label: 'Scope', value: svc.global ? 'Global' : 'Regional' },
              { label: 'Simulator Maturity', value: <Badge color="grey">Preview (catalog only)</Badge> },
              { label: 'Description', value: svc.description },
            ]}
          />
        </Container>

        <Container header={<Header variant="h2">Currently Live & Modeled Services</Header>}>
          <Box>
            Interactive local services right now: <strong>IAM</strong>, <strong>STS</strong>,{' '}
            <strong>S3</strong>, <strong>KMS</strong>, <strong>CloudTrail</strong>,{' '}
            <strong>DynamoDB</strong>, <strong>SQS</strong>, <strong>SNS</strong>,{' '}
            <strong>EventBridge</strong>, <strong>CloudWatch</strong>,{' '}
            <strong>Secrets Manager</strong>, <strong>Systems Manager (Parameter Store)</strong>,{' '}
            <strong>CloudFormation</strong>, <strong>Route 53</strong>, <strong>Cognito</strong>{' '}
            (live), and <strong>VPC</strong>, <strong>EC2</strong>, <strong>Lambda</strong>,{' '}
            <strong>API Gateway</strong>, <strong>RDS</strong>, <strong>ECR</strong>,{' '}
            <strong>ECS</strong> (modeled / simulated execution).
          </Box>
        </Container>
      </SpaceBetween>
    </ContentLayout>
  );
}
