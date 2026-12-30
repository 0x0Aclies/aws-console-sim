import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { BILLING_PREVIEW_SECTIONS } from './billingUtils';
import type { BillingPreviewSectionId } from './types';

interface BillingPreviewSectionPageProps {
  section: BillingPreviewSectionId;
}

export default function BillingPreviewSectionPage({ section }: BillingPreviewSectionPageProps) {
  const navigate = useNavigate();
  const meta = BILLING_PREVIEW_SECTIONS[section];
  const exampleAction = `${meta.iamPrefix}:*`;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={meta.subtitle}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => navigate('/billing/budgets')}>Open Budgets</Button>
              <Button variant="primary" onClick={() => navigate('/billing/cost-explorer')}>
                Open Cost Explorer
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <span>{meta.title}</span>
            <Badge color="grey">Preview</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Preview only — API not emulated in Moto 5.2.7">
          {meta.whyUnavailable} This page is shown to preserve the authentic AWS Billing and Cost
          Management console structure without providing fake mutation buttons.
        </Alert>

        <Container header={<Header variant="h2">Feature details</Header>}>
          <KeyValuePairs
            columns={2}
            items={[
              { label: 'Section', value: meta.title },
              { label: 'Simulator maturity', value: <Badge color="grey">Preview</Badge> },
              { label: 'Missing Moto 5.2.7 API', value: <code>{meta.missingApi}</code> },
              { label: 'Related IAM prefix', value: <code>{exampleAction}</code> },
              { label: 'Overview', value: meta.description },
            ]}
          />
        </Container>

        <Container header={<Header variant="h2">Explore live Billing &amp; Cost features</Header>}>
          <SpaceBetween size="m">
            <Box color="text-body-secondary">
              Use the live and modeled workflows below to manage budgets, notifications, Cost
              Explorer queries, and IAM policy evaluations inside this local simulator:
            </Box>
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="primary" onClick={() => navigate('/billing/budgets')}>
                Go to Budgets
              </Button>
              <Button onClick={() => navigate('/billing/cost-explorer')}>
                Go to Cost Explorer
              </Button>
              <Button onClick={() => navigate('/billing')}>Billing Home</Button>
              <Button
                onClick={() =>
                  navigate(
                    `/iam/simulator?action=${encodeURIComponent(exampleAction)}&resource=${encodeURIComponent('*')}`
                  )
                }
              >
                Test {exampleAction} in Policy Simulator
              </Button>
            </SpaceBetween>
          </SpaceBetween>
        </Container>
      </SpaceBetween>
    </ContentLayout>
  );
}
