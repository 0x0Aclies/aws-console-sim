import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Multiselect, { type MultiselectProps } from '@cloudscape-design/components/multiselect';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { REGIONS } from '../../constants/services';
import { useConsole } from '../../state/ConsoleContext';
import { CONFIG_ID_REGEX, getErrorMessage, isAccessDeniedError } from './s3Utils';

type ScopeMode = 'all' | 'regions';

interface PutStorageLensResponse {
  updated: boolean;
  id: string;
  storageLensArn: string;
  isEnabled: boolean;
}

function validateConfigId(raw: string): string | undefined {
  const id = raw.trim();
  if (!id) return 'Dashboard name (config ID) is required.';
  if (id.length > 64) return 'Dashboard name must be 64 characters or fewer.';
  if (!CONFIG_ID_REGEX.test(id)) {
    return "Must contain only letters, numbers, '.', '_', or '-'.";
  }
  return undefined;
}

export default function S3CreateStorageLensPage() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [configId, setConfigId] = useState('');
  const [configIdTouched, setConfigIdTouched] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);

  const [isEnabled, setIsEnabled] = useState(true);
  const [scopeMode, setScopeMode] = useState<ScopeMode>('all');
  const [includeRegions, setIncludeRegions] = useState<readonly MultiselectProps.Option[]>([]);

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const genRef = useRef(0);

  useEffect(() => {
    genRef.current += 1;
    setSubmitting(false);
    setDenied(null);
    setSubmitError(null);
  }, [region, activePrincipal.arn]);

  const trimmedId = configId.trim();
  const idError = useMemo(() => validateConfigId(configId), [configId]);
  const showIdError = configIdTouched || attemptedSubmit || configId.length > 0;

  const regionCodes = useMemo(
    () =>
      includeRegions
        .map((opt) => opt.value)
        .filter((v): v is string => Boolean(v)),
    [includeRegions]
  );

  const scopeError =
    scopeMode === 'regions' && regionCodes.length === 0
      ? 'Select at least one AWS Region when scoping to specific Regions.'
      : undefined;

  const isValid = !idError && !scopeError;

  const regionOptions: MultiselectProps.Option[] = useMemo(
    () =>
      REGIONS.map((r) => ({
        label: `${r.name} (${r.code})`,
        value: r.code,
      })),
    []
  );

  const previewConfig = useMemo(() => {
    const cfg: Record<string, unknown> = {
      Id: trimmedId || '<dashboard-id>',
      AccountLevel: { BucketLevel: {} },
      IsEnabled: isEnabled,
    };
    if (scopeMode === 'regions' && regionCodes.length > 0) {
      cfg.Include = { Regions: regionCodes };
    }
    return JSON.stringify(cfg, null, 2);
  }, [trimmedId, isEnabled, scopeMode, regionCodes]);

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!isValid) return;

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const res = await api.put<PutStorageLensResponse>(
        `/api/services/s3/storage-lens/${encodeURIComponent(trimmedId)}`,
        {
          id: trimmedId,
          isEnabled,
          ...(scopeMode === 'regions' ? { includeRegions: regionCodes } : {}),
        }
      );
      if (gen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Storage Lens dashboard created',
        content: `Saved Storage Lens configuration "${res.id || trimmedId}" (${
          isEnabled ? 'Enabled' : 'Disabled'
        }).`,
      });
      navigate('/s3/storage-lens');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else {
          setSubmitError(
            e.message || 'Access denied creating Storage Lens dashboard.'
          );
        }
      } else {
        setSubmitError(
          getErrorMessage(e, 'Failed to create Storage Lens dashboard.')
        );
      }
    } finally {
      if (gen === genRef.current) setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Configure an S3 Storage Lens dashboard for account-level visibility into storage usage, activity trends, and configuration metadata."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Create dashboard</span>
            <span className="sim-region-pill">us-east-1 (Global)</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              variant="link"
              wrapText={false}
              disabled={submitting}
              onClick={() => navigate('/s3/storage-lens')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={handleSubmit}
            >
              Create dashboard
            </Button>
          </SpaceBetween>
        }
        errorText={
          attemptedSubmit && !isValid
            ? 'Fix the highlighted validation errors before creating the dashboard.'
            : undefined
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          {submitError && (
            <Alert
              type="error"
              header="Failed to create Storage Lens dashboard"
              dismissible
              onDismiss={() => setSubmitError(null)}
            >
              {submitError}
            </Alert>
          )}

          <Container
            header={
              <Header
                variant="h2"
                description="General dashboard identifier, status, and home Region settings."
              >
                General
              </Header>
            }
          >
            <SpaceBetween size="m">
              <FormField
                label="Dashboard name"
                description="1–64 characters containing letters, numbers, periods (.), underscores (_), or hyphens (-)."
                constraintText="Example: analytics-dashboard"
                errorText={showIdError ? idError : undefined}
              >
                <Input
                  value={configId}
                  onChange={({ detail }) => setConfigId(detail.value)}
                  onBlur={() => setConfigIdTouched(true)}
                  placeholder="analytics-dashboard"
                  spellcheck={false}
                />
              </FormField>

              <FormField
                label="Dashboard status"
                description="Enabled dashboards actively collect storage configuration metadata."
              >
                <Toggle
                  checked={isEnabled}
                  onChange={({ detail }) => setIsEnabled(detail.checked)}
                >
                  {isEnabled ? 'Enabled' : 'Disabled'}
                </Toggle>
              </FormField>

              <ColumnLayout columns={2} variant="text-grid">
                <div>
                  <Box variant="awsui-key-label">Home Region</Box>
                  <div>US East (N. Virginia) — us-east-1</div>
                </div>
                <div>
                  <Box variant="awsui-key-label">Resulting ARN pattern</Box>
                  <div>
                    <code>
                      arn:aws:s3:us-east-1:{accountId}:storage-lens/
                      {trimmedId || '<dashboard-id>'}
                    </code>
                  </div>
                </div>
              </ColumnLayout>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Choose whether this dashboard aggregates the entire account or includes specific AWS Regions."
              >
                Dashboard scope
              </Header>
            }
          >
            <SpaceBetween size="m">
              <FormField label="Scope">
                <RadioGroup
                  value={scopeMode}
                  onChange={({ detail }) => setScopeMode(detail.value as ScopeMode)}
                  items={[
                    {
                      value: 'all',
                      label: 'Account-level (all Regions)',
                      description:
                        'Includes account-level and bucket-level metrics across all Regions supported by this simulator.',
                    },
                    {
                      value: 'regions',
                      label: 'Include specific Regions',
                      description:
                        'Limits this dashboard configuration to the selected AWS Regions via Include.Regions.',
                    },
                  ]}
                />
              </FormField>

              {scopeMode === 'regions' && (
                <FormField
                  label="Include Regions"
                  description="Select one or more AWS Regions to include in this dashboard."
                  errorText={attemptedSubmit ? scopeError : undefined}
                >
                  <Multiselect
                    selectedOptions={includeRegions}
                    onChange={({ detail }) => setIncludeRegions(detail.selectedOptions)}
                    options={regionOptions}
                    placeholder="Choose AWS Regions"
                    filteringType="auto"
                  />
                </FormField>
              )}

              <Alert type="info" header="Backend scope support">
                <code>PUT /api/services/s3/storage-lens/&#123;config_id&#125;</code> persists{' '}
                <code>AccountLevel.BucketLevel</code>, <code>IsEnabled</code>, and optional{' '}
                <code>Include.Regions</code>. Per-bucket include/exclude filters and S3 metrics
                export destinations are not modeled by this endpoint.
              </Alert>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Exact StorageLensConfiguration payload that will be saved to Moto."
              >
                Configuration preview
              </Header>
            }
          >
            <pre className="sim-code-block">{previewConfig}</pre>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
