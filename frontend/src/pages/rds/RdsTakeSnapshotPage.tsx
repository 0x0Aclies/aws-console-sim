import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../../api/client';
import type { AccessDeniedDetail, RdsInstance, RdsSnapshot } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import RdsTagEditor from './RdsTagEditor';
import {
  getErrorMessage,
  isForbidden,
  rowsToTags,
  validateTagRows,
  type EditableTagRow,
} from './rdsUtils';

export default function RdsTakeSnapshotPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const prefillDb = searchParams.get('db') || '';
  const ctxGenRef = useRef(0);
  const tagSeqRef = useRef(1);

  const [instances, setInstances] = useState<RdsInstance[]>([]);
  const [instancesLoading, setInstancesLoading] = useState(false);
  const [instancesLoadNote, setInstancesLoadNote] = useState<string | null>(null);

  const [dbId, setDbId] = useState(prefillDb);
  const [manualDbMode, setManualDbMode] = useState(false);
  const [snapshotName, setSnapshotName] = useState('');
  const [tagRows, setTagRows] = useState<EditableTagRow[]>([]);

  const [validationAttempted, setValidationAttempted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadInstances = useCallback(async () => {
    const gen = ctxGenRef.current;
    setInstancesLoading(true);
    setInstancesLoadNote(null);
    try {
      const res = await api.get<{ instances: RdsInstance[] }>('/api/services/rds/instances');
      if (gen !== ctxGenRef.current) return;
      const list = res.instances ?? [];
      setInstances(list);
      if (list.length > 0) {
        setDbId((prev) => {
          if (prefillDb && list.some((i) => i.dbInstanceIdentifier === prefillDb)) return prefillDb;
          if (prev && list.some((i) => i.dbInstanceIdentifier === prev)) return prev;
          return list[0].dbInstanceIdentifier;
        });
      }
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setInstances([]);
      setManualDbMode(true);
      setInstancesLoadNote(
        isForbidden(err)
          ? 'Could not list DB instances (access denied). You can enter a DB instance identifier manually.'
          : 'Could not list DB instances. You can enter a DB instance identifier manually.'
      );
    } finally {
      if (gen === ctxGenRef.current) setInstancesLoading(false);
    }
  }, [prefillDb]);

  useEffect(() => {
    ctxGenRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setManualDbMode(false);
    setDbId(prefillDb);
    void loadInstances();
    return () => {
      ctxGenRef.current += 1;
    };
  }, [region, activePrincipal.arn, prefillDb, loadInstances]);

  const dbOptions: SelectProps.Option[] = useMemo(
    () =>
      instances.map((i) => ({
        label: i.dbInstanceIdentifier,
        value: i.dbInstanceIdentifier,
        description: `${i.engine}${i.engineVersion ? ` ${i.engineVersion}` : ''} • ${i.status}`,
      })),
    [instances]
  );

  const tagValidation = useMemo(() => validateTagRows(tagRows), [tagRows]);
  const dbError = !dbId.trim() ? 'Select or enter a DB instance identifier.' : undefined;
  const snapError = !snapshotName.trim() ? 'Snapshot name is required.' : undefined;

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setDenied(null);
    setSubmitError(null);

    if (dbError || snapError || !tagValidation.isValid) {
      setSubmitError('Resolve the highlighted validation errors before taking the snapshot.');
      return;
    }

    const gen = ctxGenRef.current;
    setSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        dbInstanceIdentifier: dbId.trim(),
        dbSnapshotIdentifier: snapshotName.trim(),
      };
      if (tagRows.length > 0) {
        payload.tags = rowsToTags(tagRows);
      }
      const created = await api.post<RdsSnapshot>('/api/services/rds/snapshots', payload);
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Snapshot created',
        content: (
          <span>
            Created snapshot <code>{created.dbSnapshotIdentifier}</code> from{' '}
            <code>{created.dbInstanceIdentifier}</code>.
          </span>
        ),
      });
      bumpRefresh();
      navigate('/rds/snapshots');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to take DB snapshot.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Take a manual snapshot of an existing modeled DB instance.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={26} />
            <span>Take DB Snapshot</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSubmit();
        }}
      >
        <Form
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                wrapText={false}
                disabled={submitting}
                onClick={() => navigate('/rds/snapshots')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
                disabled={!instancesLoading && instances.length === 0 && !manualDbMode}
              >
                Take Snapshot
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not take DB snapshot"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}
            {instancesLoadNote && <Alert type="info">{instancesLoadNote}</Alert>}

            {!instancesLoading && instances.length === 0 && !manualDbMode ? (
              <Container header={<Header variant="h2">No DB instances found</Header>}>
                <SpaceBetween size="m">
                  <Box color="text-body-secondary">
                    There are no DB instances in <strong>{region}</strong> to snapshot yet. Create a
                    database first or enter an instance identifier manually.
                  </Box>
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      variant="primary"
                      wrapText={false}
                      onClick={() => navigate('/rds/databases/create')}
                    >
                      Create database
                    </Button>
                    <Button wrapText={false} onClick={() => setManualDbMode(true)}>
                      Enter identifier manually
                    </Button>
                  </SpaceBetween>
                </SpaceBetween>
              </Container>
            ) : (
              <>
                <Container header={<Header variant="h2">Settings</Header>}>
                  <SpaceBetween size="m">
                    {!manualDbMode && instances.length > 0 ? (
                      <FormField
                        label="DB instance"
                        description="Choose the source DB instance to snapshot."
                        errorText={validationAttempted ? dbError : undefined}
                        secondaryControl={
                          <Button
                            wrapText={false}
                            disabled={submitting}
                            onClick={() => setManualDbMode(true)}
                          >
                            Enter manually
                          </Button>
                        }
                      >
                        <Select
                          disabled={submitting || instancesLoading}
                          statusType={instancesLoading ? 'loading' : 'finished'}
                          loadingText="Loading DB instances..."
                          filteringType="auto"
                          selectedOption={dbOptions.find((o) => o.value === dbId) || null}
                          onChange={({ detail }) => {
                            if (detail.selectedOption.value) setDbId(detail.selectedOption.value);
                          }}
                          options={dbOptions}
                          placeholder="Select a DB instance"
                        />
                      </FormField>
                    ) : (
                      <FormField
                        label="DB instance identifier"
                        errorText={validationAttempted ? dbError : undefined}
                        secondaryControl={
                          instances.length > 0 ? (
                            <Button
                              wrapText={false}
                              disabled={submitting}
                              onClick={() => setManualDbMode(false)}
                            >
                              Choose from list
                            </Button>
                          ) : undefined
                        }
                      >
                        <Input
                          value={dbId}
                          disabled={submitting}
                          placeholder="app-postgres-dev"
                          onChange={({ detail }) => setDbId(detail.value)}
                        />
                      </FormField>
                    )}

                    <FormField
                      label="Snapshot name"
                      description="Unique identifier for the manual snapshot in this region."
                      errorText={
                        validationAttempted || snapshotName.length > 0 ? snapError : undefined
                      }
                    >
                      <Input
                        value={snapshotName}
                        disabled={submitting}
                        placeholder="app-postgres-manual-snap"
                        onChange={({ detail }) => {
                          setSnapshotName(detail.value);
                          if (submitError) setSubmitError(null);
                        }}
                      />
                    </FormField>
                  </SpaceBetween>
                </Container>

                <Container
                  header={
                    <Header
                      variant="h2"
                      description="Optionally attach key-value tags to the snapshot."
                    >
                      Tags - optional
                    </Header>
                  }
                >
                  <SpaceBetween size="s">
                    {validationAttempted && tagValidation.summaryErrors.length > 0 && (
                      <Alert type="error">{tagValidation.summaryErrors.join(' ')}</Alert>
                    )}
                    <RdsTagEditor
                      rows={tagRows}
                      onChange={setTagRows}
                      validation={tagValidation}
                      showValidation={validationAttempted}
                      disabled={submitting}
                      nextId={() => `snap-tag-${tagSeqRef.current++}`}
                    />
                  </SpaceBetween>
                </Container>
              </>
            )}
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
