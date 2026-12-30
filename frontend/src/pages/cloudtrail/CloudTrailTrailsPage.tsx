import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, CloudTrailTrailItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function CloudTrailTrailsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const [trails, setTrails] = useState<CloudTrailTrailItem[]>([]);
  const [selected, setSelected] = useState<CloudTrailTrailItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setLoadError(null);
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<{ trails: CloudTrailTrailItem[] }>('/api/services/cloudtrail/trails');
      if (reqId !== reqRef.current) return;
      const list = res.trails || [];
      setTrails(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((t) => t.name === item.name))
          .filter((t): t is CloudTrailTrailItem => Boolean(t))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setTrails([]);
      setSelected([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else setLoadError(getErrorMessage(e, 'Failed to load CloudTrail trails.'));
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    return () => {
      reqRef.current += 1;
    };
  }, [region, activePrincipal.arn, refreshNonce]);

  const activeTrail = selected[0] || null;

  const handleToggleLogging = async (logging: boolean) => {
    if (!activeTrail) return;
    setDenied(null);
    try {
      await api.post(
        `/api/services/cloudtrail/trails/${encodeURIComponent(activeTrail.name)}/logging`,
        { logging }
      );
      addFlash({
        type: 'success',
        content: `${logging ? 'Started' : 'Stopped'} logging for trail ${activeTrail.name}.`,
      });
      void load();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          content: getErrorMessage(e, 'Failed to update logging state.'),
        });
    }
  };

  const handleDelete = async () => {
    if (!activeTrail) return;
    setDenied(null);
    try {
      await api.delete(`/api/services/cloudtrail/trails/${encodeURIComponent(activeTrail.name)}`);
      addFlash({ type: 'success', content: `Deleted trail ${activeTrail.name}.` });
      setSelected([]);
      void load();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to delete trail.') });
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Configure CloudTrail trails to deliver audit events to an S3 bucket.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudtrail" size={28} />
            <span>Trails</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Failed to load trails"
            action={
              <Button wrapText={false} onClick={() => void load()}>
                Retry
              </Button>
            }
          >
            {loadError}
          </Alert>
        )}

        <Box variant="small" color="text-body-secondary">
          Note: Trail metadata is modeled in Moto, while CloudTrail event history is stored in
          SQLite.
        </Box>

        <Table
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="name"
          loading={loading}
          header={
            <Header
              variant="h2"
              counter={`(${trails.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh trails" onClick={() => void load()} />
                  <Button
                    wrapText={false}
                    disabled={!activeTrail}
                    onClick={() => void handleToggleLogging(!activeTrail?.isLogging)}
                  >
                    {activeTrail?.isLogging ? 'Stop logging' : 'Start logging'}
                  </Button>
                  <Button
                    wrapText={false}
                    disabled={!activeTrail}
                    onClick={() => void handleDelete()}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/cloudtrail/trails/create')}
                  >
                    Create trail
                  </Button>
                </SpaceBetween>
              }
            >
              Trails
            </Header>
          }
          items={trails}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              maxWidth: 185,
              cell: (t) => (
                <span
                  title={t.name}
                  style={{
                    display: 'block',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                    maxWidth: 165,
                  }}
                >
                  {t.name}
                </span>
              ),
            },
            { id: 'homeRegion', header: 'Home region', maxWidth: 120, cell: (t) => t.homeRegion },
            {
              id: 'multiRegion',
              header: 'Multi-region trail',
              maxWidth: 135,
              cell: (t) => (t.isMultiRegionTrail ? 'Yes' : 'No'),
            },
            {
              id: 'status',
              header: 'Logging status',
              maxWidth: 135,
              cell: (t) => (
                <StatusIndicator type={t.isLogging ? 'success' : 'stopped'}>
                  {t.isLogging ? 'Logging' : 'Not logging'}
                </StatusIndicator>
              ),
            },
            {
              id: 'bucket',
              header: 'S3 bucket',
              maxWidth: 165,
              cell: (t) =>
                t.s3BucketName ? (
                  <span
                    title={t.s3BucketName}
                    style={{
                      display: 'block',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      maxWidth: 145,
                    }}
                  >
                    {t.s3BucketName}
                  </span>
                ) : (
                  '-'
                ),
            },
            {
              id: 'arn',
              header: 'ARN',
              maxWidth: 200,
              cell: (t) => (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 4,
                    maxWidth: 180,
                    minWidth: 0,
                  }}
                >
                  <span
                    title={t.trailArn}
                    style={{
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      minWidth: 0,
                      flex: 1,
                    }}
                  >
                    <code>{t.trailArn}</code>
                  </span>
                  <span style={{ flexShrink: 0 }}>
                    <Button
                      variant="inline-icon"
                      iconName="copy"
                      ariaLabel={`Copy ARN for ${t.name}`}
                      onClick={async () => {
                        try {
                          if (!navigator.clipboard?.writeText) {
                            throw new Error(
                              'Clipboard API is unavailable in this browser context.'
                            );
                          }
                          await navigator.clipboard.writeText(t.trailArn);
                          addFlash({ type: 'info', content: `Copied ARN for ${t.name}.` });
                        } catch (e: unknown) {
                          addFlash({
                            type: 'error',
                            header: 'Copy failed',
                            content: getErrorMessage(e, 'Could not copy ARN to clipboard.'),
                          });
                        }
                      }}
                    />
                  </span>
                </div>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <SpaceBetween size="xs">
                <Box variant="h3" color="inherit">
                  No trails
                </Box>
                <Box variant="p" color="text-body-secondary">
                  No trails to display.
                </Box>
                <div>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/cloudtrail/trails/create')}
                  >
                    Create trail
                  </Button>
                </div>
              </SpaceBetween>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
