import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CfnExportItem,
  CfnExportsListResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function CfnExportsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, addFlash } = useConsole();

  const [exportsList, setExportsList] = useState<CfnExportItem[]>([]);
  const [textFilter, setTextFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqRef = useRef(0);

  // Clear state cleanly on region or principal switch
  useEffect(() => {
    reqRef.current += 1;
    setExportsList([]);
    setLoading(false);
    setDenied(null);
    setLoadError(null);
  }, [region, activePrincipal.arn]);

  const loadExports = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<CfnExportsListResponse>('/api/services/cloudformation/exports');
      if (reqId !== reqRef.current) return;
      setExportsList(res.exports || []);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setExportsList([]);
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load CloudFormation exports.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadExports();
  }, [loadExports, region, activePrincipal.arn, refreshNonce]);

  const filteredExports = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    if (!q) return exportsList;
    return exportsList.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.value.toLowerCase().includes(q) ||
        item.exportingStackId.toLowerCase().includes(q)
    );
  }, [exportsList, textFilter]);

  const handleCopy = async (label: string, text: string) => {
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard API is unavailable in this browser context.');
      }
      await navigator.clipboard.writeText(text);
      addFlash({ type: 'info', content: `Copied ${label}: ${text}` });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, `Could not copy ${label}.`),
      });
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Cross-stack output values exported by CloudFormation stacks.`}
          actions={
            <Button
              iconName="refresh"
              ariaLabel="Refresh exports"
              loading={loading}
              onClick={() => void loadExports()}
            />
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudformation" size={28} />
            <span>Exports</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load exports">
            {loadError}
          </Alert>
        )}

        <Table
          trackBy="name"
          loading={loading}
          loadingText="Loading exports..."
          wrapLines
          header={
            <Header variant="h2" counter={`(${exportsList.length})`}>
              Exports
            </Header>
          }
          filter={
            <TextFilter
              filteringText={textFilter}
              onChange={({ detail }) => setTextFilter(detail.filteringText)}
              filteringPlaceholder="Filter exports by name, value, or stack ID"
            />
          }
          items={filteredExports}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              cell: (item) => <code>{item.name}</code>,
            },
            {
              id: 'value',
              header: 'Value',
              cell: (item) => (
                <code style={{ overflowWrap: 'anywhere' }}>{item.value}</code>
              ),
            },
            {
              id: 'stack',
              header: 'Exporting stack',
              cell: (item) => (
                <code style={{ overflowWrap: 'anywhere' }}>{item.exportingStackId}</code>
              ),
            },
            {
              id: 'actions',
              header: 'Actions',
              width: 315,
              minWidth: 315,
              cell: (item) => (
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    wrapText={false}
                    onClick={() => void handleCopy('export name', item.name)}
                  >
                    Copy name
                  </Button>
                  <Button
                    wrapText={false}
                    onClick={() => void handleCopy('export value', item.value)}
                  >
                    Copy value
                  </Button>
                </SpaceBetween>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No exports</strong>
              <Box variant="small" color="text-body-secondary">
                No CloudFormation stacks in {region} declare exported outputs yet. Add an{' '}
                <code>Export</code> block to a stack output to share values across stacks.
              </Box>
              <Button variant="primary" onClick={() => navigate('/cloudformation/stacks/create')}>
                Create stack
              </Button>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
