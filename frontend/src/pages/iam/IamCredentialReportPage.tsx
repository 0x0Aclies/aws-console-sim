import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamCredentialReportGenerateResponse,
  IamCredentialReportResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { formatIamDate, getErrorMessage, isAccessDeniedError } from './iamUtils';

function renderFlagIndicator(value: string | undefined, positiveIsGood: boolean) {
  const normalized = (value || '').toLowerCase();
  if (normalized === 'true') {
    return (
      <StatusIndicator type={positiveIsGood ? 'success' : 'info'}>true</StatusIndicator>
    );
  }
  if (normalized === 'false') {
    return (
      <StatusIndicator type={positiveIsGood ? 'warning' : 'stopped'}>false</StatusIndicator>
    );
  }
  return <Box color="text-body-secondary">{value || 'N/A'}</Box>;
}

export default function IamCredentialReportPage() {
  const { activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const [report, setReport] = useState<IamCredentialReportResponse | null>(null);
  const [selected, setSelected] = useState<Record<string, string>[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqRef = useRef(0);

  // Clear state cleanly on principal switch
  useEffect(() => {
    reqRef.current += 1;
    setLoading(false);
    setGenerating(false);
    setReport(null);
    setSelected([]);
    setFilter('');
    setDenied(null);
    setLoadError(null);
  }, [activePrincipal.arn]);

  const fetchReport = useCallback(async (allowMissing: boolean) => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<IamCredentialReportResponse>(
        '/api/services/iam/credential-report'
      );
      if (reqId !== reqRef.current) return;
      setReport(res);
      setSelected([]);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setReport(null);
      setSelected([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else if (allowMissing && e instanceof ApiError && e.status === 404) {
        // Report has not been generated yet; let empty state guide user.
        setLoadError(null);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load credential report.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchReport(true);
  }, [fetchReport, refreshNonce, activePrincipal.arn]);

  const handleGenerateAndRefresh = async () => {
    const reqId = ++reqRef.current;
    setGenerating(true);
    setDenied(null);
    setLoadError(null);
    try {
      const gen = await api.post<IamCredentialReportGenerateResponse>(
        '/api/services/iam/credential-report'
      );
      if (reqId !== reqRef.current) return;
      const res = await api.get<IamCredentialReportResponse>(
        '/api/services/iam/credential-report'
      );
      if (reqId !== reqRef.current) return;
      setReport(res);
      setSelected([]);
      addFlash({
        type: 'success',
        header: 'Credential report ready',
        content: gen.description || `Report state: ${gen.state}.`,
      });
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setReport(null);
        setSelected([]);
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to generate credential report.'));
      }
    } finally {
      if (reqId === reqRef.current) setGenerating(false);
    }
  };

  const handleDownloadCsv = () => {
    if (!report?.csv) return;
    const blob = new Blob([report.csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    try {
      const link = document.createElement('a');
      link.href = url;
      const stamp = report.generatedTime
        ? report.generatedTime.replace(/[:.]/g, '-')
        : 'latest';
      link.download = `iam-credential-report-${stamp}.csv`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      addFlash({ type: 'info', content: 'Downloaded IAM credential report CSV.' });
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  };

  const rows = report?.rows || [];
  const filteredRows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter((row) =>
      Object.values(row).some((val) => String(val || '').toLowerCase().includes(q))
    );
  }, [rows, filter]);

  const activeRow = selected[0] ?? null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global service — Audit all IAM users and root account credential statuses (passwords, MFA, and access keys)."
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="download"
                disabled={!report?.csv}
                onClick={handleDownloadCsv}
              >
                Download CSV
              </Button>
              <Button
                variant="primary"
                iconName="refresh"
                loading={generating}
                onClick={() => void handleGenerateAndRefresh()}
              >
                Generate &amp; refresh
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Credential report</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Credential report error">
            {loadError}
          </Alert>
        )}

        {report && (
          <Container>
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'Generated time', value: formatIamDate(report.generatedTime) },
                { label: 'Report format', value: report.reportFormat || 'text/csv' },
                { label: 'Total identities', value: String(rows.length) },
              ]}
            />
          </Container>
        )}

        <Table<Record<string, string>>
          loading={loading || generating}
          loadingText={generating ? 'Generating credential report...' : 'Loading credential report...'}
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="user"
          items={filteredRows}
          wrapLines
          header={
            <Header counter={`(${filteredRows.length})`}>
              Identities
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search users, status, or ARN"
              countText={`${filteredRows.length} match${filteredRows.length === 1 ? '' : 'es'}`}
            />
          }
          columnDefinitions={[
            {
              id: 'user',
              header: 'User',
              cell: (row) => {
                const user = row.user || '-';
                if (user === '<root_account>' || user === '-') {
                  return <Box fontWeight="bold">{user}</Box>;
                }
                return (
                  <Link
                    onFollow={(e) => {
                      e.preventDefault();
                      navigate(`/iam/users/${encodeURIComponent(user)}`);
                    }}
                  >
                    {user}
                  </Link>
                );
              },
              sortingField: 'user',
            },
            {
              id: 'password_enabled',
              header: 'Password enabled',
              cell: (row) => renderFlagIndicator(row.password_enabled, false),
            },
            {
              id: 'mfa_active',
              header: 'MFA active',
              cell: (row) => renderFlagIndicator(row.mfa_active, true),
            },
            {
              id: 'access_key_1_active',
              header: 'Access key 1 active',
              cell: (row) => renderFlagIndicator(row.access_key_1_active, false),
            },
            {
              id: 'access_key_2_active',
              header: 'Access key 2 active',
              cell: (row) => renderFlagIndicator(row.access_key_2_active, false),
            },
            {
              id: 'user_creation_time',
              header: 'User created',
              cell: (row) => formatIamDate(row.user_creation_time),
            },
          ]}
          empty={
            <Box textAlign="center" color="text-body-secondary" padding={{ vertical: 'l' }}>
              <SpaceBetween size="xs">
                <Box variant="strong">
                  {report ? 'No matching entries' : 'No credential report loaded'}
                </Box>
                <Box variant="p" color="text-body-secondary">
                  {report
                    ? 'Clear the filter to see all identities in the report.'
                    : 'Click Generate & refresh to generate a fresh IAM credential report CSV.'}
                </Box>
                {!report && (
                  <Button
                    loading={generating}
                    onClick={() => void handleGenerateAndRefresh()}
                  >
                    Generate &amp; refresh
                  </Button>
                )}
              </SpaceBetween>
            </Box>
          }
        />

        {activeRow && (
          <Container header={<Header variant="h2">Details: {activeRow.user}</Header>}>
            <KeyValuePairs
              columns={3}
              items={Object.entries(activeRow).map(([key, value]) => ({
                label: key,
                value: (
                  <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                    {value || '-'}
                  </code>
                ),
              }))}
            />
          </Container>
        )}
      </SpaceBetween>
    </ContentLayout>
  );
}
