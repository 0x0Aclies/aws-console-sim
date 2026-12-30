import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type { AccessDeniedDetail, LambdaFunctionSummary } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { RuntimeLogo } from '../../components/BrandLogos';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { formatTimestamp, getErrorMessage, isAccessDeniedError } from './lambdaUtils';

export default function LambdaFunctionsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const [functions, setFunctions] = useState<LambdaFunctionSummary[]>([]);
  const [selected, setSelected] = useState<LambdaFunctionSummary[]>([]);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const contextGenRef = useRef(0);

  // Clear state cleanly on region / principal switch
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    setFunctions([]);
    setSelected([]);
    setDenied(null);
    setLoading(false);
    setDeleteModalOpen(false);
    setDeleting(false);
  }, [region, activePrincipal.arn]);

  const load = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ functions: LambdaFunctionSummary[] }>(
        '/api/services/lambda/functions'
      );
      if (reqId !== reqRef.current) return;
      const list = res.functions || [];
      setFunctions(list);
      setSelected((prev) =>
        prev.filter((item) => list.some((f) => f.functionName === item.functionName))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setFunctions([]);
      setSelected([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load Lambda functions',
          content: getErrorMessage(e, 'Failed to load Lambda functions.'),
        });
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, [addFlash]);

  useEffect(() => {
    void load();
  }, [load, region, activePrincipal.arn, refreshNonce]);

  const handleDeleteSelected = async () => {
    if (selected.length === 0) return;
    const ctxGen = contextGenRef.current;
    const targets = [...selected];
    setDeleting(true);
    setDenied(null);
    try {
      for (const fn of targets) {
        if (ctxGen !== contextGenRef.current) return;
        try {
          await api.delete(`/api/services/lambda/functions/${encodeURIComponent(fn.functionName)}`);
          if (ctxGen !== contextGenRef.current) return;
          addFlash({ type: 'success', content: `Deleted function ${fn.functionName}.` });
        } catch (e: unknown) {
          if (ctxGen !== contextGenRef.current) return;
          if (isAccessDeniedError(e) && e.denied) {
            setDenied(e.denied);
            break;
          }
          addFlash({
            type: 'error',
            header: `Delete failed for ${fn.functionName}`,
            content: getErrorMessage(e, `Failed to delete ${fn.functionName}.`),
          });
        }
      }
      if (ctxGen !== contextGenRef.current) return;
      setDeleteModalOpen(false);
      setSelected([]);
      await load();
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeleting(false);
      }
    }
  };

  const filtered = functions.filter((f) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      f.functionName.toLowerCase().includes(q) ||
      (f.description || '').toLowerCase().includes(q) ||
      (f.runtime || '').toLowerCase().includes(q) ||
      (f.packageType || '').toLowerCase().includes(q)
    );
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="AWS Lambda functions backed by Moto metadata with simulated, Docker-free invocation."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>Functions</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        <Alert type="info" header="Modeled execution mode">
          Invocations run static AST validation (no Docker container spawning and no host code
          execution) and record synthetic logs &amp; timing metrics in SQLite.
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="functionName"
          loading={loading}
          loadingText="Loading functions..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0
                  ? `(${selected.length}/${functions.length})`
                  : `(${functions.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    loading={loading}
                    ariaLabel="Refresh functions"
                    onClick={() => void load()}
                  />
                  <ButtonDropdown
                    disabled={selected.length === 0 || deleting}
                    items={[
                      { id: 'open', text: 'View details', disabled: selected.length !== 1 },
                      { id: 'delete', text: 'Delete' },
                    ]}
                    onItemClick={({ detail }) => {
                      if (detail.id === 'open' && selected[0]) {
                        navigate(
                          `/lambda/functions/${encodeURIComponent(selected[0].functionName)}`
                        );
                      } else if (detail.id === 'delete') {
                        setDeleteModalOpen(true);
                      }
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button variant="primary" onClick={() => navigate('/lambda/functions/create')}>
                    Create function
                  </Button>
                </SpaceBetween>
              }
            >
              Functions
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search by attributes or by keyword"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Function name',
              cell: (f) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={() =>
                    navigate(`/lambda/functions/${encodeURIComponent(f.functionName)}`)
                  }
                >
                  {f.functionName}
                </button>
              ),
            },
            { id: 'desc', header: 'Description', cell: (f) => f.description || '-' },
            { id: 'pkg', header: 'Package type', cell: (f) => f.packageType || 'Zip' },
            {
              id: 'runtime',
              header: 'Runtime',
              cell: (f) =>
                f.runtime ? (
                  <span className="sim-logo-inline">
                    <RuntimeLogo runtime={f.runtime} size={18} />
                    <span>{f.runtime}</span>
                  </span>
                ) : (
                  '-'
                ),
            },
            {
              id: 'arch',
              header: 'Architecture',
              cell: (f) => (f.architectures || ['x86_64']).join(', '),
            },
            {
              id: 'modified',
              header: 'Last modified',
              cell: (f) => formatTimestamp(f.lastModified),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No functions</strong>
              <Box color="text-body-secondary">
                You do not have any Lambda functions in {region}.
              </Box>
              <Button variant="primary" onClick={() => navigate('/lambda/functions/create')}>
                Create function
              </Button>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={deleteModalOpen}
        onDismiss={() => setDeleteModalOpen(false)}
        header={
          selected.length === 1
            ? `Delete function ${selected[0].functionName}`
            : `Delete ${selected.length} functions`
        }
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteModalOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                loading={deleting}
                onClick={() => void handleDeleteSelected()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <Box>
            Are you sure you want to permanently delete the following Lambda function
            {selected.length === 1 ? '' : 's'} in <strong>{region}</strong>?
          </Box>
          <ul style={{ margin: 0, paddingLeft: '20px' }}>
            {selected.map((fn) => (
              <li key={fn.functionName}>
                <strong>{fn.functionName}</strong>
              </li>
            ))}
          </ul>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
