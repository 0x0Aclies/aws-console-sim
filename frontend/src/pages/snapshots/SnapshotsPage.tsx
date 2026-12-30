import { useEffect, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Textarea from '@cloudscape-design/components/textarea';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

interface SnapshotMeta {
  snapshotId: string;
  name: string;
  description: string;
  createdAt: string;
}

export default function SnapshotsPage() {
  const { addFlash, cliSnippet, refreshActiveScenario, bumpRefresh, resetPrincipalToRoot } = useConsole();
  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [name, setName] = useState('my-checkpoint');
  const [desc, setDesc] = useState('');
  const [exportedJson, setExportedJson] = useState('');
  const [importJson, setImportJson] = useState('');

  const load = async () => {
    try {
      const r = await api.get<{ snapshots: SnapshotMeta[] }>('/api/snapshots');
      setSnapshots(r.snapshots);
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to load snapshots', content: e.message });
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Export portable JSON snapshots of core simulator resources (Waves 1–5), restore checkpoints, or deterministically reset."
          actions={
            <Button
              onClick={async () => {
                setDenied(null);
                try {
                  await api.post('/api/reset', { seed: true, keepSnapshots: true });
                  resetPrincipalToRoot();
                  await refreshActiveScenario();
                  bumpRefresh();
                  addFlash({ type: 'success', content: 'Environment reset to baseline seed.' });
                } catch (e: any) {
                  if (e instanceof ApiError && e.denied) setDenied(e.denied);
                  else addFlash({ type: 'error', header: 'Reset failed', content: e.message });
                }
              }}
            >
              Reset Environment to Baseline
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="snapshots" size={28} />
            <span>Snapshots & Reset</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        <Alert
          type="info"
          header={
            <SpaceBetween direction="horizontal" size="xs" alignItems="center">
              <span>Snapshot scope</span>
              <Badge color="blue">v1.5</Badge>
            </SpaceBetween>
          }
        >
          v1.5 snapshot export and import cover Waves 1–5 core resources. Plaintext values for Secrets Manager secrets and encrypted SSM <code>SecureString</code> parameters are intentionally excluded for safety, while a full reset clears everything and restores the baseline seed.
        </Alert>
        <Container header={<Header variant="h2">Create & Export Snapshot</Header>}>
          <SpaceBetween size="s">
            <FormField label="Snapshot name">
              <Input value={name} onChange={({ detail }) => setName(detail.value)} />
            </FormField>
            <FormField label="Description">
              <Input value={desc} onChange={({ detail }) => setDesc(detail.value)} />
            </FormField>
            <Button
              variant="primary"
              onClick={async () => {
                try {
                  const res = await api.post<{ snapshotId: string; snapshot: Record<string, unknown> }>(
                    '/api/snapshots/export',
                    { name, description: desc, save: true }
                  );
                  setExportedJson(JSON.stringify(res.snapshot, null, 2));
                  addFlash({ type: 'success', content: `Saved snapshot ${res.snapshotId}.` });
                  load();
                } catch (e: any) {
                  addFlash({ type: 'error', content: e.message });
                }
              }}
            >
              Export Current State
            </Button>
            {exportedJson && (
              <Textarea value={exportedJson} readOnly rows={8} />
            )}
          </SpaceBetween>
        </Container>

        <Table
          header={<Header variant="h2">Saved Local Snapshots ({snapshots.length})</Header>}
          items={snapshots}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (s) => s.name },
            { id: 'id', header: 'ID', cell: (s) => <code>{s.snapshotId}</code> },
            { id: 'desc', header: 'Description', cell: (s) => s.description || '-' },
            { id: 'created', header: 'Created', cell: (s) => s.createdAt },
            {
              id: 'actions',
              header: 'Actions',
              cell: (s) => (
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    variant="inline-link"
                    onClick={async () => {
                      setDenied(null);
                      try {
                        await api.post('/api/snapshots/import', { snapshotId: s.snapshotId });
                        resetPrincipalToRoot();
                        await refreshActiveScenario();
                        bumpRefresh();
                        addFlash({ type: 'success', content: `Restored snapshot ${s.name}.` });
                      } catch (e: any) {
                        if (e instanceof ApiError && e.denied) setDenied(e.denied);
                        else addFlash({ type: 'error', header: 'Restore failed', content: e.message });
                      }
                    }}
                  >
                    Restore
                  </Button>
                  <Button
                    variant="inline-link"
                    onClick={async () => {
                      setDenied(null);
                      try {
                        await api.delete(`/api/snapshots/${encodeURIComponent(s.snapshotId)}`);
                        addFlash({ type: 'success', content: `Deleted snapshot ${s.name}.` });
                        load();
                      } catch (e: any) {
                        if (e instanceof ApiError && e.denied) setDenied(e.denied);
                        else addFlash({ type: 'error', header: 'Delete failed', content: e.message });
                      }
                    }}
                  >
                    Delete
                  </Button>
                </SpaceBetween>
              ),
            },
          ]}
          empty="No saved snapshots yet."
        />

        <Container header={<Header variant="h2">Import Portable Snapshot JSON</Header>}>
          <SpaceBetween size="s">
            <Textarea
              value={importJson}
              onChange={({ detail }) => setImportJson(detail.value)}
              placeholder='Paste exported snapshot JSON here...'
              rows={6}
            />
            <Button
              disabled={!importJson.trim()}
              onClick={async () => {
                try {
                  const parsed = JSON.parse(importJson);
                  await api.post('/api/snapshots/import', { snapshot: parsed });
                  resetPrincipalToRoot();
                  await refreshActiveScenario();
                  bumpRefresh();
                  addFlash({ type: 'success', content: 'Imported snapshot JSON cleanly.' });
                  setImportJson('');
                } catch (e: any) {
                  addFlash({ type: 'error', content: e.message });
                }
              }}
            >
              Import Snapshot
            </Button>
          </SpaceBetween>
        </Container>

        <Container header={<Header variant="h2">External AWS CLI Configuration</Header>}>
          <Box>
            <pre className="sim-code-block">{cliSnippet}</pre>
          </Box>
        </Container>
      </SpaceBetween>
    </ContentLayout>
  );
}
