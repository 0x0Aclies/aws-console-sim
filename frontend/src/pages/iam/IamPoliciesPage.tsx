import { useEffect, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, IamPolicy } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

export default function IamPoliciesPage() {
  const navigate = useNavigate();
  const { addFlash, refreshNonce, bumpRefresh } = useConsole();
  const [scope, setScope] = useState<'Local' | 'AWS' | 'All'>('Local');
  const [search, setSearch] = useState('');
  const [policies, setPolicies] = useState<IamPolicy[]>([]);
  const [selected, setSelected] = useState<IamPolicy[]>([]);
  const [previewJson, setPreviewJson] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  const [editOpen, setEditOpen] = useState(false);
  const [editing, setEditing] = useState<{ arn: string; name: string; isAwsManaged: boolean } | null>(null);
  const [editJson, setEditJson] = useState('');

  const load = async () => {
    setDenied(null);
    try {
      const res = await api.get<{ policies: IamPolicy[] }>(
        `/api/services/iam/policies?scope=${scope}&search=${encodeURIComponent(search)}`
      );
      setPolicies(res.policies);
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    }
  };

  useEffect(() => {
    load();
  }, [scope, refreshNonce]);

  const openPolicy = async (p: IamPolicy) => {
    setDenied(null);
    try {
      const doc = await api.get<{ document: Record<string, unknown> }>(
        `/api/services/iam/policies/document?policyArn=${encodeURIComponent(p.arn)}`
      );
      setEditing({ arn: p.arn, name: p.policyName, isAwsManaged: p.isAwsManaged });
      setEditJson(JSON.stringify(doc.document, null, 2));
      setEditOpen(true);
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    }
  };

  const activePolicy = selected[0] || null;

  useEffect(() => {
    if (!activePolicy) {
      setPreviewJson('');
      return;
    }
    api
      .get<{ document: Record<string, unknown> }>(
        `/api/services/iam/policies/document?policyArn=${encodeURIComponent(activePolicy.arn)}`
      )
      .then((doc) => setPreviewJson(JSON.stringify(doc.document, null, 2)))
      .catch(() => setPreviewJson(''));
  }, [activePolicy?.arn]);

  return (
    <ContentLayout
      header={
        <Header variant="h1">
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Policies</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
      {denied && <AccessDeniedAlert denied={denied} />}
      <Table
        selectionType="multi"
        selectedItems={selected}
        onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
        trackBy="arn"
        header={
          <Header
            variant="h2"
            counter={selected.length ? `(${selected.length}/${policies.length})` : `(${policies.length})`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button iconName="refresh" ariaLabel="Refresh policies" onClick={load} />
                <Button disabled={!activePolicy} onClick={() => activePolicy && openPolicy(activePolicy)}>
                  View / Edit JSON
                </Button>
                <Button variant="primary" onClick={() => navigate('/iam/policies/create')}>
                  Create policy
                </Button>
              </SpaceBetween>
            }
          >
            Policies
          </Header>
        }
        filter={
          <SpaceBetween direction="horizontal" size="s">
            <TextFilter
              filteringText={search}
              onChange={({ detail }) => setSearch(detail.filteringText)}
              filteringPlaceholder="Search policies"
            />
            <Select
              ariaLabel="Filter by Type"
              selectedOption={{
                label: `Type: ${scope === 'Local' ? 'Customer managed' : scope === 'AWS' ? 'AWS managed' : 'All'}`,
                value: scope,
              }}
              onChange={({ detail }) => setScope(detail.selectedOption.value as any)}
              options={[
                { label: 'Customer managed', value: 'Local' },
                { label: 'AWS managed', value: 'AWS' },
                { label: 'All', value: 'All' },
              ]}
            />
            <Button onClick={load}>Apply</Button>
          </SpaceBetween>
        }
        items={policies}
        columnDefinitions={[
          {
            id: 'name',
            header: 'Policy name',
            cell: (p) => (
              <button
                type="button"
                className="sim-underlined-link"
                onClick={(e) => {
                  e.stopPropagation();
                  setSelected([p]);
                  openPolicy(p);
                }}
              >
                {p.policyName}
              </button>
            ),
          },
          { id: 'type', header: 'Type', cell: (p) => (p.isAwsManaged ? 'AWS managed' : 'Customer managed') },
          { id: 'ver', header: 'Version', cell: (p) => p.defaultVersionId },
          { id: 'arn', header: 'ARN', cell: (p) => <code>{p.arn}</code> },
        ]}
        empty="No policies found."
      />

      {activePolicy && (
        <Container
          header={
            <Header
              variant="h2"
              description={activePolicy.arn}
              actions={
                <Button variant="primary" onClick={() => openPolicy(activePolicy)}>
                  {activePolicy.isAwsManaged ? 'View JSON' : 'Edit policy'}
                </Button>
              }
            >
              {activePolicy.policyName}
            </Header>
          }
        >
          <Tabs
            tabs={[
              {
                id: 'summary',
                label: 'Summary',
                content: (
                  <KeyValuePairs
                    columns={3}
                    items={[
                      { label: 'Policy name', value: activePolicy.policyName },
                      { label: 'Type', value: activePolicy.isAwsManaged ? 'AWS managed' : 'Customer managed' },
                      { label: 'Default version', value: activePolicy.defaultVersionId },
                      { label: 'Attachment count', value: String(activePolicy.attachmentCount ?? 0) },
                      { label: 'ARN', value: <code>{activePolicy.arn}</code> },
                      { label: 'Description', value: activePolicy.description || '-' },
                    ]}
                  />
                ),
              },
              {
                id: 'json',
                label: 'JSON',
                content: (
                  <pre className="sim-log-pre">
                    {previewJson || 'Loading policy document...'}
                  </pre>
                ),
              },
            ]}
          />
        </Container>
      )}
      </SpaceBetween>

      <Modal
        visible={editOpen}
        onDismiss={() => setEditOpen(false)}
        size="large"
        header={`Policy: ${editing?.name || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setEditOpen(false)}>
                Close
              </Button>
              {editing && !editing.isAwsManaged && (
                <Button
                  variant="primary"
                  onClick={async () => {
                    setDenied(null);
                    try {
                      await api.put('/api/services/iam/policies/document', {
                        policyArn: editing.arn,
                        document: JSON.parse(editJson),
                      });
                      addFlash({ type: 'success', content: `Updated ${editing.name} default version.` });
                      setEditOpen(false);
                      bumpRefresh();
                    } catch (e: any) {
                      if (e instanceof ApiError && e.denied) {
                        setEditOpen(false);
                        setDenied(e.denied);
                      } else {
                        addFlash({ type: 'error', content: e.message });
                      }
                    }
                  }}
                >
                  Save New Version
                </Button>
              )}
            </SpaceBetween>
          </Box>
        }
      >
        <JsonPolicyEditor
          value={editJson}
          onChange={setEditJson}
          readOnly={editing?.isAwsManaged}
          height="360px"
        />
      </Modal>
    </ContentLayout>
  );
}
