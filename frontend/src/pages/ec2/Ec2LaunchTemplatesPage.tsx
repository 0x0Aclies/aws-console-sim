import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2LaunchTemplateItem,
  Ec2LaunchTemplateVersionItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function decodeBase64Safe(raw?: string): string {
  if (!raw) return '';
  try {
    return window.atob(raw);
  } catch {
    return raw;
  }
}

export default function Ec2LaunchTemplatesPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [templates, setTemplates] = useState<Ec2LaunchTemplateItem[]>([]);
  const [selected, setSelected] = useState<Ec2LaunchTemplateItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Selected template version details
  const [versions, setVersions] = useState<Ec2LaunchTemplateVersionItem[]>([]);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [versionsError, setVersionsError] = useState<string | null>(null);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const verReqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setDeleteOpen(false);
    setSelected([]);
    setVersions([]);
    setVersionsError(null);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ launchTemplates: Ec2LaunchTemplateItem[] }>(
        '/api/services/ec2/launch-templates'
      );
      if (reqId !== reqRef.current) return;
      const list = res.launchTemplates || [];
      setTemplates(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((t) => t.launchTemplateId === item.launchTemplateId))
          .filter((t): t is Ec2LaunchTemplateItem => Boolean(t))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setTemplates([]);
      setSelected([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load launch templates',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const active = selected[0] || null;

  useEffect(() => {
    if (!active) {
      setVersions([]);
      setVersionsError(null);
      return;
    }
    const reqId = ++verReqRef.current;
    setVersionsLoading(true);
    setVersionsError(null);
    api
      .get<{ versions: Ec2LaunchTemplateVersionItem[] }>(
        `/api/services/ec2/launch-templates/${encodeURIComponent(active.launchTemplateId)}`
      )
      .then((res) => {
        if (reqId !== verReqRef.current) return;
        setVersions(res.versions || []);
      })
      .catch((e: unknown) => {
        if (reqId !== verReqRef.current) return;
        setVersions([]);
        if (e instanceof ApiError && e.denied) {
          setDenied(e.denied);
          setVersionsError(e.denied.message);
        } else {
          setVersionsError(getErrorMessage(e) || 'Failed to load launch template versions.');
        }
      })
      .finally(() => {
        if (reqId === verReqRef.current) setVersionsLoading(false);
      });
  }, [active?.launchTemplateId, region, activePrincipal.arn]);

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(`/api/services/ec2/launch-templates/${encodeURIComponent(active.launchTemplateId)}`);
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Launch template deleted',
        content: (
          <span>
            Deleted <code>{active.launchTemplateName}</code> ({active.launchTemplateId}).
          </span>
        ),
      });
      setSelected([]);
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete launch template failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const filtered = templates.filter((t) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      t.launchTemplateId.toLowerCase().includes(q) ||
      t.launchTemplateName.toLowerCase().includes(q)
    );
  });

  const latestVersion =
    versions.length > 0
      ? [...versions].sort((a, b) => b.versionNumber - a.versionNumber)[0]
      : null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Define reusable EC2 instance launch configurations for Launch Instance and Auto Scaling groups.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Launch templates</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="launchTemplateId"
          loading={loading}
          loadingText="Loading launch templates..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0
                  ? `(${selected.length}/${templates.length})`
                  : `(${templates.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh launch templates" onClick={load} />
                  <ButtonDropdown
                    disabled={!active}
                    items={[
                      { id: 'view', text: 'View latest version' },
                      { id: 'delete', text: 'Delete template' },
                    ]}
                    onItemClick={({ detail }) => {
                      if (!active) return;
                      if (detail.id === 'view') {
                        document
                          .getElementById('ec2-lt-inspector')
                          ?.scrollIntoView({ behavior: 'smooth' });
                      } else if (detail.id === 'delete') {
                        setDeleteOpen(true);
                      }
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/ec2/launch-templates/create')}
                  >
                    Create launch template
                  </Button>
                </SpaceBetween>
              }
            >
              Launch templates
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter launch templates by name or ID"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'id',
              header: 'Launch template ID',
              cell: (t) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([t]);
                    setTimeout(() => {
                      document
                        .getElementById('ec2-lt-inspector')
                        ?.scrollIntoView({ behavior: 'smooth' });
                    }, 40);
                  }}
                >
                  <code>{t.launchTemplateId}</code>
                </button>
              ),
            },
            {
              id: 'name',
              header: 'Launch template name',
              cell: (t) => t.launchTemplateName,
            },
            {
              id: 'defaultVersion',
              header: 'Default version',
              cell: (t) => t.defaultVersionNumber,
            },
            {
              id: 'latestVersion',
              header: 'Latest version',
              cell: (t) => t.latestVersionNumber,
            },
            {
              id: 'createTime',
              header: 'Create time',
              cell: (t) => t.createTime || '-',
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No launch templates</strong>
              <Box color="text-body-secondary">
                Create a launch template in {region} to reuse AMI, instance type, security groups, and UserData settings.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/ec2/launch-templates/create')}
              >
                Create launch template
              </Button>
            </div>
          }
        />

        {active && (
          <div id="ec2-lt-inspector">
            <Container
              header={
                <Header
                  variant="h2"
                  description={`ARN: ${active.arn}`}
                  actions={
                    <Button onClick={() => setDeleteOpen(true)}>Delete template</Button>
                  }
                >
                  {active.launchTemplateName} — Latest version details
                </Header>
              }
            >
              {versionsLoading ? (
                <Box color="text-body-secondary">Loading version details...</Box>
              ) : versionsError ? (
                <Box color="text-status-error">{versionsError}</Box>
              ) : latestVersion ? (
                <SpaceBetween size="m">
                  <ColumnLayout columns={3} variant="text-grid">
                    <KeyValuePairs
                      items={[
                        { label: 'Version number', value: `v${latestVersion.versionNumber}` },
                        {
                          label: 'Version description',
                          value: latestVersion.versionDescription || '-',
                        },
                        {
                          label: 'Default version',
                          value: latestVersion.defaultVersion ? 'Yes' : 'No',
                        },
                      ]}
                    />
                    <KeyValuePairs
                      items={[
                        {
                          label: 'AMI ID',
                          value: <code>{latestVersion.launchTemplateData.ImageId || '-'}</code>,
                        },
                        {
                          label: 'Instance type',
                          value: latestVersion.launchTemplateData.InstanceType || '-',
                        },
                        {
                          label: 'Key pair',
                          value: latestVersion.launchTemplateData.KeyName || '-',
                        },
                      ]}
                    />
                    <KeyValuePairs
                      items={[
                        {
                          label: 'Security groups',
                          value:
                            latestVersion.launchTemplateData.SecurityGroupIds?.length
                              ? latestVersion.launchTemplateData.SecurityGroupIds.join(', ')
                              : '-',
                        },
                        { label: 'Created by', value: latestVersion.createdBy || '-' },
                        { label: 'Create time', value: latestVersion.createTime || '-' },
                      ]}
                    />
                  </ColumnLayout>

                  {latestVersion.launchTemplateData.UserData && (
                    <Box>
                      <Box variant="awsui-key-label">User data (decoded)</Box>
                      <pre className="sim-code-block" style={{ marginTop: 4 }}>
                        {decodeBase64Safe(latestVersion.launchTemplateData.UserData)}
                      </pre>
                    </Box>
                  )}

                  {versions.length > 1 && (
                    <Table
                      header={<Header variant="h3">Versions ({versions.length})</Header>}
                      items={versions}
                      columnDefinitions={[
                        { id: 'ver', header: 'Version', cell: (v) => v.versionNumber },
                        {
                          id: 'desc',
                          header: 'Description',
                          cell: (v) => v.versionDescription || '-',
                        },
                        {
                          id: 'ami',
                          header: 'AMI',
                          cell: (v) => <code>{v.launchTemplateData.ImageId || '-'}</code>,
                        },
                        {
                          id: 'type',
                          header: 'Instance type',
                          cell: (v) => v.launchTemplateData.InstanceType || '-',
                        },
                        {
                          id: 'created',
                          header: 'Create time',
                          cell: (v) => v.createTime || '-',
                        },
                      ]}
                    />
                  )}
                </SpaceBetween>
              ) : (
                <Box color="text-body-secondary">No version data returned.</Box>
              )}
            </Container>
          </div>
        )}
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete launch template"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deleting} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete launch template{' '}
          <strong>{active?.launchTemplateName}</strong> (<code>{active?.launchTemplateId}</code>) in{' '}
          <code>{region}</code>? This cannot be undone.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
