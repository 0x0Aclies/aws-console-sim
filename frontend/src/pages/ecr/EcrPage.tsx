import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  EcrImage,
  EcrRepository,
  EcrRepositoryPolicy,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const STARTER_REPO_POLICY = JSON.stringify(
  {
    Version: '2012-10-17',
    Statement: [
      {
        Sid: 'AllowPullFromAccount',
        Effect: 'Allow',
        Principal: { AWS: 'arn:aws:iam::123456789012:root' },
        Action: ['ecr:GetDownloadUrlForLayer', 'ecr:BatchGetImage'],
      },
    ],
  },
  null,
  2
);

function safeDecodeURIComponent(value: string): string | null {
  try {
    const decoded = decodeURIComponent(value);
    if (
      !decoded ||
      decoded === '.' ||
      decoded === '..' ||
      decoded.includes('..') ||
      decoded.includes('\\') ||
      decoded.includes('/')
    ) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function sanitizeRepoName(raw: string, needsDecode: boolean): { value: string; invalid: boolean } {
  const trimmed = raw.replace(/^\/+|\/+$/g, '');
  if (!trimmed) return { value: '', invalid: false };
  const cleaned: string[] = [];
  for (const seg of trimmed.split('/')) {
    if (!seg) continue;
    const decoded = needsDecode
      ? safeDecodeURIComponent(seg)
      : seg === '.' || seg === '..' || seg.includes('..') || seg.includes('\\')
      ? null
      : seg;
    if (!decoded) return { value: '', invalid: true };
    cleaned.push(decoded);
  }
  return { value: cleaned.join('/'), invalid: false };
}

function encodeRepoPath(repoName: string): string {
  return repoName
    .split('/')
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function fmtDate(iso: string | null): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function fmtBytes(bytes: number): string {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function EcrPage() {
  const params = useParams();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const wildcardRepo = (params['*'] || '').replace(/^\/+|\/+$/g, '');
  const queryRepo = (searchParams.get('repo') || '').replace(/^\/+|\/+$/g, '');
  const parsedRepo = wildcardRepo
    ? sanitizeRepoName(wildcardRepo, true)
    : sanitizeRepoName(queryRepo, false);
  const repoName = parsedRepo.value;
  const invalidRepoPath = parsedRepo.invalid;

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [repos, setRepos] = useState<EcrRepository[]>([]);
  const [selectedRepos, setSelectedRepos] = useState<EcrRepository[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);

  // Detail state
  const [activeTab, setActiveTab] = useState('images');
  const [images, setImages] = useState<EcrImage[]>([]);
  const [loadingImages, setLoadingImages] = useState(false);
  const [policyText, setPolicyText] = useState(STARTER_REPO_POLICY);
  const [hasExistingPolicy, setHasExistingPolicy] = useState(false);
  const [loadingPolicy, setLoadingPolicy] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);

  const listReqIdRef = useRef(0);
  const detailReqIdRef = useRef(0);

  const [submitting, setSubmitting] = useState(false);

  // Delete repo modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [reposToDelete, setReposToDelete] = useState<EcrRepository[]>([]);
  const [forceDelete, setForceDelete] = useState(true);

  // Push synthetic image modal
  const [pushOpen, setPushOpen] = useState(false);
  const [pushTag, setPushTag] = useState('latest');
  const [pushManifest, setPushManifest] = useState('');

  const loadRepos = async () => {
    const reqId = ++listReqIdRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ repositories: EcrRepository[] }>(
        '/api/services/ecr/repositories'
      );
      if (reqId !== listReqIdRef.current) return;
      setRepos(res.repositories);
      setSelectedRepos((prev) =>
        prev
          .map((p) => res.repositories.find((r) => r.repositoryName === p.repositoryName))
          .filter((r): r is EcrRepository => Boolean(r))
      );
    } catch (e: unknown) {
      if (reqId !== listReqIdRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else {
        addFlash({
          type: 'error',
          header: 'Failed to load repositories',
          content: getErrorMessage(e, 'Failed to load repositories.'),
        });
      }
    } finally {
      if (reqId === listReqIdRef.current) setLoading(false);
    }
  };

  const loadRepoDetail = async (name: string) => {
    const reqId = ++detailReqIdRef.current;
    const encoded = encodeRepoPath(name);
    setDenied(null);
    setPolicyError(null);
    setLoadingImages(true);
    setLoadingPolicy(true);

    // Load repo metadata (best-effort from list so summary stays current)
    api
      .get<{ repositories: EcrRepository[] }>('/api/services/ecr/repositories')
      .then((res) => {
        if (reqId === detailReqIdRef.current) setRepos(res.repositories);
      })
      .catch(() => {});

    try {
      const imgRes = await api.get<{ images: EcrImage[] }>(
        `/api/services/ecr/repositories/${encoded}/images`
      );
      if (reqId !== detailReqIdRef.current) return;
      setImages(imgRes.images);
    } catch (e: unknown) {
      if (reqId !== detailReqIdRef.current) return;
      setImages([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else {
        addFlash({
          type: 'error',
          header: 'Failed to load images',
          content: getErrorMessage(e, 'Failed to load images.'),
        });
      }
    } finally {
      if (reqId === detailReqIdRef.current) setLoadingImages(false);
    }

    try {
      const polRes = await api.get<EcrRepositoryPolicy>(
        `/api/services/ecr/repositories/${encoded}/policy`
      );
      if (reqId !== detailReqIdRef.current) return;
      if (polRes.hasPolicy === false || !polRes.policyText) {
        setHasExistingPolicy(false);
        setPolicyText(STARTER_REPO_POLICY);
      } else {
        setHasExistingPolicy(true);
        try {
          setPolicyText(
            polRes.policy
              ? JSON.stringify(polRes.policy, null, 2)
              : JSON.stringify(JSON.parse(polRes.policyText), null, 2)
          );
        } catch {
          setPolicyText(polRes.policyText || STARTER_REPO_POLICY);
        }
      }
    } catch (e: unknown) {
      if (reqId !== detailReqIdRef.current) return;
      if (e instanceof ApiError && e.status === 404) {
        setHasExistingPolicy(false);
        setPolicyText(STARTER_REPO_POLICY);
      } else if (e instanceof ApiError && e.denied) {
        setHasExistingPolicy(false);
        setDenied(e.denied);
      } else {
        setPolicyError(getErrorMessage(e, 'Failed to load repository policy.'));
      }
    } finally {
      if (reqId === detailReqIdRef.current) setLoadingPolicy(false);
    }
  };

  useEffect(() => {
    setDenied(null);
    setImages([]);
    setPolicyError(null);
    setDeleteOpen(false);
    setPushOpen(false);
    if (repoName) {
      setActiveTab('images');
      loadRepoDetail(repoName);
    } else {
      loadRepos();
    }
    return () => {
      listReqIdRef.current += 1;
      detailReqIdRef.current += 1;
    };
  }, [repoName, region, activePrincipal.arn, refreshNonce]);

  const filteredRepos = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter(
      (r) =>
        r.repositoryName.toLowerCase().includes(q) ||
        r.repositoryUri.toLowerCase().includes(q)
    );
  }, [repos, filter]);

  const currentRepo = useMemo(
    () => repos.find((r) => r.repositoryName === repoName) || null,
    [repos, repoName]
  );

  const handleDeleteRepos = async () => {
    if (reposToDelete.length === 0) return;
    setSubmitting(true);
    setDenied(null);
    let deleted = 0;
    try {
      for (const r of reposToDelete) {
        const enc = encodeRepoPath(r.repositoryName);
        await api.delete(
          `/api/services/ecr/repositories/${enc}?force=${forceDelete ? 'true' : 'false'}`
        );
        deleted += 1;
      }
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} repository${deleted === 1 ? '' : 'ies'}.`,
      });
      setDeleteOpen(false);
      setReposToDelete([]);
      setSelectedRepos([]);
      if (repoName) {
        navigate('/ecr/repositories');
      } else {
        bumpRefresh();
      }
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setDeleteOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete repository failed',
          content: getErrorMessage(e, 'Delete repository failed.'),
        });
      }
      if (deleted > 0) bumpRefresh();
    } finally {
      setSubmitting(false);
    }
  };

  const handlePushImage = async () => {
    if (!repoName) return;
    setSubmitting(true);
    setDenied(null);
    try {
      const payload: Record<string, unknown> = {
        imageTag: pushTag.trim() || 'latest',
      };
      if (pushManifest.trim()) payload.imageManifest = pushManifest.trim();
      const res = await api.post<{ imageDigest: string; imageTag: string }>(
        `/api/services/ecr/repositories/${encodeRepoPath(repoName)}/images`,
        payload
      );
      addFlash({
        type: 'success',
        content: `Pushed synthetic manifest ${res.imageTag} (${res.imageDigest.slice(0, 19)}...).`,
      });
      setPushOpen(false);
      setPushTag('latest');
      setPushManifest('');
      await loadRepoDetail(repoName);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setPushOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Push manifest failed',
          content: getErrorMessage(e, 'Push manifest failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleSavePolicy = async () => {
    if (!repoName) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(policyText);
    } catch (e: unknown) {
      setPolicyError(`Invalid JSON: ${getErrorMessage(e, 'Invalid JSON syntax.')}`);
      return;
    }
    setSavingPolicy(true);
    setPolicyError(null);
    setDenied(null);
    try {
      await api.put(`/api/services/ecr/repositories/${encodeRepoPath(repoName)}/policy`, {
        policyText: parsed,
      });
      setHasExistingPolicy(true);
      addFlash({
        type: 'success',
        content: `Saved repository policy for ${repoName}.`,
      });
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else setPolicyError(getErrorMessage(e, 'Failed to save repository policy.'));
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleDeletePolicy = async () => {
    if (!repoName) return;
    setSavingPolicy(true);
    setPolicyError(null);
    setDenied(null);
    try {
      await api.delete(`/api/services/ecr/repositories/${encodeRepoPath(repoName)}/policy`);
      setHasExistingPolicy(false);
      setPolicyText(STARTER_REPO_POLICY);
      addFlash({
        type: 'success',
        content: `Deleted repository policy for ${repoName}.`,
      });
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else setPolicyError(getErrorMessage(e, 'Failed to delete repository policy.'));
    } finally {
      setSavingPolicy(false);
    }
  };

  if (repoName) {
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} • Metadata & IAM policy simulation (no live Docker registry daemon)`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => navigate('/ecr/repositories')}>Repositories</Button>
                <Button onClick={() => loadRepoDetail(repoName)} loading={loadingImages}>
                  Refresh
                </Button>
                <Button
                  onClick={() => {
                    const target = currentRepo || {
                      repositoryName: repoName,
                      arn: '',
                      registryId: '',
                      repositoryUri: '',
                      imageTagMutability: 'MUTABLE',
                      scanOnPush: false,
                      encryptionType: 'AES256',
                      kmsKey: null,
                      createdAt: null,
                    };
                    setReposToDelete([target]);
                    setForceDelete(true);
                    setDeleteOpen(true);
                  }}
                >
                  Delete repository
                </Button>
                <Button variant="primary" onClick={() => setPushOpen(true)}>
                  Push synthetic image
                </Button>
              </SpaceBetween>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="ecr" size={26} />
              <span>{repoName}</span>
              <Badge color="blue">Modeled</Badge>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="l">
          <Alert type="info" header="Modeled registry — no live Docker daemon">
            ECR stores repository metadata, synthetic image manifests, and IAM repository policies
            locally via Moto. There is no live Docker registry daemon accepting{' '}
            <code>docker push/pull</code> traffic.
          </Alert>

          {denied && <AccessDeniedAlert denied={denied} />}

          {currentRepo && (
            <Container header={<Header variant="h2">Repository summary</Header>}>
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Repository URI', value: <code>{currentRepo.repositoryUri}</code> },
                  { label: 'ARN', value: <code>{currentRepo.arn}</code> },
                  { label: 'Tag immutability', value: currentRepo.imageTagMutability },
                  { label: 'Scan on push', value: currentRepo.scanOnPush ? 'Enabled' : 'Disabled' },
                  {
                    label: 'Encryption',
                    value: currentRepo.kmsKey
                      ? `${currentRepo.encryptionType} (${currentRepo.kmsKey})`
                      : currentRepo.encryptionType,
                  },
                  { label: 'Created', value: fmtDate(currentRepo.createdAt) },
                ]}
              />
            </Container>
          )}

          <Tabs
            activeTabId={activeTab}
            onChange={({ detail: d }) => setActiveTab(d.activeTabId)}
            tabs={[
              {
                id: 'images',
                label: `Images (${images.length})`,
                content: (
                  <Table
                    loading={loadingImages}
                    loadingText="Loading images..."
                    trackBy="imageDigest"
                    items={images}
                    empty={
                      <Box textAlign="center" padding="l">
                        <SpaceBetween size="s">
                          <b>No images in {repoName}</b>
                          <Button variant="primary" onClick={() => setPushOpen(true)}>
                            Push synthetic image manifest
                          </Button>
                        </SpaceBetween>
                      </Box>
                    }
                    header={
                      <Header
                        variant="h2"
                        counter={`(${images.length})`}
                        actions={
                          <Button onClick={() => setPushOpen(true)}>
                            Push synthetic image manifest
                          </Button>
                        }
                      >
                        Images
                      </Header>
                    }
                    columnDefinitions={[
                      {
                        id: 'tags',
                        header: 'Tag',
                        cell: (img) =>
                          img.imageTags.length > 0 ? (
                            <SpaceBetween direction="horizontal" size="xxs">
                              {img.imageTags.map((t) => (
                                <Badge key={t} color="green">
                                  {t}
                                </Badge>
                              ))}
                            </SpaceBetween>
                          ) : (
                            <Box color="text-body-secondary">&lt;untagged&gt;</Box>
                          ),
                      },
                      {
                        id: 'digest',
                        header: 'Digest',
                        cell: (img) => <code>{img.imageDigest}</code>,
                      },
                      {
                        id: 'pushedAt',
                        header: 'Pushed at',
                        cell: (img) => fmtDate(img.imagePushedAt),
                      },
                      {
                        id: 'size',
                        header: 'Size',
                        cell: (img) => fmtBytes(img.imageSizeInBytes),
                      },
                    ]}
                  />
                ),
              },
              {
                id: 'permissions',
                label: 'Permissions',
                content: (
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description={
                          hasExistingPolicy
                            ? 'Repository resource policy is currently attached.'
                            : 'No repository policy attached yet. Edit and save to attach one.'
                        }
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              onClick={() => setPolicyText(STARTER_REPO_POLICY)}
                              disabled={savingPolicy}
                            >
                              Load example policy
                            </Button>
                            <Button
                              onClick={handleDeletePolicy}
                              disabled={!hasExistingPolicy || savingPolicy}
                            >
                              Delete policy
                            </Button>
                            <Button
                              variant="primary"
                              loading={savingPolicy}
                              onClick={handleSavePolicy}
                            >
                              Save policy
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Repository policy JSON
                      </Header>
                    }
                  >
                    <SpaceBetween size="m">
                      {policyError && (
                        <Alert type="error" header="Repository policy error">
                          {policyError}
                        </Alert>
                      )}
                      {loadingPolicy ? (
                        <Box padding="m">Loading repository policy...</Box>
                      ) : (
                        <JsonPolicyEditor
                          label="ECR Repository Policy Document"
                          value={policyText}
                          onChange={setPolicyText}
                          height="320px"
                        />
                      )}
                    </SpaceBetween>
                  </Container>
                ),
              },
            ]}
          />
        </SpaceBetween>

        {/* Push synthetic image modal */}
        <Modal
          visible={pushOpen}
          onDismiss={() => {
            setPushOpen(false);
            setPushTag('latest');
            setPushManifest('');
          }}
          header="Push synthetic image manifest"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  onClick={() => {
                    setPushOpen(false);
                    setPushTag('latest');
                    setPushManifest('');
                  }}
                >
                  Cancel
                </Button>
                <Button variant="primary" loading={submitting} onClick={handlePushImage}>
                  Push manifest
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <Alert type="info">
              Creates a synthetic Docker manifest v2 metadata entry in Moto (no container layers
              uploaded).
            </Alert>
            <FormField label="Image tag">
              <Input
                value={pushTag}
                onChange={({ detail: d }) => setPushTag(d.value)}
                placeholder="latest"
              />
            </FormField>
            <FormField
              label="Custom image manifest JSON (optional)"
              description="Leave empty to generate a deterministic synthetic manifest."
            >
              <Textarea
                value={pushManifest}
                onChange={({ detail: d }) => setPushManifest(d.value)}
                rows={5}
                placeholder='{"schemaVersion": 2, ...}'
              />
            </FormField>
          </SpaceBetween>
        </Modal>

        {/* Delete repo modal */}
        <Modal
          visible={deleteOpen}
          onDismiss={() => setDeleteOpen(false)}
          header="Delete repository"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setDeleteOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleDeleteRepos}>
                  Delete
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <Box>
              Delete repository <strong>{reposToDelete.map((r) => r.repositoryName).join(', ')}</strong>?
            </Box>
            <Checkbox
              checked={forceDelete}
              onChange={({ detail: d }) => setForceDelete(d.checked)}
            >
              Force delete (also remove contained image manifests)
            </Checkbox>
          </SpaceBetween>
        </Modal>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} • Metadata & policy simulation (no live Docker registry daemon)`}
          counter={`(${repos.length})`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={loadRepos} loading={loading}>
                Refresh
              </Button>
              <Button
                disabled={selectedRepos.length === 0}
                onClick={() => {
                  setReposToDelete(selectedRepos);
                  setForceDelete(true);
                  setDeleteOpen(true);
                }}
              >
                Delete ({selectedRepos.length})
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/ecr/repositories/create')}
              >
                Create repository
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ecr" size={26} />
            <span>Repositories</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Modeled simulation — metadata & policy only">
          ECR repositories, synthetic image manifests, and IAM repository policies are emulated
          locally with live IAM checks and CloudTrail auditing. There is no live Docker registry
          daemon.
        </Alert>

        {invalidRepoPath && (
          <Alert type="error" header="Invalid repository path">
            Repository path contains disallowed traversal characters or invalid URL encoding and was rejected.
          </Alert>
        )}

        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          loading={loading}
          loadingText="Loading repositories..."
          selectionType="multi"
          selectedItems={selectedRepos}
          onSelectionChange={({ detail: d }) => setSelectedRepos(d.selectedItems)}
          trackBy="repositoryName"
          items={filteredRepos}
          empty={
            <Box textAlign="center" padding="l">
              <SpaceBetween size="s">
                <b>No repositories in {region}</b>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/ecr/repositories/create')}
                >
                  Create repository
                </Button>
              </SpaceBetween>
            </Box>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail: d }) => setFilter(d.filteringText)}
              filteringPlaceholder="Filter repositories by name or URI"
            />
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Repository name',
              cell: (r) => (
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate(`/ecr/repositories/${encodeRepoPath(r.repositoryName)}`);
                  }}
                >
                  {r.repositoryName}
                </Link>
              ),
              sortingField: 'repositoryName',
            },
            {
              id: 'uri',
              header: 'URI',
              cell: (r) => <code>{r.repositoryUri}</code>,
            },
            {
              id: 'mutability',
              header: 'Tag immutability',
              cell: (r) => <Badge color="grey">{r.imageTagMutability}</Badge>,
            },
            {
              id: 'scanOnPush',
              header: 'Scan on push',
              cell: (r) => (r.scanOnPush ? 'Enabled' : 'Disabled'),
            },
            {
              id: 'created',
              header: 'Created',
              cell: (r) => fmtDate(r.createdAt),
            },
          ]}
        />
      </SpaceBetween>

      {/* Delete Repo Modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete repositories"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={submitting} onClick={handleDeleteRepos}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <Box>
            Delete <strong>{reposToDelete.length}</strong> repository(ies)?{' '}
            {reposToDelete.map((r) => r.repositoryName).join(', ')}
          </Box>
          <Checkbox
            checked={forceDelete}
            onChange={({ detail: d }) => setForceDelete(d.checked)}
          >
            Force delete (remove any contained image manifests)
          </Checkbox>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
