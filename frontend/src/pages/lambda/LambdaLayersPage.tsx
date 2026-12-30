import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  LambdaLayerItem,
  LambdaLayerVersionItem,
  LambdaLayerVersionsResponse,
  LambdaLayersResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  formatTimestamp,
  getErrorMessage,
  isAccessDeniedError,
} from './lambdaUtils';

export default function LambdaLayersPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, addFlash, bumpRefresh } = useConsole();

  const [layers, setLayers] = useState<LambdaLayerItem[]>([]);
  const [selectedLayer, setSelectedLayer] = useState<LambdaLayerItem | null>(null);
  const [versions, setVersions] = useState<LambdaLayerVersionItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [auxLoading, setAuxLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [versionsError, setVersionsError] = useState<string | null>(null);

  // Delete version modal
  const [deleteTarget, setDeleteTarget] = useState<{
    layerName: string;
    version: number;
    arn: string;
  } | null>(null);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const contextGenRef = useRef(0);

  // Reset cleanly on region or principal change
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    auxReqRef.current += 1;
    setLayers([]);
    setSelectedLayer(null);
    setVersions([]);
    setDenied(null);
    setLoadError(null);
    setVersionsError(null);
    setLoading(false);
    setAuxLoading(false);
    setDeleteTarget(null);
    setDeleting(false);
  }, [region, activePrincipal.arn]);

  const loadVersions = useCallback(async (targetLayerName: string) => {
    const reqId = ++auxReqRef.current;
    setAuxLoading(true);
    setVersionsError(null);
    try {
      const res = await api.get<LambdaLayerVersionsResponse>(
        `/api/services/lambda/layers/${encodeURIComponent(targetLayerName)}/versions`
      );
      if (reqId !== auxReqRef.current) return;
      setVersions(res.versions || []);
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      setVersions([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
        setVersionsError(`Access denied listing versions (${e.denied.code}).`);
      } else {
        setVersionsError(getErrorMessage(e, 'Failed to load layer versions.'));
      }
    } finally {
      if (reqId === auxReqRef.current) {
        setAuxLoading(false);
      }
    }
  }, []);

  const loadLayers = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<LambdaLayersResponse>('/api/services/lambda/layers');
      if (reqId !== reqRef.current) return;
      const list = res.layers || [];
      setLayers(list);
      setSelectedLayer((prev) => {
        if (!prev) return null;
        const refreshed = list.find((item) => item.layerName === prev.layerName);
        return refreshed || null;
      });
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setLayers([]);
      setSelectedLayer(null);
      setVersions([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load Lambda layers.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadLayers();
  }, [loadLayers, region, activePrincipal.arn, refreshNonce]);

  useEffect(() => {
    if (selectedLayer) {
      void loadVersions(selectedLayer.layerName);
    } else {
      auxReqRef.current += 1;
      setVersions([]);
      setVersionsError(null);
      setAuxLoading(false);
    }
  }, [selectedLayer, loadVersions]);

  const filteredLayers = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return layers;
    return layers.filter(
      (layer) =>
        layer.layerName.toLowerCase().includes(q) ||
        (layer.description || '').toLowerCase().includes(q) ||
        (layer.compatibleRuntimes || []).some((rt) => rt.toLowerCase().includes(q))
    );
  }, [layers, filter]);

  const handleOpenCreate = (prefillName?: string) => {
    if (prefillName) {
      navigate(`/lambda/layers/create?layerName=${encodeURIComponent(prefillName)}`);
    } else {
      navigate('/lambda/layers/create');
    }
  };

  const handleConfirmDeleteVersion = async () => {
    if (!deleteTarget) return;
    const ctxGen = contextGenRef.current;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/lambda/layers/${encodeURIComponent(deleteTarget.layerName)}/versions/${deleteTarget.version}`
      );
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Layer version deleted',
        content: `Deleted ${deleteTarget.layerName} version ${deleteTarget.version}.`,
      });
      const targetName = deleteTarget.layerName;
      setDeleteTarget(null);
      bumpRefresh();
      await loadLayers();
      if (ctxGen !== contextGenRef.current) return;
      await loadVersions(targetName);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDeleteTarget(null);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete layer version failed',
          content: getErrorMessage(e, 'Failed to delete layer version.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeleting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Manage reusable code and library layers in ${region}.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void loadLayers()} />
              <Button variant="primary" wrapText={false} onClick={() => handleOpenCreate()}>
                Create layer
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>Layers</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load layers">
            {loadError}
          </Alert>
        )}

        <Table
          selectionType="single"
          wrapLines
          selectedItems={selectedLayer ? [selectedLayer] : []}
          onSelectionChange={({ detail }) => setSelectedLayer(detail.selectedItems[0] || null)}
          trackBy="layerName"
          loading={loading}
          loadingText="Loading layers..."
          header={
            <Header
              variant="h2"
              counter={
                selectedLayer ? `(1/${layers.length})` : `(${layers.length})`
              }
              actions={
                selectedLayer ? (
                  <Button onClick={() => handleOpenCreate(selectedLayer.layerName)}>
                    Publish new version
                  </Button>
                ) : undefined
              }
            >
              Layers
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search layers by name, description, or runtime"
            />
          }
          items={filteredLayers}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Layer name',
              cell: (layer) => <strong>{layer.layerName}</strong>,
            },
            {
              id: 'latestVersion',
              header: 'Latest version',
              cell: (layer) => layer.latestVersion,
            },
            {
              id: 'runtimes',
              header: 'Compatible runtimes',
              cell: (layer) =>
                layer.compatibleRuntimes?.length
                  ? layer.compatibleRuntimes.join(', ')
                  : '-',
            },
            {
              id: 'description',
              header: 'Description',
              cell: (layer) => layer.description || '-',
            },
            {
              id: 'createdDate',
              header: 'Created',
              cell: (layer) => formatTimestamp(layer.createdDate),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No layers</strong>
              <Box color="text-body-secondary">
                No Lambda layers exist in {region} yet.
              </Box>
              <Button variant="primary" wrapText={false} onClick={() => handleOpenCreate()}>
                Create layer
              </Button>
            </div>
          }
        />

        {/* Split Detail Pane */}
        <Container
          header={
            <Header
              variant="h2"
              description={
                selectedLayer
                  ? selectedLayer.layerArn
                  : 'Select a layer above to inspect and manage its versions.'
              }
              actions={
                selectedLayer ? (
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="refresh"
                      loading={auxLoading}
                      onClick={() => void loadVersions(selectedLayer.layerName)}
                    />
                    <Button
                      variant="primary"
                      onClick={() => handleOpenCreate(selectedLayer.layerName)}
                    >
                      Create version
                    </Button>
                  </SpaceBetween>
                ) : undefined
              }
            >
              {selectedLayer ? `${selectedLayer.layerName} — Versions` : 'Layer versions'}
            </Header>
          }
        >
          {!selectedLayer ? (
            <Box color="text-body-secondary">
              Select a layer from the table to view published versions, ARNs, compatible runtimes,
              and delete obsolete versions.
            </Box>
          ) : versionsError ? (
            <Alert type="error" header="Failed to load layer versions">
              {versionsError}
            </Alert>
          ) : auxLoading && versions.length === 0 ? (
            <Box padding="m" textAlign="center">
              <Spinner /> Loading versions...
            </Box>
          ) : (
            <Table
              trackBy="version"
              wrapLines
              items={versions}
              loading={auxLoading}
              columnDefinitions={[
                {
                  id: 'version',
                  header: 'Version',
                  width: 85,
                  cell: (v) => <strong>{v.version}</strong>,
                },
                {
                  id: 'arn',
                  header: 'Version ARN',
                  cell: (v) => (
                    <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                      {v.layerVersionArn}
                    </code>
                  ),
                },
                {
                  id: 'runtimes',
                  header: 'Runtimes',
                  width: 130,
                  cell: (v) =>
                    v.compatibleRuntimes?.length ? (
                      <span style={{ overflowWrap: 'anywhere' }}>
                        {v.compatibleRuntimes.join(', ')}
                      </span>
                    ) : (
                      '-'
                    ),
                },
                {
                  id: 'description',
                  header: 'Description',
                  width: 150,
                  cell: (v) => (
                    <span style={{ overflowWrap: 'anywhere' }}>{v.description || '-'}</span>
                  ),
                },
                {
                  id: 'createdDate',
                  header: 'Created',
                  width: 165,
                  cell: (v) => formatTimestamp(v.createdDate),
                },
                {
                  id: 'actions',
                  header: 'Actions',
                  width: 195,
                  cell: (v) => (
                    <Button
                      wrapText={false}
                      disabled={auxLoading}
                      onClick={() =>
                        setDeleteTarget({
                          layerName: selectedLayer.layerName,
                          version: v.version,
                          arn: v.layerVersionArn,
                        })
                      }
                    >
                      Delete version
                    </Button>
                  ),
                },
              ]}
              empty="No published versions found for this layer."
            />
          )}
        </Container>
      </SpaceBetween>

      {/* Delete Layer Version Modal */}
      <Modal
        visible={Boolean(deleteTarget)}
        onDismiss={() => setDeleteTarget(null)}
        header="Delete layer version"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteTarget(null)}>Cancel</Button>
              <Button
                variant="primary"
                loading={deleting}
                onClick={() => void handleConfirmDeleteVersion()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {deleteTarget && (
          <SpaceBetween size="s">
            <Box>
              Delete version <strong>{deleteTarget.version}</strong> of layer{' '}
              <strong>{deleteTarget.layerName}</strong>?
            </Box>
            <Box fontSize="body-s" color="text-body-secondary">
              <code style={{ overflowWrap: 'anywhere' }}>{deleteTarget.arn}</code>
            </Box>
          </SpaceBetween>
        )}
      </Modal>
    </ContentLayout>
  );
}
