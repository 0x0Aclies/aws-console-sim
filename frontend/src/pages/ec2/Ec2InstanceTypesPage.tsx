import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2InstanceTypeItem,
  Ec2InstanceTypesResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const LIMIT_OPTIONS = [
  { label: '50 results', value: '50' },
  { label: '100 results', value: '100' },
  { label: '200 results', value: '200' },
];

export default function Ec2InstanceTypesPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [prefixInput, setPrefixInput] = useState('');
  const [debouncedPrefix, setDebouncedPrefix] = useState('');
  const [maxResults, setMaxResults] = useState('50');
  const [items, setItems] = useState<Ec2InstanceTypeItem[]>([]);
  const [totalCount, setTotalCount] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const reqRef = useRef(0);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedPrefix(prefixInput.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [prefixInput]);

  useEffect(() => {
    setDenied(null);
    setItems([]);
    setTotalCount(null);
  }, [region, activePrincipal.arn]);

  const load = async (prefixVal: string, limitVal: string) => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const qs = new URLSearchParams({
        prefix: prefixVal,
        maxResults: limitVal,
      });
      const res = await api.get<Ec2InstanceTypesResponse>(
        `/api/services/ec2/instance-types?${qs.toString()}`
      );
      if (reqId !== reqRef.current) return;
      setItems(res.instanceTypes || []);
      setTotalCount(typeof res.totalCount === 'number' ? res.totalCount : null);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setItems([]);
      setTotalCount(null);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load instance types',
          content: e instanceof Error ? e.message : String(e),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load(debouncedPrefix, maxResults);
  }, [region, activePrincipal.arn, refreshNonce, debouncedPrefix, maxResults]);

  const formatGiB = (mib: number) => {
    const gib = mib / 1024;
    return Number.isInteger(gib) ? `${gib} GiB` : `${gib.toFixed(1)} GiB`;
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Browse ${
            totalCount !== null ? `${totalCount.toLocaleString()} ` : ''
          }EC2 instance types from Moto. Empty search defaults to common families (t3, m5, c5, r5); enter a prefix (e.g. g5., c7g., m6i.) to search all types.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Instance types</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          trackBy="instanceType"
          loading={loading}
          loadingText="Loading instance types..."
          header={
            <Header
              variant="h2"
              counter={`(${items.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Select
                    selectedOption={
                      LIMIT_OPTIONS.find((o) => o.value === maxResults) || LIMIT_OPTIONS[0]
                    }
                    onChange={({ detail }) => setMaxResults(detail.selectedOption.value || '50')}
                    options={LIMIT_OPTIONS}
                    ariaLabel="Maximum results"
                  />
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh instance types"
                    onClick={() => load(prefixInput.trim(), maxResults)}
                  />
                </SpaceBetween>
              }
            >
              Instance types
            </Header>
          }
          filter={
            <Input
              value={prefixInput}
              onChange={({ detail }) => setPrefixInput(detail.value)}
              placeholder="Filter by instance type prefix (e.g. t3., m5., c7g., g5.)"
              type="search"
              clearAriaLabel="Clear prefix filter"
            />
          }
          items={items}
          columnDefinitions={[
            {
              id: 'instanceType',
              header: 'Instance type',
              cell: (t) => <code>{t.instanceType}</code>,
            },
            {
              id: 'vCpus',
              header: 'vCPUs',
              cell: (t) => t.vCpus,
            },
            {
              id: 'memory',
              header: 'Memory (GiB)',
              cell: (t) => formatGiB(t.memoryMiB),
            },
            {
              id: 'architecture',
              header: 'Architecture',
              cell: (t) =>
                t.architectures && t.architectures.length > 0
                  ? t.architectures.join(', ')
                  : t.architecture,
            },
            {
              id: 'network',
              header: 'Network',
              cell: (t) => t.networkPerformance || '-',
            },
            {
              id: 'freeTier',
              header: 'Free tier',
              cell: (t) =>
                t.freeTierEligible ? (
                  <StatusIndicator type="success">Free tier eligible</StatusIndicator>
                ) : (
                  <Box color="text-body-secondary">No</Box>
                ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No matching instance types</strong>
              <Box color="text-body-secondary">
                {debouncedPrefix
                  ? `No EC2 instance types start with "${debouncedPrefix}" in ${region}.`
                  : `No instance types returned for ${region}.`}
              </Box>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
