import { useEffect, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import FormField from '@cloudscape-design/components/form-field';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { api } from '../api/client';
import type { PrincipalInfo } from '../api/types';
import { useConsole } from '../state/ConsoleContext';

interface SwitchRoleModalProps {
  visible: boolean;
  onDismiss: () => void;
}

export default function SwitchRoleModal({ visible, onDismiss }: SwitchRoleModalProps) {
  const { activePrincipal, setActivePrincipal, addFlash } = useConsole();
  const [principals, setPrincipals] = useState<PrincipalInfo[]>([]);
  const [selectedArn, setSelectedArn] = useState(activePrincipal.arn);
  const [externalId, setExternalId] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!visible) return;
    setSelectedArn(activePrincipal.arn);
    api
      .get<{ principals: PrincipalInfo[] }>('/api/services/iam/principals')
      .then((res) => setPrincipals(res.principals))
      .catch((e: any) => {
        addFlash({
          type: 'error',
          header: 'Failed to load principals',
          content: e?.message || 'Could not fetch available IAM principals.',
        });
      });
  }, [visible, activePrincipal.arn]);

  const selected = principals.find((p) => p.arn === selectedArn) || activePrincipal;

  const handleSwitch = async () => {
    setLoading(true);
    try {
      // If switching to an IAM Role while signed in as a non-root IAM user, go through STS AssumeRole!
      if (selected.type === 'IAMRole' && activePrincipal.type !== 'Root') {
        const res = await api.post<{ assumedRoleUser: { arn: string } }>(
          '/api/services/sts/assume-role',
          {
            roleArn: selected.arn,
            roleSessionName: `console-${activePrincipal.name}`,
            externalId: externalId || undefined,
          }
        );
        setActivePrincipal({
          arn: res.assumedRoleUser.arn,
          type: 'AssumedRole',
          name: `${selected.name}/console-${activePrincipal.name}`,
        });
        addFlash({
          type: 'success',
          header: 'Switched Role (STS AssumeRole)',
          content: `Now acting as ${res.assumedRoleUser.arn}`,
        });
      } else {
        setActivePrincipal(selected);
        addFlash({
          type: 'success',
          header: 'Active Identity Switched',
          content: `Now acting as ${selected.name} (${selected.arn})`,
        });
      }
      onDismiss();
    } catch (e: any) {
      addFlash({
        type: 'error',
        header: 'Failed to Switch Role',
        content: e.message,
      });
    } finally {
      setLoading(false);
    }
  };

  const options = principals.map((p) => ({
    label: `${p.name} (${p.type})`,
    value: p.arn,
    description: p.arn,
  }));

  return (
    <Modal
      visible={visible}
      onDismiss={onDismiss}
      header="Switch Identity / Role"
      footer={
        <Box float="right">
          <SpaceBetween direction="horizontal" size="xs">
            <Button variant="link" onClick={onDismiss}>
              Cancel
            </Button>
            <Button variant="primary" loading={loading} onClick={handleSwitch}>
              Switch Identity
            </Button>
          </SpaceBetween>
        </Box>
      }
    >
      <SpaceBetween size="m">
        <Box variant="p">
          Switch the active identity used by the Console UI and CloudShell. Always select{' '}
          <strong>AccountRoot</strong> to recover from restrictive IAM policies or explicit denies.
        </Box>
        <FormField label="Target identity">
          <Select
            selectedOption={options.find((o) => o.value === selectedArn) || null}
            onChange={({ detail }) => setSelectedArn(detail.selectedOption.value || activePrincipal.arn)}
            options={options}
            filteringType="auto"
          />
        </FormField>
        {selected.type === 'IAMRole' && activePrincipal.type !== 'Root' && (
          <FormField
            label="External ID (optional)"
            description="Required only if the role trust policy enforces sts:ExternalId."
          >
            <Input
              value={externalId}
              onChange={({ detail }) => setExternalId(detail.value)}
              placeholder="Optional sts:ExternalId"
            />
          </FormField>
        )}
      </SpaceBetween>
    </Modal>
  );
}
