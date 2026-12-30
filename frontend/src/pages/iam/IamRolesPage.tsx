import { useEffect, useState } from 'react';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, IamPolicy, IamRole } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import { useConsole } from '../../state/ConsoleContext';

export default function IamRolesPage() {
  const { roleName } = useParams();
  const navigate = useNavigate();
  const { addFlash, refreshNonce, bumpRefresh } = useConsole();

  const [roles, setRoles] = useState<IamRole[]>([]);
  const [selectedRoles, setSelectedRoles] = useState<IamRole[]>([]);
  const [roleFilter, setRoleFilter] = useState('');
  const [policies, setPolicies] = useState<IamPolicy[]>([]);
  const [detail, setDetail] = useState<IamRole | null>(null);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [trustJson, setTrustJson] = useState('');
  const [inlineName, setInlineName] = useState('RoleInlinePolicy');
  const [inlineJson, setInlineJson] = useState(
    JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }] }, null, 2)
  );
  const [attachArn, setAttachArn] = useState('');

  const loadList = async () => {
    setDenied(null);
    try {
      const [rRes, pRes] = await Promise.all([
        api.get<{ roles: IamRole[] }>('/api/services/iam/roles'),
        api.get<{ policies: IamPolicy[] }>('/api/services/iam/policies?scope=All'),
      ]);
      setRoles(rRes.roles);
      setPolicies(pRes.policies);
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    }
  };

  const loadDetail = async (rn: string) => {
    setDenied(null);
    try {
      const d = await api.get<IamRole>(`/api/services/iam/roles/${encodeURIComponent(rn)}`);
      setDetail(d);
      setTrustJson(JSON.stringify(d.assumeRolePolicyDocument, null, 2));
      if (d.inlinePolicies && d.inlinePolicies.length > 0) {
        setInlineName(d.inlinePolicies[0].policyName);
        setInlineJson(JSON.stringify(d.inlinePolicies[0].document, null, 2));
      }
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    }
  };

  useEffect(() => {
    loadList();
  }, [refreshNonce]);

  useEffect(() => {
    if (roleName) loadDetail(roleName);
    else setDetail(null);
  }, [roleName, refreshNonce]);

  if (roleName && detail) {
    const polOpts = policies.map((p) => ({ label: p.policyName, value: p.arn }));
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => navigate('/iam/roles')}>Back to Roles</Button>
                <Button
                  onClick={async () => {
                    setDenied(null);
                    try {
                      await api.delete(`/api/services/iam/roles/${encodeURIComponent(detail.roleName)}`);
                      addFlash({ type: 'success', content: `Deleted role ${detail.roleName}.` });
                      navigate('/iam/roles');
                      bumpRefresh();
                    } catch (e: any) {
                      if (e instanceof ApiError && e.denied) setDenied(e.denied);
                      else addFlash({ type: 'error', content: e.message });
                    }
                  }}
                >
                  Delete Role
                </Button>
              </SpaceBetween>
            }
          >
            {detail.roleName}
          </Header>
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}
          <Container header={<Header variant="h2">Summary</Header>}>
            <KeyValuePairs
              columns={2}
              items={[
                { label: 'ARN', value: <code>{detail.arn}</code> },
                { label: 'Description', value: detail.description || '-' },
              ]}
            />
          </Container>
          <Tabs
            tabs={[
              {
                id: 'trust',
                label: 'Trust Relationships',
                content: (
                  <Container header={<Header variant="h2">AssumeRolePolicyDocument (JSON)</Header>}>
                    <SpaceBetween size="s">
                      <JsonPolicyEditor value={trustJson} onChange={setTrustJson} height="260px" />
                      <Button
                        variant="primary"
                        onClick={async () => {
                          setDenied(null);
                          try {
                            await api.put(`/api/services/iam/roles/${encodeURIComponent(detail.roleName)}/trust-policy`, {
                              document: JSON.parse(trustJson),
                            });
                            addFlash({ type: 'success', content: 'Trust policy updated.' });
                            loadDetail(detail.roleName);
                          } catch (e: any) {
                            if (e instanceof ApiError && e.denied) setDenied(e.denied);
                            else addFlash({ type: 'error', content: e.message });
                          }
                        }}
                      >
                        Update Trust Policy
                      </Button>
                    </SpaceBetween>
                  </Container>
                ),
              },
              {
                id: 'permissions',
                label: 'Permissions',
                content: (
                  <SpaceBetween size="l">
                    <Container header={<Header variant="h2">Attached Policies</Header>}>
                      <SpaceBetween size="s">
                        <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
                          <div style={{ flex: 1 }}>
                            <FormField label="Attach policy">
                              <Select
                                selectedOption={polOpts.find((o) => o.value === attachArn) || null}
                                onChange={({ detail: s }) => setAttachArn(s.selectedOption.value || '')}
                                options={polOpts}
                                filteringType="auto"
                              />
                            </FormField>
                          </div>
                          <Button
                            disabled={!attachArn}
                            onClick={async () => {
                              setDenied(null);
                              try {
                                await api.post(`/api/services/iam/roles/${encodeURIComponent(detail.roleName)}/policies/attach`, {
                                  policyArn: attachArn,
                                });
                                addFlash({ type: 'success', content: 'Policy attached.' });
                                loadDetail(detail.roleName);
                              } catch (e: any) {
                                if (e instanceof ApiError && e.denied) setDenied(e.denied);
                                else addFlash({ type: 'error', content: e.message });
                              }
                            }}
                          >
                            Attach
                          </Button>
                        </div>
                        <Table
                          items={detail.attachedPolicies}
                          columnDefinitions={[
                            { id: 'name', header: 'Policy', cell: (p) => p.PolicyName },
                            {
                              id: 'actions',
                              header: 'Actions',
                              cell: (p) => (
                                <Button
                                  variant="inline-link"
                                  onClick={async () => {
                                    setDenied(null);
                                    try {
                                      await api.post(`/api/services/iam/roles/${encodeURIComponent(detail.roleName)}/policies/detach`, {
                                        policyArn: p.PolicyArn,
                                      });
                                      addFlash({ type: 'success', content: `Detached ${p.PolicyName}.` });
                                      loadDetail(detail.roleName);
                                    } catch (e: any) {
                                      if (e instanceof ApiError && e.denied) setDenied(e.denied);
                                      else addFlash({ type: 'error', content: e.message });
                                    }
                                  }}
                                >
                                  Detach
                                </Button>
                              ),
                            },
                          ]}
                          empty="No managed policies attached."
                        />
                      </SpaceBetween>
                    </Container>
                    <Container header={<Header variant="h2">Inline Policies (JSON)</Header>}>
                      <SpaceBetween size="s">
                        <FormField label="Policy name">
                          <Input value={inlineName} onChange={({ detail: s }) => setInlineName(s.value)} />
                        </FormField>
                        <JsonPolicyEditor value={inlineJson} onChange={setInlineJson} height="220px" />
                        <Button
                          variant="primary"
                          onClick={async () => {
                            setDenied(null);
                            try {
                              await api.put(`/api/services/iam/roles/${encodeURIComponent(detail.roleName)}/inline-policies`, {
                                policyName: inlineName,
                                document: JSON.parse(inlineJson),
                              });
                              addFlash({ type: 'success', content: 'Saved role inline policy.' });
                              loadDetail(detail.roleName);
                            } catch (e: any) {
                              if (e instanceof ApiError && e.denied) setDenied(e.denied);
                              else addFlash({ type: 'error', content: e.message });
                            }
                          }}
                        >
                          Save Inline Policy
                        </Button>
                      </SpaceBetween>
                    </Container>
                  </SpaceBetween>
                ),
              },
            ]}
          />
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const filteredRoles = roles.filter((r) => {
    const q = roleFilter.trim().toLowerCase();
    if (!q) return true;
    return (
      r.roleName.toLowerCase().includes(q) ||
      (r.description || '').toLowerCase().includes(q) ||
      r.arn.toLowerCase().includes(q)
    );
  });
  const selectedRole = selectedRoles[0] || null;

  return (
    <ContentLayout
      header={
        <Header variant="h1">Roles</Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        <Table
          selectionType="multi"
          selectedItems={selectedRoles}
          onSelectionChange={({ detail: s }) => setSelectedRoles(s.selectedItems)}
          trackBy="roleName"
          header={
            <Header
              variant="h2"
              counter={selectedRoles.length ? `(${selectedRoles.length}/${roles.length})` : `(${roles.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh roles" onClick={loadList} />
                  <Button
                    disabled={selectedRoles.length !== 1}
                    onClick={async () => {
                      if (!selectedRole) return;
                      setDenied(null);
                      try {
                        await api.delete(`/api/services/iam/roles/${encodeURIComponent(selectedRole.roleName)}`);
                        addFlash({ type: 'success', content: `Deleted role ${selectedRole.roleName}.` });
                        setSelectedRoles([]);
                        bumpRefresh();
                      } catch (e: any) {
                        if (e instanceof ApiError && e.denied) setDenied(e.denied);
                        else addFlash({ type: 'error', content: e.message });
                      }
                    }}
                  >
                    Delete
                  </Button>
                  <Button variant="primary" onClick={() => navigate('/iam/roles/create')}>
                    Create role
                  </Button>
                </SpaceBetween>
              }
            >
              Roles
            </Header>
          }
          filter={
            <TextFilter
              filteringText={roleFilter}
              onChange={({ detail: s }) => setRoleFilter(s.filteringText)}
              filteringPlaceholder="Search roles"
            />
          }
          items={filteredRoles}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Role name',
              cell: (r) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={() => navigate(`/iam/roles/${encodeURIComponent(r.roleName)}`)}
                >
                  {r.roleName}
                </button>
              ),
            },
            { id: 'arn', header: 'ARN', cell: (r) => <code>{r.arn}</code> },
            { id: 'desc', header: 'Description', cell: (r) => r.description || '-' },
          ]}
          empty="No IAM roles found."
        />
        {selectedRole && (
          <Container
            header={
              <Header
                variant="h2"
                actions={
                  <Button variant="primary" onClick={() => navigate(`/iam/roles/${encodeURIComponent(selectedRole.roleName)}`)}>
                    Open role details
                  </Button>
                }
              >
                {selectedRole.roleName}
              </Header>
            }
          >
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'ARN', value: <code>{selectedRole.arn}</code> },
                { label: 'Description', value: selectedRole.description || '-' },
                { label: 'Attached policies', value: selectedRole.attachedPolicies?.map((p) => p.PolicyName).join(', ') || 'None' },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>
    </ContentLayout>
  );
}
