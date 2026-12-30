import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CloudTrailEvent,
  IamAccountSummaryResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';
import { copyToClipboard, getErrorMessage, isAccessDeniedError } from './iamUtils';

export default function IamDashboard() {
  const {
    accountId,
    activePrincipal,
    refreshNonce,
    addFlash,
    setSwitchModalOpen,
    setCliModalOpen,
  } = useConsole();
  const navigate = useNavigate();

  const [accountSummary, setAccountSummary] = useState<IamAccountSummaryResponse | null>(null);
  const [activity, setActivity] = useState<CloudTrailEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [auxLoading, setAuxLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  // Clear state cleanly on principal switch
  useEffect(() => {
    reqRef.current += 1;
    auxReqRef.current += 1;
    setLoading(false);
    setAccountSummary(null);
    setActivity([]);
    setDenied(null);
    setLoadError(null);
    setAuxLoading(false);
  }, [activePrincipal.arn]);

  const loadDashboard = useCallback(async () => {
    const reqId = ++reqRef.current;
    const auxId = ++auxReqRef.current;
    setLoading(true);
    setAuxLoading(true);
    setDenied(null);
    setLoadError(null);

    const summaryPromise = api
      .get<IamAccountSummaryResponse>('/api/services/iam/account-summary')
      .then((res) => {
        if (reqId !== reqRef.current) return;
        setAccountSummary(res);
      })
      .catch((e: unknown) => {
        if (reqId !== reqRef.current) return;
        setAccountSummary(null);
        if (isAccessDeniedError(e) && e.denied) {
          setDenied(e.denied);
        } else {
          setLoadError(getErrorMessage(e, 'Failed to load IAM account summary.'));
        }
      })
      .finally(() => {
        if (reqId === reqRef.current) setLoading(false);
      });

    const activityPromise = api
      .get<{ events: CloudTrailEvent[] }>(
        '/api/services/cloudtrail/events?eventSource=iam.amazonaws.com&limit=6'
      )
      .then((evRes) => {
        if (auxId !== auxReqRef.current) return;
        setActivity(evRes.events || []);
      })
      .catch(() => {
        if (auxId !== auxReqRef.current) return;
        setActivity([]);
      })
      .finally(() => {
        if (auxId === auxReqRef.current) setAuxLoading(false);
      });

    await Promise.all([summaryPromise, activityPromise]);
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard, refreshNonce, activePrincipal.arn]);

  const summaryMap = accountSummary?.summary || {};
  const groupsCount = summaryMap.Groups ?? 0;
  const usersCount = summaryMap.Users ?? 0;
  const rolesCount = summaryMap.Roles ?? 0;
  const policiesCount = summaryMap.Policies ?? 0;
  const identityProvidersCount = accountSummary?.identityProvidersCount ?? 0;
  const instanceProfilesCount = accountSummary?.instanceProfilesCount ?? 0;
  const alias = accountSummary?.alias ?? null;
  const recommendations = accountSummary?.recommendations ?? [];

  const formattedAccountId = formatAccountId(accountId);
  const signInUrl = `https://${alias || accountId}.signin.aws.amazon.com/console`;

  const handleCopy = async (label: string, text: string) => {
    try {
      await copyToClipboard(text);
      addFlash({ type: 'info', content: `Copied ${label}.` });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, 'Copy failed.'),
      });
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global service — Manage identities, roles, federation, account settings, and policy simulations."
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void loadDashboard()}>
                Refresh
              </Button>
              <Button variant="primary" onClick={() => navigate('/iam/simulator')}>
                Open Policy Simulator
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>IAM Dashboard</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load IAM dashboard">
            {loadError}
          </Alert>
        )}

        <div className="sim-iam-grid">
          {/* Left Main Column: Security recommendations -> IAM resources -> Recent IAM Activity */}
          <SpaceBetween size="m">
            <Container
              header={
                <Header
                  variant="h2"
                  description="Live checks from current IAM account summary, password policy, MFA, and identity posture"
                >
                  <span className="sim-widget-title">
                    <span>Security recommendations</span>
                    <span
                      className={
                        recommendations.length > 0
                          ? 'sim-danger-count-badge'
                          : 'sim-neutral-count-badge'
                      }
                      aria-label={`${recommendations.length} recommendations`}
                    >
                      {recommendations.length}
                    </span>
                  </span>
                </Header>
              }
            >
              {loading && !accountSummary ? (
                <Spinner />
              ) : denied ? (
                <Box variant="small" color="text-body-secondary">
                  Recommendations are unavailable because IAM account summary access was denied.
                </Box>
              ) : recommendations.length === 0 ? (
                <StatusIndicator type="success">
                  No active IAM security recommendations detected in current state.
                </StatusIndicator>
              ) : (
                <div>
                  {recommendations.map((rec) => (
                    <div key={rec.id} className="sim-iam-rec-item">
                      <SpaceBetween size="xxxs">
                        <StatusIndicator
                          type={rec.severity === 'warning' ? 'warning' : 'info'}
                        >
                          <strong>{rec.title}</strong>
                        </StatusIndicator>
                        <Box variant="small" color="text-body-secondary">
                          {rec.description}
                        </Box>
                      </SpaceBetween>
                      <Button onClick={() => navigate(rec.href)}>{rec.actionLabel}</Button>
                    </div>
                  ))}
                </div>
              )}
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description={
                    accountSummary
                      ? `Instance profiles: ${instanceProfilesCount} · Password policy: ${
                          accountSummary.hasPasswordPolicy ? 'Custom' : 'Default'
                        }`
                      : undefined
                  }
                >
                  IAM resources
                </Header>
              }
            >
              <div className="sim-iam-resources-grid">
                <div className="sim-iam-resource-stat">
                  <Box variant="small" color="text-body-secondary">
                    User groups
                  </Box>
                  <button
                    type="button"
                    className="sim-iam-resource-num"
                    onClick={() => navigate('/iam/groups')}
                  >
                    {accountSummary ? groupsCount : '-'}
                  </button>
                </div>

                <div className="sim-iam-resource-stat">
                  <Box variant="small" color="text-body-secondary">
                    Users
                  </Box>
                  <button
                    type="button"
                    className="sim-iam-resource-num"
                    onClick={() => navigate('/iam/users')}
                  >
                    {accountSummary ? usersCount : '-'}
                  </button>
                </div>

                <div className="sim-iam-resource-stat">
                  <Box variant="small" color="text-body-secondary">
                    Roles
                  </Box>
                  <button
                    type="button"
                    className="sim-iam-resource-num"
                    onClick={() => navigate('/iam/roles')}
                  >
                    {accountSummary ? rolesCount : '-'}
                  </button>
                </div>

                <div className="sim-iam-resource-stat">
                  <Box variant="small" color="text-body-secondary">
                    Policies
                  </Box>
                  <button
                    type="button"
                    className="sim-iam-resource-num"
                    onClick={() => navigate('/iam/policies')}
                  >
                    {accountSummary ? policiesCount : '-'}
                  </button>
                </div>

                <div className="sim-iam-resource-stat">
                  <Box variant="small" color="text-body-secondary">
                    Identity providers
                  </Box>
                  <button
                    type="button"
                    className="sim-iam-resource-num"
                    onClick={() => navigate('/iam/identity-providers')}
                  >
                    {accountSummary ? identityProvidersCount : '-'}
                  </button>
                </div>
              </div>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  actions={<Link onFollow={() => navigate('/cloudtrail')}>View CloudTrail</Link>}
                >
                  Recent IAM Activity
                </Header>
              }
            >
              {auxLoading && activity.length === 0 ? (
                <Spinner />
              ) : activity.length === 0 ? (
                <Box variant="small" color="text-body-secondary">
                  No IAM API activity recorded yet. Create or inspect users, roles, or policies to populate CloudTrail.
                </Box>
              ) : (
                <div>
                  {activity.map((ev) => (
                    <div key={ev.eventId} className="sim-iam-activity-row">
                      <SpaceBetween direction="horizontal" size="xs">
                        <StatusIndicator
                          type={
                            ev.decision === 'ALLOWED'
                              ? 'success'
                              : ev.decision === 'EXPLICIT_DENY'
                              ? 'error'
                              : 'warning'
                          }
                        >
                          <code>{ev.eventName}</code>
                        </StatusIndicator>
                        <Box variant="small" color="text-body-secondary">
                          {ev.principalName}
                        </Box>
                      </SpaceBetween>
                      <Box variant="small" color="text-body-secondary">
                        {new Date(ev.eventTime).toLocaleTimeString()}
                      </Box>
                    </div>
                  ))}
                </div>
              )}
            </Container>
          </SpaceBetween>

          {/* Right Rail (300px): AWS Account -> Quick links -> Tools */}
          <SpaceBetween size="m">
            <Container header={<Header variant="h2">AWS Account</Header>}>
              <SpaceBetween size="s">
                <div>
                  <Box variant="small" color="text-body-secondary">
                    Account ID
                  </Box>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 2 }}>
                    <code>{formattedAccountId}</code>
                    <Button
                      variant="icon"
                      iconName="copy"
                      ariaLabel="Copy Account ID"
                      onClick={() => void handleCopy('Account ID', accountId)}
                    />
                  </div>
                </div>

                <div>
                  <Box variant="small" color="text-body-secondary">
                    Account alias
                  </Box>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                      marginTop: 2,
                    }}
                  >
                    {alias ? (
                      <strong>{alias}</strong>
                    ) : (
                      <Box color="text-body-secondary">None</Box>
                    )}
                    <Link
                      onFollow={(e) => {
                        e.preventDefault();
                        navigate('/iam/account-settings');
                      }}
                    >
                      {alias ? 'Edit / Delete' : 'Create'}
                    </Link>
                  </div>
                </div>

                <div>
                  <Box variant="small" color="text-body-secondary">
                    Sign-in URL for IAM users
                  </Box>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 2, minWidth: 0 }}>
                    <code
                      title={signInUrl}
                      style={{
                        fontSize: 11,
                        flex: '1 1 auto',
                        minWidth: 0,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {signInUrl}
                    </code>
                    <Button
                      variant="icon"
                      iconName="copy"
                      ariaLabel="Copy sign-in URL"
                      onClick={() => void handleCopy('sign-in URL', signInUrl)}
                    />
                  </div>
                </div>

                <div>
                  <Box variant="small" color="text-body-secondary" display="block">
                    Active principal
                  </Box>
                  <div style={{ marginTop: 2 }}>
                    <code style={{ fontSize: 11, wordBreak: 'break-all' }}>
                      {activePrincipal.type === 'Root' ? 'AccountRoot' : activePrincipal.arn}
                    </code>
                  </div>
                </div>
              </SpaceBetween>
            </Container>

            <Container header={<Header variant="h2">Quick links</Header>}>
              <SpaceBetween size="xs">
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate('/iam/credential-report');
                  }}
                >
                  Credential report
                </Link>
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate('/iam/account-settings');
                  }}
                >
                  Account settings
                </Link>
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate('/iam/identity-providers');
                  }}
                >
                  Identity providers
                </Link>
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate('/iam/instance-profiles');
                  }}
                >
                  Instance profiles
                </Link>
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate('/iam/mfa-devices');
                  }}
                >
                  MFA devices
                </Link>
                <div style={{ paddingTop: 6 }}>
                  <SpaceBetween size="xs">
                    <Button fullWidth onClick={() => setSwitchModalOpen(true)}>
                      Switch Role / Identity
                    </Button>
                    <Button fullWidth onClick={() => setCliModalOpen(true)}>
                      CLI Environment Snippet
                    </Button>
                  </SpaceBetween>
                </div>
              </SpaceBetween>
            </Container>

            <Container header={<Header variant="h2">Tools</Header>}>
              <SpaceBetween size="xs">
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate('/iam/simulator');
                  }}
                >
                  Policy simulator
                </Link>
                <Box variant="small" color="text-body-secondary">
                  Test IAM identity, resource, trust policies, and permissions boundaries with
                  step-by-step evaluation traces.
                </Box>
              </SpaceBetween>
            </Container>
          </SpaceBetween>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
