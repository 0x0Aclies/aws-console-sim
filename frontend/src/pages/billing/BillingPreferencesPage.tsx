import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './billingUtils';
import type { BillingPreferences, BillingPreferencesUpdate } from './types';

export default function BillingPreferencesPage() {
  const { region, activePrincipal, refreshNonce, addFlash } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [pdfInvoiceDelivery, setPdfInvoiceDelivery] = useState(false);
  const [freeTierAlerts, setFreeTierAlerts] = useState(true);
  const [billingAlerts, setBillingAlerts] = useState(false);
  const [alertEmail, setAlertEmail] = useState('');
  const [creditSharing, setCreditSharing] = useState(false);

  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [saveSuccess, setSaveSuccess] = useState<string | null>(null);

  const loadPreferences = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError(null);
    setDenied(null);
    setSaveSuccess(null);

    try {
      const prefs = await api.get<BillingPreferences>('/api/services/billing/preferences');
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setPdfInvoiceDelivery(Boolean(prefs.pdfInvoiceDelivery));
      setFreeTierAlerts(Boolean(prefs.freeTierAlerts));
      setBillingAlerts(Boolean(prefs.billingAlerts));
      setAlertEmail(typeof prefs.alertEmail === 'string' ? prefs.alertEmail : '');
      setCreditSharing(Boolean(prefs.creditSharing));
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setError(err.message || 'Access denied to read billing preferences.');
        }
      } else {
        setError(getErrorMessage(err, 'Failed to load billing preferences.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setError(null);
    setDenied(null);
    setSaveSuccess(null);
    void loadPreferences();
  }, [region, activePrincipal.arn, refreshNonce, loadPreferences]);

  const handleSave = async () => {
    setValidationError(null);
    setError(null);
    setDenied(null);
    setSaveSuccess(null);

    const trimmedEmail = alertEmail.trim();
    if (trimmedEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setValidationError('Billing alert email must be a valid email address (or left blank).');
      return;
    }

    const payload: BillingPreferencesUpdate = {
      pdfInvoiceDelivery,
      freeTierAlerts,
      billingAlerts,
      alertEmail: trimmedEmail,
      creditSharing,
    };

    setSaving(true);
    try {
      const updated = await api.put<BillingPreferences>('/api/services/billing/preferences', payload);
      setPdfInvoiceDelivery(Boolean(updated.pdfInvoiceDelivery));
      setFreeTierAlerts(Boolean(updated.freeTierAlerts));
      setBillingAlerts(Boolean(updated.billingAlerts));
      setAlertEmail(typeof updated.alertEmail === 'string' ? updated.alertEmail : '');
      setCreditSharing(Boolean(updated.creditSharing));
      setSaveSuccess('Billing preferences saved locally.');
      addFlash({
        type: 'success',
        header: 'Preferences saved',
        content: 'Billing preferences updated in the local simulator store.',
      });
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setError(err.message || 'Access denied to update billing preferences.');
        }
      } else {
        setError(getErrorMessage(err, 'Failed to save billing preferences.'));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Manage invoice delivery, Free Tier alerts, and billing notifications for this local sandbox."
          actions={
            <Button
              iconName="refresh"
              ariaLabel="Refresh preferences"
              loading={loading}
              onClick={() => void loadPreferences()}
            />
          }
        >
          <span className="sim-service-heading">
            <span>Billing preferences</span>
            <Badge color="grey">Local simulator only</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Stored locally — no external emails sent">
          Changes here are persisted only in the local simulator database. No PDF invoices, Free
          Tier emails, or CloudWatch billing notifications leave this environment.
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}

        {error && (
          <Alert type="error" header="Billing preferences error">
            {error}
          </Alert>
        )}

        {saveSuccess && (
          <Alert type="success" header="Saved">
            {saveSuccess}
          </Alert>
        )}

        {loading ? (
          <Container>
            <Box textAlign="center" padding="l">
              <Spinner /> Loading billing preferences...
            </Box>
          </Container>
        ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSave();
            }}
          >
            <Form
              errorText={validationError}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button disabled={saving} onClick={() => void loadPreferences()}>
                    Reset changes
                  </Button>
                  <Button variant="primary" formAction="submit" loading={saving}>
                    Save preferences
                  </Button>
                </SpaceBetween>
              }
            >
              <SpaceBetween size="l">
                <Container header={<Header variant="h2">Invoice delivery preferences</Header>}>
                  <Checkbox
                    checked={pdfInvoiceDelivery}
                    description="Simulate receiving PDF copies of monthly invoices by email."
                    onChange={({ detail }) => setPdfInvoiceDelivery(detail.checked)}
                  >
                    Receive PDF Invoice By Email
                  </Checkbox>
                </Container>

                <Container header={<Header variant="h2">Alert preferences</Header>}>
                  <SpaceBetween size="m">
                    <Checkbox
                      checked={freeTierAlerts}
                      description="Simulate email alerts when usage approaches AWS Free Tier limits."
                      onChange={({ detail }) => setFreeTierAlerts(detail.checked)}
                    >
                      Receive AWS Free Tier Alerts
                    </Checkbox>

                    <Checkbox
                      checked={billingAlerts}
                      description="Enable simulated billing alert metrics and threshold notifications."
                      onChange={({ detail }) => setBillingAlerts(detail.checked)}
                    >
                      Receive Billing Alerts
                    </Checkbox>

                    <FormField
                      label="Billing alert email"
                      description="Optional synthetic email stored locally (e.g. billing@example.local)."
                    >
                      <Input
                        type="email"
                        value={alertEmail}
                        placeholder="billing@example.local"
                        onChange={({ detail }) => setAlertEmail(detail.value)}
                      />
                    </FormField>
                  </SpaceBetween>
                </Container>

                <Container header={<Header variant="h2">Credit sharing</Header>}>
                  <Checkbox
                    checked={creditSharing}
                    description="Allow simulated promotional credits to be shared across member accounts."
                    onChange={({ detail }) => setCreditSharing(detail.checked)}
                  >
                    Share credits across account
                  </Checkbox>
                </Container>
              </SpaceBetween>
            </Form>
          </form>
        )}
      </SpaceBetween>
    </ContentLayout>
  );
}
