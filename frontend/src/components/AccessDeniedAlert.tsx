import { useState } from 'react';
import Button from '@cloudscape-design/components/button';
import { useNavigate } from 'react-router-dom';
import type { AccessDeniedDetail } from '../api/types';
import { useConsole } from '../state/ConsoleContext';

function parseAccessDeniedFields(denied: AccessDeniedDetail) {
  const trace = denied.trace;
  const msg = denied.message || '';

  const userMatch = msg.match(/User:\s*(\S+)/i);
  const actionMatch = msg.match(/perform:\s*(\S+)/i);
  const resourceMatch = msg.match(/resource:\s*(\S+)/i);

  const principal = trace?.principalArn || userMatch?.[1] || 'unknown';
  const action = trace?.action || actionMatch?.[1] || 'unknown';
  const resource = trace?.resourceArn || resourceMatch?.[1] || '*';

  const matched = trace?.matchedStatements?.find(
    (s) =>
      s.matched !== false &&
      s.matchedAction &&
      s.matchedResource &&
      s.matchedConditions &&
      s.matchedPrincipal !== false
  );

  let contextReason =
    denied.decision === 'EXPLICIT_DENY'
      ? 'Explicitly denied by an applicable policy statement'
      : 'No identity-based policy allows this action (implicit deny)';

  if (matched?.reason) {
    contextReason = matched.reason;
  } else if (trace?.missingRequirements?.length) {
    contextReason = trace.missingRequirements.join('; ');
  } else if (trace?.notes?.length) {
    contextReason = trace.notes[0];
  }

  let policyLine: string | null = null;
  if (matched) {
    const sid = matched.statementSid && matched.statementSid !== '-' ? ` / ${matched.statementSid}` : '';
    const ptype = matched.policyType ? ` (${matched.policyType})` : '';
    policyLine = `${matched.policyName}${sid}${ptype}`;
  } else if (trace?.matchedStatements?.length) {
    const first = trace.matchedStatements[0];
    const sid = first.statementSid && first.statementSid !== '-' ? ` / ${first.statementSid}` : '';
    policyLine = `${first.policyName}${sid} — did not satisfy all conditions`;
  }

  return { principal, action, resource, contextReason, policyLine };
}

function CrossCircleIcon() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 20 20"
      fill="none"
      aria-hidden="true"
      className="sim-denied-icon"
    >
      <circle cx="10" cy="10" r="8.5" stroke="currentColor" strokeWidth="1.75" />
      <path d="M7 7l6 6M13 7l-6 6" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" />
    </svg>
  );
}

export default function AccessDeniedAlert({ denied }: { denied: AccessDeniedDetail }) {
  const navigate = useNavigate();
  const { setSplitPanelOpen, setSplitPanelTab, addFlash } = useConsole();
  const [copied, setCopied] = useState(false);

  const { principal, action, resource, contextReason, policyLine } = parseAccessDeniedFields(denied);

  const detailText = [
    `User:        ${principal}`,
    `Action:      ${action}`,
    `On resource: ${resource}`,
    `Context:     ${contextReason}`,
    ...(policyLine ? [`Policy:      ${policyLine}`] : []),
    ...(denied.trace?.traceId ? [`Trace ID:    ${denied.trace.traceId}`] : []),
  ].join('\n');

  const handleCopy = async () => {
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard API unavailable');
      }
      await navigator.clipboard.writeText(detailText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      addFlash({
        type: 'info',
        content: 'Could not access clipboard automatically. Select and copy the details card.',
      });
    }
  };

  const openSimulator = () => {
    const params = new URLSearchParams();
    if (action && action !== 'unknown') params.set('action', action);
    if (resource) params.set('resource', resource);
    const qs = params.toString();
    navigate(qs ? `/iam/simulator?${qs}` : '/iam/simulator');
  };

  return (
    <div className="sim-denied-banner" role="alert" aria-live="assertive">
      <div className="sim-denied-top">
        <div className="sim-denied-heading-wrap">
          <CrossCircleIcon />
          <div className="sim-denied-heading-text">
            <div className="sim-denied-title">
              Access denied to <span>{action}</span>
            </div>
            <div className="sim-denied-subtitle">
              {denied.decision === 'EXPLICIT_DENY'
                ? 'Explicit deny encountered during IAM policy evaluation.'
                : 'No matching Allow statement granted access (implicit deny).'}
            </div>
          </div>
        </div>

        <div className="sim-denied-actions">
          <Button
            variant="normal"
            onClick={() => {
              setSplitPanelTab('trace');
              setSplitPanelOpen(true);
            }}
          >
            Inspect Trace
          </Button>
          <Button variant="primary" onClick={openSimulator}>
            Open Policy Simulator
          </Button>
        </div>
      </div>

      <div className="sim-denied-code-card">
        <div className="sim-denied-code-header">
          <span className="sim-denied-code-label">IAM Authorization Diagnostic</span>
          <button type="button" className="sim-denied-copy-btn" onClick={handleCopy}>
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
        <dl className="sim-denied-kv">
          <dt>User:</dt>
          <dd>{principal}</dd>
          <dt>Action:</dt>
          <dd>{action}</dd>
          <dt>On resource:</dt>
          <dd>{resource}</dd>
          <dt>Context:</dt>
          <dd>{contextReason}</dd>
          {policyLine && (
            <>
              <dt>Policy:</dt>
              <dd>{policyLine}</dd>
            </>
          )}
          {denied.trace?.traceId && (
            <>
              <dt>Trace ID:</dt>
              <dd>{denied.trace.traceId}</dd>
            </>
          )}
        </dl>
      </div>
    </div>
  );
}
