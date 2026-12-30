import { useEffect, useRef, useState } from 'react';
import Autosuggest from '@cloudscape-design/components/autosuggest';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import type { SearchResultItem } from '../api/types';
import { SERVICE_CATALOG } from '../constants/services';

export default function UnifiedSearch() {
  const [value, setValue] = useState('');
  const [resources, setResources] = useState<SearchResultItem[]>([]);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    const handleShortcut = (e: KeyboardEvent) => {
      if (e.altKey && (e.key === 's' || e.key === 'S')) {
        e.preventDefault();
        const input = containerRef.current?.querySelector('input');
        input?.focus();
        input?.select();
      }
    };
    window.addEventListener('keydown', handleShortcut);
    return () => window.removeEventListener('keydown', handleShortcut);
  }, []);

  useEffect(() => {
    const q = value.trim();
    if (!q) {
      setResources([]);
      return;
    }
    const timer = setTimeout(() => {
      api
        .get<{ resources: SearchResultItem[] }>(`/api/search?q=${encodeURIComponent(q)}`)
        .then((res) => setResources(res.resources || []))
        .catch(() => setResources([]));
    }, 180);
    return () => clearTimeout(timer);
  }, [value]);

  const q = value.trim().toLowerCase();
  const serviceOptions = SERVICE_CATALOG.filter(
    (s) =>
      !q ||
      s.name.toLowerCase().includes(q) ||
      s.fullName.toLowerCase().includes(q) ||
      s.keywords.some((k) => k.includes(q))
  ).map((s) => ({
    value: `svc:${s.href}`,
    label: s.name,
    description: `${s.fullName} — ${s.description}`,
    labelTag: s.maturity === 'preview' ? 'Preview' : s.global ? 'Global' : s.category,
  }));

  const resourceOptions = resources.map((r) => ({
    value: `res:${r.href}`,
    label: r.name,
    description: r.arn,
    labelTag: r.type,
  }));

  const options = [
    ...(serviceOptions.length > 0 ? [{ label: 'Services', options: serviceOptions }] : []),
    ...(resourceOptions.length > 0 ? [{ label: 'Simulated Resources', options: resourceOptions }] : []),
  ];

  return (
    <div
      ref={containerRef}
      className="sim-topbar-search"
      data-testid="unified-search"
    >
      <Autosuggest
        value={value}
        onChange={({ detail }) => setValue(detail.value)}
        onSelect={({ detail }) => {
          const target = detail.value;
          if (target.startsWith('svc:')) navigate(target.slice(4));
          else if (target.startsWith('res:')) navigate(target.slice(4));
          setValue('');
        }}
        options={options}
        filteringType="manual"
        placeholder="Search"
        ariaLabel="Unified console search"
        empty="No matching services or simulated resources"
      />
      <kbd className="sim-search-kbd" aria-hidden="true">
        Alt+S
      </kbd>
    </div>
  );
}
