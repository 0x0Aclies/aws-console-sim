import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { applyMode, Mode, setThemeClass, Theme } from '@cloudscape-design/global-styles';
import { api, setApiContext } from '../api/client';
import type { ActiveScenarioState, PrincipalInfo } from '../api/types';

export interface FlashItem {
  id: string;
  type: 'success' | 'error' | 'warning' | 'info';
  header?: string;
  content: React.ReactNode;
  dismissible?: boolean;
  onDismiss?: () => void;
}

export type SplitPanelTab = 'cloudshell' | 'trace' | 'lab';

export const DEFAULT_RECENT_SERVICES = [
  'iam',
  's3',
  'ec2',
  'vpc',
  'kms',
  'cloudtrail',
  'iam-simulator',
  'scenarios',
];

export function formatAccountId(accountId: string): string {
  const digits = accountId.replace(/\D/g, '');
  if (digits.length !== 12) return accountId;
  return `${digits.slice(0, 4)}-${digits.slice(4, 8)}-${digits.slice(8, 12)}`;
}

interface ConsoleContextValue {
  mode: Mode;
  toggleMode: () => void;
  region: string;
  setRegion: (r: string) => void;
  accountId: string;
  activePrincipal: PrincipalInfo;
  setActivePrincipal: (p: PrincipalInfo) => void;
  resetPrincipalToRoot: () => void;
  favorites: string[];
  toggleFavorite: (serviceId: string) => void;
  recentlyVisited: string[];
  recordServiceVisit: (serviceId: string) => void;
  servicesMenuOpen: boolean;
  setServicesMenuOpen: (open: boolean) => void;
  switchModalOpen: boolean;
  setSwitchModalOpen: (open: boolean) => void;
  cliModalOpen: boolean;
  setCliModalOpen: (open: boolean) => void;
  flashItems: FlashItem[];
  addFlash: (item: Omit<FlashItem, 'id'>) => void;
  splitPanelOpen: boolean;
  setSplitPanelOpen: (open: boolean) => void;
  splitPanelTab: SplitPanelTab;
  setSplitPanelTab: (tab: SplitPanelTab) => void;
  activeScenario: ActiveScenarioState;
  refreshActiveScenario: () => Promise<void>;
  refreshNonce: number;
  bumpRefresh: () => void;
  endpointUrl: string;
  cliSnippet: string;
}

export const ROOT_PRINCIPAL: PrincipalInfo = {
  arn: 'arn:aws:iam::123456789012:root',
  type: 'Root',
  name: 'AccountRoot',
  description: 'Full account administrator (synthetic root)',
};

const ConsoleContext = createContext<ConsoleContextValue | null>(null);

function isPrincipalInfo(value: unknown): value is PrincipalInfo {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.arn === 'string' &&
    candidate.arn.trim().length > 0 &&
    typeof candidate.type === 'string' &&
    typeof candidate.name === 'string'
  );
}

function readStoredRegion(): string {
  if (typeof window === 'undefined') return 'us-east-1';
  try {
    const saved = window.localStorage.getItem('sim-region');
    if (saved && saved.trim().length > 0) return saved.trim();
  } catch {
    // ignore
  }
  return 'us-east-1';
}

function readStoredPrincipal(): PrincipalInfo {
  if (typeof window === 'undefined') return ROOT_PRINCIPAL;
  try {
    const saved = window.localStorage.getItem('sim-principal');
    if (saved) {
      const parsed: unknown = JSON.parse(saved);
      if (isPrincipalInfo(parsed)) return parsed;
    }
  } catch {
    // ignore
  }
  return ROOT_PRINCIPAL;
}

export function ConsoleProvider({ children }: { children: React.ReactNode }) {
  const [mode, setMode] = useState<Mode>(() => {
    try {
      const saved = typeof window !== 'undefined' ? window.localStorage.getItem('sim-theme') : null;
      if (saved === 'light') return Mode.Light;
    } catch {
      // ignore
    }
    return Mode.Dark;
  });
  const [region, setRegionState] = useState<string>(readStoredRegion);
  const [activePrincipal, setActivePrincipalState] = useState<PrincipalInfo>(readStoredPrincipal);

  // Sync API headers synchronously before child effects run (prevents root fail-open race on reload).
  setApiContext(activePrincipal.arn, region);
  const [favorites, setFavorites] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem('sim-favorites');
      if (saved) return JSON.parse(saved);
    } catch {
      // ignore
    }
    return ['iam', 's3', 'vpc', 'ec2', 'kms', 'cloudtrail', 'scenarios'];
  });
  const [recentlyVisited, setRecentlyVisited] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem('sim-recent-services');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // ignore
    }
    return DEFAULT_RECENT_SERVICES;
  });
  const [servicesMenuOpen, setServicesMenuOpen] = useState(false);
  const [switchModalOpen, setSwitchModalOpen] = useState(false);
  const [cliModalOpen, setCliModalOpen] = useState(false);
  const [flashItems, setFlashItems] = useState<FlashItem[]>([]);
  const [splitPanelOpen, setSplitPanelOpen] = useState<boolean>(false);
  const [splitPanelTab, setSplitPanelTab] = useState<SplitPanelTab>('cloudshell');
  const [activeScenario, setActiveScenario] = useState<ActiveScenarioState>({
    activeScenarioId: null,
    scenario: null,
    lastCheck: null,
    revealedHints: {},
  });
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [endpointUrl, setEndpointUrl] = useState('http://127.0.0.1:8000');
  const [cliSnippet, setCliSnippet] = useState('');

  useEffect(() => {
    setThemeClass(Theme.VisualRefresh);
    applyMode(mode);
    localStorage.setItem('sim-theme', mode === Mode.Dark ? 'dark' : 'light');
  }, [mode]);

  useEffect(() => {
    setApiContext(activePrincipal.arn, region);
    try {
      localStorage.setItem('sim-region', region);
      localStorage.setItem('sim-principal', JSON.stringify(activePrincipal));
    } catch {
      // ignore
    }
  }, [activePrincipal, region]);

  const refreshActiveScenario = useCallback(async () => {
    try {
      const data = await api.get<ActiveScenarioState>('/api/scenarios/active');
      setActiveScenario(data);
    } catch {
      // ignore during startup
    }
  }, []);

  useEffect(() => {
    api
      .get<{ endpointUrl: string; cliSnippet: string; activeScenario: ActiveScenarioState }>('/api/meta')
      .then((m) => {
        setEndpointUrl(m.endpointUrl);
        setCliSnippet(m.cliSnippet);
        if (m.activeScenario) setActiveScenario(m.activeScenario);
      })
      .catch(() => {});
  }, []);

  const toggleMode = useCallback(() => {
    setMode((prev) => (prev === Mode.Dark ? Mode.Light : Mode.Dark));
  }, []);

  const setRegion = useCallback((r: string) => {
    setRegionState(r);
    setApiContext(activePrincipal.arn, r);
    setRefreshNonce((n) => n + 1);
  }, [activePrincipal.arn]);

  const setActivePrincipal = useCallback((p: PrincipalInfo) => {
    setActivePrincipalState(p);
    setApiContext(p.arn, region);
    setRefreshNonce((n) => n + 1);
  }, [region]);

  const resetPrincipalToRoot = useCallback(() => {
    setActivePrincipalState(ROOT_PRINCIPAL);
    setApiContext(ROOT_PRINCIPAL.arn, region);
    setRefreshNonce((n) => n + 1);
  }, [region]);

  const toggleFavorite = useCallback((serviceId: string) => {
    setFavorites((prev) => {
      const next = prev.includes(serviceId)
        ? prev.filter((id) => id !== serviceId)
        : [...prev, serviceId];
      localStorage.setItem('sim-favorites', JSON.stringify(next));
      return next;
    });
  }, []);

  const recordServiceVisit = useCallback((serviceId: string) => {
    if (!serviceId) return;
    setRecentlyVisited((prev) => {
      if (prev[0] === serviceId) return prev;
      const next = [serviceId, ...prev.filter((id) => id !== serviceId)].slice(0, 12);
      localStorage.setItem('sim-recent-services', JSON.stringify(next));
      return next;
    });
  }, []);

  const addFlash = useCallback((item: Omit<FlashItem, 'id'>) => {
    const id = `flash-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    const dismiss = () => setFlashItems((prev) => prev.filter((f) => f.id !== id));
    setFlashItems((prev) => [{ ...item, id, dismissible: true, onDismiss: dismiss }, ...prev].slice(0, 4));
    if (item.type === 'success' || item.type === 'info') {
      setTimeout(dismiss, 7000);
    }
  }, []);

  const bumpRefresh = useCallback(() => setRefreshNonce((n) => n + 1), []);

  return (
    <ConsoleContext.Provider
      value={{
        mode,
        toggleMode,
        region,
        setRegion,
        accountId: '123456789012',
        activePrincipal,
        setActivePrincipal,
        resetPrincipalToRoot,
        favorites,
        toggleFavorite,
        recentlyVisited,
        recordServiceVisit,
        servicesMenuOpen,
        setServicesMenuOpen,
        switchModalOpen,
        setSwitchModalOpen,
        cliModalOpen,
        setCliModalOpen,
        flashItems,
        addFlash,
        splitPanelOpen,
        setSplitPanelOpen,
        splitPanelTab,
        setSplitPanelTab,
        activeScenario,
        refreshActiveScenario,
        refreshNonce,
        bumpRefresh,
        endpointUrl,
        cliSnippet,
      }}
    >
      {children}
    </ConsoleContext.Provider>
  );
}

export function useConsole() {
  const ctx = useContext(ConsoleContext);
  if (!ctx) throw new Error('useConsole must be used inside ConsoleProvider');
  return ctx;
}
