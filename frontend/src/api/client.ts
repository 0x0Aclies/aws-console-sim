import type { AccessDeniedDetail } from './types';

export class ApiError extends Error {
  status: number;
  denied?: AccessDeniedDetail;

  constructor(message: string, status: number, denied?: AccessDeniedDetail) {
    super(message);
    this.status = status;
    this.denied = denied;
  }
}

const DEFAULT_PRINCIPAL_ARN = 'arn:aws:iam::123456789012:root';
const DEFAULT_REGION_CODE = 'us-east-1';
const PRINCIPAL_STORAGE_KEY = 'sim-principal';
const REGION_STORAGE_KEY = 'sim-region';

interface ApiErrorPayload {
  detail?: unknown;
  message?: unknown;
}

interface ValidationIssue {
  msg?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function isAccessDeniedDetail(value: unknown): value is AccessDeniedDetail {
  return isRecord(value) && typeof value.code === 'string';
}

function readInitialPrincipalArn(): string {
  if (typeof window === 'undefined') return DEFAULT_PRINCIPAL_ARN;
  try {
    const raw = window.localStorage.getItem(PRINCIPAL_STORAGE_KEY);
    if (!raw) return DEFAULT_PRINCIPAL_ARN;
    const parsed: unknown = JSON.parse(raw);
    if (isRecord(parsed) && typeof parsed.arn === 'string' && parsed.arn.trim().length > 0) {
      return parsed.arn.trim();
    }
  } catch {
    // ignore corrupted storage or unavailable localStorage
  }
  return DEFAULT_PRINCIPAL_ARN;
}

function readInitialRegion(): string {
  if (typeof window === 'undefined') return DEFAULT_REGION_CODE;
  try {
    const raw = window.localStorage.getItem(REGION_STORAGE_KEY);
    if (raw && raw.trim().length > 0) {
      return raw.trim();
    }
  } catch {
    // ignore unavailable localStorage
  }
  return DEFAULT_REGION_CODE;
}

let activePrincipalArn = readInitialPrincipalArn();
let activeRegionCode = readInitialRegion();

export function setApiContext(principalArn: string, region: string) {
  activePrincipalArn = principalArn;
  activeRegionCode = region;
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {});
  headers.set('X-Sim-Principal-Arn', activePrincipalArn);
  headers.set('X-Sim-Region', activeRegionCode);
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(path, { ...init, headers });
  if (!resp.ok) {
    let payload: ApiErrorPayload | null = null;
    try {
      const parsed: unknown = await resp.json();
      if (isRecord(parsed)) {
        payload = parsed;
      }
    } catch {
      payload = null;
    }
    const detail = payload?.detail;
    if (resp.status === 403 && isAccessDeniedDetail(detail)) {
      throw new ApiError(detail.message || 'Access Denied', 403, detail);
    }
    const validationMsg = Array.isArray(detail)
      ? detail
          .map((d: unknown) =>
            isRecord(d) && typeof (d as ValidationIssue).msg === 'string'
              ? (d as ValidationIssue).msg
              : ''
          )
          .filter((item): item is string => typeof item === 'string' && item.length > 0)
          .join('; ')
      : '';
    const detailMessage =
      isRecord(detail) && typeof detail.message === 'string' ? detail.message : '';
    const payloadMessage = typeof payload?.message === 'string' ? payload.message : '';
    const msg =
      typeof detail === 'string'
        ? detail
        : validationMsg || detailMessage || payloadMessage || `HTTP ${resp.status}`;
    throw new ApiError(msg, resp.status);
  }

  if (resp.status === 204) {
    return {} as T;
  }
  return resp.json() as Promise<T>;
}

export const api = {
  get: <T>(path: string) => apiRequest<T>(path, { method: 'GET' }),
  post: <T>(path: string, body?: unknown) =>
    apiRequest<T>(path, {
      method: 'POST',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
  put: <T>(path: string, body?: unknown) =>
    apiRequest<T>(path, {
      method: 'PUT',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
  delete: <T>(path: string) => apiRequest<T>(path, { method: 'DELETE' }),
  upload: <T>(path: string, formData: FormData) =>
    apiRequest<T>(path, { method: 'POST', body: formData }),
};
