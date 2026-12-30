import catalogData from '../data/servicesCatalog.json';
import type { RegionInfo } from '../api/types';

export type ServiceMaturity = 'live' | 'modeled' | 'preview';

export interface ServiceDef {
  id: string;
  name: string;
  fullName: string;
  category: string;
  href: string;
  description: string;
  iamPrefix: string;
  maturity: ServiceMaturity;
  global?: boolean;
  keywords: string[];
}

export const REGIONS: RegionInfo[] = [
  { code: 'us-east-1', name: 'US East (N. Virginia)' },
  { code: 'us-east-2', name: 'US East (Ohio)' },
  { code: 'us-west-1', name: 'US West (N. California)' },
  { code: 'us-west-2', name: 'US West (Oregon)' },
  { code: 'eu-west-1', name: 'Europe (Ireland)' },
  { code: 'eu-central-1', name: 'Europe (Frankfurt)' },
  { code: 'eu-north-1', name: 'Europe (Stockholm)' },
  { code: 'ap-southeast-1', name: 'Asia Pacific (Singapore)' },
  { code: 'ap-northeast-1', name: 'Asia Pacific (Tokyo)' },
];

const RAW_SERVICE_CATALOG: ServiceDef[] = catalogData as ServiceDef[];

// Hide unfinished preview-only placeholders so the UI only shows implemented services.
export const SERVICE_CATALOG: ServiceDef[] = RAW_SERVICE_CATALOG.filter(
  (s) => s.maturity !== 'preview'
);

export const IMPLEMENTED_SERVICES: ServiceDef[] = SERVICE_CATALOG;

export const SERVICE_CATEGORIES: string[] = Array.from(
  new Set(SERVICE_CATALOG.map((s) => s.category))
);
