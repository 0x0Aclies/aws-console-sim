import type { BillingPreviewSectionId, BudgetCostTypes, CeResultByTime } from './types';

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function displayOrDash(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '-';
  const str = String(value).trim();
  return str === '' ? '-' : str;
}

export function formatUsd(amount: number | string | null | undefined): string {
  if (amount === null || amount === undefined || amount === '') return '-';
  const num = typeof amount === 'number' ? amount : Number(amount);
  if (!Number.isFinite(num)) return '-';
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(num);
}

export function formatBudgetAmount(
  amount: string | number | null | undefined,
  unit: string | null | undefined
): string {
  if (amount === null || amount === undefined || amount === '') return '-';
  const num = typeof amount === 'number' ? amount : Number(amount);
  const cleanUnit = unit?.trim() || '';
  if (!Number.isFinite(num)) {
    return cleanUnit ? `${String(amount)} ${cleanUnit}` : String(amount);
  }
  if (cleanUnit.toUpperCase() === 'USD') {
    return formatUsd(num);
  }
  const formatted = num.toLocaleString('en-US', { maximumFractionDigits: 4 });
  return cleanUnit ? `${formatted} ${cleanUnit}` : formatted;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

export function formatBudgetTypeLabel(budgetType: string | undefined): string {
  switch (budgetType) {
    case 'COST':
      return 'Cost';
    case 'USAGE':
      return 'Usage';
    case 'RI_UTILIZATION':
      return 'RI utilization';
    case 'RI_COVERAGE':
      return 'RI coverage';
    case 'SAVINGS_PLANS_UTILIZATION':
      return 'Savings Plans utilization';
    case 'SAVINGS_PLANS_COVERAGE':
      return 'Savings Plans coverage';
    default:
      return displayOrDash(budgetType);
  }
}

export function formatOperatorSymbol(operator: string | undefined): string {
  switch (operator) {
    case 'GREATER_THAN':
      return '>';
    case 'LESS_THAN':
      return '<';
    case 'EQUAL_TO':
      return '=';
    default:
      return operator || '-';
  }
}

export function formatThreshold(threshold: number | undefined, thresholdType: string | undefined): string {
  if (threshold === undefined || !Number.isFinite(threshold)) return '-';
  if (thresholdType === 'PERCENTAGE') return `${threshold}%`;
  return `${threshold} (absolute)`;
}

export function safeDecodeBudgetName(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const decoded = decodeURIComponent(raw);
    if (!decoded || decoded === '.' || decoded === '..' || decoded.includes('..')) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function getDefaultCostExplorerDates(): { startDate: string; endDate: string } {
  const now = new Date();
  const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 5, 1));
  const fmt = (d: Date) => d.toISOString().slice(0, 10);
  if (start >= end) {
    start.setUTCDate(start.getUTCDate() - 30);
  }
  return { startDate: fmt(start), endDate: fmt(end) };
}

export function parseCostExplorerResults(rawRows: unknown[]): CeResultByTime[] {
  const parsed: CeResultByTime[] = [];
  for (const row of rawRows) {
    if (!isRecord(row)) continue;
    const item: CeResultByTime = {};
    if (isRecord(row.TimePeriod)) {
      item.TimePeriod = {
        Start: typeof row.TimePeriod.Start === 'string' ? row.TimePeriod.Start : undefined,
        End: typeof row.TimePeriod.End === 'string' ? row.TimePeriod.End : undefined,
      };
    }
    if (isRecord(row.Total)) {
      const totalMap: Record<string, { Amount?: string; Unit?: string }> = {};
      for (const [k, v] of Object.entries(row.Total)) {
        if (isRecord(v)) {
          totalMap[k] = {
            Amount: typeof v.Amount === 'string' ? v.Amount : undefined,
            Unit: typeof v.Unit === 'string' ? v.Unit : undefined,
          };
        }
      }
      item.Total = totalMap;
    }
    if (Array.isArray(row.Groups)) {
      item.Groups = row.Groups.filter(isRecord).map((g) => {
        const metricsMap: Record<string, { Amount?: string; Unit?: string }> = {};
        if (isRecord(g.Metrics)) {
          for (const [mk, mv] of Object.entries(g.Metrics)) {
            if (isRecord(mv)) {
              metricsMap[mk] = {
                Amount: typeof mv.Amount === 'string' ? mv.Amount : undefined,
                Unit: typeof mv.Unit === 'string' ? mv.Unit : undefined,
              };
            }
          }
        }
        return {
          Keys: Array.isArray(g.Keys)
            ? g.Keys.filter((k): k is string => typeof k === 'string')
            : undefined,
          Metrics: metricsMap,
        };
      });
    }
    if (typeof row.Estimated === 'boolean') {
      item.Estimated = row.Estimated;
    }
    parsed.push(item);
  }
  return parsed;
}

export const COST_TYPE_LABELS: Array<{ key: keyof BudgetCostTypes; label: string; description: string }> = [
  {
    key: 'IncludeTax',
    label: 'Include tax',
    description: 'Include applicable taxes in cost tracking.',
  },
  {
    key: 'IncludeSubscription',
    label: 'Include subscription',
    description: 'Include recurring subscription charges.',
  },
  {
    key: 'UseBlended',
    label: 'Use blended costs',
    description: 'Use blended rate calculations for consolidated accounts.',
  },
  {
    key: 'IncludeRefund',
    label: 'Include refunds',
    description: 'Factor refunded charges into actual spend.',
  },
  {
    key: 'IncludeCredit',
    label: 'Include credits',
    description: 'Subtract promotional and account credits from spend.',
  },
  {
    key: 'UseAmortized',
    label: 'Use amortized costs',
    description: 'Spread upfront RI and Savings Plans charges across their term.',
  },
];

export interface BillingPreviewSectionMeta {
  title: string;
  subtitle: string;
  missingApi: string;
  iamPrefix: string;
  description: string;
  whyUnavailable: string;
}

export const BILLING_PREVIEW_SECTIONS: Record<BillingPreviewSectionId, BillingPreviewSectionMeta> = {
  dashboards: {
    title: 'Billing Dashboards',
    subtitle: 'Customizable cost and usage dashboards',
    missingApi: 'bcm-dashboards',
    iamPrefix: 'bcm-dashboards',
    description:
      'Build shareable widgets that combine Cost Explorer, Budgets, and Savings Plans views across teams.',
    whyUnavailable:
      'Moto 5.2.7 does not emulate the AWS Billing and Cost Management Dashboards service API (bcm-dashboards).',
  },
  'anomaly-detection': {
    title: 'Cost Anomaly Detection',
    subtitle: 'Automated spend anomaly monitors and alerts',
    missingApi: 'ce:GetAnomalies / ce:CreateAnomalyMonitor',
    iamPrefix: 'ce',
    description:
      'Continuously monitor AWS services and linked accounts for unexpected spend spikes using ML baselines.',
    whyUnavailable:
      'Moto 5.2.7 lacks the Cost Explorer anomaly monitor, subscription, and ML baseline APIs (ce.anomalies).',
  },
  'data-exports': {
    title: 'Data Exports',
    subtitle: 'Cost and Usage Reports (CUR 2.0) and FOCUS exports',
    missingApi: 'bcm-data-exports / cur',
    iamPrefix: 'bcm-data-exports',
    description:
      'Schedule hourly or daily exports of granular billing tables into Amazon S3 for Athena and QuickSight analysis.',
    whyUnavailable:
      'Moto 5.2.7 does not implement Cost and Usage Report (CUR) delivery pipelines or the bcm-data-exports API.',
  },
  'cost-allocation-tags': {
    title: 'Cost Allocation Tags',
    subtitle: 'Activate user-defined and AWS-generated billing tags',
    missingApi: 'ce:ListCostAllocationTags / ce:UpdateCostAllocationTagsStatus',
    iamPrefix: 'ce',
    description:
      'Track resource costs by environment, team, or cost center using activated resource tags in billing reports.',
    whyUnavailable:
      'Moto 5.2.7 does not emulate cost allocation tag activation pipelines or backfilled tag billing dimensions.',
  },
  'cost-categories': {
    title: 'Cost Categories',
    subtitle: 'Rule-based grouping of AWS costs and usage',
    missingApi: 'ce:ListCostCategoryDefinitions',
    iamPrefix: 'ce',
    description:
      'Organize account charges into meaningful business units, teams, or applications using rule expressions.',
    whyUnavailable:
      'Moto 5.2.7 does not provide a Cost Categories rule engine or backend API persistence.',
  },
  'cost-optimization-hub': {
    title: 'Cost Optimization Hub',
    subtitle: 'Consolidated rightsizing and commitment recommendations',
    missingApi: 'cost-optimization-hub',
    iamPrefix: 'cost-optimization-hub',
    description:
      'Aggregate savings recommendations from Compute Optimizer, RDS idle detection, and Savings Plans purchase analyzers.',
    whyUnavailable:
      'Moto 5.2.7 does not emulate Compute Optimizer telemetry or the Cost Optimization Hub aggregation API.',
  },
  'savings-plans': {
    title: 'Savings Plans',
    subtitle: 'Flexible compute, EC2 instance, and SageMaker commitments',
    missingApi: 'savingsplans',
    iamPrefix: 'savingsplans',
    description:
      'Commit to consistent hourly usage in exchange for discounted rates across EC2, Fargate, and Lambda.',
    whyUnavailable:
      'Moto 5.2.7 does not emulate Savings Plans inventory, rate sheets, utilization, or purchase APIs.',
  },
  reservations: {
    title: 'Reservations',
    subtitle: 'Reserved Instances (RI) utilization and coverage',
    missingApi: 'ec2:DescribeReservedInstances / ce:GetReservationUtilization',
    iamPrefix: 'ce',
    description:
      'Manage capacity and pricing reservations for EC2, RDS, ElastiCache, and OpenSearch workloads.',
    whyUnavailable:
      'Moto 5.2.7 does not emit Reserved Instance billing utilization metrics or commitment market pricing.',
  },
  'pricing-calculator': {
    title: 'AWS Pricing Calculator',
    subtitle: 'Estimate monthly architecture costs before deploying',
    missingApi: 'pricing:GetProducts (static rate catalog)',
    iamPrefix: 'pricing',
    description:
      'Model hypothetical workloads using regional service rates to estimate infrastructure spend prior to launch.',
    whyUnavailable:
      'This local simulator does not fetch live AWS Price List API catalogs or real-time regional SKU pricing.',
  },
};
