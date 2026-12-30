export type BillingFeatureStatus = 'live' | 'modeled' | 'preview';

export interface BillingSupportMatrixItem {
  feature: string;
  status: BillingFeatureStatus;
  api: string;
  notes: string;
}

export interface BudgetCostTypes {
  IncludeTax?: boolean;
  IncludeSubscription?: boolean;
  UseBlended?: boolean;
  IncludeRefund?: boolean;
  IncludeCredit?: boolean;
  IncludeUpfront?: boolean;
  IncludeRecurring?: boolean;
  IncludeOtherSubscription?: boolean;
  IncludeSupport?: boolean;
  IncludeDiscount?: boolean;
  UseAmortized?: boolean;
}

export type BudgetType =
  | 'COST'
  | 'USAGE'
  | 'RI_UTILIZATION'
  | 'RI_COVERAGE'
  | 'SAVINGS_PLANS_UTILIZATION'
  | 'SAVINGS_PLANS_COVERAGE';

export type BudgetTimeUnit = 'DAILY' | 'MONTHLY' | 'QUARTERLY' | 'ANNUALLY';

export type NotificationType = 'ACTUAL' | 'FORECASTED';

export type ComparisonOperator = 'GREATER_THAN' | 'LESS_THAN' | 'EQUAL_TO';

export type ThresholdType = 'PERCENTAGE' | 'ABSOLUTE_VALUE';

export type SubscriberSubscriptionType = 'EMAIL' | 'SNS';

export interface BudgetNotification {
  notificationType: string;
  comparisonOperator: string;
  threshold: number;
  thresholdType: string;
  notificationState?: string;
}

export interface BudgetSubscriberInput {
  subscriptionType: SubscriberSubscriptionType;
  address: string;
}

export interface BudgetNotificationInput {
  notificationType: NotificationType;
  comparisonOperator: ComparisonOperator;
  threshold: number;
  thresholdType: ThresholdType;
  subscribers?: BudgetSubscriberInput[];
}

export interface BudgetTimePeriod {
  start?: string | null;
  end?: string | null;
}

export interface BudgetSummary {
  budgetName: string;
  budgetType: string;
  timeUnit: string;
  limitAmount: string | number;
  limitUnit: string;
  actualSpend?: string | number | null;
  forecastedSpend?: string | number | null;
  costTypes?: BudgetCostTypes | null;
  notifications?: BudgetNotification[] | null;
  arn?: string | null;
  lastUpdatedTime?: string | null;
  timePeriod?: BudgetTimePeriod | null;
}

export interface CeGroup {
  Keys?: string[];
  Metrics?: Record<string, { Amount?: string; Unit?: string }>;
}

export interface CeResultByTime {
  TimePeriod?: { Start?: string; End?: string };
  Total?: Record<string, { Amount?: string; Unit?: string }>;
  Groups?: CeGroup[];
  Estimated?: boolean;
}

export interface BillingOverviewResponse {
  accountId: string;
  currency: string;
  mode: string;
  monthToDateCost: number;
  forecastedMonthEndCost: number;
  creditsRemaining: number;
  budgetsDenied: boolean;
  budgetsCount: number | null;
  budgetsAlarmedCount: number | null;
  budgets: BudgetSummary[] | null;
  costExplorerDenied: boolean;
  costExplorerResults: CeResultByTime[] | null;
  serviceSupportMatrix: BillingSupportMatrixItem[];
}

export interface BillingBudgetsResponse {
  budgets: BudgetSummary[];
}

export interface CreateBudgetPayload {
  budgetName: string;
  budgetType: BudgetType;
  timeUnit: BudgetTimeUnit;
  limitAmount: number;
  limitUnit: string;
  costTypes?: BudgetCostTypes;
  notifications?: BudgetNotificationInput[];
}

export interface CreateBudgetResponse {
  budgetName: string;
  budget?: BudgetSummary;
}

export interface DeleteBudgetResponse {
  deleted: boolean;
  budgetName: string;
}

export interface DeleteNotificationPayload {
  notificationType: string;
  comparisonOperator: string;
  threshold: number;
  thresholdType: string;
}

export type CeGranularity = 'MONTHLY' | 'DAILY' | 'HOURLY';

export interface CostExplorerQueryPayload {
  startDate: string;
  endDate: string;
  granularity: CeGranularity;
  metrics: string[];
  groupByDimension?: string;
}

export interface CostExplorerQueryResponse {
  timePeriod: { start: string; end: string };
  granularity: string;
  metrics: string[];
  groupByDimension?: string | null;
  resultsByTime: unknown[];
  totalCostUsd: number;
  simulatedZeroCost: boolean;
  motoBackend: boolean;
}

export interface BillingChargeItem {
  service: string;
  amountUsd: number;
}

export interface BillingMonthSummary {
  month: string;
  status: string;
  totalUsd: number;
  charges: BillingChargeItem[];
}

export interface BillingBillsResponse {
  currency: string;
  simulatedZeroCost: boolean;
  months: BillingMonthSummary[];
  activeResourcesSummary: Record<string, number | null>;
}

export interface BillingPreferences {
  pdfInvoiceDelivery: boolean;
  freeTierAlerts: boolean;
  billingAlerts: boolean;
  alertEmail: string;
  creditSharing: boolean;
  localOnly: boolean;
}

export interface BillingPreferencesUpdate {
  pdfInvoiceDelivery: boolean;
  freeTierAlerts: boolean;
  billingAlerts: boolean;
  alertEmail: string;
  creditSharing: boolean;
}

export type BillingPreviewSectionId =
  | 'dashboards'
  | 'anomaly-detection'
  | 'data-exports'
  | 'cost-allocation-tags'
  | 'cost-categories'
  | 'cost-optimization-hub'
  | 'savings-plans'
  | 'reservations'
  | 'pricing-calculator';
