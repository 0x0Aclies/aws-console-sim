import React from 'react';

const CATEGORY_COLORS: Record<string, string> = {
  Compute: '#ed7100',
  Storage: '#3f8624',
  'Security, Identity, & Compliance': '#dd344c',
  'Networking & Content Delivery': '#8c4fff',
  Database: '#3b48cc',
  'Management & Governance': '#e7157b',
  Containers: '#ed7100',
  'Developer Tools': '#3b48cc',
  'Application Integration': '#e7157b',
  Analytics: '#8c4fff',
  'Machine Learning': '#01a88d',
  'AWS Cost Management': '#3f8624',
};

const SERVICE_CATEGORY_FALLBACK: Record<string, string> = {
  ec2: 'Compute',
  lambda: 'Compute',
  'elastic-beanstalk': 'Compute',
  s3: 'Storage',
  efs: 'Storage',
  's3-glacier': 'Storage',
  iam: 'Security, Identity, & Compliance',
  sts: 'Security, Identity, & Compliance',
  kms: 'Security, Identity, & Compliance',
  'iam-simulator': 'Security, Identity, & Compliance',
  'secrets-manager': 'Security, Identity, & Compliance',
  cognito: 'Security, Identity, & Compliance',
  waf: 'Security, Identity, & Compliance',
  guardduty: 'Security, Identity, & Compliance',
  'security-hub': 'Security, Identity, & Compliance',
  vpc: 'Networking & Content Delivery',
  cloudfront: 'Networking & Content Delivery',
  route53: 'Networking & Content Delivery',
  'api-gateway': 'Networking & Content Delivery',
  rds: 'Database',
  dynamodb: 'Database',
  elasticache: 'Database',
  ecs: 'Containers',
  eks: 'Containers',
  ecr: 'Containers',
  cloudtrail: 'Management & Governance',
  cloudwatch: 'Management & Governance',
  cloudformation: 'Management & Governance',
  ssm: 'Management & Governance',
  scenarios: 'Management & Governance',
  snapshots: 'Management & Governance',
  sqs: 'Application Integration',
  sns: 'Application Integration',
  eventbridge: 'Application Integration',
  'step-functions': 'Application Integration',
  codepipeline: 'Developer Tools',
  codebuild: 'Developer Tools',
  athena: 'Analytics',
  glue: 'Analytics',
  bedrock: 'Machine Learning',
  sagemaker: 'Machine Learning',
  billing: 'AWS Cost Management',
};

export function getCategoryColor(category?: string, serviceId?: string): string {
  if (category && CATEGORY_COLORS[category]) return CATEGORY_COLORS[category];
  if (serviceId && SERVICE_CATEGORY_FALLBACK[serviceId]) {
    return CATEGORY_COLORS[SERVICE_CATEGORY_FALLBACK[serviceId]] || '#545b64';
  }
  return '#545b64';
}

function renderGlyph(serviceId: string, category?: string): React.ReactNode {
  const stroke = '#ffffff';
  switch (serviceId) {
    case 's3':
    case 's3-glacier':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <ellipse cx="16" cy="9.5" rx="7.5" ry="2.6" />
          <path d="M8.5 9.5l2 13.3c.2 1.2 2.6 2.2 5.5 2.2s5.3-1 5.5-2.2l2-13.3" />
          <path d="M12.2 14.2c1.2 1.1 2.4 1.6 3.8 1.6s2.6-.5 3.8-1.6" />
          <path d="M23.2 12.2c2 .3 2.8 1.6 2.4 3.4-.4 1.8-1.6 2.7-3.4 2.8" />
        </g>
      );
    case 'iam':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <path d="M16 5.5l8.5 3.3v6.5c0 5.1-3.5 9.5-8.5 11.2-5-1.7-8.5-6.1-8.5-11.2V8.8L16 5.5z" />
          <circle cx="16" cy="13.5" r="2.6" />
          <path d="M11.6 20.6c1-2.1 2.6-3.1 4.4-3.1s3.4 1 4.4 3.1" />
        </g>
      );
    case 'sts':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <rect x="6" y="7.5" width="20" height="17" rx="2.5" />
          <path d="M10.5 13.2h10l-2.6-2.5" />
          <path d="M21.5 18.8h-10l2.6 2.5" />
        </g>
      );
    case 'iam-simulator':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <path d="M16 5.5l8.5 3.3v6.5c0 5.1-3.5 9.5-8.5 11.2-5-1.7-8.5-6.1-8.5-11.2V8.8L16 5.5z" />
          <path d="M12.3 15.8l2.6 2.7 5.2-5.4" />
        </g>
      );
    case 'kms':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="11.5" cy="16" r="4.6" />
          <circle cx="11.5" cy="16" r="1.2" fill={stroke} />
          <path d="M16.1 16h9.4" />
          <path d="M21.5 16v3.2" />
          <path d="M24.6 16v2.4" />
        </g>
      );
    case 'ec2':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <rect x="9.5" y="9.5" width="13" height="13" rx="1.8" />
          <rect x="13.2" y="13.2" width="5.6" height="5.6" rx="0.8" fill="rgba(255,255,255,0.22)" />
          <path d="M12.5 9.5V6.5M16 9.5V6.5M19.5 9.5V6.5" />
          <path d="M12.5 22.5v3M16 22.5v3M19.5 22.5v3" />
          <path d="M9.5 12.5H6.5M9.5 16H6.5M9.5 19.5H6.5" />
          <path d="M22.5 12.5h3M22.5 16h3M22.5 19.5h3" />
        </g>
      );
    case 'vpc':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <path d="M9.5 20.5h13.2a4.3 4.3 0 0 0 .8-8.5 5.8 5.8 0 0 0-11.2-1.2 3.9 3.9 0 0 0-2.8 9.7z" />
          <rect x="13" y="17.2" width="6" height="5" rx="1" fill="#8c4fff" />
          <path d="M14.3 17.2v-1.4a1.7 1.7 0 0 1 3.4 0v1.4" />
        </g>
      );
    case 'cloudtrail':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M7.5 22.5h17" />
          <path d="M8.5 18.5c4.5 0 3.8-8.8 8.8-8.8 3.2 0 4 4.2 7.2 4.2" />
          <circle cx="8.5" cy="18.5" r="2" fill={stroke} />
          <circle cx="17.3" cy="9.7" r="2" fill={stroke} />
          <circle cx="24.5" cy="13.9" r="1.8" fill={stroke} />
        </g>
      );
    case 'billing':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <rect x="6.5" y="7" width="19" height="18" rx="2.5" />
          <path d="M16 10.6v10.8" />
          <path d="M19 12.8c-.7-.8-1.8-1.2-3-1.2-1.8 0-3 .8-3 2s1.2 1.8 3 2.1c1.8.3 3 .9 3 2.2s-1.2 2.1-3 2.1c-1.3 0-2.4-.5-3.1-1.3" />
        </g>
      );
    case 'scenarios':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <path d="M13 6.8h6" />
          <path d="M14 6.8v5.5l-5.3 9.2A1.9 1.9 0 0 0 10.4 24.3h11.2a1.9 1.9 0 0 0 1.7-2.8L18 12.3V6.8" />
          <path d="M10.8 18.4h10.4" />
          <circle cx="14.6" cy="21" r="0.9" fill={stroke} />
          <circle cx="17.8" cy="20.4" r="0.9" fill={stroke} />
        </g>
      );
    case 'snapshots':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <polygon points="16,6.8 25.2,11.8 16,16.8 6.8,11.8" />
          <polyline points="6.8,16.2 16,21.2 25.2,16.2" />
          <polyline points="6.8,20.4 16,25.2 25.2,20.4" />
        </g>
      );
    case 'lambda':
      return (
        <g fill="none" stroke={stroke} strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
          <path d="M10.5 24.2L15.4 14" />
          <path d="M11.6 7.8h3.4l6.5 16.4h3" />
        </g>
      );
    case 'rds':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <ellipse cx="16" cy="9.2" rx="7.2" ry="2.7" />
          <path d="M8.8 9.2v13.6c0 1.5 3.2 2.7 7.2 2.7s7.2-1.2 7.2-2.7V9.2" />
          <path d="M8.8 14c0 1.5 3.2 2.7 7.2 2.7s7.2-1.2 7.2-2.7" />
          <path d="M8.8 18.6c0 1.5 3.2 2.7 7.2 2.7s7.2-1.2 7.2-2.7" />
        </g>
      );
    case 'dynamodb':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <ellipse cx="16" cy="9" rx="7.2" ry="2.6" />
          <path d="M8.8 9v14c0 1.4 3.2 2.6 7.2 2.6s7.2-1.2 7.2-2.6V9" />
          <path d="M17.2 13.5l-3.4 4.8h3.4l-2.4 4.4" strokeWidth="1.9" />
        </g>
      );
    case 'api-gateway':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M11 8.5L6.8 16 11 23.5" />
          <path d="M21 8.5l4.2 7.5L21 23.5" />
          <path d="M17.8 9.5l-3.6 13" />
        </g>
      );
    case 'cloudwatch':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <rect x="6.5" y="7.5" width="19" height="17" rx="2" />
          <polyline points="9.2,18.2 12.6,18.2 14.8,12 17.6,20.5 19.6,15.2 22.8,15.2" />
        </g>
      );
    case 'secrets-manager':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <rect x="8.8" y="14" width="14.4" height="10.5" rx="2" />
          <path d="M11.8 14v-3.2a4.2 4.2 0 0 1 8.4 0V14" />
          <circle cx="16" cy="18.6" r="1.4" fill={stroke} />
          <path d="M16 20v1.9" />
        </g>
      );
    case 'ssm':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <rect x="7" y="7" width="18" height="18" rx="2.5" />
          <path d="M11 12.2h10M11 16h6.5M11 19.8h10" />
          <circle cx="20.6" cy="16" r="1.5" fill={stroke} />
        </g>
      );
    case 'cloudformation':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <polygon points="16,6.8 25,11.4 16,16 7,11.4" />
          <polyline points="7,16 16,20.6 25,16" />
          <polyline points="7,20.4 16,25 25,20.4" />
        </g>
      );
    case 'cognito':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="16" cy="12" r="3.4" />
          <path d="M9.6 22.8c1.2-3.4 3.6-5.2 6.4-5.2s5.2 1.8 6.4 5.2" />
          <circle cx="22.8" cy="10.8" r="1.8" />
        </g>
      );
    case 'cloudfront':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="16" cy="16" r="8.8" />
          <ellipse cx="16" cy="16" rx="4.2" ry="8.8" />
          <path d="M7.5 16h17" />
          <path d="M8.8 11.4h14.4M8.8 20.6h14.4" />
        </g>
      );
    case 'route53':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <path d="M16 6.5v19" />
          <path d="M8.5 10h13l2.3 2.5L21.5 15h-13z" />
          <path d="M23.5 18h-13l-2.3 2.3L10.5 22.5h13z" />
        </g>
      );
    case 'ecr':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <polygon points="16,6.8 24.4,11.5 24.4,20.5 16,25.2 7.6,20.5 7.6,11.5" />
          <rect x="12" y="12.2" width="8" height="7.6" rx="1" />
          <path d="M12 16h8M16 12.2v7.6" />
        </g>
      );
    case 'ecs':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <polygon points="16,6.5 24.6,11.2 24.6,20.8 16,25.5 7.4,20.8 7.4,11.2" />
          <polyline points="7.4,11.2 16,16 24.6,11.2" />
          <line x1="16" y1="16" x2="16" y2="25.5" />
          <circle cx="16" cy="11.2" r="1.4" fill={stroke} />
        </g>
      );
    case 'waf':
    case 'guardduty':
    case 'security-hub':
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <path d="M16 5.8l8.2 3.2v6.4c0 5-3.4 9.3-8.2 10.9-4.8-1.6-8.2-5.9-8.2-10.9V9L16 5.8z" />
          <circle cx="16" cy="15.5" r="2.5" />
          <path d="M16 10.5v2.4M16 18.1v2.6" />
        </g>
      );
    default: {
      const cat = category || SERVICE_CATEGORY_FALLBACK[serviceId] || '';
      if (cat === 'Containers') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
            <polygon points="16,6.8 24.5,11.6 24.5,20.4 16,25.2 7.5,20.4 7.5,11.6" />
            <polyline points="7.5,11.6 16,16.4 24.5,11.6" />
            <line x1="16" y1="16.4" x2="16" y2="25.2" />
          </g>
        );
      }
      if (cat === 'Database') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
            <ellipse cx="16" cy="9.5" rx="7" ry="2.6" />
            <path d="M9 9.5v13c0 1.4 3.1 2.6 7 2.6s7-1.2 7-2.6v-13" />
            <path d="M9 16c0 1.4 3.1 2.6 7 2.6s7-1.2 7-2.6" />
          </g>
        );
      }
      if (cat === 'Storage') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
            <path d="M7.5 11.5h17v11.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2V11.5z" />
            <path d="M7.5 11.5l2.8-4.2h11.4l2.8 4.2" />
            <line x1="12.5" y1="16.5" x2="19.5" y2="16.5" />
          </g>
        );
      }
      if (cat === 'Networking & Content Delivery') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="16" cy="9.2" r="2.6" />
            <circle cx="9.2" cy="21.5" r="2.6" />
            <circle cx="22.8" cy="21.5" r="2.6" />
            <line x1="14.7" y1="11.5" x2="10.5" y2="19.1" />
            <line x1="17.3" y1="11.5" x2="21.5" y2="19.1" />
            <line x1="11.8" y1="21.5" x2="20.2" y2="21.5" />
          </g>
        );
      }
      if (cat === 'Developer Tools') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="12.2,10.5 7,16 12.2,21.5" />
            <polyline points="19.8,10.5 25,16 19.8,21.5" />
            <line x1="17.4" y1="9.2" x2="14.6" y2="22.8" />
          </g>
        );
      }
      if (cat === 'Application Integration') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
            <rect x="6.8" y="8" width="6.2" height="6.2" rx="1.2" />
            <rect x="19" y="8" width="6.2" height="6.2" rx="1.2" />
            <rect x="12.9" y="18.2" width="6.2" height="6.2" rx="1.2" />
            <path d="M13 11.1h6M9.9 14.2v4h3M22.1 14.2v4h-3" />
          </g>
        );
      }
      if (cat === 'Analytics') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
            <path d="M7.5 23.5h17" />
            <path d="M10.5 23.5v-6.5M16 23.5v-11M21.5 23.5v-14" />
          </g>
        );
      }
      if (cat === 'Machine Learning') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="9.5" cy="10.5" r="2" />
            <circle cx="9.5" cy="21.5" r="2" />
            <circle cx="16" cy="16" r="2.6" />
            <circle cx="22.8" cy="10.5" r="2" />
            <circle cx="22.8" cy="21.5" r="2" />
            <path d="M11.1 11.8l2.8 2.4M11.1 20.2l2.8-2.4M21.2 11.8l-3.1 2.4M21.2 20.2l-3.1-2.4" />
          </g>
        );
      }
      if (cat === 'Management & Governance') {
        return (
          <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
            <rect x="7" y="7" width="18" height="18" rx="2.5" />
            <path d="M11 12.5h10M11 16h10M11 19.5h6" />
          </g>
        );
      }
      return (
        <g fill="none" stroke={stroke} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
          <rect x="8" y="8" width="16" height="16" rx="2.5" />
          <path d="M12.5 16h7M16 12.5v7" />
        </g>
      );
    }
  }
}

export interface ServiceIconProps {
  serviceId: string;
  category?: string;
  size?: number;
  title?: string;
  className?: string;
}

export default function ServiceIcon({
  serviceId,
  category,
  size = 24,
  title,
  className,
}: ServiceIconProps) {
  const bg = getCategoryColor(category, serviceId);
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      xmlns="http://www.w3.org/2000/svg"
      role={title ? 'img' : 'presentation'}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      className={className}
      style={{ display: 'block', flexShrink: 0 }}
    >
      <rect x="0" y="0" width="32" height="32" rx="5" fill={bg} />
      {renderGlyph(serviceId, category)}
    </svg>
  );
}

export function ServicesGridIcon({ size = 16 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
      style={{ display: 'block', flexShrink: 0 }}
    >
      <rect x="1.5" y="1.5" width="3" height="3" rx="0.6" />
      <rect x="6.5" y="1.5" width="3" height="3" rx="0.6" />
      <rect x="11.5" y="1.5" width="3" height="3" rx="0.6" />
      <rect x="1.5" y="6.5" width="3" height="3" rx="0.6" />
      <rect x="6.5" y="6.5" width="3" height="3" rx="0.6" />
      <rect x="11.5" y="6.5" width="3" height="3" rx="0.6" />
      <rect x="1.5" y="11.5" width="3" height="3" rx="0.6" />
      <rect x="6.5" y="11.5" width="3" height="3" rx="0.6" />
      <rect x="11.5" y="11.5" width="3" height="3" rx="0.6" />
    </svg>
  );
}

export const AWS_BRAND_MARK_DATA_URI =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 36 28'%3E%3Cpath d='M9.5 18.5h17a5.5 5.5 0 0 0 1-10.9A7.4 7.4 0 0 0 13.1 6 5.2 5.2 0 0 0 9.5 18.5z' fill='%23ff9900'/%3E%3Cpath d='M6.5 22.8c6.2 4 16.8 4 23 0' fill='none' stroke='%23ffffff' stroke-width='2.1' stroke-linecap='round'/%3E%3Cpath d='M27.3 21.8l2.7 1-.8 2.8' fill='none' stroke='%23ffffff' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E";
