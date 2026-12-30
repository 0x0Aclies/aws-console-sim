import React from 'react';

export type OsId =
  | 'amazon-linux'
  | 'macos'
  | 'ubuntu'
  | 'windows'
  | 'redhat'
  | 'suse'
  | 'debian';

export type DbEngineId =
  | 'aurora'
  | 'postgres'
  | 'postgresql'
  | 'mysql'
  | 'mariadb'
  | 'sqlserver';

interface OsLogoProps {
  osId: OsId | string;
  size?: number;
  className?: string;
}

interface DbEngineLogoProps {
  engineId: DbEngineId | string;
  size?: number;
  className?: string;
}

interface RuntimeLogoProps {
  runtime: string;
  size?: number;
  className?: string;
}

const NO_STROKE: React.CSSProperties = { stroke: 'none' };

export function OsLogo({ osId, size = 42, className }: OsLogoProps) {
  const sharedSvgProps = {
    width: size,
    height: size,
    viewBox: '0 0 48 48',
    xmlns: 'http://www.w3.org/2000/svg',
    'aria-hidden': true as const,
    focusable: 'false' as const,
    className,
    style: { display: 'block', flexShrink: 0 },
  };

  switch (osId) {
    case 'amazon-linux':
      return (
        <svg {...sharedSvgProps}>
          {/* Lowercase "aws" wordmark using currentColor so it adapts cleanly to dark/light themes */}
          <g fill="currentColor" style={NO_STROKE}>
            {/* a */}
            <path d="M13.5 23.1c0 .5.1.9.2 1.2.1.3.3.6.5 1-.1.1-.2.2-.3.3l-.9.6c-.1.1-.3.1-.4.1-.2 0-.3-.1-.5-.2-.2-.2-.4-.5-.6-.8-.1-.3-.3-.6-.4-.9-1 1.2-2.3 1.8-3.8 1.8-1.1 0-1.9-.3-2.6-.9-.6-.6-.9-1.4-.9-2.4 0-1.1.4-1.9 1.1-2.5.8-.6 1.8-.9 3.1-.9.4 0 .9 0 1.4.1.5.1 1 .2 1.5.3v-1c0-1-.2-1.7-.6-2.1-.4-.4-1.2-.6-2.2-.6-.5 0-1 .1-1.5.2-.5.1-1 .3-1.4.5-.2.1-.4.2-.5.2-.1 0-.2 0-.3 0-.2 0-.4-.2-.4-.5v-.8c0-.3 0-.5.1-.6.1-.1.3-.3.5-.4.5-.2 1-.4 1.6-.6.6-.2 1.3-.2 2-.2 1.5 0 2.7.3 3.4 1 .7.7 1.1 1.8 1.1 3.2v4.3zm-5.6 1.3c.4 0 .9-.1 1.3-.2.5-.2.9-.4 1.2-.8.2-.2.3-.5.4-.8.1-.3.1-.7.1-1.1v-.5c-.4-.1-.8-.2-1.2-.2-.4 0-.8-.1-1.2-.1-.9 0-1.5.2-1.9.5-.4.3-.6.8-.6 1.4 0 .6.1 1 .4 1.3.3.3.8.5 1.5.5z" />
            {/* w */}
            <path d="M20.3 25.9c-.3 0-.5 0-.6-.1-.1-.1-.2-.3-.3-.6l-3.4-11.2c-.1-.3-.1-.5-.1-.6 0-.2.1-.4.4-.4h1.6c.3 0 .5 0 .6.1.1.1.2.3.3.6l2.4 9.5 2.2-9.5c.1-.3.2-.5.3-.6.1-.1.3-.1.6-.1h1.3c.3 0 .5 0 .6.1.1.1.2.3.3.6l2.2 9.6 2.5-9.6c.1-.3.2-.5.3-.6.1-.1.3-.1.6-.1h1.5c.2 0 .4.1.4.4 0 .1 0 .2 0 .3 0 .1-.1.2-.1.4L29.9 25.2c-.1.3-.2.5-.3.6-.1.1-.3.1-.6.1h-1.4c-.3 0-.5 0-.6-.1-.1-.1-.2-.3-.3-.6l-2.2-9.3-2.2 9.2c-.1.3-.2.5-.3.6-.1.1-.3.1-.6.1h-1.4z" />
            {/* s */}
            <path d="M38.9 26.2c-.7 0-1.4-.1-2.1-.2-.7-.2-1.2-.3-1.6-.5-.2-.1-.4-.3-.4-.4-.1-.1-.1-.3-.1-.4v-.8c0-.3.1-.5.4-.5.1 0 .2 0 .3.1.1 0 .2.1.4.2.5.2 1 .4 1.5.5.5.1 1.1.2 1.6.2.8 0 1.5-.1 1.9-.4.4-.3.7-.7.7-1.2 0-.3-.1-.6-.3-.8-.2-.2-.6-.4-1.2-.6l-1.8-.6c-.9-.3-1.6-.7-2-1.2-.4-.5-.6-1.1-.6-1.8 0-.5.1-1 .4-1.4.2-.4.6-.8 1-1 .4-.3.9-.5 1.4-.6.5-.1 1.1-.2 1.7-.2.3 0 .6 0 .9.1.3 0 .6.1.9.2.3.1.5.1.7.2.2.1.4.2.5.3.2.1.3.2.4.3.1.1.1.3.1.5v.8c0 .3-.1.5-.4.5-.1 0-.3-.1-.5-.2-.8-.4-1.7-.6-2.7-.6-.8 0-1.3.1-1.7.4-.4.2-.6.6-.6 1.1 0 .4.1.6.4.9.2.2.7.4 1.3.6l1.7.6c.9.3 1.6.7 2 1.2.4.5.6 1 .6 1.7 0 .6-.1 1.1-.4 1.5-.2.4-.6.8-1 1.1-.4.3-.9.5-1.5.7-.6.2-1.2.2-1.9.2z" />
          </g>
          {/* Classic AWS smile arrow */}
          <path
            d="M6.2 31.2c6.8 5.2 16.5 7.7 25.4 5.7 4.2-.9 8-2.6 10.6-4.4"
            fill="none"
            stroke="#FF9900"
            strokeWidth="2.8"
            strokeLinecap="round"
            style={{ stroke: '#FF9900' }}
          />
          <path
            d="M38.2 30.8c2.6-.3 5.2-.1 5.8.7.6.8-.5 3.1-2.5 5.2"
            fill="none"
            stroke="#FF9900"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            style={{ stroke: '#FF9900' }}
          />
        </svg>
      );

    case 'macos':
      return (
        <svg {...sharedSvgProps}>
          {/* Classic Finder two-tone blue smiley square */}
          <rect x="4" y="4" width="40" height="40" rx="9" fill="#5AC8FA" style={NO_STROKE} />
          <path
            d="M13 4h11.8c-1.8 7-3.3 14.5-3.2 21.8h4.2c-.8 5.7-.8 12.1.4 18.2H13a9 9 0 0 1-9-9V13a9 9 0 0 1 9-9z"
            fill="#1B9DF0"
            style={NO_STROKE}
          />
          <path
            d="M24.8 4c-1.8 7-3.3 14.5-3.2 21.8h4.2c-.8 5.7-.8 12.1.4 18.2"
            fill="none"
            stroke="#0F2A44"
            strokeWidth="1.9"
            strokeLinecap="round"
            strokeLinejoin="round"
            style={{ stroke: '#0F2A44' }}
          />
          {/* Subtle inner sheen border */}
          <rect
            x="4.8"
            y="4.8"
            width="38.4"
            height="38.4"
            rx="8.2"
            fill="none"
            stroke="rgba(255,255,255,0.22)"
            strokeWidth="1.2"
            style={{ stroke: 'rgba(255,255,255,0.22)' }}
          />
          {/* Eyes */}
          <rect x="13.2" y="14.2" width="3.1" height="7.4" rx="1.55" fill="#0E1726" style={NO_STROKE} />
          <rect x="31.7" y="14.2" width="3.1" height="7.4" rx="1.55" fill="#0E1726" style={NO_STROKE} />
          {/* Smile */}
          <path
            d="M13.5 30.8c3.1 4.2 7.1 6.1 10.6 6.1 3.7 0 7.7-2 10.5-6.1"
            fill="none"
            stroke="#0E1726"
            strokeWidth="2.3"
            strokeLinecap="round"
            style={{ stroke: '#0E1726' }}
          />
        </svg>
      );

    case 'ubuntu':
      return (
        <svg {...sharedSvgProps}>
          {/* Iconic Ubuntu Circle of Friends */}
          <circle cx="24" cy="24" r="20" fill="#E95420" style={NO_STROKE} />
          {/* Ring made of 3 interlocking arc segments */}
          <g fill="none" stroke="#FFFFFF" strokeWidth="4.4" strokeLinecap="butt" style={{ stroke: '#FFFFFF' }}>
            <path d="M18.2 12.9a12.5 12.5 0 0 1 16.5 5.4" />
            <path d="M35.1 28.8a12.5 12.5 0 0 1-16.5 6.4" />
            <path d="M12.2 28.1a12.5 12.5 0 0 1 2.2-12" />
          </g>
          {/* Subtle orange dividers separating the three friends */}
          <g stroke="#E95420" strokeWidth="2.2" strokeLinecap="round" style={{ stroke: '#E95420' }}>
            <line x1="24" y1="24" x2="36.5" y2="16.5" />
            <line x1="24" y1="24" x2="36.5" y2="31.5" />
            <line x1="24" y1="24" x2="9.5" y2="24" />
          </g>
          {/* Three circular friend heads */}
          <circle cx="10.4" cy="24" r="4.1" fill="#FFFFFF" stroke="#E95420" strokeWidth="1.8" style={{ stroke: '#E95420' }} />
          <circle cx="30.8" cy="12.2" r="4.1" fill="#FFFFFF" stroke="#E95420" strokeWidth="1.8" style={{ stroke: '#E95420' }} />
          <circle cx="30.8" cy="35.8" r="4.1" fill="#FFFFFF" stroke="#E95420" strokeWidth="1.8" style={{ stroke: '#E95420' }} />
        </svg>
      );

    case 'windows':
      return (
        <svg {...sharedSvgProps}>
          {/* Classic 4-square Microsoft grid logo */}
          <rect x="6" y="6" width="16.5" height="16.5" rx="0.8" fill="#F25022" style={NO_STROKE} />
          <rect x="25.5" y="6" width="16.5" height="16.5" rx="0.8" fill="#7FBA00" style={NO_STROKE} />
          <rect x="6" y="25.5" width="16.5" height="16.5" rx="0.8" fill="#00A4EF" style={NO_STROKE} />
          <rect x="25.5" y="25.5" width="16.5" height="16.5" rx="0.8" fill="#FFB900" style={NO_STROKE} />
        </svg>
      );

    case 'redhat':
      return (
        <svg {...sharedSvgProps}>
          {/* Iconic Red Hat fedora silhouette */}
          {/* Brim */}
          <path
            d="M4.2 28.6c0-4.4 6.2-6.8 10.6-7.3 2.5-.3 5.5.4 8.9 1.6 3.5 1.2 8 2.4 12.1 1.7 3.8-.7 6.8-2.6 7.8-1.4.8 1-.3 4.3-2.9 7.2-3.4 3.8-9.3 6.2-16.8 6.2-9.8 0-19.7-3-19.7-8z"
            fill="#EE0000"
            style={NO_STROKE}
          />
          {/* Black fedora band */}
          <path
            d="M11.6 24.4c1.4 3.1 6.7 5.6 13.4 6.2 6.8.6 12.6-.7 14.3-3.1l-1.8-5.3c-1.8 2.2-6.8 3.2-12.5 2.7-5.8-.5-10.7-2.6-12.1-5.1l-1.3 4.6z"
            fill="#1A1A1A"
            style={NO_STROKE}
          />
          {/* Crown */}
          <path
            d="M12.9 20.1l2.8-8.6c.7-2 2.9-3.1 5.2-2.6 1.9.4 3.4 1.3 5.2 1.2 1.8-.1 3.7-1.1 5.4-.5 1.6.6 2.7 2 3.3 3.7l2.7 8.4c-1.6 2.1-6.5 3.1-12.2 2.6-5.8-.5-10.8-2.3-12.4-4.2z"
            fill="#EE0000"
            style={NO_STROKE}
          />
          {/* Subtle crown crease shadow */}
          <path
            d="M21 11.4c1.8.8 4.4.9 6.6.4"
            fill="none"
            stroke="#A80000"
            strokeWidth="1.6"
            strokeLinecap="round"
            style={{ stroke: '#A80000' }}
          />
        </svg>
      );

    case 'suse':
      return (
        <svg {...sharedSvgProps}>
          {/* Iconic SUSE green chameleon silhouette */}
          <path
            d="M10.5 29.8c-2.6-2.4-3.7-6.4-2.2-10.4 1.6-4.2 5.9-7 11.2-7.3 5.8-.3 11.3 1.4 15.8 4.5 2.6 1.8 5.2 4.3 6.2 6.8.3.7-.2 1.5-.9 1.6-2 .3-4.6.4-7.1-.1-2.5-.5-4.9-1.4-6.9-2.8-1.3-.9-2.7-1.2-4.2-1.1-3.1.2-5.4 2.1-6.2 4.7-.5 1.6-.2 3.4.9 4.5 1.2 1.2 3.2 1.4 4.6.4 1.1-.8 1.5-2.3.8-3.5-.5-.9-1.5-1.3-2.5-1-1 .3-1.6 1.2-1.4 2.2-.8-.3-1.4-1-1.6-1.8-.3-1.4.4-2.9 1.8-3.5 1.8-.8 4.2-.2 5.3 1.4 1.4 2 .9 4.9-1 6.5-2.5 2.1-6.7 2.2-9.5-.2-.9-.8-1.7-1.7-2.4-2.7l-1.5 2.8z"
            fill="#30BA78"
            style={NO_STROKE}
          />
          {/* Rounded head crest & arched body overlay for classic two-tone depth */}
          <path
            d="M15.8 14.3c4.2-2.2 10.2-2 15.1.1 4.1 1.7 7.7 4.7 9.5 8.1-2.3-.2-5.2-.6-7.7-1.6-2.5-.9-4.7-2.4-6.8-3.5-2.9-1.6-6.2-2.6-10.1-3.1z"
            fill="#73BA25"
            style={NO_STROKE}
          />
          {/* Lower curled tail */}
          <path
            d="M9.4 29.8c1.9 3.6 5.9 5.9 10.6 5.9 4.1 0 7.6-1.6 9.8-4.2l-3.8-1.3c-1.5 1.5-3.7 2.4-6.2 2.4-2.8 0-5.4-1.2-6.9-3.1l-3.5.3z"
            fill="#30BA78"
            style={NO_STROKE}
          />
          {/* Chameleon collar notch */}
          <path
            d="M27.8 14.7c-.6 2.1-.6 4.5.1 6.6"
            fill="none"
            stroke="#164A32"
            strokeWidth="1.5"
            strokeLinecap="round"
            style={{ stroke: '#164A32' }}
          />
          {/* Prominent eye */}
          <circle cx="34.2" cy="19.6" r="3.4" fill="#FFFFFF" stroke="#1F7A4D" strokeWidth="1.2" style={{ stroke: '#1F7A4D' }} />
          <circle cx="34.7" cy="19.6" r="1.4" fill="#16191F" style={NO_STROKE} />
          {/* Smile line */}
          <path
            d="M34.2 24.1c2.5.4 4.8.3 6.7-.3"
            fill="none"
            stroke="#164A32"
            strokeWidth="1.2"
            strokeLinecap="round"
            style={{ stroke: '#164A32' }}
          />
        </svg>
      );

    case 'debian':
      return (
        <svg {...sharedSvgProps}>
          {/* Iconic Debian tapered crimson spiral swirl */}
          <path
            d="M26.9 43.2c-2-.9-4.1-2.2-6-3.9-4.4-4-7.4-9.8-8-15.9-.6-6.2 1.7-12.6 6.4-16.4 3.4-2.7 8.1-3.9 12.6-2.9 5.5 1.3 10.1 5.9 11 11.4.8 4.9-.8 10.2-4.6 13.4-2.8 2.4-6.9 3.6-10.7 2.8-3.4-.7-6.4-3.3-7.3-6.6-.8-2.9.2-6.1 2.4-8 1.9-1.7 4.9-2.2 7.2-1.2 1.9.8 3.2 2.7 3.2 4.7 0 1.8-.9 3.5-2.5 4.2-1.3.6-3 .4-4-.6-.9-.8-1.1-2.3-.5-3.4.4-.7 1.2-1.1 2-.9.6.2 1.1.8 1 1.4-.1.5-.5.8-.9.8.4.4 1.1.5 1.6.1.6-.4.8-1.2.6-1.9-.3-1.2-1.5-2-2.8-1.9-1.7.1-3.2 1.5-3.5 3.3-.4 2.4 1 4.9 3.3 5.9 2.8 1.2 6.3.4 8.3-1.8 2.4-2.7 3.1-6.7 1.8-10-1.5-3.9-5.4-6.6-9.6-6.9-4.9-.3-9.8 2.1-12.4 6.2-3 4.7-3.4 10.9-1.2 16 1.9 4.4 5.5 8.1 9.6 10.5 1.6.9 3.3 1.7 5.1 2.3-1.2.2-2.6-.1-4.1-.6z"
            fill="#D70A53"
            style={NO_STROKE}
          />
          {/* Subtle inner accent arc giving calligraphic Debian taper */}
          <path
            d="M27.3 6.2c4.4.6 8.3 3.4 10.2 7.4 1.8 3.9 1.6 8.7-.7 12.2-1.7 2.6-4.7 4.5-7.9 4.7-3 .2-6-1.1-7.8-3.5-1.5-2-1.9-4.8-.9-7.1"
            fill="none"
            stroke="#D70A53"
            strokeWidth="2.1"
            strokeLinecap="round"
            style={{ stroke: '#D70A53' }}
          />
        </svg>
      );

    default:
      return (
        <svg {...sharedSvgProps}>
          <rect x="6" y="6" width="36" height="36" rx="8" fill="#545B64" fillOpacity="0.2" stroke="currentColor" strokeWidth="2" />
          <circle cx="24" cy="24" r="7" fill="none" stroke="currentColor" strokeWidth="2.2" />
        </svg>
      );
  }
}

function normalizeDbEngine(engineId: string): 'aurora' | 'postgres' | 'mysql' | 'mariadb' | 'sqlserver' | 'unknown' {
  const e = engineId.toLowerCase();
  if (e.includes('aurora')) return 'aurora';
  if (e.includes('postgres')) return 'postgres';
  if (e.includes('mariadb')) return 'mariadb';
  if (e.includes('mysql')) return 'mysql';
  if (e.includes('sqlserver') || e.includes('sql-server') || e.includes('mssql')) return 'sqlserver';
  return 'unknown';
}

export function DbEngineLogo({ engineId, size = 28, className }: DbEngineLogoProps) {
  const normalized = normalizeDbEngine(engineId);
  const sharedSvgProps = {
    width: size,
    height: size,
    viewBox: '0 0 36 36',
    xmlns: 'http://www.w3.org/2000/svg',
    'aria-hidden': true as const,
    focusable: 'false' as const,
    className,
    style: { display: 'block', flexShrink: 0 },
  };

  switch (normalized) {
    case 'aurora':
      return (
        <svg {...sharedSvgProps}>
          <defs>
            <linearGradient id="sim-aurora-bg" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#1D4ED8" />
              <stop offset="100%" stopColor="#06B6D4" />
            </linearGradient>
          </defs>
          <rect x="2" y="2" width="32" height="32" rx="7" fill="url(#sim-aurora-bg)" style={NO_STROKE} />
          {/* 4-point Aurora star */}
          <path
            d="M18 6.5l1.9 5.6 5.6 1.9-5.6 1.9-1.9 5.6-1.9-5.6-5.6-1.9 5.6-1.9L18 6.5z"
            fill="#FFFFFF"
            style={NO_STROKE}
          />
          {/* Aurora ribbon waves */}
          <path
            d="M7.5 24.5c3.5-2.6 7-2.6 10.5 0s7 2.6 10.5 0"
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="2.1"
            strokeLinecap="round"
            style={{ stroke: '#FFFFFF' }}
          />
          <path
            d="M9.5 28.5c2.8-1.9 5.7-1.9 8.5 0s5.7 1.9 8.5 0"
            fill="none"
            stroke="#A5F3FC"
            strokeWidth="1.6"
            strokeLinecap="round"
            style={{ stroke: '#A5F3FC' }}
          />
        </svg>
      );

    case 'postgres':
      return (
        <svg {...sharedSvgProps}>
          {/* Crisp PostgreSQL elephant head emblem */}
          <rect x="2" y="2" width="32" height="32" rx="7" fill="#336791" style={NO_STROKE} />
          {/* Ears + head silhouette */}
          <path
            d="M18 8.4c-3.9 0-6.8 1.5-8.4 4.1-1.3 2.1-1.6 5.2-.9 7.8.6 2.3 2 3.8 3.6 3.9 1.1.1 2.2-.7 2.8-2.1v6.2c0 1.4 1 2.3 2.2 2.3 1.3 0 2.3-.9 2.3-2.3v-1.2c.6.2 1.2.3 1.9.3 1.4 0 2.5-.7 3.1-1.9l.8-1.7c.4.1.9.2 1.3.2 2.1 0 3.7-2 4.1-5.2.4-3.1-.4-6.4-2.1-8.2-1.8-1.9-5.1-2.2-10.7-2.2z"
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            style={{ stroke: '#FFFFFF' }}
          />
          {/* Inner elephant ear fold */}
          <path
            d="M14.7 13.8c-.4 2.8-.6 5.6.2 8.2M21.4 13.6c.4 2.9.6 5.6-.2 8.3"
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="1.4"
            strokeLinecap="round"
            style={{ stroke: '#FFFFFF' }}
          />
          {/* Trunk curve */}
          <path
            d="M15.1 22.1h5.8c0 2.8.5 5.2 2.1 5.9"
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            style={{ stroke: '#FFFFFF' }}
          />
          {/* Elephant eyes */}
          <circle cx="15.8" cy="17.2" r="1.05" fill="#FFFFFF" style={NO_STROKE} />
          <circle cx="20.4" cy="17.2" r="1.05" fill="#FFFFFF" style={NO_STROKE} />
        </svg>
      );

    case 'mysql':
      return (
        <svg {...sharedSvgProps}>
          {/* MySQL teal & amber dolphin wave emblem */}
          <rect x="2" y="2" width="32" height="32" rx="7" fill="#00758F" style={NO_STROKE} />
          {/* Leaping dolphin silhouette */}
          <path
            d="M8.5 23.2c1.2-6.2 6.2-11.9 13.1-13.2 2.5-.5 4.8-.1 6.3 1-1.3.4-2.5 1.3-3.2 2.5-.6-1.2-1.8-1.8-3.3-1.6 1 1 1.4 2.3 1 3.7 1.6.1 3.1.9 4.2 2.2-1.8-.4-3.7-.1-5.2.9-2.9 1.9-5.3 4.8-7.4 8-1.1-1.4-2.7-2.6-5.5-3.5z"
            fill="#FFFFFF"
            style={NO_STROKE}
          />
          {/* Small eye dot */}
          <circle cx="23.5" cy="11.8" r="0.85" fill="#00758F" style={NO_STROKE} />
          {/* Warm MySQL orange wave */}
          <path
            d="M7 26.8c3.6-2.2 7.5-2.2 11.2 0 3.7 2.2 7.4 2.2 10.8 0"
            fill="none"
            stroke="#F29111"
            strokeWidth="2.4"
            strokeLinecap="round"
            style={{ stroke: '#F29111' }}
          />
        </svg>
      );

    case 'mariadb':
      return (
        <svg {...sharedSvgProps}>
          {/* MariaDB deep navy-teal badge with copper seal & wave */}
          <rect x="2" y="2" width="32" height="32" rx="7" fill="#003545" stroke="#C0765A" strokeWidth="1.2" style={{ stroke: '#C0765A' }} />
          {/* Stylized seal silhouette */}
          <path
            d="M11 22.8c.9-2.6 2.8-4.7 5.3-5.8 2.2-.9 4.1-2.5 5.4-4.7.8-1.4 2.5-1.9 3.9-1.2.8.4 1.3 1.1 1.5 1.9l1.4.8c.5.3.5 1 0 1.3l-1.9.8c-.5 2.7-2.2 5.4-4.8 7.1-2.1 1.4-4.6 2.1-7.2 2.1-1.3 0-2.5-.8-3.6-2.3z"
            fill="#FFFFFF"
            style={NO_STROKE}
          />
          <circle cx="24.2" cy="13.5" r="0.9" fill="#003545" style={NO_STROKE} />
          {/* Copper wave accent */}
          <path
            d="M7 26.8c3.4-2.1 7.1-2.1 10.7 0 3.6 2.1 7.6 2.1 11.3 0"
            fill="none"
            stroke="#C0765A"
            strokeWidth="2.4"
            strokeLinecap="round"
            style={{ stroke: '#C0765A' }}
          />
        </svg>
      );

    case 'sqlserver':
      return (
        <svg {...sharedSvgProps}>
          {/* Microsoft SQL Server crimson cylinder stack emblem */}
          <rect x="2" y="2" width="32" height="32" rx="7" fill="#CC2927" style={NO_STROKE} />
          <g fill="none" stroke="#FFFFFF" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" style={{ stroke: '#FFFFFF' }}>
            <ellipse cx="18" cy="11.5" rx="8" ry="3.1" fill="#FFFFFF" fillOpacity="0.22" />
            <path d="M10 11.5v13c0 1.7 3.6 3.1 8 3.1s8-1.4 8-3.1v-13" />
            <path d="M10 16c0 1.7 3.6 3.1 8 3.1s8-1.4 8-3.1" />
            <path d="M10 20.5c0 1.7 3.6 3.1 8 3.1s8-1.4 8-3.1" />
          </g>
        </svg>
      );

    default:
      return (
        <svg {...sharedSvgProps}>
          <rect x="2" y="2" width="32" height="32" rx="7" fill="#3B48CC" style={NO_STROKE} />
          <g fill="none" stroke="#FFFFFF" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" style={{ stroke: '#FFFFFF' }}>
            <ellipse cx="18" cy="11.5" rx="7.5" ry="2.8" />
            <path d="M10.5 11.5v13c0 1.6 3.4 2.8 7.5 2.8s7.5-1.2 7.5-2.8v-13" />
            <path d="M10.5 18c0 1.6 3.4 2.8 7.5 2.8s7.5-1.2 7.5-2.8" />
          </g>
        </svg>
      );
  }
}

export function RuntimeLogo({ runtime, size = 18, className }: RuntimeLogoProps) {
  const normalized = (runtime || '').toLowerCase();
  const sharedSvgProps = {
    width: size,
    height: size,
    viewBox: '0 0 32 32',
    xmlns: 'http://www.w3.org/2000/svg',
    'aria-hidden': true as const,
    focusable: 'false' as const,
    className,
    style: { display: 'block', flexShrink: 0, stroke: 'none' },
  };

  if (normalized.startsWith('python')) {
    return (
      <svg {...sharedSvgProps}>
        {/* Classic Python blue upper interlocking snake */}
        <path
          d="M15.8 3.2c-6.4 0-6 2.8-6 2.8v2.9h6.1v1H7.4s-4-.5-4 6 3.5 6.2 3.5 6.2h2.1v-3s-.1-3.5 3.4-3.5h5.9s3.3.1 3.3-3.2V6.6s.5-3.4-5.8-3.4zm-3.3 2a1.1 1.1 0 1 1 0 2.2 1.1 1.1 0 0 1 0-2.2z"
          fill="#3776AB"
          style={NO_STROKE}
        />
        {/* Classic Python yellow lower interlocking snake */}
        <path
          d="M16.2 28.8c6.4 0 6-2.8 6-2.8v-2.9h-6.1v-1h8.5s4 .5 4-6-3.5-6.2-3.5-6.2H23v3s.1 3.5-3.4 3.5h-5.9s-3.3-.1-3.3 3.2v5.8s-.5 3.4 5.8 3.4zm3.3-2a1.1 1.1 0 1 1 0-2.2 1.1 1.1 0 0 1 0 2.2z"
          fill="#FFD43B"
          style={NO_STROKE}
        />
      </svg>
    );
  }

  if (normalized.startsWith('nodejs') || normalized.startsWith('node')) {
    return (
      <svg {...sharedSvgProps}>
        {/* Classic Node.js green hexagon + crisp JS monogram */}
        <polygon
          points="16,2 28.2,9 28.2,23 16,30 3.8,23 3.8,9"
          fill="#339933"
          style={NO_STROKE}
        />
        {/* Subtle lighter facet highlight */}
        <polygon
          points="16,2 28.2,9 16,16 3.8,9"
          fill="#68A063"
          fillOpacity="0.32"
          style={NO_STROKE}
        />
        {/* Geometric JS monogram paths (zero font variance) */}
        <path
          d="M14.2 11.2v7.6c0 1.8-1 2.9-2.8 2.9-1 0-1.9-.3-2.5-.9l.9-1.5c.4.4.9.6 1.4.6.7 0 1-.4 1-1.2v-7.5h2z"
          fill="#FFFFFF"
          style={NO_STROKE}
        />
        <path
          d="M16.9 19.6c.7.5 1.7.8 2.6.8.9 0 1.4-.4 1.4-.9 0-.5-.4-.8-1.4-1.2l-.7-.3c-1.5-.6-2.3-1.4-2.3-2.8 0-1.6 1.3-2.8 3.3-2.8 1.1 0 2.1.3 2.8.8l-.8 1.5c-.6-.4-1.3-.6-2-.6-.8 0-1.3.3-1.3.8 0 .5.4.8 1.4 1.2l.7.3c1.6.6 2.4 1.4 2.4 2.9 0 1.8-1.4 3-3.5 3-1.3 0-2.5-.4-3.3-1l.7-1.7z"
          fill="#FFFFFF"
          style={NO_STROKE}
        />
      </svg>
    );
  }

  return (
    <svg {...sharedSvgProps}>
      <rect x="3" y="3" width="26" height="26" rx="6" fill="#545B64" style={NO_STROKE} />
      <path
        d="M12.2 11L7.8 16l4.4 5M19.8 11l4.4 5-4.4 5M17.2 10.5l-2.4 11"
        fill="none"
        stroke="#FFFFFF"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        style={{ stroke: '#FFFFFF' }}
      />
    </svg>
  );
}
