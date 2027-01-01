import React from 'react';

const ICON_PATHS = {
  rocket: (
    <>
      <path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z" />
      <path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z" />
      <path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0" />
      <path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5" />
    </>
  ),
  shieldCheck: (
    <>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="m9 12 2 2 4-4" />
    </>
  ),
  shield: (
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
  ),
  shieldAlert: (
    <>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="M12 8v4" />
      <path d="M12 16h.01" />
    </>
  ),
  play: (
    <>
      <rect x="3" y="3" width="18" height="18" rx="3" />
      <polygon points="10 8 16 12 10 16 10 8" />
    </>
  ),
  cpu: (
    <>
      <rect x="5" y="5" width="14" height="14" rx="2" />
      <rect x="9" y="9" width="6" height="6" />
      <path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3" />
    </>
  ),
  monitor: (
    <>
      <rect x="2" y="3" width="20" height="14" rx="2" />
      <path d="M8 21h8M12 17v4" />
    </>
  ),
  bookOpen: (
    <>
      <path d="M2 4h6a4 4 0 0 1 4 4v13a3 3 0 0 0-3-3H2z" />
      <path d="M22 4h-6a4 4 0 0 0-4 4v13a3 3 0 0 1 3-3h7z" />
    </>
  ),
  compass: (
    <>
      <circle cx="12" cy="12" r="9.5" />
      <polygon points="16 8 14 14 8 16 10 10 16 8" />
    </>
  ),
  gauge: (
    <>
      <path d="m12 14 4-4" />
      <path d="M3.34 19a10 10 0 1 1 17.32 0" />
    </>
  ),
  layers: (
    <>
      <polygon points="12 2 2 7 12 12 22 7 12 2" />
      <polyline points="2 12 12 17 22 12" />
      <polyline points="2 17 12 22 22 17" />
    </>
  ),
  atom: (
    <>
      <circle cx="12" cy="12" r="1.5" />
      <ellipse cx="12" cy="12" rx="9" ry="4" transform="rotate(45 12 12)" />
      <ellipse cx="12" cy="12" rx="9" ry="4" transform="rotate(-45 12 12)" />
    </>
  ),
  landmark: (
    <>
      <line x1="3" y1="22" x2="21" y2="22" />
      <line x1="6" y1="18" x2="6" y2="11" />
      <line x1="10" y1="18" x2="10" y2="11" />
      <line x1="14" y1="18" x2="14" y2="11" />
      <line x1="18" y1="18" x2="18" y2="11" />
      <polygon points="12 2 20 7 4 7" />
    </>
  ),
  clipboardCheck: (
    <>
      <rect x="8" y="2" width="8" height="4" rx="1" />
      <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2" />
      <path d="m9 14 2 2 4-4" />
    </>
  ),
  wrench: (
    <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" />
  ),
  sliders: (
    <>
      <line x1="4" y1="21" x2="4" y2="14" />
      <line x1="4" y1="10" x2="4" y2="3" />
      <line x1="12" y1="21" x2="12" y2="12" />
      <line x1="12" y1="8" x2="12" y2="3" />
      <line x1="20" y1="21" x2="20" y2="16" />
      <line x1="20" y1="12" x2="20" y2="3" />
      <line x1="2" y1="14" x2="6" y2="14" />
      <line x1="10" y1="8" x2="14" y2="8" />
      <line x1="18" y1="16" x2="22" y2="16" />
    </>
  ),
  memory: (
    <>
      <rect x="3" y="6" width="18" height="12" rx="2" />
      <path d="M7 10v4M11 10v4M15 10v4M7 18v3M12 18v3M17 18v3" />
    </>
  ),
  grid: (
    <>
      <rect x="3" y="3" width="7" height="7" rx="1" />
      <rect x="14" y="3" width="7" height="7" rx="1" />
      <rect x="14" y="14" width="7" height="7" rx="1" />
      <rect x="3" y="14" width="7" height="7" rx="1" />
    </>
  ),
  tag: (
    <>
      <path d="M12 2H2v10l9.29 9.29c.94.94 2.48.94 3.42 0l6.58-6.58c.94-.94.94-2.48 0-3.42L12 2Z" />
      <circle cx="7" cy="7" r="1" />
    </>
  ),
  table: (
    <>
      <rect x="3" y="3" width="18" height="18" rx="2" />
      <path d="M3 9h18M3 15h18M9 3v18" />
    </>
  ),
  folder: (
    <path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z" />
  ),
  alertTriangle: (
    <>
      <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </>
  ),
  penTool: (
    <>
      <path d="m12 19 7-7 3 3-7 7-3-3z" />
      <path d="m18 13-1.5-7.5L2 2l3.5 14.5L13 18l5-5z" />
      <path d="m2 2 7.586 7.586" />
      <circle cx="11" cy="11" r="2" />
    </>
  ),
  key: (
    <>
      <circle cx="7.5" cy="15.5" r="4.5" />
      <path d="m21 2-9.6 9.6" />
      <path d="m15.5 7.5 3 3L22 7l-3-3" />
    </>
  ),
  lock: (
    <>
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </>
  ),
  radio: (
    <>
      <path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9" />
      <path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5" />
      <circle cx="12" cy="12" r="2" />
      <path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5" />
      <path d="M19.1 4.9C23 8.8 23 15.1 19.1 19" />
    </>
  ),
  hash: (
    <>
      <line x1="4" y1="9" x2="20" y2="9" />
      <line x1="4" y1="15" x2="20" y2="15" />
      <line x1="10" y1="3" x2="8" y2="21" />
      <line x1="16" y1="3" x2="14" y2="21" />
    </>
  ),
  terminal: (
    <>
      <polyline points="4 17 10 11 4 5" />
      <line x1="12" y1="19" x2="20" y2="19" />
    </>
  ),
  zap: (
    <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
  ),
  globe: (
    <>
      <circle cx="12" cy="12" r="9.5" />
      <path d="M2.5 12h19" />
      <path d="M12 2.5a15 15 0 0 1 4 9.5 15 15 0 0 1-4 9.5 15 15 0 0 1-4-9.5 15 15 0 0 1 4-9.5z" />
    </>
  ),
  server: (
    <>
      <rect x="2" y="3" width="20" height="8" rx="2" />
      <rect x="2" y="13" width="20" height="8" rx="2" />
      <line x1="6" y1="7" x2="6.01" y2="7" />
      <line x1="6" y1="17" x2="6.01" y2="17" />
    </>
  ),
  certificate: (
    <>
      <circle cx="12" cy="9" r="5" />
      <path d="M8.5 13.5 7 22l5-3 5 3-1.5-8.5" />
    </>
  ),
  shuffle: (
    <>
      <polyline points="16 3 21 3 21 8" />
      <line x1="4" y1="20" x2="21" y2="3" />
      <polyline points="21 16 21 21 16 21" />
      <line x1="15" y1="15" x2="21" y2="21" />
      <line x1="4" y1="4" x2="9" y2="9" />
    </>
  ),
  fileCode: (
    <>
      <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z" />
      <polyline points="14 2 14 8 20 8" />
      <path d="m10 13-2 2 2 2" />
      <path d="m14 17 2-2-2-2" />
    </>
  ),
  fileText: (
    <>
      <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z" />
      <polyline points="14 2 14 8 20 8" />
      <line x1="8" y1="13" x2="16" y2="13" />
      <line x1="8" y1="17" x2="13" y2="17" />
    </>
  ),
};

function resolveIconKey(item) {
  const docId = (item?.docId || '').toLowerCase();
  const href = (item?.href || '').toLowerCase();
  const label = (typeof item?.label === 'string' ? item.label : '').toLowerCase();

  // Categories by label first (covers generated-index categories without docId)
  if (item?.type === 'category') {
    if (label === 'start here') return 'rocket';
    if (label === 'demos') return 'play';
    if (label === 'stm32') return 'cpu';
    if (label === 'benchmarks') return 'gauge';
    if (label === 'security') return 'shield';
    if (label === 'quality') return 'shieldCheck';
    if (label === 'hardware acceleration') return 'cpu';
    if (label === 'cryptography guides') return 'key';
    if (label === 'release') return 'tag';
    if (label === 'tls api') return 'lock';
    if (label === 'dtls api') return 'radio';
    if (label === 'crypto api') return 'key';
    if (label === 'encryption') return 'lock';
    if (label === 'message digest') return 'hash';
    if (label === 'post-quantum') return 'atom';
    if (label === 'applications') return 'terminal';
  }

  // Exact docId or path suffix matching
  const id = docId || href.replace(/\/$/, '').split('/docs/').pop() || '';
  const tail = id.split('/').pop() || '';

  if (id.startsWith('start-here/')) {
    if (tail === 'what-is-noxtls') return 'bookOpen';
    if (tail === 'quickstart') return 'zap';
    if (tail === 'tls-client') return 'globe';
    if (tail === 'https-server') return 'server';
    if (tail === 'dtls-embedded') return 'radio';
    if (tail === 'configure-certificates') return 'certificate';
    if (tail === 'port-to-platform') return 'wrench';
    return 'rocket';
  }

  if (id.startsWith('benchmarks/')) {
    if (tail === 'real-world') return 'zap';
    if (tail === 'host-x86_64') return 'monitor';
    if (tail === 'index') return 'gauge';
    return 'cpu';
  }

  if (id.startsWith('demos/')) {
    if (tail === 'host-computer') return 'monitor';
    return 'cpu';
  }

  if (id.startsWith('applications/')) return 'terminal';

  if (id.startsWith('api/')) {
    if (tail.startsWith('tls13_pqc') || ['mlkem', 'hqc', 'mldsa', 'slhdsa'].includes(tail)) return 'atom';
    if (tail.startsWith('tls')) return 'lock';
    if (tail.startsWith('dtls')) return 'radio';
    if (
      tail === 'encryption' ||
      tail.startsWith('aes') ||
      tail.startsWith('aria') ||
      tail.startsWith('camellia') ||
      tail.startsWith('chacha20') ||
      tail === 'des' ||
      tail === 'rc4'
    ) {
      return 'lock';
    }
    if (
      tail === 'mdigest' ||
      tail === 'hash' ||
      tail.startsWith('sha') ||
      tail.startsWith('md') ||
      tail === 'blake2' ||
      tail === 'ripemd160'
    ) {
      return 'hash';
    }
    if (tail === 'drbg') return 'shuffle';
    if (tail === 'certs') return 'certificate';
    if (tail === 'ed25519' || tail === 'ed448' || tail === 'dsa') return 'penTool';
    if (['kdf', 'spake2p', 'pkc', 'ecc', 'rsa', 'dh', 'x25519', 'x448'].includes(tail)) return 'key';
    if (tail === 'utility') return 'wrench';
    return 'fileCode';
  }

  // Top-level docs
  switch (tail) {
    case 'misra-c':
      return 'shieldCheck';
    case 'testing-and-coverage':
      return 'clipboardCheck';
    case 'intro':
      return 'bookOpen';
    case 'getting-started':
      return 'compass';
    case 'architecture':
      return 'layers';
    case 'security':
      return 'shield';
    case 'quantum-crypto':
      return 'atom';
    case 'cnsa2-readiness':
      return 'landmark';
    case 'cnsa2-integration':
    case 'cnsa2-firmware-integration':
      return 'cpu';
    case 'cnsa2-memory-measurement':
      return 'memory';
    case 'cnsa2-procurement-evidence':
      return 'clipboardCheck';
    case 'porting-guide':
      return 'wrench';
    case 'configuration-guide':
      return 'sliders';
    case 'memory-usage':
      return 'memory';
    case 'static-memory':
      return 'grid';
    case 'release-notes':
      return 'tag';
    case 'security-fixes':
    case 'security-fixes-0.3.0':
      return 'shieldAlert';
    case 'documentation-parity-matrix':
      return 'table';
    case 'project':
      return 'folder';
    case 'security-reporting':
      return 'alertTriangle';
    case 'eddsa':
      return 'penTool';
    case 'spake2p':
    case 'ecjpake':
      return 'key';
    case 'cc13xx-accelerator':
    case 'efr32xg2x-accelerator':
    case 'stm32wb-accelerator':
      return 'cpu';
    case 'tls':
      return 'lock';
    case 'dtls13':
      return 'radio';
    default:
      return 'fileText';
  }
}

export default function SidebarIcon({item}) {
  const key = resolveIconKey(item);
  const paths = ICON_PATHS[key] || ICON_PATHS.fileText;

  return (
    <svg
      className="noxtls-sidebar-icon"
      viewBox="0 0 24 24"
      width="15"
      height="15"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths}
    </svg>
  );
}
