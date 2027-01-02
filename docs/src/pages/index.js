import Head from '@docusaurus/Head';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import CodeBlock from '@theme/CodeBlock';
import Layout from '@theme/Layout';

import styles from './index.module.css';

const HOME_TITLE = 'NoxTLS Documentation | TLS & DTLS for Embedded C';

const HOME_DESCRIPTION =
  'Official NoxTLS documentation: TLS 1.2/1.3, DTLS, post-quantum crypto, and the full C API for embedded secure connectivity.';

/** Stroke icon paths (24x24 viewBox). */
const ICONS = {
  rocket: 'M5 15c-1.5 1.5-2 5-2 5s3.5-.5 5-2M9 13l2 2M14.5 3.5C18 3 21 3 21 3s0 3-.5 6.5c-.4 2.6-2.5 4.5-4.5 6L13 18l-7-7 2.5-3.5c1.5-2 3.4-4.1 6-4.5z',
  lock: 'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4M12 15v2',
  chip: 'M6 6h12v12H6zM9.5 9.5h5v5h-5zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4',
  book: 'M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5v14zM4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5',
  radio: 'M5 12.5a7 7 0 0 1 14 0M8.5 12.5a3.5 3.5 0 0 1 7 0M12 12.5v.01M2 9a12 12 0 0 1 20 0M12 16v5',
  wrench: 'M14.7 6.3a4 4 0 0 0 5 5L21 12.6l-8.4 8.4a2.1 2.1 0 0 1-3-3L18 9.6M14.7 6.3L17 4l3 3-2.3 2.3',
  cert: 'M4 4h16v12H4zM8 8h8M8 11h5M12 16v5l3-1.5 3 1.5v-5',
  server: 'M3 4h18v7H3zM3 13h18v7H3zM7 7.5h.01M7 16.5h.01',
  gauge: 'M12 21a9 9 0 1 1 9-9M12 12l4-4M12 7v1M7 12h1',
  bolt: 'M13 2L4 14h7l-1 8 9-12h-7l1-8z',
  scale: 'M12 3v18M5 21h14M5 7h14M5 7l-3 7a3.5 3.5 0 0 0 6 0L5 7zM19 7l-3 7a3.5 3.5 0 0 0 6 0l-3-7z',
  memory: 'M3 7h18v10H3zM7 7v10M11 7v10M15 7v10M6 20v-3M10 20v-3M14 20v-3M18 20v-3',
  box: 'M21 8l-9-5-9 5v8l9 5 9-5V8zM3 8l9 5 9-5M12 13v8',
  sliders: 'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4',
  shield: 'M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3zM9 12l2 2 4-4',
  code: 'M8 6l-6 6 6 6M16 6l6 6-6 6M14 4l-4 16',
  atom: 'M12 12v.01M2 12c0-2.2 4.5-4 10-4s10 1.8 10 4-4.5 4-10 4-10-1.8-10-4zM7 3.3c1.9-1.1 5.7 1.9 8.5 6.7s3.4 9.6 1.5 10.7-5.7-1.9-8.5-6.7S5.1 4.4 7 3.3z',
  layers: 'M12 3l9 5-9 5-9-5 9-5zM3 12l9 5 9-5M3 16l9 5 9-5',
  plug: 'M9 2v6M15 2v6M6 8h12v3a6 6 0 0 1-12 0V8zM12 17v5',
  notes: 'M6 2h9l5 5v15H6zM14 2v6h6M9 13h6M9 17h6',
  bug: 'M8 8a4 4 0 0 1 8 0v1H8V8zM6 9h12v6a6 6 0 0 1-12 0V9zM2 13h4M18 13h4M3 7l3 2M21 7l-3 2M3 20l3-2M21 20l-3-2M12 9v12',
  check: 'M9 11l3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11',
  ruler: 'M3 17L17 3l4 4L7 21l-4-4zM7 13l2 2M10 10l2 2M13 7l2 2',
  github: 'M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21',
  key: 'M15 7a4 4 0 1 1-3.9 5H8v3H5v3H2v-3l7.1-7.1A4 4 0 0 1 15 7zM16 8v.01',
};

function Icon({name, size = 22}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true">
      <path d={ICONS[name]} />
    </svg>
  );
}

/** The three most common starting points, shown as large cards under the hero. */
const PATHS = [
  {
    to: '/docs/start-here/quickstart',
    icon: 'rocket',
    tone: 'teal',
    step: 'Try it',
    title: '5 minute quickstart',
    desc: 'Build the library and run a sample on your computer.',
  },
  {
    to: '/docs/start-here/tls-client',
    icon: 'lock',
    tone: 'blue',
    step: 'Build',
    title: 'Your first TLS client',
    desc: 'Connect to a server over TLS 1.3 with your own I/O callbacks.',
  },
  {
    to: '/docs/start-here/port-to-platform',
    icon: 'chip',
    tone: 'purple',
    step: 'Ship',
    title: 'Port to your platform',
    desc: 'Wire memory, entropy, time and sockets to your RTOS or bare metal.',
  },
];

/** Headline figures for NoxTLS 0.5.50, each linking to the page that documents it. */
const PROOF = [
  {
    to: '/docs/benchmarks/nrf54l15',
    value: '9.11 ms',
    label: 'TLS 1.3 mutual TLS handshake',
    note: 'nRF54L15, hardware crypto',
  },
  {
    to: '/docs/memory-usage',
    value: '4.7 KB',
    label: 'Heap held after the handshake',
    note: 'TLS 1.3 client, 4,096-byte records',
  },
  {
    to: '/docs/static-memory',
    value: '0 heap',
    label: 'Static memory mode',
    note: 'Every byte sized at build time',
  },
  {
    to: '/docs/porting-guide',
    value: '5+ platforms',
    label: 'Runs on real silicon',
    note: 'Cortex-M, Cortex-A, RISC-V and more',
  },
];

/** Platform shortcuts. */
const PLATFORMS = [
  {to: '/docs/porting-guide', label: 'Zephyr'},
  {to: '/docs/porting-guide', label: 'FreeRTOS'},
  {to: '/docs/demos/esp32', label: 'ESP-IDF'},
  {to: '/docs/benchmarks/nrf54l15', label: 'Nordic nRF54L15'},
  {to: '/docs/benchmarks/nrf52840', label: 'Nordic nRF52840'},
  {to: '/docs/benchmarks/stm32u575', label: 'STM32U5'},
  {to: '/docs/benchmarks/stm32f439', label: 'STM32F4'},
  {to: '/docs/stm32wb-accelerator', label: 'STM32WB'},
  {to: '/docs/efr32xg2x-accelerator', label: 'Silicon Labs EFR32'},
  {to: '/docs/cc13xx-accelerator', label: 'TI CC13xx'},
  {to: '/docs/benchmarks/esp32s31', label: 'Espressif ESP32-S31'},
];

const CLIENT_SAMPLE = `#include "noxtls_tls_unified.h"

noxtls_tls_connection_t conn;
noxtls_return_t rc;

rc = noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT);

if (rc == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_tls_connection_set_io_callbacks(&conn, net_send,
                                                net_recv, &fd);
}
if (rc == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_tls_connection_connect(&conn);   /* handshake */
}
if (rc == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_tls_connection_send(&conn, request, request_len);
}`;

/** Sections of the landing page. Every link is server-rendered so crawlers can follow it. */
const SECTIONS = [
  {
    title: 'Start here',
    tone: 'teal',
    icon: 'rocket',
    cards: [
      {to: '/docs/start-here/what-is-noxtls', icon: 'book', title: 'What is NoxTLS?', desc: 'What the library provides and who it is for.'},
      {to: '/docs/start-here/dtls-embedded', icon: 'radio', title: 'DTLS on embedded devices', desc: 'Secure UDP traffic with DTLS 1.2 and 1.3.'},
      {to: '/docs/start-here/configure-certificates', icon: 'cert', title: 'Configure certificates', desc: 'Load trust anchors, device certificates and keys.'},
      {to: '/docs/start-here/https-server', icon: 'server', title: 'Build an HTTPS server', desc: 'Serve TLS connections from your device.'},
      {to: '/docs/getting-started', icon: 'wrench', title: 'Build from source', desc: 'CMake options, toolchains and Zephyr integration.'},
      {to: '/docs/intro', icon: 'notes', title: 'Introduction', desc: 'An overview of the documentation and how it is organized.'},
    ],
  },
  {
    title: 'Performance and footprint',
    tone: 'blue',
    icon: 'gauge',
    cards: [
      {to: '/docs/benchmarks', icon: 'gauge', title: 'Benchmarks', desc: 'Measured on five microcontroller boards and an x86-64 host.'},
      {to: '/docs/benchmarks/real-world', icon: 'bolt', title: 'Real-world scenarios', desc: 'Secure boot verification, TLS 1.3 handshakes and encrypted streams.'},
      {to: '/docs/comparison', icon: 'scale', title: 'NoxTLS compared', desc: 'Flash, RAM and speed next to other embedded TLS libraries.'},
      {to: '/docs/memory-usage', icon: 'memory', title: 'Memory usage', desc: 'Heap, static pools and the RAM tuning reference.'},
      {to: '/docs/static-memory', icon: 'box', title: 'Static memory', desc: 'Run with no heap and size every byte at build time.'},
      {to: '/docs/configuration-guide', icon: 'sliders', title: 'Configuration guide', desc: 'Profiles and feature flags for trimming the build.'},
    ],
  },
  {
    title: 'Reference',
    tone: 'purple',
    icon: 'code',
    cards: [
      {to: '/docs/tls', icon: 'lock', title: 'TLS and DTLS', desc: 'Protocol versions, extensions, cipher suites and sample code.'},
      {to: '/docs/api', icon: 'code', title: 'Crypto API', desc: 'AES, SHA, RSA, ECC, X25519, Ed25519 and post-quantum algorithms.'},
      {to: '/docs/quantum-crypto', icon: 'atom', title: 'Post-quantum crypto', desc: 'ML-KEM, ML-DSA and hybrid TLS 1.3 key exchange.'},
      {to: '/docs/architecture', icon: 'layers', title: 'Architecture', desc: 'Modules, dependencies and how the library is organized.'},
      {to: '/docs/porting-guide', icon: 'plug', title: 'Porting guide', desc: 'Zephyr, FreeRTOS, ESP-IDF and hardware accelerator ports.'},
      {to: '/docs/release-notes', icon: 'notes', title: 'Release notes', desc: 'Changes, fixes and known issues for each release.'},
    ],
  },
  {
    title: 'Security and quality',
    tone: 'amber',
    icon: 'shield',
    cards: [
      {to: '/docs/security', icon: 'shield', title: 'Security guide', desc: 'Threat model, side-channel profiles and hardening options.'},
      {to: '/docs/security-reporting', icon: 'bug', title: 'Report a vulnerability', desc: 'How to contact us and what to expect.'},
      {to: '/docs/testing-and-coverage', icon: 'check', title: 'Testing and coverage', desc: 'Test suites, hardware validation and coverage figures.'},
      {to: '/docs/misra-c', icon: 'ruler', title: 'MISRA C:2025', desc: 'Static analysis results and deviation records.'},
    ],
  },
];

export default function Home() {
  const {siteConfig} = useDocusaurusContext();
  const canonical = `${siteConfig.url}/`;
  const logo = useBaseUrl('/img/noxtls-logo-50.webp');

  const structuredData = {
    '@context': 'https://schema.org',
    '@type': 'WebSite',
    '@id': `${siteConfig.url}/#website`,
    url: canonical,
    name: 'NoxTLS Documentation',
    description: HOME_DESCRIPTION,
    inLanguage: 'en-US',
    publisher: {
      '@type': 'Organization',
      name: 'NoxTLS',
      url: 'https://noxtls.com/',
    },
    about: {
      '@type': 'SoftwareSourceCode',
      name: 'NoxTLS',
      codeRepository: 'https://github.com/argenox/noxtls',
      programmingLanguage: 'C',
    },
  };

  return (
    <Layout title={HOME_TITLE} description={HOME_DESCRIPTION}>
      <Head>
        <title>{HOME_TITLE}</title>
        <meta name="robots" content="index, follow" />
        <link rel="canonical" href={canonical} />
        <meta property="og:title" content={HOME_TITLE} />
        <meta property="og:url" content={canonical} />
        <meta name="twitter:title" content={HOME_TITLE} />
        <script type="application/ld+json">{JSON.stringify(structuredData)}</script>
      </Head>
      <header className={styles.hero}>
        <div className={styles.heroInner}>
          <div className={styles.heroCopy}>
            <img className={styles.heroLogo} src={logo} alt="NoxTLS" width="226" height="113" />
            <p className={styles.heroEyebrow}>Documentation</p>
            <h1 className={styles.heroTitle}>
              NoxTLS <span className={styles.heroTitleAccent}>Documentation</span>
            </h1>
            <p className={styles.heroTagline}>{siteConfig.tagline}</p>
            <p className={styles.heroSubtext}>
              TLS 1.2 and 1.3, DTLS 1.2 and 1.3, X.509 and a full cryptography library in C99 for
              microcontrollers, RTOS products and embedded Linux.
            </p>
            <div className={styles.heroActions}>
              <Link className="button button--primary button--lg" to="/docs/start-here/quickstart">
                Get started
              </Link>
              <Link className="button button--secondary button--lg" to="/docs/intro">
                Read the introduction
              </Link>
            </div>
          </div>
          <div className={styles.heroCode}>
            <div className={styles.codeWindow}>
              <div className={styles.codeBar}>
                <span className={styles.codeDot} />
                <span className={styles.codeDot} />
                <span className={styles.codeDot} />
                <span className={styles.codeFile}>tls_client.c</span>
              </div>
              <CodeBlock language="c">{CLIENT_SAMPLE}</CodeBlock>
            </div>
            <Link className={styles.codeLink} to="/docs/start-here/tls-client">
              See the complete TLS client →
            </Link>
          </div>
        </div>
      </header>
      <main className={styles.main}>
        <section className={styles.paths} aria-label="Where to start">
          {PATHS.map((path) => (
            <Link key={path.to} className={`${styles.path} ${styles[path.tone]}`} to={path.to}>
              <span className={styles.pathIcon}>
                <Icon name={path.icon} size={26} />
              </span>
              <span className={styles.pathStep}>{path.step}</span>
              <span className={styles.pathTitle}>{path.title}</span>
              <span className={styles.pathDesc}>{path.desc}</span>
              <span className={styles.pathArrow} aria-hidden="true">→</span>
            </Link>
          ))}
        </section>

        <section className={styles.proof} aria-label="Measured figures for NoxTLS 0.5.50">
          {PROOF.map((item) => (
            <Link key={item.label} className={styles.proofItem} to={item.to}>
              <span className={styles.proofValue}>{item.value}</span>
              <span className={styles.proofLabel}>{item.label}</span>
              <span className={styles.proofNote}>{item.note}</span>
            </Link>
          ))}
        </section>

        {SECTIONS.map((section) => (
          <section key={section.title} className={`${styles.section} ${styles[section.tone]}`}>
            <h2 className={styles.sectionTitle}>
              <span className={styles.sectionIcon}>
                <Icon name={section.icon} size={20} />
              </span>
              {section.title}
            </h2>
            <div className={styles.cardGrid}>
              {section.cards.map((card) => (
                <Link key={card.to} className={styles.card} to={card.to}>
                  <span className={styles.cardIcon}>
                    <Icon name={card.icon} size={20} />
                  </span>
                  <span className={styles.cardBody}>
                    <span className={styles.cardTitle}>{card.title}</span>
                    <span className={styles.cardDesc}>{card.desc}</span>
                  </span>
                </Link>
              ))}
            </div>
          </section>
        ))}

        <section className={styles.platforms}>
          <h2 className={styles.platformsTitle}>Find your platform</h2>
          <p className={styles.platformsSub}>Ports, hardware crypto drivers and measured results.</p>
          <div className={styles.chips}>
            {PLATFORMS.map((platform) => (
              <Link key={platform.label} className={styles.chip} to={platform.to}>
                {platform.label}
              </Link>
            ))}
          </div>
        </section>

        <section className={styles.closing}>
          <a className={styles.closingItem} href="https://github.com/argenox/noxtls">
            <Icon name="github" />
            <span>
              <strong>Source on GitHub</strong>
              <span>Browse the code, open issues and follow releases.</span>
            </span>
          </a>
          <Link className={styles.closingItem} to="/docs/release-notes">
            <Icon name="notes" />
            <span>
              <strong>Release notes</strong>
              <span>See what changed in each version.</span>
            </span>
          </Link>
          <a className={styles.closingItem} href="https://noxtls.com/licensing/">
            <Icon name="key" />
            <span>
              <strong>Commercial licensing</strong>
              <span>Ship in proprietary products with long-term support.</span>
            </span>
          </a>
        </section>
      </main>
    </Layout>
  );
}
