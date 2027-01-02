import Head from '@docusaurus/Head';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import Layout from '@theme/Layout';

import styles from './index.module.css';

const HOME_TITLE = 'NoxTLS Documentation | TLS & DTLS for Embedded C';

const HOME_DESCRIPTION =
  'Official NoxTLS documentation: TLS 1.2/1.3, DTLS, post-quantum crypto, and the full C API for embedded secure connectivity.';

/** Sections of the landing page. Every link is server-rendered so crawlers can follow it. */
const SECTIONS = [
  {
    title: 'Start here',
    cards: [
      {
        to: '/docs/start-here/what-is-noxtls',
        title: 'What is NoxTLS?',
        desc: 'What the library provides and who it is for.',
      },
      {
        to: '/docs/start-here/quickstart',
        title: '5 minute quickstart',
        desc: 'Build the library and run a sample on your computer.',
      },
      {
        to: '/docs/start-here/tls-client',
        title: 'Build your first TLS client',
        desc: 'Connect to a server over TLS 1.3 with your own I/O callbacks.',
      },
      {
        to: '/docs/start-here/dtls-embedded',
        title: 'DTLS on embedded devices',
        desc: 'Secure UDP traffic with DTLS 1.2 and 1.3.',
      },
      {
        to: '/docs/start-here/port-to-platform',
        title: 'Port to your platform',
        desc: 'Wire memory, entropy, time and sockets to your RTOS or bare metal.',
      },
      {
        to: '/docs/getting-started',
        title: 'Build from source',
        desc: 'CMake options, toolchains and Zephyr integration.',
      },
    ],
  },
  {
    title: 'Performance and footprint',
    cards: [
      {
        to: '/docs/benchmarks',
        title: 'Benchmarks',
        desc: 'Measured on five microcontroller boards and an x86-64 host.',
      },
      {
        to: '/docs/benchmarks/real-world',
        title: 'Real-world scenarios',
        desc: 'Secure boot verification, TLS 1.3 handshakes and encrypted streams.',
      },
      {
        to: '/docs/comparison',
        title: 'NoxTLS compared',
        desc: 'Flash, RAM and speed next to other embedded TLS libraries.',
      },
      {
        to: '/docs/memory-usage',
        title: 'Memory usage',
        desc: 'Heap, static pools and the RAM tuning reference.',
      },
      {
        to: '/docs/static-memory',
        title: 'Static memory',
        desc: 'Run with no heap and size every byte at build time.',
      },
      {
        to: '/docs/configuration-guide',
        title: 'Configuration guide',
        desc: 'Profiles and feature flags for trimming the build.',
      },
    ],
  },
  {
    title: 'Reference',
    cards: [
      {
        to: '/docs/tls',
        title: 'TLS and DTLS',
        desc: 'Protocol versions, extensions, cipher suites and sample code.',
      },
      {
        to: '/docs/api',
        title: 'Crypto API',
        desc: 'AES, SHA, RSA, ECC, X25519, Ed25519 and post-quantum algorithms.',
      },
      {
        to: '/docs/quantum-crypto',
        title: 'Post-quantum crypto',
        desc: 'ML-KEM, ML-DSA and hybrid TLS 1.3 key exchange.',
      },
      {
        to: '/docs/architecture',
        title: 'Architecture',
        desc: 'Modules, dependencies and how the library is organized.',
      },
      {
        to: '/docs/porting-guide',
        title: 'Porting guide',
        desc: 'Zephyr, FreeRTOS, ESP-IDF and hardware accelerator ports.',
      },
      {
        to: '/docs/release-notes',
        title: 'Release notes',
        desc: 'Changes, fixes and known issues for each release.',
      },
    ],
  },
  {
    title: 'Security and quality',
    cards: [
      {
        to: '/docs/security',
        title: 'Security guide',
        desc: 'Threat model, side-channel profiles and hardening options.',
      },
      {
        to: '/docs/security-reporting',
        title: 'Report a vulnerability',
        desc: 'How to contact us and what to expect.',
      },
      {
        to: '/docs/testing-and-coverage',
        title: 'Testing and coverage',
        desc: 'Test suites, hardware validation and coverage figures.',
      },
      {
        to: '/docs/misra-c',
        title: 'MISRA C:2025',
        desc: 'Static analysis results and deviation records.',
      },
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
        <div className="container">
          <img className={styles.heroLogo} src={logo} alt="NoxTLS" width="226" height="113" />
          <h1 className={styles.heroTitle}>NoxTLS Documentation</h1>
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
      </header>
      <main className={styles.sections}>
        {SECTIONS.map((section) => (
          <section key={section.title} className={styles.section}>
            <h2 className={styles.sectionTitle}>{section.title}</h2>
            <div className={styles.cardGrid}>
              {section.cards.map((card) => (
                <Link key={card.to} className={styles.card} to={card.to}>
                  <div className={styles.cardTitle}>{card.title}</div>
                  <p className={styles.cardDesc}>{card.desc}</p>
                </Link>
              ))}
            </div>
          </section>
        ))}
      </main>
    </Layout>
  );
}
