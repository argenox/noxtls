// @ts-check
// Explicit sidebar for docs.noxtls.com. Every page under docs/docs is listed here except the pages named
// in UNLISTED below, which keep their routes but have no sidebar entry.
//
// UNLISTED (deliberate):
//   intro            merged into start-here/what-is-noxtls; kept as the /docs/intro landing route
//   getting-started  merged into start-here/quickstart
//   eddsa            merged into api/ed25519 and api/ed448

/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
const sidebars = {
  docsSidebar: [
    {
      type: 'category',
      label: 'Start Here',
      collapsed: false,
      link: {
        type: 'generated-index',
        title: 'Start Here',
        slug: '/start-here',
        description:
          'Build NoxTLS, write a first TLS client, TLS server and DTLS endpoint, set up certificates, and port the library to your platform.',
      },
      items: [
        'start-here/what-is-noxtls',
        'start-here/quickstart',
        'start-here/tls-client',
        'start-here/https-server',
        'start-here/dtls-embedded',
        'start-here/configure-certificates',
        'start-here/port-to-platform',
      ],
    },
    {
      type: 'category',
      label: 'Guides',
      link: {
        type: 'generated-index',
        title: 'Guides',
        slug: '/guides',
        description:
          'Task guides for TLS and DTLS, platform integration, configuration and footprint, and cryptography.',
      },
      items: [
        'architecture',
        {
          type: 'category',
          label: 'TLS and DTLS',
          items: [
            'tls',
            'dtls13',
            'guides/certificate-verification',
            'guides/mutual-tls',
            'guides/psk',
            'guides/session-resumption',
            'guides/nonblocking-io',
            'guides/error-handling',
          ],
        },
        {
          type: 'category',
          label: 'Platform',
          items: ['porting-guide', 'guides/entropy', 'guides/threading'],
        },
        {
          type: 'category',
          label: 'Configuration and footprint',
          items: [
            'configuration-guide',
            'guides/footprint-tuning',
            'memory-usage',
            'static-memory',
          ],
        },
        {
          type: 'category',
          label: 'Cryptography',
          items: ['quantum-crypto', 'spake2p', 'ecjpake'],
        },
        'guides/migrating-from-mbedtls',
        'guides/troubleshooting',
      ],
    },
    {
      type: 'category',
      label: 'Platforms and demos',
      link: {
        type: 'generated-index',
        title: 'Platforms and demos',
        slug: '/demos',
        description:
          'Run NoxTLS on a host computer, ESP32 and STM32, and enable the hardware acceleration backends.',
      },
      items: [
        'demos/host-computer',
        'demos/esp32',
        {
          type: 'category',
          label: 'STM32',
          link: {
            type: 'generated-index',
            title: 'STM32',
            slug: '/demos/stm32',
            description: 'Board-specific guides for running NoxTLS on STM32 MCUs.',
          },
          items: ['demos/stm32/stm32f413zh'],
        },
        {
          type: 'category',
          label: 'Hardware acceleration',
          items: [
            'cc13xx-accelerator',
            'efr32xg2x-accelerator',
            'stm32wb-accelerator',
            'atecc608-secure-element',
            'noxv-ccm-acceleration',
          ],
        },
      ],
    },
    {
      type: 'category',
      label: 'Security and compliance',
      link: {
        type: 'generated-index',
        title: 'Security and compliance',
        slug: '/security-and-compliance',
        description:
          'Security considerations, CNSA 2.0, MISRA C:2025, security fixes by release, and how to report a vulnerability.',
      },
      items: [
        'security',
        {
          type: 'category',
          label: 'CNSA 2.0',
          items: [
            'cnsa2-readiness',
            'cnsa2-integration',
            'cnsa2-firmware-integration',
            'cnsa2-memory-measurement',
            'cnsa2-procurement-evidence',
          ],
        },
        'misra-c',
        {
          type: 'category',
          label: 'Security fixes',
          items: ['security-fixes-0.4.0', 'security-fixes-0.3.0'],
        },
        'security-reporting',
      ],
    },
    {
      type: 'category',
      label: 'API reference',
      link: { type: 'doc', id: 'api/README' },
      items: [
        'api/return_codes',
        'api/common',
        'api/version',
        'api/build_config',
        {
          type: 'category',
          label: 'TLS',
          link: { type: 'doc', id: 'api/tls' },
          items: ['api/tls_unified', 'api/tls13', 'api/tls12', 'api/tls10', 'api/tls11'],
        },
        {
          type: 'category',
          label: 'DTLS',
          link: { type: 'doc', id: 'api/dtls' },
          items: ['api/dtls13', 'api/dtls12'],
        },
        'api/certs',
        {
          type: 'category',
          label: 'Symmetric ciphers',
          link: { type: 'doc', id: 'api/encryption' },
          items: [
            {
              type: 'category',
              label: 'AES',
              link: { type: 'doc', id: 'api/aes' },
              items: [
                'api/aes_shared',
                'api/aes_ecb',
                'api/aes_cbc',
                'api/aes_ctr',
                'api/aes_cfb',
                'api/aes_ofb',
                'api/aes_gcm',
                'api/aes_ccm',
                'api/aes_xts',
                'api/aes_keywrap',
                'api/aes_cmac',
              ],
            },
            'api/chacha20_poly1305',
            'api/chacha20',
            {
              type: 'category',
              label: 'ARIA',
              link: { type: 'doc', id: 'api/aria' },
              items: [
                'api/aria_ecb',
                'api/aria_cbc',
                'api/aria_ctr',
                'api/aria_cfb',
                'api/aria_ofb',
              ],
            },
            {
              type: 'category',
              label: 'Camellia',
              link: { type: 'doc', id: 'api/camellia' },
              items: [
                'api/camellia_shared',
                'api/camellia_ecb',
                'api/camellia_cbc',
                'api/camellia_ctr',
                'api/camellia_cfb',
                'api/camellia_ofb',
              ],
            },
            'api/des',
            'api/rc4',
          ],
        },
        {
          type: 'category',
          label: 'Hash and MAC',
          link: { type: 'doc', id: 'api/mdigest' },
          items: [
            'api/hash',
            'api/sha256',
            'api/sha512',
            'api/sha3',
            'api/blake2',
            'api/hmac',
            {
              type: 'category',
              label: 'Legacy digests',
              items: ['api/sha1', 'api/md5', 'api/md4', 'api/ripemd160'],
            },
          ],
        },
        {
          type: 'category',
          label: 'KDF and DRBG',
          items: ['api/kdf', 'api/drbg'],
        },
        {
          type: 'category',
          label: 'Public key',
          link: { type: 'doc', id: 'api/pkc' },
          items: [
            'api/ecc',
            'api/rsa',
            'api/dh',
            'api/dsa',
            'api/x25519',
            'api/x448',
            'api/ed25519',
            'api/ed448',
          ],
        },
        {
          type: 'category',
          label: 'Post-quantum',
          items: [
            'api/mlkem',
            'api/hqc',
            'api/mldsa',
            'api/slhdsa',
            'api/falcon',
            'api/lms',
            'api/xmss',
            'api/tls13_pqc',
          ],
        },
        {
          type: 'category',
          label: 'PAKE',
          items: ['api/spake2p', 'api/ecjpake'],
        },
        'api/firmware',
        'api/connection_memory',
        'api/ecc_opaque',
        'api/utility',
      ],
    },
    {
      type: 'category',
      label: 'Sample applications',
      link: { type: 'doc', id: 'applications/README' },
      items: [
        'applications/app_https_client',
        'applications/app_https_server',
        'applications/app_dtls_psk_demo',
        'applications/app_dtls_psk_test',
        'applications/app_tls_test',
        'applications/app_noxtls',
        'applications/app_noxcrypt',
        'applications/app_aes',
        'applications/app_sha',
        'applications/app_base64',
        'applications/app_pkc',
        'applications/app_prime',
        'applications/app_cert',
        'applications/app_certificate',
        'applications/app_certgen',
        'applications/app_tlscurl',
        'applications/app_benchmark',
        'applications/app_firmware_secure_boot',
      ],
    },
    {
      type: 'category',
      label: 'Project',
      items: ['release-notes', 'project'],
    },
  ],
};

export default sidebars;
