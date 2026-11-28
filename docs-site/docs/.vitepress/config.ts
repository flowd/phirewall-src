import { defineConfigWithTheme, type DefaultTheme } from 'vitepress'
import type { BuildVersion } from './theme/versions.ts'
import { buildVersion, docsBase, editLink, versioningConfig } from './versioning.ts'

export default defineConfigWithTheme<DefaultTheme.Config & { versioning: BuildVersion }>({
  // base, sitemap and head tags of this build, see versioning.ts
  ...versioningConfig,

  lang: 'en-US',
  title: 'Phirewall',
  description: 'Protect your PHP application with a single middleware',

  head: [
    ['link', { rel: 'icon', href: `${docsBase}logo.svg` }],
  ],

  appearance: true, // allow user to toggle light/dark

  themeConfig: {
    logo: { src: '/logo.svg', alt: 'Phirewall' },

    nav: [
      { text: 'Guide', link: '/getting-started' },
      { text: 'Features', link: '/features/safelists-blocklists' },
      { text: 'Recipes', link: '/common-attacks' },
      { text: 'Examples', link: '/examples' },
      { text: 'FAQ', link: '/faq' },
      {
        text: 'Flowd GmbH',
        link: 'https://flowd.de'
      }
    ],

    // read by the version switcher and the banner (theme/VersionSwitcher.vue, VersionBanner.vue)
    versioning: buildVersion,

    sidebar: [
      {
        text: 'Getting Started',
        items: [
          { text: 'Installation & Quick Start', link: '/getting-started' },
          { text: 'Upgrading to 0.12', link: '/upgrading' },
        ]
      },
      {
        text: 'Features',
        items: [
          { text: 'Safelists & Blocklists', link: '/features/safelists-blocklists' },
          { text: 'Rate Limiting', link: '/features/rate-limiting' },
          { text: 'Fail2Ban & Allow2Ban', link: '/features/fail2ban' },
          { text: 'Bot Detection & Matchers', link: '/features/bot-detection' },
          { text: 'Trusted Bots', link: '/features/trusted-bots' },
          { text: 'OWASP Core Rule Set', link: '/features/owasp-crs' },
          { text: 'Bot & AI Crawler Presets', link: '/features/bot-presets' },
          { text: 'Bad-IP Blocklist Preset', link: '/features/bad-ip-preset' },
          { text: 'Storage Backends', link: '/features/storage' },
        ]
      },
      {
        text: 'Advanced',
        items: [
          { text: 'Architecture', link: '/advanced/architecture' },
          { text: 'Two Readings of a Request', link: '/advanced/request-view' },
          { text: 'Performance', link: '/advanced/performance' },
          { text: 'Dynamic Throttle & Sliding Window', link: '/advanced/dynamic-throttle' },
          { text: 'Request Context', link: '/advanced/request-context' },
          { text: 'Portable Config', link: '/advanced/portable-config' },
          { text: 'Config Composition', link: '/advanced/config-composition' },
          { text: 'Presets', link: '/advanced/presets' },
          { text: 'Track & Notifications', link: '/advanced/track-notifications' },
          { text: 'Observability', link: '/advanced/observability' },
          { text: 'Infrastructure Adapters', link: '/advanced/infrastructure' },
          { text: 'PSR-17 Factories', link: '/advanced/psr17' },
          { text: 'Discriminator Normalizer', link: '/advanced/discriminator-normalizer' },
        ]
      },
      {
        text: 'Recipes & Reference',
        items: [
          { text: 'Common Attacks', link: '/common-attacks' },
          { text: 'Examples', link: '/examples' },
          { text: 'FAQ', link: '/faq' },
        ]
      },
      {
        text: 'More',
        items: [
          { text: 'Professional Services', link: '/services' },
          { text: 'Privacy Policy', link: '/privacy' },
          { text: 'Legal Notice (Imprint)', link: '/imprint' },
        ]
      }
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/flowd/phirewall' }
    ],

    footer: {
      // the imprint at the root of the site, also from the build of an older line (raw HTML gets
      // no base); target="_self" keeps the VitePress router out, see theme/VersionSwitcher.vue
      message: 'Dual licensed under LGPL-3.0-or-later and proprietary. | <a href="/imprint.html" target="_self">Legal Notice (Imprint)</a>',
      copyright: 'Built by <a href="https://flowd.de" target="_blank" rel="noopener noreferrer">Flowd GmbH<span class="visually-hidden"> (opens in new tab)</span></a>'
    },

    search: {
      provider: 'local'
    },

    editLink
  },

  markdown: {
    theme: {
      dark: 'one-dark-pro',
      light: 'github-light'
    }
  }
})
