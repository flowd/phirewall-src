// Settings that differ between the builds of the documentation site.
//
// bin/build-docs builds every release line from its own git ref and sets these variables:
//   DOCS_BASE     path the build is served under: '/', '/0.11/', '/next/'
//   DOCS_CHANNEL  'latest'        newest release line at '/'
//                 'latest-alias'  the same line again at '/X.Y/', canonical to '/'
//                 'archived'      an older line at '/X.Y/'
//                 'next'          main, unreleased, at '/next/'
//   DOCS_VERSION  the line of the build ('0.11') or 'next'
//   DOCS_LATEST   the newest release line, for the banner text in the HTML
//   DOCS_BRANCH   branch for the "Edit this page" link; empty for a line built from a tag
//
// Without DOCS_CHANNEL the build is unversioned: served at '/', no sitemap, no robots or
// canonical tags, no banner. `pnpm dev` and `pnpm build` do that.
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { HeadConfig, SiteConfig, TransformContext } from 'vitepress'
import { pagePath, type BuildVersion, type DocsChannel } from './theme/versions.ts'

const hostname = 'https://phirewall.de'
const channels: readonly DocsChannel[] = ['latest', 'latest-alias', 'archived', 'next']

function readChannel(value: string | undefined): DocsChannel | null {
  if (value === undefined || value === '') return null
  if (!(channels as readonly string[]).includes(value)) {
    throw new Error(`DOCS_CHANNEL must be one of ${channels.join(', ')}, got '${value}'`)
  }
  return value as DocsChannel
}

const channel = readChannel(process.env.DOCS_CHANNEL)
const indexed = channel === 'latest' || channel === 'latest-alias'

export const docsBase = process.env.DOCS_BASE || '/'
if (!docsBase.startsWith('/') || !docsBase.endsWith('/')) {
  throw new Error(`DOCS_BASE must start and end with '/', got '${docsBase}'`)
}

// Unset means a plain build of the working tree, which documents main.
const branch = process.env.DOCS_BRANCH ?? 'main'

export const buildVersion: BuildVersion = {
  version: process.env.DOCS_VERSION || 'dev',
  channel,
  latest: process.env.DOCS_LATEST || null,
}

/** Site options of the build, spread into the config. */
export const versioningConfig = {
  base: docsBase,

  // Only the build at '/' is in the sitemap; the other builds have no sitemap.
  ...(channel === 'latest' ? { sitemap: { hostname } } : {}),

  transformHead({ pageData }: TransformContext): HeadConfig[] {
    if (channel === null) return []
    if (!indexed) return [['meta', { name: 'robots', content: 'noindex, follow' }]]
    if (pageData.isNotFound) return []
    // '/X.Y/' of the newest line points search engines at the same page at '/'.
    return [['link', { rel: 'canonical', href: `${hostname}/${pagePath(pageData.relativePath)}` }]]
  },

  // pages.json lists the pages of this build. The version switcher of every other build reads
  // it to link to the same page here, or to the home page if this build does not have it.
  buildEnd(site: SiteConfig): void {
    writeFileSync(join(site.outDir, 'pages.json'), JSON.stringify(site.pages.map(pagePath)))
  },
}

/** "Edit this page" on the branch the build was made from, none for a line built from a tag. */
export const editLink = branch === ''
  ? undefined
  : { pattern: `https://github.com/flowd/phirewall-src/edit/${branch}/docs-site/docs/:path` }
