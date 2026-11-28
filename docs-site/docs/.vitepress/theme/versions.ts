// Types and helpers shared by the config (versioning.ts) and the theme. No imports: the
// config loads this module in Node, the theme in the browser.

export type DocsChannel = 'latest' | 'latest-alias' | 'archived' | 'next'

/** What the theme knows about the build, from themeConfig.versioning. */
export interface BuildVersion {
  /** Line of the build ('0.11'), 'next', or 'dev' for an unversioned build. */
  version: string
  /** null for an unversioned build (no DOCS_CHANNEL). */
  channel: DocsChannel | null
  /** Newest release line at build time, for the server-rendered banner. */
  latest: string | null
}

/** One entry of /versions.json. */
export interface VersionEntry {
  /** Line ('0.12') or 'next'. */
  version: string
  /** Path the build is served under: '/', '/0.11/', '/next/'. */
  path: string
  label: string
}

/** /versions.json, written by bin/build-docs. */
export interface VersionsFile {
  latest: string
  versions: VersionEntry[]
}

/** URL path of a page relative to the base, as in pages.json: 'index.md' -> '', 'faq.md' -> 'faq.html'. */
export function pagePath(relativePath: string): string {
  return relativePath.replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '.html')
}

/** The same page in the build at versionPath if it has it, otherwise that build's home page. */
export function targetHref(relativePath: string, versionPath: string, pagesThere: readonly string[] | undefined): string {
  const page = pagePath(relativePath)
  return pagesThere === undefined || pagesThere.includes(page) ? versionPath + page : versionPath
}

async function fetchJson<T>(url: string): Promise<T | undefined> {
  try {
    const response = await fetch(url)
    return response.ok ? ((await response.json()) as T) : undefined
  } catch {
    return undefined
  }
}

// One request per file and page load, shared by the switcher in the navigation bar, the one
// in the mobile navigation screen and the banner.
let versionsFile: Promise<VersionsFile | undefined> | undefined
const pageLists = new Map<string, Promise<string[] | undefined>>()

/**
 * /versions.json from the root of the site, not from the base of this build. It is fetched
 * at run time because bin/build-docs writes it when it assembles the builds: a build of an
 * old line then lists the versions that are online today, not those of the day it was built.
 */
export function loadVersions(): Promise<VersionsFile | undefined> {
  versionsFile ??= fetchJson<VersionsFile>('/versions.json')
  return versionsFile
}

/** pages.json of the build at versionPath; undefined if it cannot be fetched. */
export function loadPages(versionPath: string): Promise<string[] | undefined> {
  let pages = pageLists.get(versionPath)
  if (pages === undefined) {
    pages = fetchJson<string[]>(`${versionPath}pages.json`)
    pageLists.set(versionPath, pages)
  }
  return pages
}
