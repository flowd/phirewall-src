<script setup lang="ts">
// Version switcher: in the navigation bar (a <details> menu) and, with `screen`, in the mobile
// navigation screen (a plain list). The server-rendered HTML lists only the version of this
// build and "All releases", which is what remains if JavaScript is off or /versions.json
// cannot be fetched; the other versions are added in the browser.
import { useData, useRoute } from 'vitepress'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { loadPages, loadVersions, pagePath, targetHref, type BuildVersion, type VersionEntry } from './versions'

defineProps<{ screen?: boolean }>()

const { page, site, theme } = useData()
const route = useRoute()
const build = computed(() => theme.value.versioning as BuildVersion)

const versions = ref<VersionEntry[] | null>(null)
const pages = ref<Record<string, string[] | undefined>>({})

const links = computed(() => {
  if (versions.value === null) {
    const href = site.value.base + pagePath(page.value.relativePath)
    return [{ version: build.value.version, label: build.value.version, href, current: true }]
  }
  return versions.value.map((entry) => ({
    version: entry.version,
    label: entry.label,
    href: targetHref(page.value.relativePath, entry.path, pages.value[entry.path]),
    current: entry.version === build.value.version,
  }))
})

const menu = ref<HTMLDetailsElement | null>(null)
const summary = ref<HTMLElement | null>(null)

function close(returnFocus = false): void {
  if (menu.value?.open !== true) return
  menu.value.open = false
  if (returnFocus) summary.value?.focus()
}

function onDocumentClick(event: MouseEvent): void {
  if (menu.value !== null && !menu.value.contains(event.target as Node)) close()
}

function onFocusOut(event: FocusEvent): void {
  if (menu.value !== null && !menu.value.contains(event.relatedTarget as Node | null)) close()
}

onMounted(async () => {
  document.addEventListener('click', onDocumentClick)
  const file = await loadVersions()
  if (file === undefined) return
  versions.value = file.versions
  await Promise.all(file.versions.map(async (entry) => {
    pages.value[entry.path] = await loadPages(entry.path)
  }))
})

onBeforeUnmount(() => document.removeEventListener('click', onDocumentClick))

watch(() => route.path, () => close())
</script>

<template>
  <nav class="VersionSwitcher" :class="{ screen }" aria-label="Documentation version">
    <!--
      Every link to a version has target="_self": the VitePress router handles each same-origin
      link itself and would look the page up in this build. A link with a target attribute is
      left to the browser, which loads the page of the other build.
    -->
    <template v-if="screen">
      <p class="title">Version {{ build.version }}</p>
      <ul class="list">
        <li v-for="link in links" :key="link.version">
          <a :href="link.href" target="_self" :aria-current="link.current ? 'page' : undefined">{{ link.label }}</a>
        </li>
        <li>
          <a href="https://github.com/flowd/phirewall/releases" target="_blank" rel="noopener noreferrer">All releases<span class="visually-hidden"> (opens in new tab)</span></a>
        </li>
      </ul>
    </template>
    <details v-else ref="menu" class="menu" @keydown.esc="close(true)" @focusout="onFocusOut">
      <summary ref="summary" class="button">
        <span class="visually-hidden">Version </span>{{ build.version }}
        <span class="vpi-chevron-down chevron" aria-hidden="true" />
      </summary>
      <ul class="list panel">
        <li v-for="link in links" :key="link.version">
          <a :href="link.href" target="_self" :aria-current="link.current ? 'page' : undefined">{{ link.label }}</a>
        </li>
        <li class="separated">
          <a href="https://github.com/flowd/phirewall/releases" target="_blank" rel="noopener noreferrer">All releases<span class="visually-hidden"> (opens in new tab)</span></a>
        </li>
      </ul>
    </details>
  </nav>
</template>

<style scoped>
.VersionSwitcher:not(.screen) {
  display: none;
  position: relative;
  margin-inline-start: 0.5rem;
  pointer-events: auto;
}

@media (min-width: 48rem) {
  .VersionSwitcher:not(.screen) {
    display: flex;
    align-items: center;
  }
}

.button {
  display: flex;
  align-items: center;
  gap: 0.25rem;
  padding: 0 0.75rem;
  height: var(--vp-nav-height);
  font-size: 0.875rem;
  font-weight: 500;
  color: var(--vp-c-text-1);
  cursor: pointer;
  list-style: none;
}

.button::-webkit-details-marker {
  display: none;
}

.button:hover,
.menu[open] > .button {
  color: var(--vp-c-text-2);
}

.chevron {
  width: 0.875rem;
  height: 0.875rem;
}

.list {
  margin: 0;
  padding: 0;
  list-style: none;
}

.panel {
  position: absolute;
  top: calc(var(--vp-nav-height) - 0.75rem);
  inset-inline-end: 0;
  min-width: 12rem;
  padding: 0.75rem;
  border: 1px solid var(--vp-c-divider);
  border-radius: 0.75rem;
  background-color: var(--vp-c-bg-elv);
  box-shadow: var(--vp-shadow-3);
}

.panel a {
  display: block;
  padding: 0 0.75rem;
  border-radius: 0.375rem;
  line-height: 2rem;
  font-size: 0.875rem;
  font-weight: 500;
  color: var(--vp-c-text-1);
  white-space: nowrap;
}

.panel a:hover {
  background-color: var(--vp-c-default-soft);
  color: var(--vp-c-brand-1);
}

.panel .separated {
  margin-top: 0.5rem;
  padding-top: 0.5rem;
  border-top: 1px solid var(--vp-c-divider);
}

.screen {
  margin-top: 1.5rem;
  padding-top: 1rem;
  border-top: 1px solid var(--vp-c-divider);
}

.screen .title {
  margin: 0;
  line-height: 2rem;
  font-size: 0.875rem;
  font-weight: 600;
  color: var(--vp-c-text-1);
}

.screen a {
  display: block;
  padding-inline-start: 0.75rem;
  line-height: 2rem;
  font-size: 0.875rem;
  color: var(--vp-c-text-2);
}

.screen a:hover {
  color: var(--vp-c-brand-1);
}

a[aria-current='page'] {
  color: var(--vp-c-brand-1);
}
</style>
