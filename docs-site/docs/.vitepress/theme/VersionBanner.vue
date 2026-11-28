<script setup lang="ts">
// Banner above the navigation of an archived line and of /next/. The newest release comes from
// DOCS_LATEST at build time, so the server-rendered HTML is complete; in the browser it is
// replaced by the one in /versions.json, and the link falls back to the home page at '/' if
// that build does not have the page.
import { useData } from 'vitepress'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { loadPages, loadVersions, targetHref, type BuildVersion } from './versions'

const { page, theme } = useData()
const build = computed(() => theme.value.versioning as BuildVersion)
const shown = computed(() => build.value.channel === 'archived' || build.value.channel === 'next')

const latest = ref(build.value.latest)
const latestPages = ref<string[] | undefined>()
const href = computed(() => targetHref(page.value.relativePath, '/', latestPages.value))

// The default theme offsets the navigation, sidebar and content by --vp-layout-top-height.
// The stylesheet below sets an estimate for the server-rendered page; the observer replaces
// it with the height the text actually wraps to.
const banner = ref<HTMLElement | null>(null)
let observer: ResizeObserver | undefined

onMounted(async () => {
  if (banner.value === null) return
  observer = new ResizeObserver(([entry]) => {
    document.documentElement.style.setProperty('--vp-layout-top-height', `${entry.borderBoxSize[0].blockSize}px`)
  })
  observer.observe(banner.value)

  const file = await loadVersions()
  if (file === undefined) return
  latest.value = file.latest
  latestPages.value = await loadPages('/')
})

onBeforeUnmount(() => {
  observer?.disconnect()
  document.documentElement.style.removeProperty('--vp-layout-top-height')
})
</script>

<template>
  <div v-if="shown" ref="banner" class="VersionBanner" role="note">
    <p>
      <template v-if="build.channel === 'archived'">
        You are reading the documentation of Phirewall {{ build.version }}.
      </template>
      <template v-else>
        You are reading the documentation of the unreleased development version of Phirewall.
      </template>
      <template v-if="latest">
        The current release is {{ latest }}:
        <!-- target="_self": the page is in another build, see VersionSwitcher.vue. -->
        <a :href="href" target="_self">read this page for {{ latest }}</a>.
      </template>
    </p>
  </div>
</template>

<style>
:root:has(.VersionBanner) {
  --vp-layout-top-height: 5rem;
}

@media (min-width: 48rem) {
  :root:has(.VersionBanner) {
    --vp-layout-top-height: 2.5rem;
  }
}
</style>

<style scoped>
/* Out of the flow, at the top of the page: the default theme moves everything else down by
   --vp-layout-top-height. Below 60rem the navigation scrolls with the page, so does the banner. */
.VersionBanner {
  position: absolute;
  top: 0;
  inset-inline: 0;
  z-index: var(--vp-z-index-layout-top);
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 2.5rem;
  padding: 0.5rem 1.5rem;
  /* the soft colour is translucent: lay it over the page background, the page scrolls below */
  background: linear-gradient(var(--vp-c-warning-soft), var(--vp-c-warning-soft)), var(--vp-c-bg);
  color: var(--vp-c-text-1);
  font-size: 0.875rem;
  line-height: 1.5;
  text-align: center;
}

@media (min-width: 60rem) {
  .VersionBanner {
    position: fixed;
  }
}

.VersionBanner p {
  margin: 0;
}

.VersionBanner a {
  color: var(--vp-c-brand-1);
  font-weight: 500;
  text-decoration: underline;
  text-underline-offset: 2px;
}
</style>
