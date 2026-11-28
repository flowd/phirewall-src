<script setup>
import DefaultTheme from 'vitepress/theme'
import ServicesBanner from './ServicesBanner.vue'
import VersionBanner from './VersionBanner.vue'
import VersionSwitcher from './VersionSwitcher.vue'
import { useData } from 'vitepress'

const { Layout } = DefaultTheme
const { frontmatter } = useData()
</script>

<template>
  <Layout>
    <template #layout-top>
      <VersionBanner />
    </template>
    <template #nav-bar-content-after>
      <VersionSwitcher />
    </template>
    <template #nav-screen-content-after>
      <VersionSwitcher screen />
    </template>
    <template #doc-after>
      <ServicesBanner v-if="frontmatter.layout !== 'home'" />
    </template>
  </Layout>
</template>
