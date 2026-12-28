import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { readFileSync } from 'node:fs';
import focusableCodeBlocks from './plugins/focusable-code-blocks.mjs';

const version = process.env.LASA_DOCS_VERSION;
if (version && !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(version)) {
  throw new Error('LASA_DOCS_VERSION must be a stable release number.');
}
const base = version ? `/${version}/` : '/';

export default defineConfig({
  site: 'https://lasa.secureobs.com',
  base,
  trailingSlash: 'always',
  publicDir: '../.build/docs-public',
  integrations: [starlight({
    title: 'LASA',
    description: 'Install LASA, scan a Linux, Windows, or macOS system, and review the findings and collection coverage.',
    disable404Route: true,
    head: [{ tag: 'script', content: readFileSync(new URL('./src/os-select.js', import.meta.url), 'utf8') }],
    logo: { src: './src/assets/logo.svg', replacesTitle: false },
    favicon: '/assets/logo.svg',
    customCss: ['./src/styles/custom.css'],
    expressiveCode: { plugins: [focusableCodeBlocks()] },
    social: [{ icon: 'github', label: 'Source code', href: 'https://github.com/jasonachkar/lasa' }],
    components: {
      Header: './src/components/Header.astro',
      Hero: './src/components/Hero.astro',
      MarkdownContent: './src/components/MarkdownContent.astro',
      Search: './src/components/Search.astro',
      SocialIcons: './src/components/SocialIcons.astro',
    },
    sidebar: [
      { label: 'Start here', items: [
        { label: 'Welcome', slug: 'index' },
        { label: 'Product guide', slug: 'product-guide' },
        { label: 'Install LASA', slug: 'installation' },
      ] },
      { label: 'Scanning', items: [
        { label: 'Standard scan', slug: 'standard-scan' },
        { label: 'Deep scan', slug: 'deep-scan' },
        { label: 'Container scan', slug: 'container-scan' },
        { label: 'Windows security', slug: 'windows-security' },
        { label: 'macOS security', slug: 'macos-security' },
        { label: 'WSL security', slug: 'wsl-security' },
        { label: 'Runtime sensor', slug: 'runtime-sensor' },
        { label: 'Network security', slug: 'network-security' },
        { label: 'Device integrations', slug: 'device-integrations' },
        { label: 'Custom scan configuration', slug: 'custom-scan-configuration' },
      ] },
      { label: 'Security assessment', items: [
        { label: 'Assessment & strict verdicts', slug: 'security-assessment' },
        { label: 'Baselines & custom policies', slug: 'baselines' },
        { label: 'Security control catalog', slug: 'control-catalog' },
        { label: 'Offline vulnerability scanning', slug: 'vulnerability-scanning' },
      ] },
      { label: 'Investigating findings', items: [
        { label: 'Understanding findings', slug: 'results' },
        { label: 'Interactive explorer', slug: 'interactive-explorer' },
        { label: 'Attack-path visualization', slug: 'attack-path-visualization' },
        { label: 'Risk scoring', slug: 'risk-scoring' },
        { label: 'Evidence and explanations', slug: 'evidence-and-explanations' },
        { label: 'Comparing snapshots', slug: 'comparing-snapshots' },
        { label: 'Exporting reports', slug: 'exporting-reports' },
      ] },
      { label: 'Operate and extend', items: [
        { label: 'CLI reference', slug: 'cli-reference' },
        { label: 'Operate and deploy', slug: 'operations' },
        { label: 'Fleet operations', slug: 'fleet-operations' },
        { label: 'Write custom rules', slug: 'custom-rules' },
        { label: 'Troubleshoot', slug: 'troubleshooting' },
      ] },
      { label: 'Trust and scope', collapsed: true, items: [
        { label: 'Collection, access and privacy', slug: 'data-and-privacy' },
        { label: 'Compatibility and limits', slug: 'compatibility' },
        { label: 'SecureObs and local exports', slug: 'secureobs' },
      ] },
    ],
  })],
});
