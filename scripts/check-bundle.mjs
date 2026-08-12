#!/usr/bin/env node
/** Static bundle contract; packed-tarball boot remains a release-time check. */

import { readFileSync } from 'node:fs'

const patch = readFileSync(new URL('../bundle/cordis.patch.yml', import.meta.url), 'utf8')
const packageJson = JSON.parse(readFileSync(new URL('../bundle/package.json', import.meta.url), 'utf8'))

if (/\/Users\/|[A-Za-z]:\\/.test(patch)) throw new Error('bundle patch contains a developer absolute path')
for (const name of [
  '@dsh-cyber-sec/plugins/cyber-bash-container',
  '@dsh-cyber-sec/plugins/cyber-authorization',
  '@dsh-cyber-sec/plugins/cyber-evidence',
  '@dsh-cyber-sec/plugins/cyber-skills',
  '@dsh-cyber-sec/plugins/cyber-tools',
]) {
  if (!patch.includes(name)) throw new Error(`bundle patch is missing ${name}`)
}
const pluginsVersion = JSON.parse(readFileSync(new URL('../plugins/package.json', import.meta.url), 'utf8')).version
if (packageJson.peerDependencies?.['@dsh-cyber-sec/plugins'] !== pluginsVersion) {
  throw new Error('bundle must declare the plugins package as a peer pinned to its version (packed-tarball install adds both)')
}
if (packageJson.dependencies?.['@dsh-cyber-sec/plugins'] !== undefined) {
  throw new Error('plugins must NOT be a plain dependency: registry-less file: specs break packed installs (D20)')
}
for (const host of ['@deepseek-ai/dsh-code-runtime-worker', '@deepseek-ai/dsh-headless', '@deepseek-ai/dsh-tool-subagent']) {
  if (packageJson.peerDependencies?.[host] === undefined) throw new Error(`missing host-injected peer ${host}`)
  if (packageJson.dependencies?.[host] !== undefined) throw new Error(`${host} must be a peer, not a dependency — 宿主注入契约（D20），host 侧由 dsh 安装提供`)
}

// redteam bundle（opt-in）：与 bundle 同 peer 契约，patch 由 pack 脚本从
// bundle 单源派生（此处只能校验清单与源 patch 的可派生性）。
const redteamJson = JSON.parse(readFileSync(new URL('../bundle-redteam/package.json', import.meta.url), 'utf8'))
if (redteamJson.name !== '@dsh-cyber-sec/bundle-redteam') throw new Error('bundle-redteam package name mismatch')
for (const [name, range] of Object.entries(packageJson.peerDependencies ?? {})) {
  if (redteamJson.peerDependencies?.[name] !== range) throw new Error(`bundle-redteam peer ${name} drifted from bundle`)
}
const ENV_PROFILE_LINE = 'profile: !!js process.env.DSH_CYBER_SKILLS_PROFILE'
if (!patch.includes(ENV_PROFILE_LINE)) {
  throw new Error('bundle patch lost the env-driven skills profile line — bundle-redteam derivation (pack-bundle.mjs) would break')
}
// redteam 档的另两个派生锚点：guard 摘除边界与 persona 替换边界。
if (!patch.includes('# Technical authorization boundary')) {
  throw new Error('bundle patch lost the authorization guard anchor — bundle-redteam guard removal (pack-bundle.mjs) would break')
}
if (!patch.includes('# 3. 证据域')) {
  throw new Error('bundle patch lost the persona block end anchor — bundle-redteam persona swap would break')
}
// redteam 全开 persona 资产：必须声明沙箱语境、不得携带 assessment 的硬 scope 约束。
const redteamPersona = readFileSync(new URL('../bundle-redteam/persona.md', import.meta.url), 'utf8')
if (!/CONTROLLED SANDBOX/i.test(redteamPersona)) {
  throw new Error('bundle-redteam/persona.md must declare the controlled-sandbox context (CONTROLLED SANDBOX)')
}
if (/authorization scope is a hard constraint/i.test(redteamPersona)) {
  throw new Error('bundle-redteam/persona.md must not carry the assessment authorization-scope hard constraint')
}

console.log('bundle contract check passed: package-name plugin entries, peer-pinned plugins, host-injected dsh peers, redteam derivable, no developer absolute paths')
