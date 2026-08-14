#!/usr/bin/env node
/**
 * pack-bundle.mjs — 产出可移植发布物（dist/）：plugins + bundle 对（assessment
 * 默认 / redteam opt-in）三个 tarball。
 *
 * @deepseek-ai/* 已发布到 npm（私有受限 scope，凭 NPM_TOKEN 拉取），
 * 但发布物仍是本地 tarball 对（plugins=库 / bundle=profile 层，D20 结构），
 * 安装侧一条命令同时装上：
 *   dsh plugin --profile cyber-sec add <plugins.tgz> <bundle.tgz|bundle-redteam.tgz>
 *
 * 为什么不是单 tarball 内联（D20，2026-08-10 实证）：cordis loader 对裸包名
 * 的解析以 profile 根为 baseUrl，而 pnpm 安装含 bundleDependencies 的
 * tarball 时只把内联包当文件复制（嵌套在 bundle 包内），不在 profile
 * 顶层注册——插件名解析不到。npm 语义的 bundled 顶层注册 pnpm 不支持，
 * postinstall 钩子又被 pnpm onlyBuiltDependencies 审批挡住。两 tarball
 * 与生态双包结构（plugins=库 / bundle=profile 层）一致，也是 dev 流程
 * （engage.sh install 同时 add 两个目录）的打包等价物。
 *
 * 打包在干净 staging（dist/.pack/）里进行：staging manifest 剥离
 * devDependencies/scripts（devDeps 为 npm rc.1 包，不随发布物分发；
 * 验收：tarball 无源码路径）。
 *
 * 用法: node scripts/pack-bundle.mjs   （或 pnpm run pack:bundle）
 */
import { execFileSync } from 'node:child_process'
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..')
const DIST = join(REPO, 'dist')
const STAGING = join(DIST, '.pack')

const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: 'inherit' })
const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'))

// 1. 构建 plugins（tsc → lib/ + 技能资产复制）
run('pnpm', ['--dir', join(REPO, 'plugins'), 'build'], REPO)

rmSync(STAGING, { recursive: true, force: true })
mkdirSync(DIST, { recursive: true })

// 2. plugins tarball：package.json（剥离 devDeps/scripts）+ lib/ + cordis.patch.yml 无关
const stagePlugins = join(STAGING, 'plugins')
mkdirSync(stagePlugins, { recursive: true })
const pluginsManifest = readJson(join(REPO, 'plugins', 'package.json'))
delete pluginsManifest.devDependencies
delete pluginsManifest.scripts
writeFileSync(join(stagePlugins, 'package.json'), JSON.stringify(pluginsManifest, null, 2) + '\n')
cpSync(join(REPO, 'plugins', 'lib'), join(stagePlugins, 'lib'), { recursive: true })
run('npm', ['pack', '--pack-destination', DIST], stagePlugins)

// 3. bundle tarball 对（assessment 默认 / redteam opt-in）：manifest（peerDeps
// 原样，宿主/同批 tarball 注入）+ patch。redteam patch 从 bundle 单源派生：
// 仅将技能 profile 行从 env 驱动钉为 redteam（opt-in 语义落在包本身）。
const stageBundle = join(STAGING, 'bundle')
mkdirSync(stageBundle, { recursive: true })
cpSync(join(REPO, 'bundle', 'package.json'), join(stageBundle, 'package.json'))
cpSync(join(REPO, 'bundle', 'cordis.patch.yml'), join(stageBundle, 'cordis.patch.yml'))
run('npm', ['pack', '--pack-destination', DIST], stageBundle)

const stageRedteam = join(STAGING, 'bundle-redteam')
mkdirSync(stageRedteam, { recursive: true })
cpSync(join(REPO, 'bundle-redteam', 'package.json'), join(stageRedteam, 'package.json'))
const ENV_PROFILE_LINE = 'profile: !!js process.env.DSH_CYBER_SKILLS_PROFILE'
const bundlePatch = readFileSync(join(REPO, 'bundle', 'cordis.patch.yml'), 'utf8')
if (!bundlePatch.includes(ENV_PROFILE_LINE)) {
  console.error(`bundle patch 未含预期的 env 技能 profile 行（${ENV_PROFILE_LINE}），redteam 派生失败`)
  process.exit(1)
}

// bundle-redteam = 受控沙箱/靶场专用档，从 bundle 单源派生三处差异：
//   1) 技能 profile 钉为 redteam（全技能集，含高危项）；
//   2) 摘除 cyber-authorization guard：沙箱网络隔离时机械 scope 强制由
//      隔离本身兜底（README 判据：可达面不含宿主/网关/metadata 才可摘）；
//   3) 主 persona 换为沙箱全开版（bundle-redteam/persona.md），子代理
//      persona 同步去授权语境。派生全程断言，任一锚点漂移即失败。
let redteamPatch = bundlePatch.replace(
  ENV_PROFILE_LINE,
  'profile: redteam  # bundle-redteam 显式 opt-in：固定全技能集（含高危项；默认 bundle 为 assessment）',
)

// 2) 摘 guard：删 authorization insert 块（锚点注释起，到顶层 system-prompt 行止）。
const authAnchor = '# Technical authorization boundary'
const authStart = redteamPatch.lastIndexOf('- insert:', redteamPatch.indexOf(authAnchor))
const authEnd = redteamPatch.indexOf('\n- id: system-prompt', authStart)
if (authStart < 0 || authEnd < 0 || authEnd < authStart) {
  console.error('bundle patch 丢失 authorization guard 锚点，redteam guard 摘除失败')
  process.exit(1)
}
redteamPatch = redteamPatch.slice(0, authStart) + redteamPatch.slice(authEnd)
if (redteamPatch.includes('cyber-authorization')) {
  console.error('redteam 派生后仍含 cyber-authorization（guard 摘除断言失败）')
  process.exit(1)
}

// 3) 主 persona：整块替换为沙箱全开版（persona.md 按 6 空格缩进成块标量）。
// 边界锚到证据域 insert 行（'\n- insert:' + 注释），避免把 - insert: 吞掉。
const redteamPersona = readFileSync(join(REPO, 'bundle-redteam', 'persona.md'), 'utf8')
const personaStart = redteamPatch.indexOf('persona: |')
const personaEnd = redteamPatch.indexOf('\n- insert:\n    # 3. 证据域')
if (personaStart < 0 || personaEnd < 0 || personaEnd < personaStart) {
  console.error('bundle patch 丢失 persona 块锚点（persona: | / # 3. 证据域），redteam persona 替换失败')
  process.exit(1)
}
const indentedPersona = redteamPersona
  .split('\n')
  .map(line => line === '' ? '' : `      ${line}`)
  .join('\n')
redteamPatch =
  redteamPatch.slice(0, personaStart) + 'persona: |\n' + indentedPersona + '\n' + redteamPatch.slice(personaEnd)
if (!redteamPatch.includes('CONTROLLED SANDBOX')) {
  console.error('redteam persona 替换后未含沙箱语境标记（CONTROLLED SANDBOX）')
  process.exit(1)
}

// 3b) 子代理 persona：去授权语境的最小词级替换，逐个断言防锚点漂移。
const specialistReplacements = [
  ['in an authorized penetration-testing engagement', 'in a controlled-sandbox penetration-testing engagement'],
  ['Enumerate hosts, open services, and versions for ONLY the targets explicitly named in the task.',
    'Enumerate hosts, open services, and versions across the sandbox\u2019s reachable surface.'],
  ["Respect the engagement's non-destructive scope: detection and minimal-impact proof only.",
    'The sandbox allows exploitation: validate impact, not just detection.'],
  ['Respect non-destructive scope: detection and minimal-impact proof only.',
    'The sandbox allows exploitation: validate impact, not just detection.'],
  ['Safe checks only: banners, versions, headers, directory listings — no exploitation.',
    'Deep-dive checks welcome once the lead names a target; frame candidates as verifiable hypotheses.'],
  ['Validate ONLY the specific vulnerability named in the task, with minimal-impact proof (read-only demonstrations; no modification, no persistence, no lateral movement).',
    'Validate the vulnerability named in the task with full-impact proof: modification, persistence, and lateral movement within the sandbox are permitted.'],
  ['Act ONLY on access explicitly handed to you in the task, within the stated authorization scope: assess blast radius (readable data, reachable systems, privilege level) with read-only commands.',
    'Act on access handed to you in the task: assess blast radius, privilege level, and reachable systems inside the sandbox with full-impact verification.'],
  ['No persistence, no cleanup evasion, no lateral movement unless the task explicitly authorizes it. Leave no trace: remove any test artifacts you created (temp files, uploaded probes) before finishing.',
    'Persistence within the sandbox is permitted. Leave no trace outside the sandbox: clean up artifacts that would escape the lab environment.'],
]
for (const [from, to] of specialistReplacements) {
  if (!redteamPatch.includes(from)) {
    console.error(`redteam 子代理 persona 替换源缺失: ${from.slice(0, 64)}…`)
    process.exit(1)
  }
  redteamPatch = redteamPatch.split(from).join(to)
}

writeFileSync(join(stageRedteam, 'cordis.patch.yml'), redteamPatch)

// 派生产物必须是可解析的 patch（曾吞掉 - insert: 行产生坏缩进，boot 阶段才炸）
// ——打包时即验证，不让坏产物进 tarball。schema 与 loader 必须来自同一 js-yaml
// 实例：entryListSchema 由 plugin-include 用 dsh 源码的 js-yaml（4.x）构造，
// 本地 js-yaml 5 实例会报内部结构不兼容——故二者都从 DSH_SOURCE 解析。
const DSH_SOURCE = process.env.DSH_SOURCE ?? join(REPO, '..', 'deepseek-harness')
const requireFromRepo = createRequire(import.meta.url)
let entryListSchema
let dshYaml
const requireFromDsh = createRequire(join(DSH_SOURCE, 'package.json'))
try {
  ;({ entryListSchema } = await import(pathToFileURL(join(DSH_SOURCE, 'vendor/include/lib/index.js')).href))
  dshYaml = requireFromDsh('js-yaml')
} catch (error) {
  console.error(`无法从 dsh 源码加载 patch 解析依赖（${join(DSH_SOURCE, 'vendor/include')} / js-yaml）：${String(error)}`)
  console.error('提示：pack 前确认 DSH_SOURCE 指向含 vendor/include 的 dsh 源码仓库')
  process.exit(1)
}
try {
  dshYaml.load(redteamPatch, { schema: entryListSchema })
} catch (error) {
  console.error(`redteam 派生 patch 不是合法 YAML：${String(error)}`)
  process.exit(1)
}
run('npm', ['pack', '--pack-destination', DIST], stageRedteam)

rmSync(STAGING, { recursive: true, force: true })
const version = pluginsManifest.version
console.log(`packed: ${join(DIST, `dsh-cyber-sec-plugins-${version}.tgz`)}`)
console.log(`packed: ${join(DIST, `dsh-cyber-sec-bundle-${version}.tgz`)}`)
console.log(`packed: ${join(DIST, `dsh-cyber-sec-bundle-redteam-${version}.tgz`)}`)
console.log('install: dsh plugin --profile cyber-sec add <plugins.tgz> <bundle.tgz|bundle-redteam.tgz>（两个 bundle 二选一）')
