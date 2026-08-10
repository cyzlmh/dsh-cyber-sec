#!/usr/bin/env node
/**
 * pack-bundle.mjs — 产出可移植发布物（dist/）：plugins + bundle 对（assessment
 * 默认 / redteam opt-in）三个 tarball。
 *
 * 生态无 registry（@deepseek-ai/* 不在公共 npm，plugins 包也未发布），
 * 所以发布物是本地 tarball 对，安装侧一条命令同时装上：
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
 * 打包在干净 staging（dist/.pack/）里进行：plugins 的 node_modules 全是
 * 指向本机 staging 源码的 link: devDeps，直接打包会把机器路径带进 tarball
 * （验收：tarball 无源码路径）；staging manifest 剥离
 * devDependencies/scripts。
 *
 * 用法: node scripts/pack-bundle.mjs   （或 pnpm run pack:bundle）
 */
import { execFileSync } from 'node:child_process'
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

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
writeFileSync(
  join(stageRedteam, 'cordis.patch.yml'),
  bundlePatch.replace(
    ENV_PROFILE_LINE,
    'profile: redteam  # bundle-redteam 显式 opt-in：固定全技能集（含高危项；默认 bundle 为 assessment）',
  ),
)
run('npm', ['pack', '--pack-destination', DIST], stageRedteam)

rmSync(STAGING, { recursive: true, force: true })
const version = pluginsManifest.version
console.log(`packed: ${join(DIST, `dsh-cyber-sec-plugins-${version}.tgz`)}`)
console.log(`packed: ${join(DIST, `dsh-cyber-sec-bundle-${version}.tgz`)}`)
console.log(`packed: ${join(DIST, `dsh-cyber-sec-bundle-redteam-${version}.tgz`)}`)
console.log('install: dsh plugin --profile cyber-sec add <plugins.tgz> <bundle.tgz|bundle-redteam.tgz>（两个 bundle 二选一）')
