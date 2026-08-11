/**
 * cyber-skills：把随插件打包的技能包（skills/<名>/SKILL.md，CyberStrikeAI 移植，
 * 见 ./skills/NOTICE.md）注册进 `ctx.skills`。路径解析自插件自身位置
 * （import.meta.url），cordis.yml 无需出现任何绝对路径——这是 bundle 化的
 * 前提：插件装进任何 profile 都能自带技能目录。
 * @module cyber-skills
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type {} from '@deepseek-ai/dsh-skill'

export const name = 'cyber-skills'
export const inject = ['skills']

/** 默认 assessment 只暴露评估所需技能；redteam 是显式 opt-in。 */
export interface Config {
  profile?: 'assessment' | 'redteam'
}
/** Schemastery validation for {@link Config}. */
export const Config: z<Config> = z.object({
  profile: z.union(['assessment', 'redteam'] as const).default('assessment'),
})

const SKILLS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'skills')

/**
 * 最小 frontmatter 解析：`---` 块内的 name 与 description（普通单行或
 * `>-`/`>` 折叠标量），正文为块后内容。打包技能是我们自己的文件，
 * 形态已知；非法形态直接跳过该文件（load 时 fail loud 的反面：一个坏
 * 技能不应拖垮整个组合启动——注册处只警告）。
 */
function parseSkill(raw: string): { name?: string; description?: string; body: string } {
  const match = raw.match(/^---\n([\s\S]*?)\n---\n?([\s\S]*)$/)
  if (match === null) return { body: raw }
  const front = match[1] ?? ''
  const body = match[2] ?? ''
  const fields: { name?: string; description?: string } = {}
  const lines = front.split('\n')
  for (let index = 0; index < lines.length; index += 1) {
    const keyMatch = lines[index]?.match(/^(name|description):\s*(.*)$/)
    if (keyMatch === null || keyMatch === undefined) continue
    const key = keyMatch[1] as 'name' | 'description'
    let value = keyMatch[2] ?? ''
    if (value === '>-' || value === '>') {
      const folded: string[] = []
      while (index + 1 < lines.length && /^\s+\S/.test(lines[index + 1] ?? '')) {
        index += 1
        folded.push((lines[index] ?? '').trim())
      }
      value = folded.join(' ')
    }
    fields[key] = value
  }
  return { ...fields, body }
}

/** assessment 默认集合；利用、后渗透、隐蔽、无限范围和硬件类技能须 opt-in。 */
const ASSESSMENT_SKILLS = new Set([
  'attack-surface-recon',
  'capability-primitive-search',
  'component-vuln-intel',
  'pentest-blackboard',
  'pentest-output-standards',
  'pentest-verification',
  'source-code-hunting',
  'web-attack-methods',
])

/** 挂载即注册：扫描打包目录，按风险 profile 过滤技能。 */
export function apply(ctx: Context, config: Config = {}): void {
  const profile = config.profile ?? 'assessment'
  if (!existsSync(SKILLS_DIR)) {
    throw new Error(`cyber-skills: bundled skills directory missing: ${SKILLS_DIR}`)
  }
  for (const entry of readdirSync(SKILLS_DIR, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue
    if (profile === 'assessment' && !ASSESSMENT_SKILLS.has(entry.name)) continue
    const path = join(SKILLS_DIR, entry.name, 'SKILL.md')
    if (!existsSync(path)) continue
    const skill = parseSkill(readFileSync(path, 'utf8'))
    ctx.skills.register({
      name: skill.name ?? entry.name,
      description: skill.description ?? '',
      source: 'bundled',
      content: skill.body,
      path,
    })
  }
}
