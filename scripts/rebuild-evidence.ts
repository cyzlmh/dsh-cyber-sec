#!/usr/bin/env node
/**
 * rebuild-evidence — 从会话日志重放 `evidence/record` 事件，重建 SQLite 证据库。
 *
 * D11 不变量的验证工具：证据库 = 会话日志的物化视图。日志是唯一事实源；
 * 库损坏/丢失时本脚本可从任意 engagement 的 .sessions 根目录完整重建。
 *
 * 用法（cwd = dsh 源码仓库，与探针同一启动方式）：
 *   node --import tsx/esm scripts/rebuild-evidence.ts \
 *     --sessions <engagement>/.sessions --out /tmp/rebuilt.db \
 *     [--root main-session-<id>]
 *
 * 依赖 zstd CLI（会话日志为 session.jsonl.zstd）。事件按负载里的存储分配
 * id 全局排序——id 来自共享的活库，天然是跨会话的全局顺序。
 * created_at 随负载携带（插件 2026-08-09 起）；更早的事件缺该字段时以事件
 * time 合成（形状一致，值是近似）。
 *
 * --root：会话根目录可能混有多场 engagement（probe 目录反复用；产品布局
 * 一场一目录则无此问题）。指定主会话 id 后只重放其血缘——每个日志首行
 * session 头事件携带 parentSession，向上走到根。
 * 同一 id 出现多次（投影副本/血缘混杂）时内容必须一致，否则拒绝重建。
 */

import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ensureEvidenceSchema, insertStoredFact } from '../plugins/cyber-evidence/index.ts'

/** JSONL 会话事件信封里我们关心的最小形状。 */
interface Envelope {
  type?: string
  time?: number
  id?: string
  parentSession?: string
  data?: { fact?: Record<string, unknown> & { id: number; created_at?: string } }
}

function parseArgs(argv: string[]): { sessions: string; out: string; root?: string } {
  const args = new Map<string, string>()
  for (let index = 2; index < argv.length - 1; index += 1) {
    if (argv[index].startsWith('--')) args.set(argv[index].slice(2), argv[index + 1])
  }
  const sessions = args.get('sessions')
  const out = args.get('out')
  if (sessions === undefined || out === undefined) {
    throw new Error('usage: rebuild-evidence.ts --sessions <dir> --out <db-path> [--root <main-session-id>]')
  }
  return { sessions, out, root: args.get('root') }
}

/** 递归收集会话日志文件（zstd 优先，纯 jsonl 兜底）。 */
function collectLogs(root: string): string[] {
  const found: string[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir)) {
      const path = join(dir, entry)
      if (statSync(path).isDirectory()) walk(path)
      else if (entry === 'session.jsonl.zstd' || entry === 'session.jsonl') found.push(path)
    }
  }
  walk(root)
  return found.sort()
}

function readLog(path: string): string {
  if (path.endsWith('.zstd')) {
    return execFileSync('zstd', ['-dc', path], { maxBuffer: 512 * 1024 * 1024 }).toString('utf8')
  }
  return readFileSync(path, 'utf8')
}

const { sessions, out, root } = parseArgs(process.argv)
if (existsSync(out)) {
  throw new Error(`refusing to overwrite existing database: ${out}`)
}

/** 血缘过滤：root 的子孙会话（含自身）集合；未指定 root 时全部纳入。 */
function lineageRoots(logs: { content: string }[]): Set<string> | undefined {
  if (root === undefined) return undefined
  const parent = new Map<string, string | undefined>()
  for (const { content } of logs) {
    const header = JSON.parse(content.split('\n', 1)[0]) as Envelope
    if (header.type === 'session' && header.id !== undefined) {
      parent.set(header.id, header.parentSession)
    }
  }
  const roots = new Set<string>()
  for (const id of parent.keys()) {
    // 向上走到最高已知祖先；parentSession 指向未收录会话时停在该未知 id。
    let top = id
    while (parent.has(top)) {
      const next = parent.get(top)
      if (next === undefined) break
      top = next
    }
    if (top === root) roots.add(id)
  }
  if (roots.size === 0) throw new Error(`no session found under lineage root: ${root}`)
  return roots
}

const logs = collectLogs(sessions).map(path => ({ path, content: readLog(path) }))
const lineage = lineageRoots(logs)

const byId = new Map<number, { fact: Record<string, unknown>; source: string }>()
let files = 0
for (const { path: log, content } of logs) {
  const lines = content.split('\n')
  const header = JSON.parse(lines[0]) as Envelope
  if (lineage !== undefined && (header.id === undefined || !lineage.has(header.id))) continue
  files += 1
  for (const line of lines) {
    if (!line.includes('evidence/record')) continue
    const event = JSON.parse(line) as Envelope
    const fact = event.data?.fact
    if (event.type !== 'evidence/record' || fact === undefined) continue
    // 早期事件负载无 created_at：以事件 time 合成同形状近似值。
    const createdAt = fact.created_at ?? new Date(event.time ?? 0).toISOString()
    const stored = { ...fact, created_at: createdAt }
    const existing = byId.get(fact.id)
    if (existing !== undefined) {
      // 同 id 重复（投影副本是常态）：内容必须一致，否则血缘混杂，拒绝重建。
      if (JSON.stringify(existing.fact) !== JSON.stringify(stored)) {
        throw new Error(`conflicting facts for id #${fact.id}: ${existing.source} vs ${log}`)
      }
      continue
    }
    byId.set(fact.id, { fact: stored, source: log })
  }
}
const facts = [...byId.values()].map(entry => entry.fact)
  .sort((left, right) => (left.id as number) - (right.id as number))

const db = new DatabaseSync(out)
ensureEvidenceSchema(db)
for (const fact of facts) {
  insertStoredFact(db, fact as Parameters<typeof insertStoredFact>[1])
}
db.close()

console.log(`rebuilt ${facts.length} facts from ${files} session log(s) -> ${out}`)
if (facts.length > 0) console.log(`id range: #${facts[0].id} .. #${facts[facts.length - 1].id}`)
