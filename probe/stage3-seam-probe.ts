/**
 * 阶段 3 seam 级探针：证据域（无 LLM，直接断言插件行为）。
 *
 * 组合：裸 cordis Context + dsh-session + dsh-system-prompt + dsh-tools + cyber-evidence，
 * 验证点（docs/roadmap.md 阶段 3）：
 *  1. 工具注册：record_evidence / search_evidence 进入 ctx.tools
 *  2. 记录 → FTS 检索 roundtrip（含 kind 过滤、空命中）
 *  3. FTS 短语安全：含引号/MATCH 特殊符的查询不抛错
 *  4. 黑板：记录前不贡献内容，记录后 assemble 含快照
 *  5. 持久化：关闭重开同一路径，数据仍在
 *  6. 输出 schema 边界：NULL severity/host 不违反 schema（归一化为 absent）
 *
 * record_evidence 的完整事实经标准 tool/result.meta 提交；SQLite 监听该
 * session/event 后物化。末尾用同一日志 seed 一座空库，验证恢复与重建。
 *
 * Run（自包含：dsh 依赖解析到 plugins/node_modules，经 probe/tsconfig.json paths）：
 *   cd plugins && TSX_TSCONFIG_PATH=../probe/tsconfig.json node --import tsx/esm ../probe/stage3-seam-probe.ts
 */

import assert from 'node:assert/strict'
import { renderReport } from '../plugins/cyber-evidence/index.ts'
import { execFileSync } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { Context } from '@deepseek-ai/cordis'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import ToolRegistry from '@deepseek-ai/dsh-tools'
import SessionStore, { SessionId } from '@deepseek-ai/dsh-session'
import { CallId, createToolResultMessage } from '@deepseek-ai/dsh-llm'
import EvidenceService from '../plugins/cyber-evidence/index.ts'

const DB = '/tmp/dsh-cyber-sec-stage3/evidence.db'
const REBUILT_DB = '/tmp/dsh-cyber-sec-stage3/rebuilt.db'
const LATE_MOUNT_DB = '/tmp/dsh-cyber-sec-stage3/late-mount.db'
const SCRIPT_DB = '/tmp/dsh-cyber-sec-stage3/rebuilt-by-script.db'
rmSync('/tmp/dsh-cyber-sec-stage3', { recursive: true, force: true })

const ctx = new Context()
await ctx.plugin(SessionStore)
await ctx.plugin(SystemPrompt)
await ctx.plugin(ToolRegistry)
await ctx.plugin(EvidenceService, { path: DB, blackboardLimit: 5 })
const session = ctx.sessions.create(SessionId('stage3-recording'))
let turn = 0

/** 经 registry 派发；写工具同时模拟 agent-loop 的标准 tool/result 提交。 */
async function call(name: string, args: unknown) {
  const callId = CallId(`probe-${Math.random().toString(36).slice(2)}`)
  const recording = name === 'record_evidence'
  let callSeq: number | undefined
  if (recording) {
    turn += 1
    session.append('turn/start', { turn })
    session.append('step/start', { turn, step: 1 })
    callSeq = session.append('tool/call', {
      turn,
      step: 1,
      callId,
      name,
      arguments: JSON.stringify(args),
    }).seq
  }
  const result = await ctx.tools.execute({
    callId,
    name,
    arguments: args,
    ...(recording ? { agent: { session } as never } : {}),
    signal: AbortSignal.timeout(5000),
  })
  if (recording) {
    session.append('tool/result', {
      turn,
      step: 1,
      message: createToolResultMessage({ callId, content: result.content, isError: result.isError }),
      ...result.meta === undefined ? {} : { meta: result.meta },
    }, { surfaceOp: 'append', sourceEventSeqs: [callSeq!] })
    session.append('step/end', { turn, step: 1 })
    session.append('turn/end', { turn, reason: { kind: 'completed' } })
  }
  return result
}

// 1. 工具注册
assert.ok(ctx.tools.get('record_evidence') !== undefined, 'record_evidence registered')
assert.ok(ctx.tools.get('search_evidence') !== undefined, 'search_evidence registered')
const unlogged = await ctx.tools.execute({
  callId: CallId('probe-agentless-record'),
  name: 'record_evidence',
  arguments: { kind: 'host', title: 'must not persist', description: 'agentless write' },
  signal: AbortSignal.timeout(5000),
})
assert.equal(unlogged.isError, true, 'record_evidence rejects writes without a durable agent session')
const nested = await ctx.tools.execute({
  callId: CallId('probe-nested-record'),
  name: 'record_evidence',
  arguments: { kind: 'host', title: 'must not persist', description: 'nested Code Mode write' },
  agent: { session } as never,
  parent: Symbol('run_code') as never,
  signal: AbortSignal.timeout(5000),
})
assert.equal(nested.isError, true, 'record_evidence rejects nested Code Mode writes')
assert.match(
  nested.content.map(block => block.type === 'text' ? block.text : '').join(''),
  /must be called directly, not inside run_code/,
  'nested rejection tells the caller how to persist the fact',
)
console.log('✅ 1. 工具注册: record_evidence + search_evidence')

// 2. 记录 → 检索 roundtrip
const rec1 = await call('record_evidence', {
  kind: 'vulnerability',
  title: 'Reflected XSS in search endpoint',
  description: 'The q parameter reflects unescaped into the results page.',
  severity: 'high',
  host: 'https://target.example/search',
})
assert.equal(rec1.isError, false, 'record succeeds')
const rec1Text = rec1.content.map(block => block.type === 'text' ? block.text : '').join('')
assert.match(rec1Text, /recorded vulnerability #1/, 'rendered acknowledgement carries id')

await call('record_evidence', {
  kind: 'credential',
  title: 'Default admin password on gateway',
  description: 'admin/admin accepted on the web console.',
  host: '192.168.1.1',
})
const hit = await call('search_evidence', { query: 'XSS' })
const hitText = hit.content.map(block => block.type === 'text' ? block.text : '').join('')
assert.match(hitText, /#1 \[vulnerability\/high\] Reflected XSS/, 'FTS finds the vulnerability')
assert.doesNotMatch(hitText, /credential/, 'unrelated fact not returned')

const filtered = await call('search_evidence', { query: 'admin', kind: 'credential' })
const filteredText = filtered.content.map(block => block.type === 'text' ? block.text : '').join('')
assert.match(filteredText, /#2 \[credential\] Default admin/, 'kind filter works')

const miss = await call('search_evidence', { query: 'nonexistent-term' })
assert.match(miss.content.map(block => block.type === 'text' ? block.text : '').join(''), /no matching evidence/, 'empty hit renders cleanly')
console.log('✅ 2. 记录 → FTS 检索 roundtrip（含 kind 过滤与空命中）')

// 3. FTS 短语安全：MATCH 特殊符不抛错
const hostile = await call('search_evidence', { query: '"unterminated OR (ne:*' })
assert.equal(hostile.isError, false, 'hostile query contained')
// 多词查询 = AND（组合探针实证的整体短语缺陷的回归守卫）
const multi = await call('search_evidence', { query: 'admin password gateway' })
assert.match(
  multi.content.map(block => block.type === 'text' ? block.text : '').join(''),
  /Default admin password/,
  'multi-word query ANDs tokens',
)
console.log('✅ 3. FTS 安全与多词 AND（引号包裹 + 分词）')

// 4. 黑板：assemble 前后对比
// （探针在记录后运行——另开干净 ctx 验证记录前的空态）
const ctx2 = new Context()
await ctx2.plugin(SessionStore)
await ctx2.plugin(SystemPrompt)
await ctx2.plugin(ToolRegistry)
await ctx2.plugin(EvidenceService, { path: '/tmp/dsh-cyber-sec-stage3/empty.db' })
const emptyAssembly = await ctx2.systemPrompt.assemble({})
const emptyContexts = emptyAssembly.contexts.filter(c => c.name === 'cyber-evidence:blackboard')
assert.ok(emptyContexts.length === 0 || emptyContexts.every(c => c.text.length === 0), 'empty store contributes nothing')

const assembly = await ctx.systemPrompt.assemble({})
const board = assembly.contexts.find(c => c.name === 'cyber-evidence:blackboard')
assert.ok(board !== undefined && board.text.includes('Engagement evidence board'), 'blackboard present after recording')
assert.match(board!.text, /2 facts: 1 vulnerability, 1 credential/, 'counts rendered')
assert.match(board!.text, /#1 \[vulnerability\/high\] Reflected XSS/, 'latest entries rendered')
console.log('✅ 4. 黑板 context：空库不贡献，记录后 assemble 含计数与条目')

// 5. 持久化：重开同一路径
{
  const ctx3 = new Context()
  await ctx3.plugin(SessionStore)
  await ctx3.plugin(SystemPrompt)
  await ctx3.plugin(ToolRegistry)
  const service = await ctx3.plugin(EvidenceService, { path: DB })
  const again = await ctx3.tools.execute({
    callId: CallId('probe-reopen'),
    name: 'search_evidence',
    arguments: { query: 'XSS' },
    signal: AbortSignal.timeout(5000),
  })
  assert.match(
    again.content.map(block => block.type === 'text' ? block.text : '').join(''),
    /Reflected XSS/,
    'data survives reopen',
  )
  await service.dispose()
  console.log('✅ 5. 持久化：关闭重开后数据仍在')
}

// 6. NULL 边界：无 severity/host 的记录的检索结果不违反输出 schema
await call('record_evidence', {
  kind: 'host',
  title: 'Gateway host discovered',
  description: '192.168.1.1 responds on 80/443.',
})
const bare = await call('search_evidence', { query: 'Gateway' })
assert.equal(bare.isError, false, 'bare fact search passes output schema')
console.log('✅ 6. 输出 schema 边界：NULL 字段归一化为 absent')

// 7. confidence 字段：tentative 线索入库存取 + 黑板标注
await call('record_evidence', {
  kind: 'vulnerability',
  title: 'Possible SSRF in webhook callback',
  description: 'Code path suggests unvalidated URL fetch; unverified.',
  severity: 'medium',
  confidence: 'tentative',
})
const tent = await call('search_evidence', { query: 'SSRF' })
assert.match(
  tent.content.map(block => block.type === 'text' ? block.text : '').join(''),
  /\[vulnerability\/medium tentative\] Possible SSRF/,
  'tentative confidence round-trips',
)
const boardAssembly = await ctx.systemPrompt.assemble({})
const boardText = boardAssembly.contexts.find(c => c.name === 'cyber-evidence:blackboard')?.text ?? ''
assert.match(boardText, /~tentative~ Possible SSRF/, 'blackboard marks tentative entries')
console.log('✅ 7. confidence：tentative 存取 + 黑板标注')

// 8. generate_report：模型面收到完整 Markdown + renderReport 纯函数行为（分区/标记/id 全覆盖）
const report = await call('generate_report', {})
assert.ok(report.isError === false, 'generate_report succeeds')
assert.match(
  report.content.map(block => block.type === 'text' ? block.text : '').join(''),
  /#1 \[vulnerability\/high\] Reflected XSS in search endpoint/,
  'model-facing render contains the first evidence fact',
)
assert.match(
  report.content.map(block => block.type === 'text' ? block.text : '').join(''),
  /## 业务影响（待补写）/,
  'model-facing render contains report placeholders',
)
const md = renderReport([
  { id: 1, kind: 'host', title: 'host one', description: 'desc one', created_at: '2026-01-01T00:00:00.000Z' },
  { id: 2, kind: 'vulnerability', severity: 'critical', title: 'crit vuln', description: 'desc two', created_at: '2026-01-01T00:00:00.000Z' },
  { id: 3, kind: 'vulnerability', severity: 'low', title: 'lead', description: 'desc three', confidence: 'tentative', created_at: '2026-01-01T00:00:00.000Z' },
  { id: 4, kind: 'service', title: 'neg result', description: 'desc four', confidence: 'negative', created_at: '2026-01-01T00:00:00.000Z' },
])
assert.match(md, /#1 \[host\] host one/, 'surface section carries host fact')
assert.match(md, /### critical（1）/, 'severity grouping')
assert.match(md, /#2 \[vulnerability\/critical\] crit vuln/, 'confirmed finding rendered')
assert.match(md, /待验证线索（tentative，1）/, 'tentative section')
assert.match(md, /#3 \[vulnerability\/low\] lead/, 'tentative finding rendered')
assert.match(md, /负结果（negative，1）/, 'negative section')
assert.match(md, /业务影响（待补写）/, 'impact placeholder present')
assert.ok(!md.includes('desc three\n\n## 确认发现'), 'tentative excluded from confirmed section')
console.log('✅ 8. generate_report：骨架渲染 + renderReport 分区/标记')

// 9. 可恢复性：日志只含宿主已知事件；一座空 SQLite 可从 seed 自动物化。
assert.ok(session.events.every(event => event.type !== 'evidence/record' && event.type !== 'authorization/check'), 'plugin emits no private session event types')
assert.ok(session.events.some(event => event.type === 'tool/result'
  && typeof event.data.meta === 'object'
  && event.data.meta !== null
  && 'dshCyberEvidence' in event.data.meta), 'full fact is durable in tool/result.meta')
const ctx4 = new Context()
await ctx4.plugin(SessionStore)
await ctx4.plugin(SystemPrompt)
await ctx4.plugin(ToolRegistry)
await ctx4.plugin(EvidenceService, { path: REBUILT_DB })
ctx4.sessions.create(SessionId('stage3-resumed'), { seed: session.events })
const rebuilt = await ctx4.tools.execute({
  callId: CallId('probe-rebuilt'),
  name: 'search_evidence',
  arguments: { query: 'XSS' },
  signal: AbortSignal.timeout(5000),
})
assert.match(
  rebuilt.content.map(block => block.type === 'text' ? block.text : '').join(''),
  /Reflected XSS/,
  'seeded session rematerializes an empty SQLite view',
)
const late = new Context()
await late.plugin(SessionStore)
late.sessions.create(SessionId('stage3-before-evidence'), { seed: session.events })
await late.plugin(SystemPrompt)
await late.plugin(ToolRegistry)
await late.plugin(EvidenceService, { path: LATE_MOUNT_DB })
const lateResult = await late.tools.execute({
  callId: CallId('probe-late-mount'),
  name: 'search_evidence',
  arguments: { query: 'XSS' },
  signal: AbortSignal.timeout(5000),
})
assert.match(lateResult.content.map(block => block.type === 'text' ? block.text : '').join(''), /Reflected XSS/)
console.log('✅ 9. 可恢复性：仅标准事件 + seed/late-mount 重建 SQLite')

// 10. 运维重建脚本读取真实 JSONL 信封并生成可查询数据库。
const logDir = '/tmp/dsh-cyber-sec-stage3/sessions/stage3-recording'
mkdirSync(logDir, { recursive: true })
writeFileSync(`${logDir}/session.jsonl`, [
  JSON.stringify({ type: 'session', id: 'stage3-recording' }),
  ...session.events.map(event => JSON.stringify(event)),
].join('\n') + '\n')
execFileSync(process.execPath, [
  '--import', 'tsx/esm', '../scripts/rebuild-evidence.ts',
  '--sessions', '/tmp/dsh-cyber-sec-stage3/sessions',
  '--out', SCRIPT_DB,
], { stdio: 'pipe' })
const ctx5 = new Context()
await ctx5.plugin(SessionStore)
await ctx5.plugin(SystemPrompt)
await ctx5.plugin(ToolRegistry)
await ctx5.plugin(EvidenceService, { path: SCRIPT_DB })
const scripted = await ctx5.tools.execute({
  callId: CallId('probe-script-rebuilt'),
  name: 'search_evidence',
  arguments: { query: 'SSRF' },
  signal: AbortSignal.timeout(5000),
})
assert.match(scripted.content.map(block => block.type === 'text' ? block.text : '').join(''), /Possible SSRF/)
console.log('✅ 10. rebuild-evidence：JSONL 日志重建产物可查询')

console.log('\n阶段 3 seam 探针全部通过 ✔')
