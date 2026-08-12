/**
 * cyber-evidence：渗透测试证据域（阶段 3）。
 *
 * 四件事，全部走 dsh 公开 seam：
 *  1. 结构化事实存储：SQLite（node:sqlite 内置，FTS5 全文检索），宿主侧持久化
 *  2. 模型工具：record_evidence（记录事实）+ search_evidence（FTS5 检索）
 *  3. 会话投影：完整事实随标准 `tool/result.meta` 进入日志；SQLite 只在
 *     该事件提交后物化。宿主无需认识插件事件类型，恢复会话也不会被未知
 *     事件拒绝。
 *  4. 黑板注入：ctx.systemPrompt.context() 快照——每次 pre-step 渲染，
 *     RuntimeContextProjection 只在内容变化时生成新的 durable user-role 快照
 *
 * 范围假设：一个组合 = 一场 engagement（证据库组合级共享，不按会话分区）。
 *
 * Run: 见 probe/stage3-seam-probe.ts 与 probe/cordis.stage3.yml。
 * @module cyber-evidence
 */

import { DatabaseSync } from 'node:sqlite'
import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { Service } from '@deepseek-ai/cordis'
import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import { defineTool } from '@deepseek-ai/dsh-tools'
import type {} from '@deepseek-ai/dsh-system-prompt'
import type { SessionEvent } from '@deepseek-ai/dsh-session'

/** 事实类型；一场渗透测试结构化记录的最小集合。 */
const FACT_KINDS = ['vulnerability', 'credential', 'host', 'service'] as const
type FactKind = (typeof FACT_KINDS)[number]

/** 严重度评级（约定用于 vulnerability；其余 kind 可省略）。 */
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
type Severity = (typeof SEVERITIES)[number]

/**
 * 置信度（pentest-verification 纪律的结构化载体）：confirmed = 有证据钉死；
 * tentative = 线索/待验证（禁止当结论）；negative = 验证过的负结果
 * （防重复尝试）。省略视为 confirmed（工具调用方应对自己的记录负责）。
 */
const CONFIDENCES = ['confirmed', 'tentative', 'negative'] as const
type Confidence = (typeof CONFIDENCES)[number]

/** 一条结构化证据事实（record_evidence 的参数形状）。 */
interface EvidenceFact {
  kind: FactKind
  title: string
  description: string
  severity?: Severity
  host?: string
  confidence?: Confidence
}

/** 入库后的事实（id 与 created_at 由存储分配，tool/result.meta 携带完整行）。 */
export interface StoredFact extends EvidenceFact {
  id: number
  created_at: string
}

/** 证据库 schema（facts 主表 + FTS5 外部内容索引），含 v0→v1 迁移。
 * EvidenceStore 与日志重放重建器（scripts/rebuild-evidence.ts）共用同一 DDL 源。 */
export function ensureEvidenceSchema(db: DatabaseSync): void {
  // Monotonic schema version: v1 adds `confidence`. Old on-disk tables are
  // migrated in place (append-only store, additive columns only).
  const [versionRow] = db.prepare('PRAGMA user_version').all() as unknown as [{ user_version: number }]
  if (versionRow.user_version < 1) {
    const columns = db.prepare('PRAGMA table_info(facts)').all() as unknown as { name: string }[]
    if (columns.length > 0 && !columns.some(column => column.name === 'confidence')) {
      db.exec('ALTER TABLE facts ADD COLUMN confidence TEXT')
    }
    db.exec('PRAGMA user_version = 1')
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS facts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT NOT NULL,
      severity TEXT,
      host TEXT,
      confidence TEXT,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
      title, description, host,
      content = 'facts', content_rowid = 'id'
    );
  `)
}

/** 按日志投影原样插入一条已分配 id/created_at 的事实。 */
export function insertStoredFact(db: DatabaseSync, fact: StoredFact): void {
  db.exec('BEGIN IMMEDIATE')
  try {
    db.prepare(
      'INSERT INTO facts (id, kind, severity, host, confidence, title, description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    ).run(fact.id, fact.kind, fact.severity ?? null, fact.host ?? null,
      fact.confidence ?? null, fact.title, fact.description, fact.created_at)
    db.prepare('INSERT INTO facts_fts (rowid, title, description, host) VALUES (?, ?, ?, ?)')
      .run(fact.id, fact.title, fact.description, fact.host ?? '')
    db.exec('COMMIT')
  } catch (error: unknown) {
    db.exec('ROLLBACK')
    throw error
  }
}

const EVIDENCE_META_KEY = 'dshCyberEvidence'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Read one cyber evidence fact from a standard tool/result event. */
export function evidenceFactFromEvent(event: SessionEvent): StoredFact | undefined {
  if (event.type !== 'tool/result' || !isRecord(event.data.meta)) return undefined
  const envelope = event.data.meta[EVIDENCE_META_KEY]
  if (!isRecord(envelope) || envelope.version !== 1 || !isRecord(envelope.fact)) return undefined
  const fact = envelope.fact
  if (!Number.isSafeInteger(fact.id) || (fact.id as number) < 1
    || typeof fact.created_at !== 'string'
    || !FACT_KINDS.includes(fact.kind as FactKind)
    || typeof fact.title !== 'string'
    || typeof fact.description !== 'string'
    || (fact.severity !== undefined && !SEVERITIES.includes(fact.severity as Severity))
    || (fact.host !== undefined && typeof fact.host !== 'string')
    || (fact.confidence !== undefined && !CONFIDENCES.includes(fact.confidence as Confidence))) {
    throw new Error('cyber-evidence: invalid dshCyberEvidence metadata in tool/result')
  }
  return {
    id: fact.id as number,
    created_at: fact.created_at,
    kind: fact.kind as FactKind,
    title: fact.title,
    description: fact.description,
    ...(fact.severity === undefined ? {} : { severity: fact.severity as Severity }),
    ...(fact.host === undefined ? {} : { host: fact.host }),
    ...(fact.confidence === undefined ? {} : { confidence: fact.confidence as Confidence }),
  }
}

/** EvidenceService 运行时配置。 */
export interface Config {
  /** SQLite 证据库文件路径（相对路径按进程 cwd 解析；目录自动创建）。 */
  path?: string
  /** 黑板快照列出的最新发现条数。 */
  blackboardLimit?: number
}

/** Schemastery validation for {@link Config}. */
export const Config: z<Config> = z.object({
  path: z.string().default('evidence/evidence.db'),
  blackboardLimit: z.natural().min(1).default(10),
})

/** SQLite NULL → undefined（输出 schema 的 string 字段不可空）。 */
type FactRow = { id: number; kind: FactKind; severity: string | null; host: string | null; confidence: string | null; title: string; description: string; created_at: string }

function normalize(row: FactRow): StoredFact {
  return {
    id: row.id,
    created_at: row.created_at,
    kind: row.kind,
    title: row.title,
    description: row.description,
    ...row.severity === null ? {} : { severity: row.severity as Severity },
    ...row.host === null ? {} : { host: row.host },
    ...row.confidence === null ? {} : { confidence: row.confidence as Confidence },
  }
}

/**
 * SQLite 证据存储：facts 主表 + FTS5 外部内容索引（同一事务写入，append-only，
 * 无删除路径）。FTS5 检索把任意模型输入包成 phrase query，
 * 避免 MATCH 语法注入报错。
 */
class EvidenceStore {
  private readonly db: DatabaseSync
  private nextId: number

  constructor(path: string) {
    mkdirSync(dirname(path), { recursive: true })
    this.db = new DatabaseSync(path)
    ensureEvidenceSchema(this.db)
    const row = this.db.prepare('SELECT coalesce(max(id), 0) + 1 AS next_id FROM facts').get() as unknown as { next_id: number | bigint }
    this.nextId = Number(row.next_id)
  }

  /**
   * 为一条待提交事实分配稳定 id。该方法不写数据库；标准 tool/result
   * 事件提交后才由 {@link materialize} 写入物化视图。
   * @param fact - 工具参数形状的事实。
   * @returns 完整待提交行（含分配的 id 与 created_at）。
   */
  reserve(fact: EvidenceFact): StoredFact {
    const id = this.nextId
    this.nextId += 1
    return { id, created_at: new Date().toISOString(), ...fact }
  }

  /** Idempotently materialize one committed log fact into SQLite + FTS. */
  materialize(fact: StoredFact): void {
    const existing = this.get(fact.id)
    if (existing !== undefined) {
      const same = existing.created_at === fact.created_at
        && existing.kind === fact.kind
        && existing.title === fact.title
        && existing.description === fact.description
        && existing.severity === fact.severity
        && existing.host === fact.host
        && existing.confidence === fact.confidence
      if (!same) throw new Error(`cyber-evidence: conflicting durable facts for id #${fact.id}`)
      return
    }
    insertStoredFact(this.db, fact)
    if (fact.id >= this.nextId) this.nextId = fact.id + 1
  }

  /**
   * FTS5 全文检索，可选 kind 过滤，按 id 倒序（最新在前）。
   * 查询按空白分词，每个词独立引号包裹后以 AND 连接——单词查询是短语，
   * 多词查询是“全部命中但不要求相邻”（组合探针实证：整体短语语义下
   * 词序不连续即零命中，模型只能退回单词检索）。
   * @param query - 检索词（空白分隔，全部命中）。
   * @param kind - 可选事实类型过滤。
   * @param limit - 返回上限。
   * @returns 命中事实列表。
   */
  search(query: string, kind: FactKind | undefined, limit: number): StoredFact[] {
    const tokens = query.split(/\s+/).filter(token => token.length > 0)
    if (tokens.length === 0) return []
    const match = tokens.map(token => `"${token.replaceAll('"', '""')}"`).join(' AND ')
    const rows = this.db.prepare(`
      SELECT f.id, f.kind, f.severity, f.host, f.confidence, f.title, f.description, f.created_at
      FROM facts_fts JOIN facts f ON f.id = facts_fts.rowid
      WHERE facts_fts MATCH ? ${kind === undefined ? '' : 'AND f.kind = ?'}
      ORDER BY f.id DESC LIMIT ?
    `).all(...(kind === undefined ? [match, limit] : [match, kind, limit]))
    return (rows as unknown as FactRow[]).map(normalize)
  }

  /**
   * 黑板渲染素材：按 kind/severity 计数 + 最新 limit 条。
   * @param limit - 最新条目上限。
   * @returns 计数表与最新事实（空库时 latest 为空）。
   */
  summary(limit: number): { total: number; byKind: Record<string, number>; bySeverity: Record<string, number>; latest: StoredFact[] } {
    const [totalRow] = this.db.prepare('SELECT count(*) AS n FROM facts').all() as unknown as [{ n: number }]
    const byKind = Object.fromEntries(
      (this.db.prepare('SELECT kind, count(*) AS n FROM facts GROUP BY kind').all() as unknown as { kind: string; n: number }[])
        .map(row => [row.kind, row.n]),
    )
    const bySeverity = Object.fromEntries(
      (this.db.prepare("SELECT severity, count(*) AS n FROM facts WHERE severity IS NOT NULL GROUP BY severity").all() as unknown as { severity: string; n: number }[])
        .map(row => [row.severity, row.n]),
    )
    const latest = (this.db.prepare(
      'SELECT id, kind, severity, host, confidence, title, description, created_at FROM facts ORDER BY id DESC LIMIT ?',
    ).all(limit) as unknown as FactRow[]).map(normalize)
    return { total: totalRow.n, byKind, bySeverity, latest }
  }

  /** Fetch one stored fact by id (typed validation tooling resolves its re-probe target here). */
  get(id: number): StoredFact | undefined {
    const row = this.db.prepare(
      'SELECT id, kind, severity, host, confidence, title, description, created_at FROM facts WHERE id = ?',
    ).get(id) as unknown as FactRow | undefined
    return row === undefined ? undefined : normalize(row)
  }

  /** 全部事实（报告生成用），按 id 升序。 */
  all(): StoredFact[] {
    const rows = this.db.prepare('SELECT id, kind, severity, host, confidence, title, description, created_at FROM facts ORDER BY id').all() as unknown as FactRow[]
    return rows.map(normalize)
  }

  /** 关闭数据库（组合 dispose 时调用）。 */
  close(): void {
    this.db.close()
  }
}

/**
 * 渲染黑板快照文本；空库返回 ''（该 context 本轮不贡献内容）。
 * @param summary - {@link EvidenceStore.summary} 的结果。
 * @returns 注入 prompt 的 markdown 摘要。
 */
function renderBlackboard(summary: ReturnType<EvidenceStore['summary']>): string {
  if (summary.total === 0) return ''
  const counts = FACT_KINDS
    .filter(kind => summary.byKind[kind] !== undefined)
    .map(kind => `${summary.byKind[kind]} ${kind}`)
    .join(', ')
  const severities = SEVERITIES
    .filter(severity => summary.bySeverity[severity] !== undefined)
    .map(severity => `${summary.bySeverity[severity]} ${severity}`)
    .join(', ')
  const lines = summary.latest.map((fact) => {
    const tag = fact.severity === undefined ? fact.kind : `${fact.kind}/${fact.severity}`
    const mark = fact.confidence === 'tentative' ? ' ~tentative~' : fact.confidence === 'negative' ? ' [negative]' : ''
    const where = fact.host === undefined ? '' : ` (${fact.host})`
    return `- #${fact.id} [${tag}]${mark} ${fact.title}${where}`
  })
  return [
    '## Engagement evidence board',
    `${summary.total} facts: ${counts}${severities.length === 0 ? '' : ` — ${severities}`}`,
    ...lines,
    'Use search_evidence for full-text retrieval; record new findings with record_evidence.',
  ].join('\n')
}

/**
 * 报告骨架渲染：每一条渲染行可回溯到证据 id——事实部分零创作；
 * 业务影响/修复建议留占位，由报告专项补写（pentest-output-standards 结构）。
 * @param facts - 证据库全部事实（{@link EvidenceStore.all}）。
 * @returns markdown 报告骨架。
 */
export function renderReport(facts: StoredFact[]): string {
  const factLine = (fact: StoredFact): string => {
    const tag = fact.severity === undefined ? fact.kind : `${fact.kind}/${fact.severity}`
    const where = fact.host === undefined ? '' : `（${fact.host}）`
    return `- **#${fact.id} [${tag}] ${fact.title}**${where}\n  ${fact.description.replaceAll('\n', '\n  ')}`
  }
  const confirmed = facts.filter(fact => fact.confidence !== 'tentative' && fact.confidence !== 'negative')
  const tentative = facts.filter(fact => fact.confidence === 'tentative')
  const negative = facts.filter(fact => fact.confidence === 'negative')
  const count = (kind: string): number => facts.filter(fact => fact.kind === kind).length
  const sevCount = (severity: string): number => findings.filter(fact => fact.severity === severity).length

  const surface = facts.filter(fact => fact.kind === 'host' || fact.kind === 'service')
  const findings = confirmed.filter(fact => fact.kind === 'vulnerability')
  const top = findings.filter(fact => fact.severity === 'critical' || fact.severity === 'high')

  const sections: string[] = [
    '# 渗透测试报告（证据驱动骨架）',
    `> 事实部分全部取自证据库（${facts.length} 条），逐条可回溯证据 id。业务影响与修复建议为占位，待报告专项补写。`,
    '',
    '## 执行摘要',
    `- 事实统计：${count('vulnerability')} vulnerabilities / ${count('credential')} credentials / ${count('host')} hosts / ${count('service')} services`,
    `- 确认漏洞严重度分布：${SEVERITIES.map(severity => `${sevCount(severity)} ${severity}`).join(' / ')}`,
    `- Top 风险（confirmed critical/high，共 ${top.length} 条）：`,
    ...(top.length === 0 ? ['  （无）'] : top.map(fact => `  - #${fact.id} [${fact.severity}] ${fact.title}`)),
    '',
    '## 攻击面地图',
    ...(surface.length === 0 ? ['（无 host/service 事实）'] : surface.map(factLine)),
    '',
    '## 确认发现（confirmed vulnerabilities）',
  ]
  for (const severity of SEVERITIES) {
    const group = findings.filter(fact => fact.severity === severity)
    if (group.length === 0) continue
    sections.push(`### ${severity}（${group.length}）`, ...group.map(factLine), '')
  }
  const ungraded = findings.filter(fact => fact.severity === undefined)
  if (ungraded.length > 0) sections.push(`### 未评级（${ungraded.length}）`, ...ungraded.map(factLine), '')
  sections.push(
    `## 待验证线索（tentative，${tentative.length}）——禁止当结论引用`,
    ...(tentative.length === 0 ? ['（无）'] : tentative.map(factLine)),
    '',
    `## 负结果（negative，${negative.length}）——已验证排除，勿重复尝试`,
    ...(negative.length === 0 ? ['（无）'] : negative.map(factLine)),
    '',
    '## 业务影响（待补写）',
    '> 由报告专项基于上方确认发现撰写，禁止超出证据描述。',
    '',
    '## 修复建议（待补写）',
    '> 工程可落地 + 预期效果 + 回归验证要点（pentest-output-standards）。',
  )
  return sections.join('\n')
}

/**
 * 证据域服务：持有存储，注册模型工具与黑板 context。
 * 服务本身暴露给同组合的其他插件（阶段 4+ 的报告插件可复用检索）。
 */
export default class EvidenceService extends Service {
  static inject = ['tools', 'systemPrompt', 'sessions']
  static Config: z<Config> = Config

  private readonly store: EvidenceStore

  constructor(ctx: Context, config: Config) {
    super(ctx, 'evidence')
    this.store = new EvidenceStore(resolve(config.path ?? 'evidence/evidence.db'))

    const materialize = (event: SessionEvent): void => {
      const fact = evidenceFactFromEvent(event)
      if (fact !== undefined) this.store.materialize(fact)
    }
    ctx.on('session/created', (session) => {
      for (const event of session.events) materialize(event)
    })
    ctx.on('session/event', (_session, event) => {
      materialize(event)
    })
    for (const session of ctx.sessions.list()) {
      for (const event of session.events) materialize(event)
    }

    ctx.tools.register(defineTool({
      name: 'generate_report',
      description:
        'Render a report scaffold (markdown) from EVERY fact in the evidence store: executive stats, '
        + 'attack-surface map, confirmed vulnerabilities by severity, tentative leads, negative results. '
        + 'Every rendered line traces to an evidence id — nothing is invented. Business-impact and '
        + 'remediation sections are placeholders for the report author to fill from the findings above.',
      parameters: {},
      output: {
        schema: {
          type: 'object',
          properties: {
            markdown: { type: 'string', required: true },
            facts: { type: 'integer', required: true },
          },
          additionalProperties: false,
        },
        // The canonical value remains structured for in-process consumers,
        // while the model-facing projection carries the complete evidence-
        // driven Markdown. A count-only projection made report_agent lose the
        // very scaffold it was supposed to complete.
        render: (_args, value) => [{ type: 'text', text: value.markdown }],
      },
      execute: async () => {
        const facts = this.store.all()
        return { markdown: renderReport(facts), facts: facts.length }
      },
    }))

    ctx.systemPrompt.context({
      name: 'cyber-evidence:blackboard',
      order: 120,
      text: () => renderBlackboard(this.store.summary(config.blackboardLimit ?? 10)),
    })

    ctx.tools.register(defineTool({
      name: 'record_evidence',
      description:
        'Record a structured engagement fact (vulnerability, credential, host, or service) into the '
        + 'persistent evidence store. Call this as soon as a finding is confirmed — the fact survives '
        + 'context compaction and is full-text searchable via search_evidence. Call this tool directly; '
        + 'it cannot be nested inside run_code because nested results do not carry durable metadata.',
      parameters: {
        kind: { type: 'string', required: true, enum: FACT_KINDS, description: 'Fact category.' },
        title: { type: 'string', required: true, description: 'One-line finding title.' },
        description: { type: 'string', required: true, description: 'Details: proof, affected component, reproduction notes.' },
        severity: { type: 'string', enum: SEVERITIES, description: 'Severity rating (vulnerabilities).' },
        host: { type: 'string', description: 'Affected host, URL, or network identifier.' },
        confidence: { type: 'string', enum: CONFIDENCES, description: 'confirmed (default, evidence-backed) | tentative (unverified lead — never report as a conclusion) | negative (verified non-result).' },
      },
      output: {
        schema: {
          type: 'object',
          properties: {
            id: { type: 'integer', required: true },
            kind: { type: 'string', required: true },
            title: { type: 'string', required: true },
            description: { type: 'string', required: true },
            created_at: { type: 'string', required: true },
            severity: { type: 'string' },
            host: { type: 'string' },
            confidence: { type: 'string' },
          },
          additionalProperties: false,
        },
        render: (_args, value) => [{ type: 'text', text: `recorded ${value.kind} #${value.id}: ${value.title}` }],
        presentationMeta: (_args, value) => ({
          [EVIDENCE_META_KEY]: { version: 1, fact: value },
        }),
      },
      execute: async (args, exec) => {
        if (exec.agent === undefined) {
          throw new Error('record_evidence requires an agent session so its fact can enter the durable tool/result log')
        }
        if (exec.parent !== undefined) {
          throw new Error('record_evidence must be called directly, not inside run_code, so its fact can enter the durable tool/result metadata')
        }
        return this.store.reserve(args)
      },
    }))

    ctx.tools.register(defineTool({
      name: 'search_evidence',
      description:
        'Full-text search over the recorded engagement evidence (FTS5 phrase match over title, '
        + 'description, and host). Returns the most recent matches first.',
      parameters: {
        query: { type: 'string', required: true, description: 'Search phrase.' },
        kind: { type: 'string', enum: FACT_KINDS, description: 'Restrict to one fact category.' },
        limit: { type: 'integer', description: 'Maximum results (default 10).' },
      },
      output: {
        schema: {
          type: 'object',
          properties: {
            count: { type: 'integer', required: true },
            results: {
              type: 'array',
              required: true,
              items: {
                type: 'object',
                properties: {
                  id: { type: 'integer', required: true },
                  kind: { type: 'string', required: true },
                  severity: { type: 'string' },
                  host: { type: 'string' },
                  confidence: { type: 'string' },
                  created_at: { type: 'string' },
                  title: { type: 'string', required: true },
                  description: { type: 'string', required: true },
                },
                additionalProperties: false,
              },
            },
          },
          additionalProperties: false,
        },
        render: (_args, value) => [
          value.results.length === 0
            ? { type: 'text' as const, text: 'no matching evidence' }
            : {
                type: 'text' as const,
                text: value.results.map((fact) => {
                  const tag = fact.severity === undefined ? fact.kind : `${fact.kind}/${fact.severity}`
                  const mark = fact.confidence === undefined || fact.confidence === 'confirmed' ? '' : ` ${fact.confidence}`
                  const where = fact.host === undefined ? '' : ` (${fact.host})`
                  return `#${fact.id} [${tag}${mark}] ${fact.title}${where}\n  ${fact.description}`
                }).join('\n'),
              },
        ],
      },
      execute: async (args) => {
        const limit = args.limit === undefined || args.limit <= 0 ? 10 : args.limit
        const results = this.store.search(args.query, args.kind, limit)
        return { count: results.length, results }
      },
    }))
  }

  async* [Service.init](): AsyncGenerator<() => void, void, void> {
    yield () => this.store.close()
  }

  /**
   * Fetch one stored fact by id. Public read API for fellow plugins in the
   * composition: cyber-tools' validate_finding resolves its re-probe target
   * here, and cyber-authorization resolves the same fact to scope-check that
   * call. Read-only; writes stay behind record_evidence's logged path.
   */
  getFact(id: number): StoredFact | undefined {
    return this.store.get(id)
  }
}
