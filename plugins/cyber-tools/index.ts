/**
 * Typed domain tools for the cyber-sec profile (Phase 1: typed-tools收口).
 *
 * Raw bash + the regex authorization guard leaves three structural gaps:
 * the interpreter escape hatch, encoded-command bypass, and shell-parsing
 * fragility. On the typed path all three disappear: the model passes
 * STRUCTURED arguments, cyber-authorization checks scope on those same
 * structured values (no shell parsing involved), and this plugin is the only
 * place a shell command is built — behind strict character whitelists and
 * single-quote escaping, so argument values can never become shell syntax.
 *
 * Tools (all execute through `ctx.shell` — the container executor in the
 * shipped composition, the honest host fallback otherwise):
 *
 *  - `scan_ports {target, ports, rate?}` — nmap `-Pn --open` with a grepable
 *    parse. `ports` is an nmap-style spec ('80,443,8000-9000') or the literal
 *    'top-1000'. Authorization note: a spec is checked as a SET against the
 *    scope's ports; 'top-1000' is not enumerable by the guard and therefore
 *    requires a `ports: "any"` scope entry (fail-closed).
 *  - `http_probe {url, method?, path?, headers?}` — `curl -sS -i`, never
 *    follows redirects (a redirect target is reported, not chased — same
 *    stance as the guard's redirect denial).
 *  - `validate_finding {evidence_id, check}` — minimal-impact re-probe of a
 *    recorded fact's host (`http-get` | `headers`). The fact comes from the
 *    evidence service, which is ALSO how the guard resolves this call's
 *    target for authorization; an unresolvable fact fails closed at both.
 *
 * Scope enforcement happens at the tool-call boundary in cyber-authorization
 * (typed args for scan_ports/http_probe; evidence lookup for
 * validate_finding). Internal `ctx.shell` runs never re-enter the tool
 * pipeline, so there is exactly one authorization decision per model call.
 *
 * nmap only, no masscan: one output parser keeps the seam honest and rate
 * discipline is already expressible as nmap -T1..-T5. masscan sweeps remain
 * available through raw bash + the regex guard.
 *
 * Escape hatches (documented, unchanged): anything the typed tools do not
 * cover still goes through raw bash, where the regex guard and its own
 * documented limits (interpreter pass-through, encoded commands) apply.
 *
 * Misconfiguration fails loud: an invalid target, ports spec, URL, or header
 * throws inside the tool and surfaces as a tool error, never as a silently
 * rewritten command.
 * @module cyber-tools
 */

import { isIP } from 'node:net'
import type { Context } from '@deepseek-ai/cordis'
import { defineTool } from '@deepseek-ai/dsh-tools'
import type { CollectedOutput } from '@deepseek-ai/dsh-shell'
import { parsePortSpec } from '../cyber-authorization/index.js'

export const name = 'cyber-tools'
export const inject = ['tools', 'shell']

/** Minimal evidence-service surface this plugin reads (target resolution). */
interface EvidenceLookup {
  getFact(id: number): { host?: string; title?: string } | undefined
}

function evidenceOf(ctx: Context): EvidenceLookup | undefined {
  return (ctx as unknown as { evidence?: EvidenceLookup }).evidence
}

/** Shell single-quote escaping: the only quoting this plugin ever uses. */
function shq(text: string): string {
  return `'${text.replaceAll("'", "'\\''")}'`
}

function fail(message: string): never {
  throw new Error(`cyber-tools: ${message}`)
}

/** One open port parsed from nmap's grepable output. */
export interface OpenPort {
  port: number
  protocol: string
  service: string
}

/** Parsed result of one nmap grepable run. */
export interface NmapScan {
  host: string
  ports: OpenPort[]
}

const DOMAIN_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i

/** Validate a scan target: one literal IPv4 address or domain — never a CIDR, wildcard, or shell-bearing string. */
export function validateScanTarget(target: string): string {
  const normalized = target.toLowerCase()
  if (isIP(normalized) !== 4 && !DOMAIN_PATTERN.test(normalized)) {
    fail(`scan target must be one IPv4 address or domain, got ${JSON.stringify(target)}`)
  }
  return normalized
}

/** Validate a ports argument: the literal 'top-1000' or an nmap spec the guard can enumerate. */
export function validatePortsSpec(ports: string): string {
  if (ports === 'top-1000') return ports
  const parsed = parsePortSpec(ports)
  if (parsed === undefined || parsed.length === 0) {
    fail(`ports must be 'top-1000' or an nmap spec (single/list/range), got ${JSON.stringify(ports)}`)
  }
  return ports
}

/** Clamp a timing template to nmap's -T1..-T5 range (default -T3). */
export function clampRate(rate: number | undefined): number {
  if (rate === undefined || !Number.isFinite(rate)) return 3
  return Math.min(5, Math.max(1, Math.floor(rate)))
}

/**
 * Build the nmap command line for one scan. Every dynamic word is either
 * whitelisted (target, spec, rate) or single-quote escaped.
 */
export function buildScanCommand(target: string, ports: string, rate: number): string {
  const portArgs = ports === 'top-1000' ? '--top-ports 1000' : `-p ${shq(ports)}`
  return `nmap -Pn --open -T${rate} ${portArgs} -oG - ${shq(target)}`
}

/**
 * Parse nmap grepable output (`-oG -`) into structured open ports. Lines
 * without a Ports field (down hosts) yield an empty list, not an error.
 */
export function parseNmapGrepable(text: string): NmapScan[] {
  const scans: NmapScan[] = []
  for (const line of text.split('\n')) {
    const match = line.match(/^Host:\s+(\S+)\s+\([^)]*\)\s+Ports:\s+(.*)$/)
    if (match === null) continue
    const ports: OpenPort[] = []
    for (const entry of (match[2] ?? '').split(/,\s+/)) {
      const port = entry.match(/^(\d+)\/open\/(\w+)\/\/([^/]*)\/\/\//)
      if (port === null) continue
      ports.push({ port: Number(port[1]), protocol: port[2] ?? '', service: port[3] ?? '' })
    }
    scans.push({ host: match[1] ?? '', ports })
  }
  return scans
}

/** Compose the final probe URL from a base URL and an optional absolute path. The guard composes identically. */
export function composeUrl(url: string, path: string | undefined): string {
  return path === undefined ? url : url.replace(/\/+$/, '') + path
}

const PROBE_METHODS = ['GET', 'POST', 'HEAD'] as const
type ProbeMethod = (typeof PROBE_METHODS)[number]

/** Parsed HTTP probe observation. */
export interface HttpObservation {
  status: number
  server?: string
  contentType?: string
  redirectedTo?: string
  title?: string
  bodyBytes: number
  truncated: boolean
}

/**
 * Build the curl command line for one probe. `-i` keeps response headers on
 * stdout for parsing; redirects are never followed (`-L` is absent by
 * design); `--max-time` bounds the server-side wait below the tool timeout.
 * HEAD maps to `-I`, never `-X HEAD`: with `-X HEAD` curl still waits for a
 * Content-Length body that never arrives (exit 18 or a max-time timeout).
 */
export function buildProbeCommand(url: string, method: ProbeMethod, headers: string[] | undefined, headOnly: boolean): string {
  const headerFlags = (headers ?? []).map(header => `-H ${shq(header)}`)
  const headFlag = headOnly || method === 'HEAD' ? '-I' : `-X ${method}`
  return ['curl', '-sS', '-i', headFlag, '--max-time', '25', ...headerFlags, shq(url)].join(' ')
}

/**
 * Parse `curl -sS -i` stdout into a structured observation. With redirects
 * disabled there is exactly one response block; a truncated capture (output
 * cap) is reported via {@link HttpObservation.truncated} and may cost the
 * title, never the status line.
 */
export function parseHttpProbe(stdout: CollectedOutput): HttpObservation {
  const text = stdout.text
  const split = text.search(/\r?\n\r?\n/)
  const head = split === -1 ? text : text.slice(0, split)
  const body = split === -1 ? '' : text.slice(split).replace(/^(\r?\n){2}/, '')
  const statusLine = head.match(/^HTTP\/[\d.]+ (\d{3})/m)
  const status = statusLine === null ? 0 : Number(statusLine[1])
  const headers = new Map<string, string>()
  for (const line of head.split(/\r?\n/).slice(1)) {
    const entry = line.match(/^([A-Za-z0-9-]+):\s*(.*)$/)
    if (entry === null) continue
    const key = (entry[1] ?? '').toLowerCase()
    if (!headers.has(key)) headers.set(key, entry[2] ?? '')
  }
  const title = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.trim()
  const server = headers.get('server')
  const contentType = headers.get('content-type')
  const location = headers.get('location')
  return {
    status,
    ...(server === undefined ? {} : { server }),
    ...(contentType === undefined ? {} : { contentType }),
    ...(location === undefined ? {} : { redirectedTo: location }),
    ...(title === undefined || title === '' ? {} : { title }),
    bodyBytes: Buffer.byteLength(body),
    truncated: stdout.truncated,
  }
}

/** Validate one 'Name: value' header entry (rejects control chars that could smuggle a second request line). */
export function validateHeader(header: string): string {
  if (!/^[A-Za-z0-9-]+:\s*[^\r\n]*$/.test(header)) {
    fail(`header must be 'Name: value' without control characters, got ${JSON.stringify(header)}`)
  }
  return header
}

/** Validate an http(s) URL for probing; returns the normalized href. */
function validateUrl(raw: string): string {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    fail(`url is not parseable: ${JSON.stringify(raw)}`)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    fail(`url must be http(s), got ${JSON.stringify(raw)}`)
  }
  return url.href
}

export function apply(ctx: Context): void {
  /** Run one command through the bash seam and return stdout/stderr captures. */
  async function run(request: { command: string; timeoutMs: number }, signal: AbortSignal): Promise<{ exitCode: number | null; stdout: CollectedOutput; stderr: CollectedOutput }> {
    const spec = ctx.shell.resolve({ command: request.command, timeoutMs: request.timeoutMs, signal })
    const result = await ctx.shell.run(spec)
    return { exitCode: result.exitCode, stdout: result.stdout, stderr: result.stderr }
  }

  ctx.tools.register(defineTool({
    name: 'scan_ports',
    description:
      'Scan one in-scope target for open TCP ports with nmap (runs inside the engagement container). '
      + 'Prefer this over raw bash for port discovery: the target and port set are scope-checked as '
      + 'structured arguments before anything executes. ports accepts an nmap spec ('
      + "'80,443,8000-9000') or 'top-1000' (requires an any-ports authorization). "
      + 'Returns the structured open-port list.',
    parameters: {
      target: { type: 'string', required: true, description: 'One IPv4 address or domain (no CIDR, no wildcard).' },
      ports: { type: 'string', required: true, description: "nmap port spec ('80,443,8000-9000') or the literal 'top-1000'." },
      rate: { type: 'integer', description: 'nmap timing template 1-5 (default 3; higher is faster and louder).' },
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean', required: true },
          host: { type: 'string' },
          openCount: { type: 'integer' },
          ports: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                port: { type: 'integer', required: true },
                protocol: { type: 'string', required: true },
                service: { type: 'string', required: true },
              },
              additionalProperties: false,
            },
          },
          rate: { type: 'integer' },
          truncated: { type: 'boolean' },
          error: { type: 'string' },
        },
        additionalProperties: false,
      },
      render: (_args, value) => [{
        type: 'text',
        text: value.ok
          ? `${value.openCount} open port(s) on ${value.host}: ${(value.ports ?? []).map(p => `${p.port}/${p.service || p.protocol}`).join(', ') || 'none'}`
          : `scan failed: ${value.error}`,
      }],
    },
    timeoutMs: 300_000,
    execute: async (args, exec) => {
      const target = validateScanTarget(args.target)
      const ports = validatePortsSpec(args.ports)
      const rate = clampRate(args.rate)
      const result = await run({ command: buildScanCommand(target, ports, rate), timeoutMs: 290_000 }, exec.signal)
      if (result.exitCode !== 0) {
        return { ok: false, rate, error: `nmap exited ${result.exitCode}: ${result.stderr.text.slice(0, 500)}` }
      }
      const scans = parseNmapGrepable(result.stdout.text)
      const scan = scans[0] ?? { host: target, ports: [] }
      return {
        ok: true,
        host: scan.host,
        openCount: scan.ports.length,
        ports: scan.ports,
        rate,
        truncated: result.stdout.truncated,
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'http_probe',
    description:
      'Probe one in-scope HTTP(S) URL with curl (runs inside the engagement container): status code, '
      + 'server/content-type fingerprint, page title, and redirect target. Redirects are NEVER followed '
      + '— the Location target is reported instead. Prefer this over raw bash for web surface checks: '
      + 'the URL and method are scope-checked as structured arguments before anything executes.',
    parameters: {
      url: { type: 'string', required: true, description: 'Full http(s) URL to probe.' },
      method: { type: 'string', enum: PROBE_METHODS, description: 'HTTP method (default GET).' },
      path: { type: 'string', description: "Absolute path appended to the URL's origin+path (must start with '/')." },
      headers: { type: 'array', items: { type: 'string' }, description: "Extra request headers, each 'Name: value'." },
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean', required: true },
          status: { type: 'integer' },
          server: { type: 'string' },
          contentType: { type: 'string' },
          redirectedTo: { type: 'string' },
          title: { type: 'string' },
          bodyBytes: { type: 'integer' },
          truncated: { type: 'boolean' },
          error: { type: 'string' },
        },
        additionalProperties: false,
      },
      render: (_args, value) => [{
        type: 'text',
        text: value.ok
          ? `${value.status} ${value.server ?? ''} ${value.contentType ?? ''}${value.redirectedTo ? ` -> ${value.redirectedTo}` : ''}${value.title ? ` — ${value.title}` : ''}`.trim()
          : `probe failed: ${value.error}`,
      }],
    },
    timeoutMs: 45_000,
    execute: async (args, exec) => {
      const method: ProbeMethod = args.method ?? 'GET'
      if (args.path !== undefined && !args.path.startsWith('/')) fail(`path must start with '/', got ${JSON.stringify(args.path)}`)
      const url = validateUrl(composeUrl(args.url, args.path))
      const headers = args.headers?.map(validateHeader)
      const result = await run({ command: buildProbeCommand(url, method, headers, false), timeoutMs: 40_000 }, exec.signal)
      if (result.exitCode !== 0) {
        return { ok: false, error: `curl exited ${result.exitCode}: ${result.stderr.text.slice(0, 500)}` }
      }
      const observation = parseHttpProbe(result.stdout)
      return { ok: true, ...observation }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'validate_finding',
    description:
      'Re-probe a recorded evidence fact with a minimal-impact read-only check, to promote a tentative '
      + 'lead or falsify it (runs inside the engagement container). The target is taken from the fact\'s '
      + 'host field — the authorization guard resolves the same fact before allowing the call, so an '
      + 'out-of-scope or missing fact fails closed. Record the outcome yourself with record_evidence '
      + '(confidence confirmed or negative, citing the validated fact id).',
    parameters: {
      evidence_id: { type: 'integer', required: true, description: 'Id of the recorded fact to validate.' },
      check: { type: 'string', required: true, enum: ['http-get', 'headers'], description: 'http-get: one GET, report status/title/fingerprint. headers: HEAD request, report response headers only.' },
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean', required: true },
          evidence_id: { type: 'integer' },
          check: { type: 'string' },
          outcome: { type: 'string' },
          status: { type: 'integer' },
          title: { type: 'string' },
          server: { type: 'string' },
          detail: { type: 'string' },
          error: { type: 'string' },
        },
        additionalProperties: false,
      },
      render: (_args, value) => [{
        type: 'text',
        text: value.ok
          ? `validation of #${value.evidence_id} (${value.check}): ${value.outcome} — ${value.detail}`
          : `validation failed: ${value.error}`,
      }],
    },
    timeoutMs: 45_000,
    execute: async (args, exec) => {
      const fact = evidenceOf(ctx)?.getFact(args.evidence_id)
      if (fact === undefined) {
        return { ok: false, error: `evidence #${args.evidence_id} not found (or evidence service unavailable)` }
      }
      if (typeof fact.host !== 'string' || fact.host === '') {
        return { ok: false, error: `evidence #${args.evidence_id} has no host to re-probe; record the target on the fact first` }
      }
      const url = validateUrl(/^https?:\/\//i.test(fact.host) ? fact.host : `http://${fact.host}`)
      const headOnly = args.check === 'headers'
      const result = await run({ command: buildProbeCommand(url, 'GET', undefined, headOnly), timeoutMs: 40_000 }, exec.signal)
      if (result.exitCode !== 0) {
        return {
          ok: true,
          evidence_id: args.evidence_id,
          check: args.check,
          outcome: 'unreachable',
          detail: `curl exited ${result.exitCode}: ${result.stderr.text.slice(0, 300)}`,
        }
      }
      const observation = parseHttpProbe(result.stdout)
      return {
        ok: true,
        evidence_id: args.evidence_id,
        check: args.check,
        outcome: 'responded',
        status: observation.status,
        ...(observation.title === undefined ? {} : { title: observation.title }),
        ...(observation.server === undefined ? {} : { server: observation.server }),
        detail: `${observation.status} ${observation.server ?? ''} ${observation.contentType ?? ''}`.trim(),
      }
    },
  }))
}
