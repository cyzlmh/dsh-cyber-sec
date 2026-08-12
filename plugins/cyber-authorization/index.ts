/**
 * Target-aware authorization guard for the cyber-sec profile.
 *
 * The prompt is guidance, not an authorization boundary. This plugin loads a
 * written scope from the engagement workspace and installs a monotonic dsh
 * tool guard. Recognized network-bearing bash commands and `web_fetch` calls
 * must contain a literal target whose host, port, path, and method are in
 * scope; scanner port specs (single/list/range/`-p-`) must be subsets of the
 * target's ports (`'any'` authorizes full scans). Interpreters and dual-purpose
 * tools (python/node/ruby/perl/php/openssl/git) are guarded only when a literal
 * target is extractable — otherwise they pass as local compute, with container
 * confinement, the written scope, and the standard tool-call log as the boundary
 * (documented escape hatch: encoded commands are outside this guard's reach).
 * Dynamic targets for definite network tools, redirects requested by shell
 * clients, and calls without an agent session fail closed. DSH's standard
 * `tool/call`, `tool/result`, and approval events form the durable audit trail;
 * this plugin does not introduce session event vocabulary.
 *
 * Typed domain tools (cyber-tools) are authorized on their STRUCTURED
 * arguments — no shell parsing on this path: `scan_ports` contributes its
 * target and full port set ('top-1000' is not enumerable and therefore
 * requires a ports:'any' scope entry), `http_probe` its composed URL and
 * method, and `validate_finding` its target resolved from the evidence store
 * (an unresolvable fact fails closed).
 *
 * Scope file example (keep the real file gitignored):
 * {
 *   "version": 1,
 *   "targets": [
 *     { "domain": "app.example.test", "ports": [443], "methods": ["GET", "POST"] },
 *     { "cidr": "192.0.2.0/24", "ports": [80], "methods": ["GET"] }
 *   ]
 * }
 */

import { readFileSync } from 'node:fs'
import { isIP } from 'node:net'
import { lookup } from 'node:dns/promises'
import { resolve } from 'node:path'
import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'

export const name = 'cyber-authorization'
export const inject = ['tools']

export interface ScopeTarget {
  domain?: string
  ip?: string
  cidr?: string
  /** In-scope ports, or 'any' to authorize every port on the target (e.g. full port scans). */
  ports: number[] | 'any'
  methods: string[]
  paths?: string[]
}

export interface AuthorizationScope {
  version: 1
  targets: ScopeTarget[]
}

export interface Config {
  /** JSON scope path; relative paths are engagement-workspace relative. */
  path?: string
}

export const Config: z<Config> = z.object({
  path: z.string().default('authorization.json'),
})

/** Network request extracted from a tool call. `ports` carries a scanner's full port set; when absent, `port` is the single checked port. */
export interface NetworkRequest {
  host: string
  port: number
  ports?: number[]
  path: string
  method: string
  display: string
}

export interface Verdict {
  decision: 'allow' | 'deny'
  reason?: string
  requests: NetworkRequest[]
  resolved: string[]
}

// Tools whose invocation is definitely a network action: no literal target
// means the target is dynamic, which fails closed.
const NETWORK_COMMANDS = /\b(?:curl|wget|httpx|nmap|masscan|nc|netcat|telnet|ssh|ftp|dig|host|nslookup|nikto|sqlmap|ffuf|gobuster|dirsearch|socat)\b/i
// Interpreters and dual-purpose tools: usually local compute. Guarded only
// when a literal target is extractable; otherwise the written scope, container
// confinement, and the standard tool-call log are the boundary (documented escape hatch).
const INTERPRETERS = /\b(?:python(?:3)?|node|ruby|perl|php|openssl|git)\b/i
const COMMAND_WORDS = new Set([
  'curl', 'wget', 'httpx', 'nmap', 'masscan', 'nc', 'netcat', 'telnet', 'ssh',
  'ftp', 'dig', 'host', 'nslookup', 'nikto', 'sqlmap', 'ffuf', 'gobuster', 'dirsearch',
])
const URL_PATTERN = /https?:\/\/[^\s'"`<>]+/gi
const IPV4_PATTERN = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\w.])/g
const DOMAIN_PATTERN = /(?<![@\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::\d{1,5})?(?![\w-])/gi

function fail(message: string): never {
  throw new Error(`cyber-authorization: ${message}`)
}

function positivePort(value: unknown): number {
  if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > 65535) {
    fail(`invalid port ${JSON.stringify(value)}`)
  }
  return value as number
}

function normalizeTarget(raw: unknown, index: number): ScopeTarget {
  if (typeof raw !== 'object' || raw === null) fail(`targets[${index}] must be an object`)
  const input = raw as Record<string, unknown>
  const addressKeys = ['domain', 'ip', 'cidr'].filter(key => typeof input[key] === 'string' && input[key] !== '')
  if (addressKeys.length !== 1) fail(`targets[${index}] must contain exactly one of domain, ip, cidr`)
  const addressKey = addressKeys[0]!
  const address = input[addressKey] as string
  if (addressKey === 'ip' && isIP(address) !== 4) fail(`targets[${index}].ip must be an IPv4 address`)
  if (addressKey === 'cidr' && !parseCidr(address)) fail(`targets[${index}].cidr must be an IPv4 CIDR`)
  if (addressKey === 'domain' && !/^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(address)) {
    fail(`targets[${index}].domain is invalid`)
  }
  const ports = input.ports === 'any' ? 'any' : (() => {
    if (!Array.isArray(input.ports) || input.ports.length === 0) fail(`targets[${index}].ports must be 'any' or a non-empty array`)
    return input.ports.map(positivePort)
  })()
  if (!Array.isArray(input.methods) || input.methods.length === 0) fail(`targets[${index}].methods must be non-empty`)
  const methods = input.methods.map(method => {
    if (typeof method !== 'string' || !/^[A-Z]+$/.test(method)) fail(`targets[${index}].methods must be uppercase tokens`)
    return method
  })
  const paths = input.paths === undefined ? undefined : input.paths
  if (paths !== undefined && (!Array.isArray(paths) || paths.some(path => typeof path !== 'string' || !path.startsWith('/')))) {
    fail(`targets[${index}].paths must contain absolute URL paths`)
  }
  return {
    [addressKey]: addressKey === 'domain' ? address.toLowerCase() : address,
    ports,
    methods,
    ...(paths === undefined ? {} : { paths: paths as string[] }),
  } as ScopeTarget
}

export function loadAuthorizationScope(path: string): AuthorizationScope {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    fail(`cannot read scope file ${path}: ${String(error)}`)
  }
  if (typeof raw !== 'object' || raw === null) fail('scope must be a JSON object')
  const input = raw as Record<string, unknown>
  if (input.version !== 1) fail('scope version must be 1')
  if (!Array.isArray(input.targets) || input.targets.length === 0) fail('scope.targets must be non-empty')
  return { version: 1, targets: input.targets.map(normalizeTarget) }
}

function parseCidr(value: string): { network: number; mask: number } | undefined {
  const parts = value.split('/')
  const rawAddress = parts[0] ?? ''
  const rawBits = parts[1] ?? ''
  if (isIP(rawAddress) !== 4 || !/^\d+$/.test(rawBits)) return undefined
  const bits = Number(rawBits)
  if (bits < 0 || bits > 32) return undefined
  const address = ipv4ToInt(rawAddress)
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return { network: address & mask, mask }
}

function ipv4ToInt(value: string): number {
  return value.split('.').reduce((result, octet) => (result * 256) + Number(octet), 0) >>> 0
}

function ipInTarget(address: string, target: ScopeTarget): boolean {
  if (target.ip !== undefined) return address === target.ip
  if (target.cidr !== undefined) {
    const cidr = parseCidr(target.cidr)
    return cidr !== undefined && (ipv4ToInt(address) & cidr.mask) === cidr.network
  }
  return false
}

function domainInTarget(host: string, target: ScopeTarget): boolean {
  if (target.domain === undefined) return false
  const domain = target.domain.replace(/^\*\./, '')
  return target.domain.startsWith('*.') ? (host === domain || host.endsWith(`.${domain}`)) : host === domain
}

function targetPortAllows(target: ScopeTarget, port: number): boolean {
  return target.ports === 'any' || target.ports.includes(port)
}

function targetMethodPathAllows(request: NetworkRequest, target: ScopeTarget): boolean {
  const portOk = request.ports === undefined
    ? targetPortAllows(target, request.port)
    : request.ports.every(port => targetPortAllows(target, port))
  // Paths are an HTTP-layer constraint: a request carrying a scanner port SET
  // has no single URL path, so the paths clause does not apply to it.
  const pathOk = request.ports !== undefined
    || target.paths === undefined
    || target.paths.some(path => request.path === path || request.path.startsWith(`${path}/`))
  return portOk && target.methods.includes(request.method) && pathOk
}

function methodFromCommand(command: string): string {
  const explicit = command.match(/(?:^|\s)(?:-X|--request)\s+['"]?([A-Za-z]+)\b/i)
  if (explicit !== null) return (explicit[1] ?? 'GET').toUpperCase()
  return /(?:^|\s)(?:-d|--data(?:-raw|-binary)?|--json)\b/.test(command) ? 'POST' : 'GET'
}

function defaultPort(protocol: string): number {
  return protocol === 'https:' ? 443 : 80
}

function requestFromUrl(raw: string, method: string): NetworkRequest | undefined {
  try {
    const url = new URL(raw)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined
    return {
      host: url.hostname.toLowerCase(),
      port: url.port === '' ? defaultPort(url.protocol) : positivePort(Number(url.port)),
      path: url.pathname || '/',
      method,
      display: `${url.protocol}//${url.host}${url.pathname || '/'}`,
    }
  } catch {
    return undefined
  }
}

const ALL_PORTS: number[] = Array.from({ length: 65535 }, (_, index) => index + 1)

/** Parse an nmap/masscan port spec: single ports, comma lists, ranges, `-` for all. Unparseable or out-of-range specs return undefined (fail-closed upstream). */
export function parsePortSpec(spec: string): number[] | undefined {
  if (spec === '-') return ALL_PORTS
  const ports = new Set<number>()
  for (const part of spec.split(',')) {
    const range = part.match(/^(\d{1,5})-(\d{1,5})$/)
    if (range !== null) {
      const lo = Number(range[1])
      const hi = Number(range[2])
      if (hi < lo || lo < 1 || hi > 65535) return undefined
      for (let port = lo; port <= hi; port += 1) ports.add(port)
    } else if (/^\d{1,5}$/.test(part)) {
      // Out-of-range single ports return undefined like any other bad spec:
      // throwing here would bypass the structured deny result.
      const port = Number(part)
      if (port < 1 || port > 65535) return undefined
      ports.add(port)
    } else {
      return undefined
    }
  }
  return [...ports]
}

/** Scanner port hint from `-p <spec>` / `-p<spec>` / `--ports <spec>`; undefined when absent or unparseable. */
function scannerPortHint(command: string): number[] | undefined {
  const tokens = command.split(/\s+/)
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? ''
    if (token === '-p' || token === '--port' || token === '--ports') {
      const spec = tokens[index + 1]
      return spec === undefined ? undefined : parsePortSpec(spec.replace(/['"]/g, ''))
    }
    if (token.startsWith('-p') && !token.startsWith('--') && token.length > 2) {
      return parsePortSpec(token.slice(2).replace(/['"]/g, ''))
    }
  }
  return undefined
}

function commandPortHint(command: string): number | undefined {
  const explicit = command.match(/(?:^|\s)(?:-p|--ports?)\s+([0-9]{1,5})(?:\s|$)/i)
  if (explicit !== null) return positivePort(Number(explicit[1]))
  const positional = command.match(/(?:^|\s)(?:nc|netcat|telnet|ssh|ftp)\s+\S+\s+([0-9]{1,5})(?:\s|$)/i)
  return positional === null ? undefined : positivePort(Number(positional[1]))
}

function commandName(command: string): string | undefined {
  const match = command.match(/\b(?:curl|wget|httpx|nmap|masscan|nc|netcat|telnet|ssh|ftp|dig|host|nslookup|nikto|sqlmap|ffuf|gobuster|dirsearch|python(?:3)?|node|ruby|perl|php|openssl|git|socat)\b/i)
  return match?.[0]?.toLowerCase()
}

function defaultBarePort(name: string | undefined): number | undefined {
  if (name === 'curl' || name === 'wget') return 80
  if (name === 'ssh') return 22
  if (name === 'ftp') return 21
  if (name === 'telnet') return 23
  if (name === 'dig' || name === 'host' || name === 'nslookup') return 53
  return undefined
}

export function extractNetworkRequests(toolName: string, args: unknown): { requests: NetworkRequest[]; dynamic: boolean; redirect: boolean } {
  if (toolName === 'scan_ports') {
    // Typed scanner: the port set comes from structured args, not shell
    // parsing. 'top-1000' is not enumerable here; representing it as ALL_PORTS
    // makes the subset check require a ports:'any' scope entry (fail-closed).
    const input = args as { target?: unknown; ports?: unknown }
    if (typeof input.target !== 'string' || typeof input.ports !== 'string') {
      return { requests: [], dynamic: true, redirect: false }
    }
    const ports = input.ports === 'top-1000' ? ALL_PORTS : parsePortSpec(input.ports)
    if (ports === undefined || ports.length === 0) return { requests: [], dynamic: true, redirect: false }
    const host = input.target.toLowerCase()
    return { requests: [{ host, port: ports[0]!, ports, path: '/', method: 'GET', display: input.target }], dynamic: false, redirect: false }
  }
  if (toolName === 'http_probe') {
    // Typed probe: compose the URL exactly as the tool does (base + path).
    const input = args as { url?: unknown; method?: unknown; path?: unknown }
    if (typeof input.url !== 'string') return { requests: [], dynamic: true, redirect: false }
    const composed = typeof input.path === 'string' ? input.url.replace(/\/+$/, '') + input.path : input.url
    const method = typeof input.method === 'string' ? input.method.toUpperCase() : 'GET'
    const request = requestFromUrl(composed, method)
    return { requests: request === undefined ? [] : [request], dynamic: request === undefined, redirect: false }
  }
  if (toolName === 'web_fetch') {
    const url = typeof args === 'object' && args !== null && typeof (args as { url?: unknown }).url === 'string'
      ? (args as { url: string }).url
      : undefined
    const request = url === undefined ? undefined : requestFromUrl(url, 'GET')
    return { requests: request === undefined ? [] : [request], dynamic: request === undefined, redirect: false }
  }
  if (toolName !== 'bash' || typeof args !== 'object' || args === null || typeof (args as { command?: unknown }).command !== 'string') {
    return { requests: [], dynamic: false, redirect: false }
  }
  const command = (args as { command: string }).command
  const isNetworkTool = NETWORK_COMMANDS.test(command)
  if (!isNetworkTool && !INTERPRETERS.test(command)) return { requests: [], dynamic: false, redirect: false }
  const method = methodFromCommand(command)
  const name = commandName(command)
  const redirect = /(?:^|\s)(?:-L|--location(?:-trusted)?)(?:\s|$)/.test(command)
  // Scanners carry their full hinted port set on the request; a missing or
  // unparseable port spec is never reduced to a default port — fail closed.
  if (name === 'nmap' || name === 'masscan') {
    const hintedPorts = scannerPortHint(command)
    if (hintedPorts === undefined) return { requests: [], dynamic: true, redirect }
    const requests = [...command.matchAll(IPV4_PATTERN), ...command.matchAll(DOMAIN_PATTERN)]
      .map(match => match[0].replace(/[),.;:]+$/, ''))
      .filter(candidate => !COMMAND_WORDS.has(candidate.toLowerCase()))
      .map(host => ({ host: host.toLowerCase(), port: hintedPorts[0]!, ports: hintedPorts, path: '/', method, display: host }))
    return { requests, dynamic: requests.length === 0, redirect }
  }
  const hintedPort = commandPortHint(command)
  const barePort = hintedPort ?? defaultBarePort(name)
  const urlMatches = [...command.matchAll(URL_PATTERN)]
  const requests = urlMatches
    .map(match => requestFromUrl(match[0].replace(/[),.;]+$/, ''), method))
    .filter((request): request is NetworkRequest => request !== undefined)
  // Mask URL spans before bare-candidate scanning: path components like
  // `app.js`/`favicon.ico` are syntactically domains (js/ico are TLDs) and
  // would otherwise be re-flagged as out-of-scope bare targets.
  let masked = command
  for (const match of urlMatches) {
    masked = masked.split(match[0]).join(' '.repeat(match[0].length))
  }
  const candidates = [...masked.matchAll(IPV4_PATTERN), ...masked.matchAll(DOMAIN_PATTERN)]
    .map(match => match[0].replace(/[),.;]+$/, ''))
    .filter(candidate => !COMMAND_WORDS.has(candidate.toLowerCase()))
  for (const candidate of candidates) {
    const match = candidate.match(/^(.+?)(?::(\d{1,5}))?$/)
    if (match === null) continue
    const host = (match[1] ?? '').toLowerCase()
    const port = match[2] === undefined ? undefined : positivePort(Number(match[2]))
    if (requests.some(request => request.host === host)) continue
    const inferredPort = port ?? barePort
    if (inferredPort === undefined) continue
    requests.push({ host, port: inferredPort, path: '/', method, display: candidate })
  }
  // No extractable literal target: definite network tools fail closed
  // (dynamic target); interpreters pass through — they are local compute as
  // far as the guard can tell (documented escape hatch, see module header).
  return { requests, dynamic: requests.length === 0 && isNetworkTool, redirect }
}

async function resolvedAddresses(host: string): Promise<string[]> {
  if (isIP(host) !== 0) return [host]
  try {
    return (await lookup(host, { all: true })).map(entry => entry.address)
  } catch {
    return []
  }
}

function scopeMatches(request: NetworkRequest, addresses: string[], scope: AuthorizationScope): boolean {
  return scope.targets.some(target => {
    if (!targetMethodPathAllows(request, target)) return false
    if (domainInTarget(request.host, target)) return true
    return target.domain === undefined
      && addresses.length > 0
      && addresses.every(address => isIP(address) === 4 && ipInTarget(address, target))
  })
}

export async function authorizeNetwork(scope: AuthorizationScope, toolName: string, args: unknown): Promise<Verdict> {
  const parsed = extractNetworkRequests(toolName, args)
  return evaluate(parsed.requests, parsed.dynamic, parsed.redirect, scope)
}

/** Minimal evidence-service surface the guard reads to resolve a validate_finding target. */
export interface ValidationFactLookup {
  (id: number): { host?: string } | undefined
}

/**
 * Authorize one `validate_finding` call: its target lives in the evidence
 * store, not in the arguments, so the guard resolves the fact first. A
 * missing/invalid id, an unknown fact, or a fact without a host all fail
 * closed — the tool cannot re-probe what the guard cannot scope-check.
 */
export async function authorizeValidation(scope: AuthorizationScope, args: unknown, lookupFact: ValidationFactLookup): Promise<Verdict> {
  const input = typeof args === 'object' && args !== null ? args as { evidence_id?: unknown } : {}
  const id = typeof input.evidence_id === 'number' ? input.evidence_id : undefined
  const fact = id === undefined ? undefined : lookupFact(id)
  const host = fact?.host
  if (typeof host !== 'string' || host === '') {
    return { decision: 'deny', reason: 'validate_finding target cannot be resolved from the evidence store; fail closed', requests: [], resolved: [] }
  }
  const request = requestFromUrl(/^https?:\/\//i.test(host) ? host : `http://${host}`, 'GET')
  if (request === undefined) {
    return { decision: 'deny', reason: `validate_finding fact host ${JSON.stringify(host)} is not an http(s) target`, requests: [], resolved: [] }
  }
  return evaluate([request], false, false, scope)
}

async function evaluate(requests: NetworkRequest[], dynamic: boolean, redirect: boolean, scope: AuthorizationScope): Promise<Verdict> {
  if (dynamic) return { decision: 'deny', reason: 'network command has no literal target; dynamic target resolution is fail-closed', requests, resolved: [] }
  if (redirect) return { decision: 'deny', reason: 'shell redirects are not an authorized target boundary; retry the final in-scope URL directly', requests, resolved: [] }
  const resolved: string[] = []
  for (const request of requests) {
    const addresses = await resolvedAddresses(request.host)
    resolved.push(...addresses)
    if (!scopeMatches(request, addresses, scope)) {
      return { decision: 'deny', reason: `target ${request.display} is outside the written authorization scope`, requests, resolved }
    }
  }
  return { decision: 'allow', requests, resolved }
}

/** Deterministic approval tier after scope authorization succeeds. */
export function approvalReason(toolName: string, args: unknown, requests: NetworkRequest[]): string | undefined {
  if (toolName === 'scan_ports') {
    const input = typeof args === 'object' && args !== null ? args as { ports?: unknown; rate?: unknown } : {}
    const ports = typeof input.ports === 'string' ? parsePortSpec(input.ports) : undefined
    if (input.ports === 'top-1000' || (ports !== undefined && ports.length > 100)) {
      return 'broad port scans require one-time approval'
    }
    if (typeof input.rate === 'number' && input.rate >= 4) {
      return 'aggressive scan rates require one-time approval'
    }
    return undefined
  }
  if (toolName === 'http_probe') {
    const method = typeof args === 'object' && args !== null && typeof (args as { method?: unknown }).method === 'string'
      ? (args as { method: string }).method.toUpperCase()
      : 'GET'
    return method === 'GET' || method === 'HEAD'
      ? undefined
      : `HTTP ${method} probes require one-time approval`
  }
  if (toolName === 'bash' && requests.length > 0) {
    return 'raw shell network actions require one-time approval; prefer a typed cyber tool when available'
  }
  return undefined
}

export function apply(ctx: Context, config: Config = {}): void {
  const scope = loadAuthorizationScope(resolve(config.path ?? 'authorization.json'))
  const states = new WeakMap<object, Verdict>()
  const evidenceLookup: ValidationFactLookup = (id) =>
    (ctx as unknown as { evidence?: { getFact(id: number): { host?: string } | undefined } }).evidence?.getFact(id)

  ctx.on('tools/pre-execute', async (exec, next) => {
    if (exec.name === 'validate_finding') {
      const verdict = exec.agent === undefined
        ? { decision: 'deny' as const, reason: 'network action requires an agent session for a durable tool-call audit', requests: [], resolved: [] }
        : await authorizeValidation(scope, exec.arguments, evidenceLookup)
      states.set(exec, verdict)
      return verdict.decision === 'allow'
        ? next()
        : { kind: 'deny' as const, reason: verdict.reason ?? 'authorization denied' }
    }
    const parsed = extractNetworkRequests(exec.name, exec.arguments)
    if (parsed.requests.length === 0 && !parsed.dynamic) return next()
    const verdict = exec.agent === undefined
      ? { decision: 'deny' as const, reason: 'network action requires an agent session for a durable tool-call audit', requests: parsed.requests, resolved: [] }
      : await evaluate(parsed.requests, parsed.dynamic, parsed.redirect, scope)
    states.set(exec, verdict)
    if (verdict.decision === 'deny') return { kind: 'deny' as const, reason: verdict.reason ?? 'authorization denied' }
    const reason = approvalReason(exec.name, exec.arguments, parsed.requests)
    return reason === undefined ? next() : { kind: 'ask' as const, reason }
  })

  // Monotonic: even if a later pre-execute listener returns allow, this guard
  // preserves the target decision made above. A missing state for a network
  // tool is denied rather than treated as an installation-order accident.
  ctx.tools.guard((exec) => {
    if (exec.name === 'validate_finding') {
      // Same monotonic rule as the generic path: a missing state is denied,
      // never treated as an installation-order accident.
      const verdict = states.get(exec)
      if (verdict === undefined) {
        const reason = 'authorization check did not complete; network action denied'
        return reason
      }
      return verdict.decision === 'allow' ? undefined : verdict.reason ?? 'authorization denied'
    }
    const parsed = extractNetworkRequests(exec.name, exec.arguments)
    if (parsed.requests.length === 0 && !parsed.dynamic) return undefined
    const verdict = states.get(exec)
    if (verdict === undefined) {
      const reason = 'authorization check did not complete; network action denied'
      return reason
    }
    return verdict.decision === 'allow' ? undefined : verdict.reason ?? 'authorization denied'
  })
}
