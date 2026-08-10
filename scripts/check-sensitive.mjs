#!/usr/bin/env node
/**
 * Secret/target-data submission gate.
 *
 * The scanner deliberately reports only path/commit identifiers, never the
 * matched value. `--history` scans all reachable Git revisions; use it before
 * release and after any redaction. It is intentionally conservative around
 * public IPv4 addresses and high-confidence credential formats, while leaving
 * generic security-method examples (e.g. the skills corpus) alone.
 */

import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

const history = process.argv.includes('--history')
const tracked = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' })
  .split('\0')
  .filter(Boolean)
  .filter(file => !file.startsWith('evidence/'))

const highConfidence = [
  { name: 'secret-token', pattern: /\b(?:sk|ghp|github_pat)-[A-Za-z0-9_-]{16,}\b/g, historyPattern: '(sk-|ghp_|github_pat)[A-Za-z0-9_-]{16}' },
  { name: 'private-key', pattern: /-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP )?PRIVATE KEY-----/g, historyPattern: 'BEGIN .*PRIVATE KEY' },
  { name: 'cloud-access-key', pattern: /\bAKIA[0-9A-Z]{16}\b/g, historyPattern: 'AKIA[0-9A-Z]{16}' },
  { name: 'credential-assignment', pattern: /\b(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{16,}/gi, historyPattern: '(password|passwd|secret|token|api[_-]?key)[[:space:]]*[:=][[:space:]]*[A-Za-z0-9+/=_-]{16}' },
]

function isPublicIpv4(value) {
  const octets = value.split('.').map(Number)
  if (octets.length !== 4 || octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return false
  const [a, b] = octets
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false
  if (a === 169 && b === 254) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && (b === 0 || b === 168)) return false
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return false
  if (a === 203 && b === 0 && octets[2] === 113) return false
  return true
}

function currentFindings(file, text) {
  const findings = []
  for (const entry of highConfidence) {
    entry.pattern.lastIndex = 0
    if (entry.pattern.test(text)) findings.push(`${file}:${entry.name}`)
  }
  // The imported skills corpus contains deliberately generic DNS/SSRF examples
  // (public DNS, metadata ranges, etc.), not engagement data. Keep credential
  // patterns active there, but do not turn those teaching examples into a
  // target-data finding.
  if (!file.startsWith('plugins/cyber-skills/skills/')) {
    const ips = text.match(/(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g) ?? []
    if (ips.some(isPublicIpv4)) findings.push(`${file}:public-ipv4`)
  }
  return findings
}

const findings = []
for (const file of tracked) {
  let text
  try {
    text = readFileSync(file, 'utf8')
  } catch {
    continue
  }
  findings.push(...currentFindings(file, text))
}

if (history) {
  // The scanner's own source contains its historyPattern literals, so every
  // -G query would self-match this file; it holds no secrets by design.
  const selfExclusion = ':!scripts/check-sensitive.mjs'
  for (const entry of highConfidence) {
    if (entry.historyPattern === undefined) continue
    const commits = execFileSync('git', ['log', '--all', '--format=%H', '-G', entry.historyPattern, '--', selfExclusion], { encoding: 'utf8' })
      .split('\n')
      .filter(Boolean)
    for (const commit of commits) findings.push(`history:${commit}:${entry.name}`)
  }
  // IPv4 history scan applies the same public-range filter as the worktree
  // scan: -G only finds candidate commits, then matched literals are filtered.
  const candidates = execFileSync('git', ['log', '--all', '--format=%H', '-G', '([0-9]{1,3}\\.){3}[0-9]{1,3}', '--', ':!plugins/cyber-skills/skills', selfExclusion], { encoding: 'utf8' })
    .split('\n')
    .filter(Boolean)
  for (const commit of candidates) {
    const matches = execFileSync('git', ['grep', '-h', '-o', '-E', '[0-9]{1,3}(\.[0-9]{1,3}){3}', commit, '--', '.', ':!plugins/cyber-skills/skills', selfExclusion], { encoding: 'utf8' })
      .split('\n')
      .filter(Boolean)
    if (matches.some(isPublicIpv4)) findings.push(`history:${commit}:public-ipv4`)
  }
}

const unique = [...new Set(findings)]
if (unique.length > 0) {
  console.error(`sensitive-data check failed (${unique.length} findings; values redacted):`)
  for (const finding of unique) console.error(`- ${finding}`)
  process.exitCode = 1
} else {
  console.log(`sensitive-data check passed (${tracked.length} tracked files${history ? ', history included' : ''})`)
}
