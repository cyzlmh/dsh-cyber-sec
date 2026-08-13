/** cyber-tools seam probe: command builders and parsers; no LLM, Docker, credentials, or real target. */

import assert from 'node:assert/strict'
import { inject as cyberToolsInject } from '../plugins/cyber-tools/index.ts'
import {
  buildProbeCommand,
  buildScanCommand,
  clampRate,
  composeUrl,
  parseHttpProbe,
  parseNmapGrepable,
  validateHeader,
  validatePortsSpec,
  validateScanTarget,
} from '../plugins/cyber-tools/index.ts'

// --- Command builders: whitelists hold, dynamic words are single-quote escaped. ---

const scan = buildScanCommand('app.example.test', '80,443', 3)
assert.match(scan, /nmap -Pn --open -T3 -p '80,443' -oG - 'app\.example\.test'/)
assert.match(buildScanCommand('10.0.0.1', 'top-1000', 5), /--top-ports 1000 -oG - '10\.0\.0\.1'/)
assert.match(buildScanCommand('10.0.0.1', 'top-1000', 5), /-T5/)

// Injection-shaped inputs are rejected before a command string exists.
assert.throws(() => validateScanTarget('app.example.test; rm -rf /'), /IPv4 address or domain/)
assert.throws(() => validateScanTarget('10.0.0.0/24'), /IPv4 address or domain/)
assert.throws(() => validateScanTarget('*.example.test'), /IPv4 address or domain/)
assert.throws(() => validatePortsSpec('80; id'), /nmap spec/)
assert.throws(() => validatePortsSpec('0-99999'), /nmap spec|invalid port/)
assert.throws(() => validatePortsSpec('0'), /nmap spec/)
assert.equal(validatePortsSpec('top-1000'), 'top-1000')
assert.equal(validateScanTarget('APP.Example.TEST'), 'app.example.test')

// Rate clamps into -T1..-T5 (default 3).
assert.equal(clampRate(undefined), 3)
assert.equal(clampRate(0), 1)
assert.equal(clampRate(9), 5)

// URL composition matches the guard's rule exactly (base trailing slashes stripped).
assert.equal(composeUrl('https://app.example.test/', '/api/x'), 'https://app.example.test/api/x')
assert.equal(composeUrl('https://app.example.test/api', undefined), 'https://app.example.test/api')

// Probe command: never follows redirects; quotes headers and URL.
const probe = buildProbeCommand('https://app.example.test/api', 'GET', ["X-Test: a'b"], false)
assert.ok(!probe.includes('-L'))
assert.match(probe, /-X GET/)
assert.match(probe, /-H 'X-Test: a'\\''b'/)
assert.match(probe, /'https:\/\/app\.example\.test\/api'/)
assert.match(buildProbeCommand('https://app.example.test/', 'GET', undefined, true), /-I/)
assert.throws(() => validateHeader("Bad\r\nInjected: x"), /Name: value/)

// HEAD maps to -I, never `-X HEAD` (curl would wait for a Content-Length body
// that never arrives — exit 18 or a max-time timeout). Other methods keep -X.
const headProbe = buildProbeCommand('https://app.example.test/api', 'HEAD', undefined, false)
assert.match(headProbe, /-I/)
assert.ok(!headProbe.includes('-X'))
assert.match(buildProbeCommand('https://app.example.test/api', 'POST', undefined, false), /-X POST/)

// --- Parsers: structured output from real tool output shapes. ---

const grepable = [
  '# Nmap 7.94 scan initiated',
  'Host: 192.0.2.34 ()\tPorts: 80/open/tcp//http///, 443/open/tcp//https///\tIgnored State: filtered (998)',
  'Host: 192.0.2.35 ()\tStatus: Down',
].join('\n')
const scans = parseNmapGrepable(grepable)
assert.equal(scans.length, 1)
assert.equal(scans[0]?.host, '192.0.2.34')
assert.deepEqual(scans[0]?.ports, [
  { port: 80, protocol: 'tcp', service: 'http' },
  { port: 443, protocol: 'tcp', service: 'https' },
])

const httpOk = {
  text: 'HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><head><title>Welcome</title></head><body>x</body></html>',
  truncated: false,
}
const ok = parseHttpProbe(httpOk)
assert.equal(ok.status, 200)
assert.equal(ok.server, 'nginx/1.25')
assert.equal(ok.contentType, 'text/html; charset=utf-8')
assert.equal(ok.title, 'Welcome')
assert.equal(ok.truncated, false)

const httpRedirect = parseHttpProbe({ text: 'HTTP/1.1 302 Found\r\nLocation: https://evil.example.test/\r\n\r\n', truncated: false })
assert.equal(httpRedirect.status, 302)
assert.equal(httpRedirect.redirectedTo, 'https://evil.example.test/')

const httpTruncated = parseHttpProbe({ text: 'HTTP/1.1 200 OK\r\nServer: cut\r\n\r\npartial <ti', truncated: true })
assert.equal(httpTruncated.status, 200)
assert.equal(httpTruncated.truncated, true)
assert.equal(httpTruncated.title, undefined)

// --- Loader contract: declared inject covers every ctx service the plugin reads. ---
// The probe Context fakes do not enforce inject; the real cordis runtime throws
// "cannot get property X without inject" at load. Regression: cyber-tools once
// declared ['bash'] while registering three tools through ctx.tools.
assert.deepEqual([...cyberToolsInject].sort(), ['shell', 'tools'])

console.log('tools seam probe passed: command builders, whitelists, quoting, nmap/curl parsers, inject declaration')
