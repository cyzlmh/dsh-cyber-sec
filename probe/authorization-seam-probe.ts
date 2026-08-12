/** Target-aware guard seam probe; no LLM, Docker, credentials, or real target. */

import assert from 'node:assert/strict'
import { writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { authorizeNetwork, authorizeValidation, extractNetworkRequests, loadAuthorizationScope } from '../plugins/cyber-authorization/index.ts'

const dir = '/tmp/dsh-cyber-sec-authorization'
rmSync(dir, { recursive: true, force: true })
mkdirSync(dir, { recursive: true })
const scopePath = `${dir}/authorization.json`
writeFileSync(scopePath, JSON.stringify({
  version: 1,
  targets: [{ domain: 'app.example.test', ports: [443], methods: ['GET'], paths: ['/api'] }],
}))
const scope = loadAuthorizationScope(scopePath)

const allowed = await authorizeNetwork(scope, 'web_fetch', { url: 'https://app.example.test/api/status' })
assert.equal(allowed.decision, 'allow')
assert.equal(allowed.requests[0]?.port, 443)

const outside = await authorizeNetwork(scope, 'web_fetch', { url: 'https://other.example.test/api/status' })
assert.equal(outside.decision, 'deny')

const shell = extractNetworkRequests('bash', { command: 'curl https://app.example.test/api/status' })
assert.equal(shell.dynamic, false)
const shellAllowed = await authorizeNetwork(scope, 'bash', { command: 'curl https://app.example.test/api/status' })
assert.equal(shellAllowed.decision, 'allow')

const nmap = extractNetworkRequests('bash', { command: 'nmap -p 443 app.example.test' })
assert.equal(nmap.requests[0]?.port, 443)
const broadNmap = await authorizeNetwork(scope, 'bash', { command: 'nmap app.example.test' })
assert.equal(broadNmap.decision, 'deny')
const netcat = extractNetworkRequests('bash', { command: 'nc app.example.test 443' })
assert.equal(netcat.requests[0]?.port, 443)

const dynamic = await authorizeNetwork(scope, 'bash', { command: 'curl "$TARGET/api/status"' })
assert.equal(dynamic.decision, 'deny')
assert.match(dynamic.reason ?? '', /literal target/)

// Interpreters without a literal target pass as local compute (changed from
// fail-closed dynamic: definite network tools keep that veto; see D17).
const dynamicInterpreter = await authorizeNetwork(scope, 'bash', { command: 'python3 -c "requests.get(TARGET)"' })
assert.equal(dynamicInterpreter.decision, 'allow')

const redirect = await authorizeNetwork(scope, 'bash', { command: 'curl -L https://app.example.test/api/status' })
assert.equal(redirect.decision, 'deny')
assert.match(redirect.reason ?? '', /redirect/)


// Wildcard domain entries load and match subdomains (validator/matcher parity).
writeFileSync(scopePath, JSON.stringify({
  version: 1,
  targets: [{ domain: '*.example.test', ports: [443], methods: ['GET'] }],
}))
const wildcard = loadAuthorizationScope(scopePath)
assert.equal((await authorizeNetwork(wildcard, 'web_fetch', { url: 'https://sub.example.test/x' })).decision, 'allow')
assert.equal((await authorizeNetwork(wildcard, 'web_fetch', { url: 'https://other.test/x' })).decision, 'deny')


// Interpreter pass-through: no literal target → local compute (allowed);
// a literal out-of-scope target is still denied.
assert.equal((await authorizeNetwork(scope, 'bash', { command: 'python3 -c "print(1)"' })).decision, 'allow')
assert.equal((await authorizeNetwork(scope, 'bash', { command: 'node parse.js' })).decision, 'allow')
assert.equal((await authorizeNetwork(scope, 'bash', { command: 'python3 -c "import requests; requests.get(\'https://other.example.test/x\')"' })).decision, 'deny')

// Scanner port specs: ranges and -p- are checked as sets against scope ports.
writeFileSync(scopePath, JSON.stringify({
  version: 1,
  targets: [{ domain: 'app.example.test', ports: 'any', methods: ['GET'] }],
}))
const anyPort = loadAuthorizationScope(scopePath)
assert.equal((await authorizeNetwork(anyPort, 'bash', { command: 'nmap -p- app.example.test' })).decision, 'allow')
assert.equal((await authorizeNetwork(anyPort, 'bash', { command: 'nmap -p 1-1000 app.example.test' })).decision, 'allow')
assert.equal((await authorizeNetwork(scope, 'bash', { command: 'nmap -p 1-1000 app.example.test' })).decision, 'deny')
// A hinted list must be a subset: 80 is outside the [443] scope → deny.
assert.equal((await authorizeNetwork(scope, 'bash', { command: 'nmap -p 443,80 app.example.test' })).decision, 'deny')

// DNS tools get default port 53 (scope here allows only 443 → deny; any → allow).
assert.equal((await authorizeNetwork(anyPort, 'bash', { command: 'dig app.example.test' })).decision, 'allow')


// URL path components that look like domains (app.js) are masked, not re-flagged.
assert.equal((await authorizeNetwork(scope, 'bash', { command: 'curl https://app.example.test/api/app.js' })).decision, 'allow')
// Every URL in the command is scope-checked: the Referer path /favicon.ico is outside paths ['/api'] → deny.
assert.equal((await authorizeNetwork(scope, 'bash', { command: 'curl -s https://app.example.test/api/x -H "Referer: https://app.example.test/favicon.ico"' })).decision, 'deny')

// --- Typed domain tools (cyber-tools): authorization on structured args. ---
// scope here: app.example.test, ports [443], methods ['GET'], paths ['/api'].

// scan_ports: the port spec is checked as a SET against scope ports.
assert.equal((await authorizeNetwork(scope, 'scan_ports', { target: 'app.example.test', ports: '443' })).decision, 'allow')
assert.equal((await authorizeNetwork(scope, 'scan_ports', { target: 'app.example.test', ports: '443,80' })).decision, 'deny')
assert.equal((await authorizeNetwork(scope, 'scan_ports', { target: 'app.example.test', ports: '1-1000' })).decision, 'deny')
assert.equal((await authorizeNetwork(anyPort, 'scan_ports', { target: 'app.example.test', ports: '1-1000' })).decision, 'allow')
// 'top-1000' is not enumerable by the guard → requires a ports:'any' scope (fail-closed).
assert.equal((await authorizeNetwork(scope, 'scan_ports', { target: 'app.example.test', ports: 'top-1000' })).decision, 'deny')
assert.equal((await authorizeNetwork(anyPort, 'scan_ports', { target: 'app.example.test', ports: 'top-1000' })).decision, 'allow')
// Out-of-scope target and unparseable spec both fail closed.
assert.equal((await authorizeNetwork(scope, 'scan_ports', { target: 'other.example.test', ports: '443' })).decision, 'deny')
assert.equal((await authorizeNetwork(scope, 'scan_ports', { target: 'app.example.test', ports: 'not-a-spec' })).decision, 'deny')
assert.equal((await authorizeNetwork(scope, 'scan_ports', { target: 'app.example.test' })).decision, 'deny')

// http_probe: composed URL + method checked against host/ports/methods/paths.
assert.equal((await authorizeNetwork(scope, 'http_probe', { url: 'https://app.example.test/api/status' })).decision, 'allow')
assert.equal((await authorizeNetwork(scope, 'http_probe', { url: 'https://app.example.test', path: '/api/health' })).decision, 'allow')
assert.equal((await authorizeNetwork(scope, 'http_probe', { url: 'https://app.example.test', path: '/admin' })).decision, 'deny')
assert.equal((await authorizeNetwork(scope, 'http_probe', { url: 'https://app.example.test/api/x', method: 'POST' })).decision, 'deny')
assert.equal((await authorizeNetwork(scope, 'http_probe', { url: 'http://app.example.test/api/x' })).decision, 'deny')
assert.equal((await authorizeNetwork(scope, 'http_probe', { url: 'https://other.example.test/api/x' })).decision, 'deny')

// validate_finding: the target is resolved from the evidence store; any
// resolution gap fails closed. (Probe drives the pure function with a fake lookup.)
const facts = new Map([[7, { host: 'https://app.example.test/api/x' }], [8, { host: 'other.example.test' }], [9, {}]])
const lookup = (id) => facts.get(id)
assert.equal((await authorizeValidation(scope, { evidence_id: 7, check: 'http-get' }, lookup)).decision, 'allow')
assert.equal((await authorizeValidation(scope, { evidence_id: 8, check: 'http-get' }, lookup)).decision, 'deny')
assert.equal((await authorizeValidation(scope, { evidence_id: 9, check: 'http-get' }, lookup)).decision, 'deny')
assert.equal((await authorizeValidation(scope, { evidence_id: 404, check: 'http-get' }, lookup)).decision, 'deny')
assert.equal((await authorizeValidation(scope, { check: 'http-get' }, lookup)).decision, 'deny')

console.log('authorization seam probe passed: allow, out-of-scope, dynamic, redirect, and typed-tool cases')
