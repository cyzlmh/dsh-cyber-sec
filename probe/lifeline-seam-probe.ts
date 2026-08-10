/**
 * Lifeline seam probe for cyber-bash-container (ephemeral mode) — no LLM.
 *
 * Proves the P0 orphan fix: an ephemeral container is bound to the host process
 * by a held stdin pipe, so host death — here a SIGKILL, the one signal the
 * atexit trio cannot catch — stops AND auto-removes it. Self-re-execs: the child
 * (CYBER_LIFELINE_HOST=1) boots the real plugin ephemeral, runs one command to
 * prove `docker exec` works against the cat-PID1 container, writes a status
 * file, then idles; the parent SIGKILLs it and asserts the container is gone.
 *
 * The parent polls synchronously (Atomics.wait blocks the event loop, so async
 * stdout events cannot fire) — readiness travels through the status file and
 * fresh `docker inspect` calls, both independent of the loop.
 *
 * Run from the dsh source repo (tsconfig paths resolve the dsh imports):
 *   cd <dsh-source>  # default: sibling dir ../test-cyzlmh (override with $DSH_SOURCE)
 *   node --import tsx/esm <this-repo>/probe/lifeline-seam-probe.ts
 *
 * Env: CYBER_IMAGE (default kalilinux/kali-rolling:latest — needs bash for the
 * exec path), CYBER_CONTAINER (default cyber-probe-lifeline).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const image = process.env.CYBER_IMAGE ?? 'kalilinux/kali-rolling:latest'
const container = process.env.CYBER_CONTAINER ?? 'cyber-probe-lifeline'
const statusFile = join(tmpdir(), `.dsh-lifeline-${container}.status`)

function docker(args: string[]): string {
  return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
}
function running(): boolean {
  try {
    return docker(['container', 'inspect', '-f', '{{.State.Running}}', container]).trim() === 'true'
  } catch {
    return false
  }
}
function sleepMs(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

if (process.env.CYBER_LIFELINE_HOST === '1') {
  // Host = dsh analog: boot the real plugin ephemeral, prove exec works, idle.
  const { Context } = await import('cordis')
  const { default: LocalSubprocessService } = await import('@deepseek-ai/dsh-subprocess-local')
  const { default: ContainerBashExecutor } = await import('../plugins/cyber-bash-container/index.ts')
  const ctx = new Context()
  await ctx.plugin(LocalSubprocessService)
  await ctx.plugin(ContainerBashExecutor, { image, container, ephemeral: true })
  const result = await ctx.bash.run(ctx.bash.resolve({ command: 'echo exec-ok' }))
  writeFileSync(statusFile, `READY exit=${result.exitCode} out=${result.stdout.text.trim()}`)
  setInterval(() => {}, 1 << 30) // idle until the parent SIGKILLs us
} else {
  rmSync(statusFile, { force: true })
  try {
    docker(['container', 'rm', '-f', container])
  } catch { /* no leftover */ }

  const host = spawn(process.execPath, ['--import', 'tsx/esm', fileURLToPath(import.meta.url)], {
    env: { ...process.env, CYBER_LIFELINE_HOST: '1' },
    stdio: ['ignore', 'inherit', 'inherit'],
  })
  const hostAlive = (): boolean => {
    try {
      process.kill(host.pid ?? -1, 0)
      return true
    } catch {
      return false
    }
  }

  try {
    // 1. Host booted the plugin, ran a command, and the container is Running.
    let status = ''
    for (let i = 0; i < 600; i += 1) {
      try {
        status = readFileSync(statusFile, 'utf8')
      } catch { /* not written yet */ }
      if (status.includes('READY') && running()) break
      if (!status && !hostAlive()) throw new Error('host process exited during boot before READY')
      sleepMs(100)
    }
    assert.match(status, /READY/, 'host booted the plugin and ran a command')
    assert.match(status, /exit=0 out=exec-ok/, 'docker exec works against the cat-PID1 lifeline container')
    assert.ok(running(), 'ephemeral container is Running under the live host')
    const managed = docker(['container', 'inspect', '-f', '{{index .Config.Labels "dsh.cyber.managed"}}', container]).trim()
    const mode = docker(['container', 'inspect', '-f', '{{index .Config.Labels "dsh.cyber.mode"}}', container]).trim()
    assert.equal(managed, '1', 'container carries dsh.cyber.managed=1 (ops surface can find it)')
    assert.equal(mode, 'ephemeral', 'container carries dsh.cyber.mode=ephemeral')
    console.log('✅ 1. ephemeral container Running; docker exec OK; labels managed=1 mode=ephemeral —', status)

    // 2. SIGKILL the host: the atexit trio cannot fire, only the stdin lifeline can.
    const t0 = Date.now()
    host.kill('SIGKILL')
    let gone = false
    for (let i = 0; i < 100; i += 1) {
      if (!running()) { gone = true; break }
      sleepMs(100)
    }
    const elapsed = Date.now() - t0
    assert.ok(gone, `container must stop within ~10s of host SIGKILL (took ${elapsed}ms)`)
    console.log(`✅ 2. host SIGKILL → container stopped in ${elapsed}ms (stdin-EOF lifeline, no atexit)`)

    // 3. --rm removed it, not merely stopped — no husk to reconcile.
    let removed = false
    try {
      docker(['container', 'inspect', container])
    } catch {
      removed = true
    }
    assert.ok(removed, 'container auto-removed by --rm (no husk, no orphan)')
    console.log('✅ 3. container auto-removed by --rm — no orphan, no husk')

    console.log('\n✅ lifeline seam: ephemeral container dies with the host (P0 orphan fix, D23)')
  } finally {
    try { host.kill('SIGKILL') } catch { /* already gone */ }
    try { docker(['container', 'rm', '-f', container]) } catch { /* already gone */ }
    rmSync(statusFile, { force: true })
  }
}
