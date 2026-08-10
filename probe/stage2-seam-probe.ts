/**
 * Stage-2 seam probe for cyber-bash-container — no LLM, no composition YAML.
 * Boots a raw cordis Context with subprocess-local + the container executor
 * and asserts the seam contract directly: sandboxMode advertisement,
 * foreground run (output/exit/env/stdin), timeout kill, and background
 * lifecycle (start → readOutput → kill → done).
 *
 * Run from the dsh source repo (tsconfig paths resolve the dsh imports):
 *   cd <dsh-source>  # default: sibling dir ../test-cyzlmh (override with $DSH_SOURCE)
 *   node --import tsx/esm <this-repo>/probe/stage2-seam-probe.ts
 *
 * Env: CYBER_IMAGE (default cyberstrike-kali:latest), CYBER_CONTAINER
 * (default cyber-probe-stage2).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, rmSync } from 'node:fs'
import { Context } from 'cordis'
import LocalSubprocessService from '@deepseek-ai/dsh-subprocess-local'
import ContainerBashExecutor from '../plugins/cyber-bash-container/index.ts'

const image = process.env.CYBER_IMAGE ?? 'cyberstrike-kali:latest'
const container = process.env.CYBER_CONTAINER ?? 'cyber-probe-stage2'
const HOST_MOUNT = '/tmp/dsh-cyber-sec-stage2-mount'
const HOST_MOUNT_RO = '/tmp/dsh-cyber-sec-stage2-mount-ro'
rmSync(HOST_MOUNT, { recursive: true, force: true })
rmSync(HOST_MOUNT_RO, { recursive: true, force: true })

const ctx = new Context()
const subprocessFiber = await ctx.plugin(LocalSubprocessService)
await ctx.plugin(ContainerBashExecutor, {
  image,
  container,
  graceMs: 200,
  mounts: [
    { host: HOST_MOUNT, container: '/mnt/engagement' },
    { host: HOST_MOUNT_RO, container: '/mnt/ro', readonly: true },
  ],
})
const bash = ctx.bash

// D4: the executor advertises the virtual confining mode permission requires.
assert.equal(bash.sandboxMode, 'workspace-write', 'sandboxMode advertisement')

// 1. Foreground run: output, exit code, fixed container workdir.
const hello = await bash.run(bash.resolve({ command: 'whoami && pwd && grep -o ' + "'^ID=.*' /etc/os-release" }))
assert.equal(hello.exitCode, 0, 'foreground exit code')
assert.match(hello.stdout.text, /root/, 'runs as container user')
assert.match(hello.stdout.text, /\/work/, 'fixed container workdir')
assert.equal(hello.sandbox?.mode, 'workspace-write', 'run sandbox fact')
assert.equal(hello.sandbox?.denied, false, 'run denial fact')
console.log('✅ 1. foreground run:', JSON.stringify(hello.stdout.text.trim()))

// 2. Explicit env crosses the boundary via docker exec -e; ambient host env does not.
process.env.PROBE_AMBIENT_SECRET = 'must-not-cross'
const env = await bash.run(bash.resolve({
  command: 'echo "explicit=$PROBE_EXPLICIT ambient=${PROBE_AMBIENT_SECRET:-<absent>}"',
  env: { PROBE_EXPLICIT: 'crossed' },
}))
assert.match(env.stdout.text, /explicit=crossed/, 'explicit env forwarded')
assert.match(env.stdout.text, /ambient=<absent>/, 'ambient host env stays out')
console.log('✅ 2. env boundary:', JSON.stringify(env.stdout.text.trim()))

// 3. Explicit stdin is forwarded to the command.
const stdin = await bash.run(bash.resolve({ command: 'cat', stdin: 'via-stdin\n' }))
assert.equal(stdin.stdout.text, 'via-stdin\n', 'stdin forwarded')
console.log('✅ 3. stdin forwarding')

// 4. Timeout kill: the executor deadline kills a sleeping command — and the
// container-side orphan is reaped via the pidfile side channel (docker exec
// forwards no signal on client death; see plugin docs).
const timeout = await bash.run(bash.resolve({ command: 'sleep 30', timeoutMs: 1_000 }))
assert.equal(timeout.timedOut, true, 'timeout classification')
assert.equal(timeout.exitCode, null, 'killed command reports null exit code (bash-local parity)')
assert.equal(timeout.signal, 'SIGTERM', 'killed command reports the terminating signal')
const orphans = execFileSync('docker', ['exec', container, 'bash', '-c', "ps aux | grep -c '[s]leep 30' || true"], { encoding: 'utf8' }).trim()
assert.equal(orphans, '0', 'no container-side orphan after timeout kill')
console.log('✅ 4. timeout kill + orphan reap:', JSON.stringify({ timedOut: timeout.timedOut, signal: timeout.signal }))

// 5. Background lifecycle: start → done → read. Reading ONLY after done is
// the regression guard for the setsid-fork tail loss: without --wait the
// daemon ends the attach session when the setsid parent exits and the final
// line is dropped (empirical, composition-level finding).
const proc = bash.start(bash.resolve({ command: 'for i in 1 2 3; do echo tick$i; sleep 1; done' }))
assert.equal(proc.status, 'running', 'background starts running')
await proc.done
let accumulated = ''
for (let read = proc.readOutput(); read.delta.length > 0 || accumulated.length === 0; read = proc.readOutput()) {
  accumulated += read.delta
  if (accumulated.includes('tick3')) break
}
assert.match(accumulated, /tick1[\s\S]*tick2[\s\S]*tick3/, 'tail output survives process close')
assert.equal(proc.status, 'completed', 'background completion classification')
assert.equal(proc.exitCode, 0, 'background exit code')
assert.equal(proc.sandbox?.mode, 'workspace-write', 'background sandbox fact')
console.log('✅ 5. background lifecycle + tail-delivery regression')

// 6. Kill: kill() terminates a sleeping background process, idempotent —
// and the container-side process group is reaped too.
const sleeper = bash.start(bash.resolve({ command: 'sleep 25' }))
assert.equal(sleeper.kill(), true, 'first kill reports termination')
assert.equal(sleeper.kill(), false, 'kill is idempotent')
await sleeper.done
assert.equal(sleeper.status, 'killed', 'killed classification')
await new Promise(resolve => setTimeout(resolve, 300)) // reaper is fire-and-forget
const killOrphans = execFileSync('docker', ['exec', container, 'bash', '-c', "ps aux | grep -c '[s]leep 25' || true"], { encoding: 'utf8' }).trim()
assert.equal(killOrphans, '0', 'no container-side orphan after background kill')
console.log('✅ 6. background kill + orphan reap')

// 7. Container identity: the persistent container runs the configured image
// (image-drift recreation is exercised at every boot by ensureContainer).
const inspect = execFileSync('docker', ['container', 'inspect', '-f', '{{.Config.Image}}', container], { encoding: 'utf8' }).trim()
assert.equal(inspect, image, 'container runs the configured image')
console.log('✅ 7. container image matches config')

// 8. Volume mounts: container writes land host-side; read-only enforced.
const mounted = await bash.run(bash.resolve({ command: 'echo artifact-from-container > /mnt/engagement/result.txt' }))
assert.equal(mounted.exitCode, 0, 'mount write succeeds')
assert.equal(
  readFileSync(`${HOST_MOUNT}/result.txt`, 'utf8').trim(),
  'artifact-from-container',
  'container artifact visible on host',
)
const roWrite = await bash.run(bash.resolve({ command: 'touch /mnt/ro/should-fail 2>&1 || echo RO-DENIED' }))
assert.match(roWrite.stdout.text, /RO-DENIED/, 'read-only mount refuses writes')
console.log('✅ 8. 卷挂载：容器写入宿主可见 + 只读强制')

// Disposing the subprocess service kills any still-managed process (none
// should remain); the persistent container itself is intentionally kept.
await subprocessFiber.dispose()
console.log('\n阶段 2 seam 探针全部通过 ✔')
