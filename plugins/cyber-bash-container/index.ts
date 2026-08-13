/**
 * Container implementation of the bash executor seam (`ctx.shell`): every
 * command runs as `docker exec` inside one persistent container. Extends the
 * local executor so output caps, spill files, SIGTERM→SIGKILL escalation, and
 * timeout/abort cause classification are inherited unchanged — only the argv
 * boundary and the confinement facts are replaced.
 *
 * The container itself is the confinement: the host sandbox vocabulary
 * (`sandboxPolicy` host-path modes) does not apply inside it, so per-call
 * policies are carried inert exactly as in bash-local, while `sandboxMode`
 * advertises the virtual confining mode `dsh-permission` requires at boot
 * （虚拟 confining 模式声明的实证依据）.
 *
 * Volume mounts are explicit config (`mounts`): host directories are created
 * when missing, verified on container reuse (drift recreates), and forwarded
 * as `docker run -v`. Deployment pattern for a coherent workspace: mount the
 * engagement workspace at an IDENTICAL absolute path on both sides — the
 * session workspace the model sees then really exists in the container, and
 * artifacts land host-side. The tool's per-call `workdir` is still NOT
 * translated into the container (it only sets the docker client's cwd).
 *
 * Lifecycle: containers are persistent by default (probe/dev reuse) — created
 * detached (`sleep infinity`) and reused across boots. With `ephemeral: true`
 * the container is instead BOUND to this host process by a held stdin pipe
 * (`docker run -i`, PID1 `cat`, `--rm`): host death — including the SIGKILL /
 * sleep / power events no atexit hook can catch — closes the pipe, `cat` reads
 * EOF, and the container exits and self-removes. No orphan can structurally
 * outlive the session, so no boot-time reconcile is needed (empirical on macOS
 * Docker: ~112ms stop + auto-remove). The atexit trio
 * (dispose / exit / SIGINT-SIGTERM) stays as the graceful-exit fast path.
 * Orphans inside a killed command still die with the container ({@link reap}).
 *
 * Availability: docker or the image missing fails loud at boot BY DEFAULT
 * (a container that cannot be ensured is a misconfiguration). With
 * `fallbackToLocal: true` the executor instead degrades to host execution
 * via the inherited local executor — the release-product mode, so a user
 * without docker can still run (container isolation is then absent; the
 * authorization guard still governs scope, and the fact is advertised via
 * {@link sandboxMode} and a boot warning). Each execution retries the
 * container once, so starting docker mid-session recovers transparently.
 * @module cyber-bash-container
 */

import { type ChildProcess, execFile, execFileSync, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, realpathSync } from 'node:fs'
import { isAbsolute } from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type { ShellExecSpec, ShellProcess, ShellRunResult } from '@deepseek-ai/dsh-shell'
import type { Config as LocalConfig } from '@deepseek-ai/dsh-bash-local'
import { ENV_OVERRIDES, LocalBashExecutor } from '@deepseek-ai/dsh-bash-local'
import type { SandboxMode } from '@deepseek-ai/dsh-sandbox'

/**
 * The advertised confining mode. A container can only touch its own
 * filesystem, which from the host's perspective confines writes at least as
 * strictly as `workspace-write`; permission presets and the tool's escalation
 * advertisement key off this fact. Fixed rather than configurable: the other
 * modes have no honest container mapping.
 */
const CONTAINER_SANDBOX_MODE: SandboxMode = 'workspace-write'

/** One host→container bind mount. */
export interface VolumeMount {
  /** Host directory (absolute; created when missing). */
  host: string
  /** Container path (absolute). */
  container: string
  /** Mount read-only (default false). */
  readonly?: boolean
}

/** Plugin config: the container identity plus the local executor's knobs. */
export interface Config extends LocalConfig {
  /** Image the persistent container runs; created containers are recreated when this changes. */
  image: string
  /** Persistent container name (default: 'cyber-kali'). */
  container?: string
  /** Working directory inside the container (default: '/work'). */
  workdir?: string
  /** Bind mounts; drift vs a reused container recreates it (default: none). */
  mounts?: VolumeMount[]
  /** Remove the container on composition dispose (engagement product mode; default false = persistent reuse). */
  ephemeral?: boolean
  /** Degrade to host execution when docker/image is unavailable (release product mode; default false = fail loud at boot). */
  fallbackToLocal?: boolean
}

/** Config after schemastery applied the defaults. */
type ResolvedConfig = Required<Omit<Config, 'cwd'>>

/** Run one docker CLI command, returning stdout; throws on nonzero exit. */
function docker(args: readonly string[]): string {
  return execFileSync('docker', [...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
}

/** Block the calling thread for `ms` without spawning a subprocess — the synchronous boot path polls container readiness between calls. */
function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

export class ContainerBashExecutor extends LocalBashExecutor {
  static override Config: typeof LocalBashExecutor.Config = z.object({
    image: z.string(),
    container: z.string().default('cyber-kali'),
    workdir: z.string().default('/work'),
    mounts: z.array(z.object({
      host: z.string(),
      container: z.string(),
      readonly: z.boolean().default(false),
    })).default([]),
    ephemeral: z.boolean().default(false),
    fallbackToLocal: z.boolean().default(false),
    timeoutMs: z.number().default(120_000),
    maxTimeoutMs: z.number().default(600_000),
    maxOutputBytes: z.number().default(64_000),
    maxSpillBytes: z.number().default(64 * 1024 * 1024),
    graceMs: z.number().default(3_000),
  }) as typeof LocalBashExecutor.Config

  private readonly containerConfig: ResolvedConfig
  /** True while the container is unavailable and `fallbackToLocal` reroutes execution to the host. */
  private degraded = false
  /** The held `docker run -i` child whose stdin binds an ephemeral container's life to this process; undefined in persistent mode or until bound. */
  private lifeline?: ChildProcess

  constructor(ctx: Context, config: Config) {
    super(ctx, config)
    // Schemastery fills the defaults before construction; the cast records that runtime fact.
    this.containerConfig = config as ResolvedConfig
    // Misconfiguration fails loud at boot: relative mount paths are
    // deployment errors, and host dirs are created eagerly so a typo'd path
    // surfaces immediately rather than at first artifact write.
    for (const mount of this.containerConfig.mounts) {
      if (!isAbsolute(mount.host) || !isAbsolute(mount.container)) {
        throw new Error(`cyber-bash-container: mount paths must be absolute, got ${mount.host} -> ${mount.container}`)
      }
      mkdirSync(mount.host, { recursive: true })
    }
    // Container availability: fail loud at boot by default (a container that
    // cannot be ensured is a misconfiguration); fallbackToLocal degrades to
    // host execution instead — release product mode for docker-less users.
    try {
      this.ensureContainer()
    } catch (error) {
      if (!this.containerConfig.fallbackToLocal) throw error
      this.degraded = true
      process.stderr.write(`cyber-bash-container: container unavailable (${(error as Error).message.split('\n')[0]}); falling back to host execution (fallbackToLocal) — commands run UNCONTAINED on this machine\n`)
    }
    if (this.containerConfig.ephemeral) {
      // 生命线（ensureLifelineContainer）已把容器生死结构性绑定到本进程的
      // stdin 管道——SIGKILL/休眠/断电全覆盖。以下三层是优雅退出的快路径：
      // cordis dispose、process exit、SIGINT/SIGTERM（once 清理后重发信号走
      // 默认终止），显式 rm -f 比等 EOF 传导更即时。冪等：rm -f 重入安全。
      const cleanup = (): void => {
        try {
          docker(['container', 'rm', '-f', this.containerConfig.container])
          process.stderr.write(`cyber-bash-container: removed ephemeral container ${this.containerConfig.container}\n`)
        } catch {
          // Best-effort: cleanup must not throw (container may already be gone).
        }
      }
      ctx.effect(() => cleanup)
      process.on('exit', cleanup)
      for (const signal of ['SIGINT', 'SIGTERM'] as const) {
        process.once(signal, () => {
          cleanup()
          process.kill(process.pid, signal)
        })
      }
    }
  }

  /** The virtual confining mode the composition reads (permission, tool-bash). */
  override get sandboxMode(): SandboxMode | undefined {
    // Honest advertisement: host fallback execution is not container-confined
    // — 'danger-full-access' is the vocabulary's no-confinement value. The
    // permission row REQUIRES some mode at boot (empirical: undefined fails
    // boot with "executor does not confine"), so undefined is not an option.
    return this.degraded ? 'danger-full-access' : CONTAINER_SANDBOX_MODE
  }

  /**
   * Retry the container once (degraded mode only): docker may have started
   * since boot. Healthy path never pays for this — the flag short-circuits.
   */
  private tryRecover(): boolean {
    try {
      this.ensureContainer()
      this.degraded = false
      process.stderr.write(`cyber-bash-container: container recovered; host fallback off\n`)
      return true
    } catch {
      return false
    }
  }

  override async run(spec: ShellExecSpec): Promise<ShellRunResult> {
    if (this.degraded && !this.tryRecover()) return super.run(spec)
    const execId = randomUUID()
    const result = await this.runArgv(spec, this.execArgv(spec, execId))
    if (result.timedOut || result.aborted) {
      // The docker client exits 0 when its session is killed and leaves the
      // container-side process orphaned (empirical: the daemon forwards no
      // signal on client death). Reap the orphan via the side channel, and
      // report what bash-local would have reported for the same kill: the
      // command died from our SIGTERM.
      await this.reap(execId)
      return {
        ...result,
        exitCode: null,
        signal: 'SIGTERM',
        sandbox: { mode: CONTAINER_SANDBOX_MODE, denied: false },
      }
    }
    return { ...result, sandbox: { mode: CONTAINER_SANDBOX_MODE, denied: false } }
  }

  override start(spec: ShellExecSpec): ShellProcess {
    if (this.degraded && !this.tryRecover()) return super.start(spec)
    const execId = randomUUID()
    const proc = this.startArgv(spec, this.execArgv(spec, execId))
    const kill = proc.kill.bind(proc)
    proc.kill = (): boolean => {
      const terminated = kill()
      if (terminated) void this.reap(execId)
      return terminated
    }
    return proc
  }

  /**
   * Kill the container-side process group recorded for one exec id, then
   * remove the pidfile. Best-effort: the orphan window between client death
   * and reaping is bounded by this call, and a missing pidfile means the
   * wrapper already exited cleanly. Composition teardown kills the client
   * without this hook — remaining orphans die with the container itself.
   */
  private reap(execId: string): Promise<void> {
    const pidfile = this.pidfile(execId)
    const script = `[ -f ${pidfile} ] && kill -TERM -- -$(cat ${pidfile}) 2>/dev/null; rm -f ${pidfile}`
    return new Promise((resolve) => {
      execFile('docker', ['exec', this.containerConfig.container, 'bash', '-c', script], () => resolve())
    })
  }

  /** Stamp the confinement fact on background settlement (the local executor's subclass hook). */
  protected override onProcessDone(proc: ShellProcess): void {
    proc.sandbox = { mode: CONTAINER_SANDBOX_MODE, denied: false }
  }

  /**
   * Map a resolved spec onto the `docker exec` argv. The caller's explicit
   * env (ordinary + managed `DSH_*`, terminal overrides) is forwarded with
   * `-e`; ambient host env never crosses the boundary. `-i` keeps stdin
   * forwardable for the seam's explicit-stdin callers.
   *
   * The command chain-execs under `setsid --wait`: setsid forks when the
   * caller is already a group leader, and without `--wait` the exiting
   * parent makes the daemon end the attach session early — the final output
   * line is reliably dropped (empirical). `--wait` keeps the session's main
   * process alive until the child settles and propagates its exit code
   * (128+signal on signal death). The child is the new session's group
   * leader and records its pid in the pidfile: `docker exec` forwards no
   * signal when its client is killed, so timeout/abort/kill reaping goes
   * through the side-channel {@link reap} keyed by this id. No
   * backgrounding — a `&` child would lose stdin (non-interactive bash
   * redirects background stdin from /dev/null).
   */
  private execArgv(spec: ShellExecSpec, execId: string): string[] {
    const env = { ...ENV_OVERRIDES, ...spec.env, ...spec.dshEnv }
    const envFlags = Object.entries(env).flatMap(([key, value]) => ['-e', `${key}=${value}`])
    const quote = (text: string): string => `'${text.replaceAll("'", "'\\''")}'`
    const pidfile = this.pidfile(execId)
    const inner = `echo $$ > ${pidfile}; exec bash -c ${quote(spec.command)}`
    const wrapped = `exec setsid --wait bash -c ${quote(inner)}`
    return [
      'docker', 'exec', '-i',
      '-w', this.containerConfig.workdir,
      ...envFlags,
      this.containerConfig.container,
      'bash', '-c', wrapped,
    ]
  }

  /** The pidfile path one exec id records its process-group leader in. */
  private pidfile(execId: string): string {
    return `/tmp/.dsh-exec-${execId}`
  }

  /**
   * Whether a reused container's mounts match the configured set (by
   * destination, source, and writability). Docker may report the source as
   * the realpath (macOS /tmp symlink), so either form counts as a match.
   */
  private mountsMatch(inspected: { Source: string; Destination: string; RW: boolean }[]): boolean {
    const { mounts } = this.containerConfig
    if (inspected.length !== mounts.length) return false
    return mounts.every((mount) => inspected.some((actual) =>
      actual.Destination === mount.container
      && (actual.Source === mount.host || actual.Source === realpathSync(mount.host))
      && actual.RW === !mount.readonly))
  }

  /**
   * Docker labels marking a container as cyber-sec managed, so the ops surface
   * (`engage.sh containers` / `gc`) can find it by `label=dsh.cyber.managed=1`
   * without guessing at names. `mode` records the lifecycle so gc knows an
   * ephemeral container should already have self-removed if its owner is gone.
   */
  private labelArgs(mode: 'ephemeral' | 'persistent'): string[] {
    return ['--label', 'dsh.cyber.managed=1', '--label', `dsh.cyber.mode=${mode}`]
  }

  /**
   * Ensure the configured container is up, dispatching by lifecycle mode:
   * ephemeral binds a fresh stdin-lifeline container to this process; persistent
   * reuses/recreates a detached one. Synchronous — boot-time failure is the
   * fail-loud contract {@link constructor}'s fallbackToLocal catch keys off.
   */
  private ensureContainer(): void {
    if (this.containerConfig.ephemeral) this.ensureLifelineContainer()
    else this.ensurePersistentContainer()
  }

  /**
   * Ephemeral lifecycle: bind the container's life to this host process via a
   * held stdin pipe. `docker run -i` with PID1 `cat` reading stdin (held open
   * below and never written) plus `--rm` means host death — graceful, SIGKILL,
   * or a power event no atexit hook catches — closes the pipe, `cat` hits EOF,
   * and the container exits and self-removes (empirical ~112ms on macOS Docker,
   * D23). A fresh container every boot: any same-name leftover (a husk from a
   * hard power-off that outran `--rm`) is force-removed first for a clean bind.
   */
  private ensureLifelineContainer(): void {
    const { container, image, workdir, mounts } = this.containerConfig
    if (this.lifeline !== undefined && this.lifeline.exitCode === null) return
    // The async `docker run` below cannot throw at boot, so pre-check the image
    // synchronously — this carries the fail-loud / fallbackToLocal contract the
    // persistent path gets for free from `run` (docker/daemon/image unusable).
    docker(['image', 'inspect', image])
    // Reuse-free by design, but never blind-remove a RUNNING same-name
    // container: per-engagement names derive from the workspace basename, so two
    // engagements in same-basename dirs collide, and force-removing here would
    // kill the OTHER live engagement's container and its authorized traffic.
    // Inspect first — remove only a stopped husk (e.g. a power-off that outran
    // `--rm`); a running collision fails loud so the user picks a distinct dir.
    let leftover: string | undefined
    try {
      leftover = docker(['container', 'inspect', '-f', '{{.State.Running}}', container]).trim()
    } catch {
      leftover = undefined // no same-name container — the normal case
    }
    if (leftover === 'true') {
      throw new Error(`cyber-bash-container: container "${container}" is already running — another engagement sharing this workspace basename? use a distinct engagement directory`)
    }
    if (leftover !== undefined) docker(['container', 'rm', '-f', container])
    const mountArgs = mounts.flatMap((mount) => [
      '-v', `${mount.host}:${mount.container}${mount.readonly ? ':ro' : ''}`,
    ])
    // stdio[0]='pipe': node owns the write end for its whole lifetime, so the
    // pipe closes exactly when node dies. unref() so the held child never keeps
    // dsh alive past its session (else graceful exit would hang); the empty
    // error listener stops a mid-boot spawn failure from throwing unhandled —
    // the readiness poll below turns any such failure into a fail-loud throw.
    const child = spawn('docker', [
      'run', '--rm', '-i', '--name', container, ...this.labelArgs('ephemeral'),
      '-w', workdir, ...mountArgs, image, 'sh', '-c', 'exec cat >/dev/null',
    ], { stdio: ['pipe', 'ignore', 'ignore'] })
    child.unref()
    child.on('error', () => {})
    // Synchronous readiness: each turn spawns a fresh `docker inspect` (works
    // even though the blocked event loop can't advance the child's own events).
    for (let attempt = 0; attempt < 50; attempt += 1) {
      try {
        if (docker(['container', 'inspect', '-f', '{{.State.Running}}', container]).trim() === 'true') {
          this.lifeline = child
          return
        }
      } catch {
        // Not up yet (No such container) — keep polling until the deadline.
      }
      sleepSync(100)
    }
    try {
      child.kill('SIGKILL')
    } catch {
      // Already gone.
    }
    throw new Error(`cyber-bash-container: lifeline container "${container}" did not reach Running`)
  }

  /**
   * Persistent lifecycle: reuse a running match, recreate on image or mount
   * drift, create when absent. Synchronous and memoized by construction — the
   * docker CLI takes tens of milliseconds, and boot-time failure is the
   * fail-loud contract.
   */
  private ensurePersistentContainer(): void {
    const { container, image, workdir, mounts } = this.containerConfig
    let running = false
    let imageMatches = false
    let mountsMatch = false
    try {
      const raw = docker(['container', 'inspect', '-f', '{{.State.Running}} {{.Config.Image}} {{json .Mounts}}', container]).trim()
      running = raw.startsWith('true ')
      imageMatches = raw.includes(` ${image} `)
      mountsMatch = this.mountsMatch(JSON.parse(raw.slice(raw.indexOf('['))) as { Source: string; Destination: string; RW: boolean }[])
    } catch (error) {
      const stderr = (error as { stderr?: string }).stderr ?? String(error)
      if (!stderr.includes('No such container')) {
        throw new Error(`cyber-bash-container: docker inspect failed for "${container}": ${stderr.trim()}`)
      }
    }
    if (running && imageMatches && mountsMatch) {
      // Every exec leaves its pidfile in /tmp (the exec chain cannot remove it
      // after exec); wipe the stale ones once per boot.
      docker(['exec', container, 'bash', '-c', 'rm -f /tmp/.dsh-exec-*'])
      return
    }
    if (running || imageMatches || mountsMatch) {
      // Wrong image, mount drift, or stopped: recreate so the config wins.
      docker(['container', 'rm', '-f', container])
    }
    const mountArgs = mounts.flatMap((mount) => [
      '-v', `${mount.host}:${mount.container}${mount.readonly ? ':ro' : ''}`,
    ])
    docker(['run', '-d', '--name', container, ...this.labelArgs('persistent'), '-w', workdir, ...mountArgs, image, 'sleep', 'infinity'])
  }
}

export default ContainerBashExecutor
