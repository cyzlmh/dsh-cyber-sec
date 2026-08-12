# dsh-cyber-sec

dsh（DeepSeek Harness）生态的授权渗透测试 agent —— 以 profile bundle 形态运行在
`dsh --profile cyber-sec` 之上：容器化 bash 执行后端、engagement 级技术授权
guard、SQLite 证据域（FTS + 黑板）、21 个网安技能（默认安全档 8 个）、7 个专项
子代理。自有代码 5 个插件（~2.0k 行）+ 声明式组合，其余全部 dsh 能力配置。

> **合规红线（硬约束，先于一切使用）**
> - 仅对**书面授权**目标使用；授权范围是硬约束，由 guard 强制，不由模型自决。
> - 无人值守模式不做 LLM 自审批（规则 classifier 为准）。
> - 禁止提交凭据与打靶目标数据；`authorization.json`、`evidence/` 已 gitignore。
> - **redteam 档（bundle-redteam）无机械授权 guard**：仅限网络隔离的受控沙箱/靶场（判据见「产品行为」），不面向生产环境。

## 安装

### 前置

| 依赖 | 说明 |
|---|---|
| dsh 运行时 | 见下方**版本矩阵**；启动器在 PATH（npm 包安装后 `~/.local/bin/dsh` 指向 npm CLI；临时用可 `npx -y -p @deepseek-ai/dsh@0.0.1-rc.1 dsh …`） |
| dsh 凭据 | `~/.dsh/.env`（如 `DEEPSEEK_API_KEY`），由 dsh CLI 读取 |
| docker（**可选**） | 有 docker + `cyberstrike-kali:latest` 镜像 → 命令在容器内隔离执行；**缺席自动降级本机执行**（boot 打印 UNCONTAINED 警告，隔离缺位由授权 guard + 审批兜底）。镜像获取：本仓库 [docker/](docker/) 自建（`docker build -t cyberstrike-kali:latest docker/`，公共基底 `kalilinux/kali-rolling` + 工具层，产物 ~11.3GB，构建走清华镜像）或内测 registry。注意公共基底裸镜像缺 nmap/curl/python3，不能直接用 |

**版本矩阵**（实证；dsh 内测期 API 可能变动，以此为准）：

| dsh 版本 | 状态 |
|---|---|
| `@deepseek-ai/dsh@0.0.1-rc.2`（npm 包，2026-08-11） | ✅ 已验证：tarball 安装 / boot / headless 实跑；typed 工具范围授权；`record_evidence` → SQLite/FTS → 压缩 session log → 空库重建；ephemeral 容器退出清场 |
| `@deepseek-ai/dsh@0.0.1-rc.1`（npm 包，2026-08-10 基线） | ✅ 已验证：tarball 安装 / boot / headless 实跑（容器 bash 执行 + ephemeral 生命周期） |
| 源码版（test-cyzlmh / staging 快照） | ❌ 不再支持：npm rc.1 移除 `dsh run` 子命令、外置插件需用 `@deepseek-ai/cordis`/`@deepseek-ai/schemastery` scoped 名（本仓库已按 rc.1 契约迁移） |

### 安装 profile

```sh
# 发布物 = 三个 tarball（plugins + 两个互斥 bundle）
pnpm run pack:bundle        # → dist/dsh-cyber-sec-{plugins,bundle,bundle-redteam}-0.0.1.tgz

./engage.sh install            # 默认档：assessment（8 技能 + 授权 guard，不含高危项）
./engage.sh install --redteam  # 或：redteam 档（受控沙箱/靶场专用：21 技能 + 无 guard + 全开 persona）
```

等价手动命令：`dsh plugin --profile cyber-sec add <plugins.tgz> <bundle.tgz>`
（两个包必须同批安装；tarball 路径用绝对路径或 `./` 开头——裸相对路径会被
pnpm 当 git spec）。

### 镜像构建（可选，推荐）

```sh
docker build -t cyberstrike-kali:latest docker/
```

基于公共镜像 `kalilinux/kali-rolling` + 本仓库 [docker/](docker/) 工具层
（73 个 apt 包 + pip/gem/go/二进制补装）。构建说明：

- 产物 ~11.3GB；走清华镜像，国内网络约几十分钟（取决于带宽）；逐包
  best-effort——个别包失败不中断构建，缺失清单见镜像内 `/missing-packages*.txt`
- 构建后验证：`docker run --rm cyberstrike-kali:latest bash -c 'command -v nmap curl python3 setsid'`（四项应有输出）
- 不构建也不阻塞：无镜像自动降级本机执行（见「产品行为」）

## 快速开始

```sh
mkdir -p /tmp/my-engagement
cp authorization.example.json /tmp/my-engagement/authorization.json
# 编辑 authorization.json：书面授权的 domain/ports/methods 范围
./engage.sh /tmp/my-engagement "对 <已授权目标> 执行授权渗透测试，范围：非破坏性…"
```

engagement 目录即工作区与授权根：

| 产物 | 位置 |
|---|---|
| 证据库（SQLite FTS） | `<dir>/evidence/evidence.db` |
| 收尾报告 | `<dir>/final_report.md`（任务要求 `generate_report` 时） |
| 会话日志 | `$DSH_HOME/sessions/--<dir>--/` |
| 授权范围 | `<dir>/authorization.json`（engagement-local，gitignored） |

## 产品行为（实证语义）

- **两档（assessment / redteam）**：默认 bundle = assessment（8 技能：侦察/审计/
  证据/报告类，不含高危项；授权 guard 强制 scope + 强合规 persona）。
  `bundle-redteam` = 受控沙箱/靶场专用档：全 21 技能 + **无授权 guard** + 沙箱全开
  persona（显式 opt-in）。两包互斥；同包内还可用 `DSH_CYBER_SKILLS_PROFILE=redteam`
  环境变量切换技能档。
- **redteam 档适用边界**：guard 摘除的前提是网络隔离成立——靶场可达面不含宿主/
  网关/云 metadata（169.254.169.254）且与外界物理不通。不满足时仍用默认档：
  scope 写宽（`ports: "any"` + 大 CIDR + 全 methods）即可放开能力面，guard 兜底 + 审计留痕。
- **容器执行**：有 docker 时全部 bash 在 `cyberstrike-kali` 容器内执行，engagement
  目录同名挂载进出双侧（无幻影路径）；容器与进程同生死（ephemeral），退出后
  `docker ps -a` 零残留（SIGKILL 残留由下次 boot 漂移重建收口）。
- **本机降级**：无 docker/无镜像时 boot 打印
  `falling back to host execution … UNCONTAINED` 并继续——命令直接在宿主机跑，
  fs 工具仍受工作区限制、approval 仍 ask、授权 guard 不变；docker 中途可用会
  自动恢复容器路径。**生产 engagement 建议使用 docker**（隔离是防线之一）。
- **授权 guard**：`cyber-authorization` 以 monotonic `tools.guard` 覆盖 bash、
  web_fetch 与 typed domain tools（含全部子代理），目标外的命令/请求在工具层被拒，不依赖模型自觉。
  约定：`scan_ports` 无 HTTP 语义，guard 一律以 method `GET` 评估——scope 的 `methods`
  必须含 `GET` 端口扫描才会放行（端口子集判定不变）。
- **分层审批**：范围内的普通 typed GET/HEAD、窄端口扫描和最小影响复验自动执行；
  超过 100 端口或 `top-1000` 的宽扫描、T4/T5、高影响 HTTP 方法以及 raw bash
  网络动作必须一次性审批。无人值守且无审批回答器时这些动作 fail-closed；改用 typed
  工具与低速窄范围参数即可继续非交互评估。
- **可恢复证据**：`record_evidence` 的完整事实随 DSH 标准 `tool/result.meta` 写入
  session log，SQLite/FTS 只在该事件提交后物化。插件不再追加宿主未知事件，恢复
  会话不会因事件词汇表被拒；SQLite 丢失时可运行
  `node --import tsx/esm scripts/rebuild-evidence.ts --sessions <会话目录> --out <新数据库>` 重建。

## 故障排查

| 症状 | 处置 |
|---|---|
| boot 崩 `ERR_FS_EISDIR: Path is a directory …/profiles/node_modules/@deepseek-ai/dsh` | D7 junction bug（老 home + 换运行时）。workaround：`find $DSH_HOME/profiles/node_modules -type l -delete`（全为 dsh 托管 symlink，会自动重建） |
| boot 报 `sandboxPolicy is missing` | staging-20260808 快照缺陷；换 test-cyzlmh 源码启动器（见版本矩阵） |
| `dsh plugin add` 报 git ls-remote / getRepoRefs 栈 | tarball 路径没加 `./` 或不是绝对路径，被 pnpm 当 git spec |
| boot 警告 UNCONTAINED + 命令在宿主机执行 | docker 守护进程未起或镜像缺席的降级模式；起 docker 后自动恢复容器路径 |
| boot fail-loud 于 `docker inspect/run` | 探针/开发组合（probe/）默认 fail-loud 语义；确认 docker 与镜像可用 |

## 已知限制

- **关键动作 typed tools 已收口（Phase 1）**：端口扫描/HTTP 探测/证据验证走
  带 schema 的领域工具（`scan_ports` / `http_probe` / `validate_finding`），
  guard 在结构化参数上做参数级授权（`validate_finding` 目标经 evidence 服务
  解析，解析不出即 fail-closed）——解释器逃生口/编码命令绕过/shell 解析脆弱
  三类问题在 typed 路径上结构性不存在。raw bash + regex guard 退为兜底路径
  （覆盖 typed 工具未覆盖的动作），其已知限制仍见 cyber-authorization 模块头。
- 未做受控 A/B 对比；不声称相对其他实现的优越性（历史对比记录含打靶
  目标数据，不入库）。
- 经本地代理（fake-ip/TUN）访问目标时端口扫描语义失真——技能与 persona 已含
  识别纪律（e2e5 实证），但宽侦察结论仍需人工复核。
- redteam 档无机械 scope 强制：全开行为依赖沙箱隔离 + 审批 + evidence/session 审计
  （记录仍在），不适用于可达面含宿主/网关的非隔离环境。

## 文档地图

| 读者 | 入口 |
|---|---|
| 使用者 | 本文件 + `engage.sh` 注释 + `authorization.example.json` |
| 回归门禁 | [probe/](probe/README.md)：`pnpm run check:quality` 全量（类型/bundle 契约/敏感数据/seam 探针） |
