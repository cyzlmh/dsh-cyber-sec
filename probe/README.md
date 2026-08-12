# probe/ — seam 回归探针

dsh seam 契约的回归门禁（无需 LLM 的 .ts 探针，直接断言插件/seam 行为）。
全部经 `pnpm run` 驱动，统一入口 `pnpm run check:quality`。

| 探针 | 断言面 |
|---|---|
| `authorization-seam-probe.ts` | `authorization.json` 解析、domain/IP/CIDR、port/method/path、动态目标与 redirect 的 allow/deny；typed 工具参数级授权；普通 typed read 自动执行，宽扫描/高速扫描/POST/raw bash 网络动作分层审批；pre-execute + monotonic guard 接线 |
| `tools-seam-probe.ts` | typed 工具命令构造（白名单/转义/HEAD→`-I`/不跟随 redirect）与 nmap/curl 输出解析 |
| `skills-seam-probe.ts` | 技能分层：assessment 与 redteam 两档的技能集恰为预期（默认档不含高危项） |
| `stage2-seam-probe.ts` | 容器 bash seam：前台/env 边界/stdin/超时杀+孤儿收割/后台尾帧/后台 kill/卷挂载 |
| `stage3-seam-probe.ts` | 证据域：SQLite FTS、record/search/report、黑板；标准 `tool/result.meta` 提交、session seed 恢复、JSONL 重建 |
| `lifeline-seam-probe.ts` | ephemeral 容器 stdin 生命线：宿主进程死亡（含 SIGKILL）容器随之消失 |

## 运行

前置：dsh 源码仓库（默认兄弟目录 `../test-cyzlmh`，可用环境变量 `DSH_SOURCE` 覆盖）。**注意**：这只是构建期依赖——`pack:bundle` 从源码仓库的 vendor 加载 cordis patch schema 与 js-yaml 以解析 `cordis.patch.yml`；探针同样只复用其类型与库。运行时支持矩阵以根 README 为准（源码版 dsh 运行时不受支持）。
+ docker（stage2/lifeline 用 `cyberstrike-kali` 镜像，见根 README 镜像构建）。

```sh
pnpm run probe:authorization   # 单个
pnpm run probe:tools           # 单个
pnpm run check:seams           # 全部 seam 探针
pnpm run check:quality         # 类型 + 敏感数据 + bundle 契约 + seams（发布门禁）
```
