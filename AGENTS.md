# AGENTS.md

dsh-cyber-sec 开发约定（dsh-external 内测项目，中文为主）。

## 开发环境

- **dsh 源码仓库**：默认本仓库的兄弟目录 `../test-cyzlmh`，可用环境变量
  `DSH_SOURCE` 覆盖。探针在该仓库内运行（`pnpm run probe:*` 已封装）。
- **凭据**：`~/.dsh/.env`（DEEPSEEK_API_KEY）。不要打印或提交 key。
- **注意**：dsh 内测期 API 可能变动——升级 dsh 快照后必须重跑
  `pnpm run check:quality` 全量门禁，并在 README 版本矩阵更新已验证版本。

## 运行与检查

- 发布门禁：`pnpm run check:quality`（类型 + 敏感数据 + bundle 契约 + seam 探针）。
- 发布物：`pnpm run pack:bundle` → `dist/` 三个 tarball（见 README 安装节）。
- 验证驱动：先写可验证判据再动手；探针断言面见 [probe/README.md](probe/README.md)。

## 文档约定

- 中文为主；README 是唯一面向使用者的文档，修改行为/约束时同步更新。
- 不写"设计稿"式文档——文档必须反映实证结果。

## 合规红线

- 仅对书面授权目标使用；授权范围是硬约束，不由模型自决。
- 无人值守模式禁用 LLM 自审批（规则 classifier 为准）。
- 不提交凭据、不提交打靶目标数据（目标域名/身份/证据一律不入库；
  `evidence/`、`authorization.json` 已 gitignore）。
- redteam 档（bundle-redteam）无机械授权 guard：仅限网络隔离的受控沙箱/靶场，
  默认档仍为强合规 assessment（guard 在）。改动档位语义时同步 README「两档」。
