#!/bin/sh
# engage.sh — dsh --profile cyber-sec 授权渗透测试 engagement 启动器。
#
# 用法:
#   ./engage.sh install                     # 一次性：把 cyber-sec profile 装进 $DSH_HOME（默认 assessment bundle）
#   ./engage.sh install --redteam           # 一次性：改装 bundle-redteam（受控沙箱/靶场专用档：全技能集 + 无授权 guard + 沙箱全开 persona；两个 bundle 二选一）
#   ./engage.sh <engagement-dir> "<task>"   # 从 engagement 目录跑一场
#   ./engage.sh containers                  # 列出受管容器（label=dsh.cyber.managed）
#   ./engage.sh gc [--all]                  # 清理已停止的受管容器（--all 连运行中一并删）
#
# engagement 目录即 dsh 的 workspace 根（dsh CLI 语义）：
#   evidence/evidence.db   证据库（每场一个，隔离）
#   会话日志               $DSH_HOME/sessions/--<dir>--/
#   工作产物               目录本身（同名路径挂载进容器；宿主 fs 工具与容器
#                          bash 操作同一批文件，无幻影路径）
#
# 环境要求：docker + cyberstrike-kali 镜像 + dsh npm 包在 PATH
# （npx -p @deepseek-ai/dsh@0.0.1-rc.1 安装或 npx -y 直接调用；源码版 tsx
# 启动器不再支持）+ dsh credentials 配置
# （例如 ~/.dsh/.env 或环境变量；由 dsh CLI 读取，不由本脚本 source）。

set -eu

REPO="$(cd "$(dirname "$0")" && pwd)"
MANAGED='label=dsh.cyber.managed=1'

if [ "${1:-}" = "install" ]; then
  # 只装 dist/ 打包产物（先跑 pnpm run pack:bundle）。两个包必须同事务装上：
  # pnpm 既不物化 link 包的嵌套依赖，也不在 profile 顶层注册 bundleDependencies（D20）。
  # bundle 二选一：默认 assessment（8 技能 + 授权 guard，不暴露高危项）；
  # --redteam 换受控沙箱/靶场档（21 技能 + 无 guard + 全开 persona，仅限网络隔离沙箱）。
  PLUGINS_TGZ=$(ls "$REPO"/dist/dsh-cyber-sec-plugins-*.tgz 2>/dev/null | head -1)
  if [ "${2:-}" = "--redteam" ]; then
    BUNDLE_TGZ=$(ls "$REPO"/dist/dsh-cyber-sec-bundle-redteam-*.tgz 2>/dev/null | head -1)
  else
    BUNDLE_TGZ=$(ls "$REPO"/dist/dsh-cyber-sec-bundle-*.tgz 2>/dev/null | grep -v redteam | head -1)
  fi
  if [ -z "$PLUGINS_TGZ" ] || [ -z "$BUNDLE_TGZ" ]; then
    echo "engage.sh: dist/ 缺 tarball——先跑 pnpm run pack:bundle" >&2
    exit 1
  fi
  echo "installing: $(basename "$PLUGINS_TGZ") + $(basename "$BUNDLE_TGZ")"
  PROFILE_DIR="${DSH_HOME:-$HOME/.dsh}/profiles/cyber-sec"
  PROFILE_PKGS="$PROFILE_DIR/node_modules/@dsh-cyber-sec"
  BUNDLE_NAME="@dsh-cyber-sec/$(basename "$BUNDLE_TGZ" | sed -E 's/^dsh-cyber-sec-(.*)-[0-9]+\.[0-9]+\.[0-9]+\.tgz$/\1/')"
  # dsh plugin add 是追加语义（dependencies 与 dsh.profile.bundles 会同时
  # 注册新旧 bundle，两 patch 并存 → duplicate loader id）；且 pnpm 对同名
  # 同版本 tarball 判 "Already up to date" 跳过更新（发布物内容变化时旧包
  # 残留）。流程：add（初始化 + 注册 file: spec）→ 重写 manifest 只留目标
  # bundle → 清包目录强制重解包 → pnpm install 收敛。
  dsh plugin --profile cyber-sec add "$PLUGINS_TGZ" "$BUNDLE_TGZ"
  if [ -f "$PROFILE_DIR/package.json" ]; then
    node -e '
      const fs = require("fs")
      const [target, path] = process.argv.slice(1)
      const other = target.endsWith("bundle-redteam")
        ? "@dsh-cyber-sec/bundle"
        : "@dsh-cyber-sec/bundle-redteam"
      const m = JSON.parse(fs.readFileSync(path, "utf8"))
      if (m.dependencies) delete m.dependencies[other]
      const bundles = m.dsh?.profile?.bundles
      if (Array.isArray(bundles)) {
        m.dsh.profile.bundles = bundles.filter(name => name !== other)
        if (!m.dsh.profile.bundles.includes(target)) m.dsh.profile.bundles.push(target)
        // 官方 headless bundle 提供 headless-runner 三行式，必须挂载在自研 bundle 之前
        if (!m.dsh.profile.bundles.includes("@deepseek-ai/dsh-headless")) {
          const i = m.dsh.profile.bundles.indexOf("@deepseek-ai/dsh-base")
          m.dsh.profile.bundles.splice(i + 1, 0, "@deepseek-ai/dsh-headless")
        }
      }
      fs.writeFileSync(path, JSON.stringify(m, null, 2) + "\n")
    ' "$BUNDLE_NAME" "$PROFILE_DIR/package.json"
  fi
  # 清包目录强制重解包：bundle 二选一 + plugins。plugins 也必须清——pnpm 对
  # 同名同版本 tarball 判 "Already up to date" 跳过重解包，内容更新（如新增
  # exports 子路径）会残留旧包（实测 rc.5 升级时 cyber-tools 导出缺失）。
  rm -rf "$PROFILE_PKGS/bundle" "$PROFILE_PKGS/bundle-redteam" "$PROFILE_PKGS/plugins"
  exec dsh plugin --profile cyber-sec install
fi

# 受管容器运维面（生命线之后，受管容器由 label 标识，不靠猜名字）。
if [ "${1:-}" = "containers" ]; then
  docker ps -a --filter "$MANAGED" \
    --format 'table {{.Names}}\t{{.Label "dsh.cyber.mode"}}\t{{.Status}}\t{{.CreatedAt}}'
  exit 0
fi

if [ "${1:-}" = "gc" ]; then
  if [ "${2:-}" = "--all" ]; then
    ids=$(docker ps -aq --filter "$MANAGED")
    if [ -n "$ids" ]; then
      docker rm -f $ids >/dev/null
      echo "gc: removed all $(printf '%s\n' "$ids" | wc -l | tr -d ' ') managed container(s)"
    else
      echo "gc: no managed containers"
    fi
    exit 0
  fi
  # 默认只删非运行态（断电/daemon 崩使 --rm 没跑成的空壳）；运行中的一律留：
  # ephemeral 与会话同生死、persistent 是探针/开发复用，都不该被 gc 误杀。
  stopped=$(docker ps -aq --filter "$MANAGED" --filter status=exited --filter status=created --filter status=dead)
  if [ -n "$stopped" ]; then
    docker rm -f $stopped >/dev/null
    echo "gc: removed $(printf '%s\n' "$stopped" | wc -l | tr -d ' ') stopped managed container(s)"
  else
    echo "gc: no stopped managed containers"
  fi
  running=$(docker ps -q --filter "$MANAGED")
  if [ -n "$running" ]; then
    echo "gc: kept $(printf '%s\n' "$running" | wc -l | tr -d ' ') running (ephemeral 与会话同生死；persistent 探针/开发复用) — 'engage.sh gc --all' 强制全删"
  fi
  exit 0
fi

if [ $# -lt 2 ]; then
  echo "usage: $0 install [--redteam] | containers | gc [--all] | <engagement-dir> <task>" >&2
  exit 2
fi

DIR="$1"
shift
TASK="$*"

mkdir -p "$DIR"
cd "$DIR"

# 受管容器体检（不阻塞）：只在存在已停止空壳时提示 gc。
stopped=$(docker ps -aq --filter "$MANAGED" --filter status=exited --filter status=created --filter status=dead 2>/dev/null | wc -l | tr -d ' ')
if [ "${stopped:-0}" -gt 0 ]; then
  echo "engage.sh: 发现 ${stopped} 个已停止的受管容器——'engage.sh gc' 清理" >&2
fi

exec dsh --profile cyber-sec "$TASK"
