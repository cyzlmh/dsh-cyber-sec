#!/bin/sh
# engage.sh — dsh --profile cyber-sec 授权渗透测试 engagement 启动器。
#
# 用法:
#   ./engage.sh install                     # 一次性：把 cyber-sec profile 装进 $DSH_HOME（默认 assessment bundle）
#   ./engage.sh install --redteam           # 一次性：改装 bundle-redteam（全技能集 opt-in；两个 bundle 二选一）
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
# 环境要求：docker + cyberstrike-kali 镜像 + dsh 源码启动器在 PATH
# （ln -sf <dsh-repo>/bin/dsh ~/.local/bin/dsh）+ dsh credentials 配置
# （例如 ~/.dsh/.env 或环境变量；由 dsh CLI 读取，不由本脚本 source）。

set -eu

REPO="$(cd "$(dirname "$0")" && pwd)"
MANAGED='label=dsh.cyber.managed=1'

if [ "${1:-}" = "install" ]; then
  # 只装 dist/ 打包产物（先跑 pnpm run pack:bundle）。两个包必须同事务装上：
  # pnpm 既不物化 link 包的嵌套依赖，也不在 profile 顶层注册 bundleDependencies（D20）。
  # bundle 二选一：默认 assessment（8 技能，不暴露高危项）；--redteam 换全技能集（21 项）。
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
  exec dsh plugin --profile cyber-sec add "$PLUGINS_TGZ" "$BUNDLE_TGZ"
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

exec dsh run --profile cyber-sec "$TASK"
