#!/bin/bash
# stage3: 修复 stage2 的遗留项（best-effort，失败记入 /missing-packages-final.txt）
MISS=/missing-packages-final.txt
: > "$MISS"
note() { echo "$1" >> "$MISS"; }
PIP="pip3 install --break-system-packages --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple"

# volatility3 安装成功但入口叫 vol，补别名
command -v vol >/dev/null && ln -sf "$(command -v vol)" /usr/local/bin/volatility3

# ---- 编译环境（zstd 等原生 wheel 需要），pip 重试 ----
apt-get update && apt-get install -y --no-install-recommends \
  build-essential pkg-config libzstd-dev libssl-dev libffi-dev || note apt:build-tools
$PIP prowler     || note pip:prowler
$PIP checkov     || note pip:checkov
$PIP ScoutSuite  || note pip:scoutsuite
$PIP kube-hunter || note pip:kube-hunter

# ---- jwt_tool（PyPI 无包，git 安装） ----
git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool \
  && $PIP -r /opt/jwt_tool/requirements.txt \
  && printf '#!/bin/sh\nexec python3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
  && chmod +x /usr/local/bin/jwt_tool || note git:jwt_tool

# ---- cloudmapper（PyPI 无包，git 安装） ----
git clone --depth 1 https://github.com/duo-labs/cloudmapper /opt/cloudmapper \
  && $PIP -r /opt/cloudmapper/requirements.txt \
  && printf '#!/bin/sh\nexec python3 /opt/cloudmapper/cloudmapper.py "$@"\n' > /usr/local/bin/cloudmapper \
  && chmod +x /usr/local/bin/cloudmapper || note git:cloudmapper

# ---- terrascan（go install 受 replace 指令限制，用 release 二进制） ----
asset_url=$(curl -fsSL https://api.github.com/repos/tenable/terrascan/releases/latest \
  | grep -o '"browser_download_url": *"[^"]*Linux_arm64[^"]*"' | head -1 | cut -d'"' -f4)
if [ -n "$asset_url" ]; then
  curl -fsSL "$asset_url" -o /tmp/terrascan.tar.gz \
    && tar -xzf /tmp/terrascan.tar.gz -C /usr/local/bin terrascan \
    && chmod +x /usr/local/bin/terrascan || note gh:terrascan
else
  note gh:terrascan
fi
rm -f /tmp/terrascan.tar.gz

# ---- cargo 重试（stage2 为瞬时 SSL 错误） ----
apt-get install -y --no-install-recommends cargo rustc || note apt:cargo
if command -v cargo >/dev/null; then
  mkdir -p /root/.cargo
  cat > /root/.cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "ustc"
[source.ustc]
registry = "sparse+https://mirrors.ustc.edu.cn/crates.io-index/"
EOF
  command -v pwninit >/dev/null || cargo install pwninit --root /usr/local || note cargo:pwninit
  command -v x8      >/dev/null || cargo install x8      --root /usr/local || note cargo:x8
fi

# ---- paramspider（仓库结构自适应） ----
if [ -d /opt/paramspider ]; then
  cd /opt/paramspider
  if [ -f requirements.txt ]; then $PIP -r requirements.txt || note pip:paramspider-deps; fi
  entry=$(ls paramspider.py 2>/dev/null || find . -maxdepth 2 -name "paramspider*.py" | head -1)
  if [ -n "$entry" ]; then
    printf '#!/bin/sh\nexec python3 /opt/paramspider/%s "$@"\n' "$entry" > /usr/local/bin/paramspider
    chmod +x /usr/local/bin/paramspider
  else
    note git:paramspider
  fi
fi

# ---- 清理 ----
apt-get purge -y cargo rustc 2>/dev/null
apt-get autoremove -y 2>/dev/null
rm -rf /var/lib/apt/lists/* /root/.cargo /root/.rustup /tmp/terrascan.tar.gz
