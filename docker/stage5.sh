#!/bin/bash
# stage5: 收尾2（pip 系统包冲突、graphqlmap 老依赖、cargo 网络抖动；失败追加 /missing-packages-final.txt）
MISS=/missing-packages-final.txt
note() { echo "$1" >> "$MISS"; }
# --ignore-installed：Debian 系统包（pytz/wcwidth/python-dateutil 等）无 RECORD，pip 不能卸载它们
PIP="pip3 install --break-system-packages --no-cache-dir --ignore-installed -i https://pypi.tuna.tsinghua.edu.cn/simple"

command -v prowler     >/dev/null || $PIP prowler     || note pip:prowler
command -v checkov     >/dev/null || $PIP checkov     || note pip:checkov
command -v scout       >/dev/null || $PIP ScoutSuite  || note pip:scoutsuite
command -v kube-hunter >/dev/null || $PIP kube-hunter || note pip:kube-hunter

# ---- graphqlmap：老 `readline` 包与 Python 3.13 不兼容，剔除后装其余依赖 ----
command -v graphqlmap >/dev/null || {
  if [ -d /opt/graphqlmap ] || git clone --depth 1 https://github.com/swisskyrepo/GraphQLmap /opt/graphqlmap; then
    grep -viE '^\s*(py)?readline' /opt/graphqlmap/requirements.txt > /tmp/gm-req.txt \
      && $PIP -r /tmp/gm-req.txt \
      && printf '#!/bin/sh\nexec python3 /opt/graphqlmap/graphqlmap.py "$@"\n' > /usr/local/bin/graphqlmap \
      && chmod +x /usr/local/bin/graphqlmap || note git:graphqlmap
  else
    note git:graphqlmap
  fi
}

# ---- cloudmapper 重试 ----
command -v cloudmapper >/dev/null || {
  git clone --depth 1 https://github.com/duo-labs/cloudmapper /opt/cloudmapper \
    && $PIP -r /opt/cloudmapper/requirements.txt \
    && printf '#!/bin/sh\nexec python3 /opt/cloudmapper/cloudmapper.py "$@"\n' > /usr/local/bin/cloudmapper \
    && chmod +x /usr/local/bin/cloudmapper || note git:cloudmapper
}

# ---- pwninit 重试（加重试次数、关闭多路复用） ----
command -v pwninit >/dev/null || {
  apt-get update && apt-get install -y --no-install-recommends cargo rustc || note apt:cargo
  if command -v cargo >/dev/null; then
    mkdir -p /root/.cargo
    cat > /root/.cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "ustc"
[source.ustc]
registry = "sparse+https://mirrors.ustc.edu.cn/crates.io-index/"
EOF
    CARGO_NET_RETRY=10 CARGO_HTTP_MULTIPLEXING=false \
      cargo install pwninit --root /usr/local || note cargo:pwninit
  fi
  apt-get purge -y cargo rustc 2>/dev/null
}

apt-get autoremove -y 2>/dev/null
rm -rf /var/lib/apt/lists/* /root/.cargo /root/.rustup /tmp/gm-req.txt
