#!/bin/bash
# stage4: 收尾（Python.h、npm、git 类、瞬时网络重试；失败记入 /missing-packages-final.txt 追加）
MISS=/missing-packages-final.txt
note() { echo "$1" >> "$MISS"; }
PIP="pip3 install --break-system-packages --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple"

# ---- python3-dev（zstd 等需要 Python.h），pip 重试 ----
apt-get update && apt-get install -y --no-install-recommends python3-dev || note apt:python3-dev
command -v prowler     >/dev/null || $PIP prowler     || note pip:prowler
command -v checkov     >/dev/null || $PIP checkov     || note pip:checkov
command -v scout       >/dev/null || $PIP ScoutSuite  || note pip:scoutsuite
command -v kube-hunter >/dev/null || $PIP kube-hunter || note pip:kube-hunter

# ---- spectral（npm） ----
apt-get install -y --no-install-recommends nodejs npm || note apt:nodejs
if command -v npm >/dev/null; then
  npm config set registry https://registry.npmmirror.com
  npm install -g @stoplight/spectral-cli || note npm:spectral
fi

# ---- graphqlmap（git + wrapper） ----
command -v graphqlmap >/dev/null || {
  git clone --depth 1 https://github.com/swisskyrepo/GraphQLmap /opt/graphqlmap \
    && $PIP -r /opt/graphqlmap/requirements.txt \
    && printf '#!/bin/sh\nexec python3 /opt/graphqlmap/graphqlmap.py "$@"\n' > /usr/local/bin/graphqlmap \
    && chmod +x /usr/local/bin/graphqlmap || note git:graphqlmap
}

# ---- hashpump（C++ 编译） ----
command -v hashpump >/dev/null || {
  git clone --depth 1 https://github.com/mheistermann/HashPump /tmp/HashPump \
    && make -C /tmp/HashPump && cp /tmp/HashPump/hashpump /usr/local/bin/ || note git:hashpump
  rm -rf /tmp/HashPump
}

# ---- cloudmapper 重试（stage3 为瞬时 TLS 失败） ----
command -v cloudmapper >/dev/null || {
  git clone --depth 1 https://github.com/duo-labs/cloudmapper /opt/cloudmapper \
    && $PIP -r /opt/cloudmapper/requirements.txt \
    && printf '#!/bin/sh\nexec python3 /opt/cloudmapper/cloudmapper.py "$@"\n' > /usr/local/bin/cloudmapper \
    && chmod +x /usr/local/bin/cloudmapper || note git:cloudmapper
}

# ---- pwninit 重试（瞬时 SSL） ----
command -v pwninit >/dev/null || {
  apt-get install -y --no-install-recommends cargo rustc || note apt:cargo
  if command -v cargo >/dev/null; then
    mkdir -p /root/.cargo
    cat > /root/.cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "ustc"
[source.ustc]
registry = "sparse+https://mirrors.ustc.edu.cn/crates.io-index/"
EOF
    cargo install pwninit --root /usr/local || note cargo:pwninit
  fi
  apt-get purge -y cargo rustc 2>/dev/null
}

# ---- 清理 ----
apt-get autoremove -y 2>/dev/null
rm -rf /var/lib/apt/lists/* /root/.cargo /root/.rustup
