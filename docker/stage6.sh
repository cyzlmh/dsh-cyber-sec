#!/bin/bash
# stage6: 最后两项 —— cloudmapper 重试 + pwninit 用 x86_64 静态二进制（OrbStack amd64 仿真）
MISS=/missing-packages-final.txt
note() { echo "$1" >> "$MISS"; }
PIP="pip3 install --break-system-packages --no-cache-dir --ignore-installed -i https://pypi.tuna.tsinghua.edu.cn/simple"

command -v cloudmapper >/dev/null || {
  git clone --depth 1 https://github.com/duo-labs/cloudmapper /opt/cloudmapper \
    && $PIP -r /opt/cloudmapper/requirements.txt \
    && printf '#!/bin/sh\nexec python3 /opt/cloudmapper/cloudmapper.py "$@"\n' > /usr/local/bin/cloudmapper \
    && chmod +x /usr/local/bin/cloudmapper || note git:cloudmapper
}

# cargo 经代理反复超时；pwninit 官方 release 提供 x86_64 musl 静态二进制，
# OrbStack 的 binfmt amd64 仿真可直接运行
command -v pwninit >/dev/null || {
  curl -fsSL -m 120 -o /usr/local/bin/pwninit \
    https://github.com/io12/pwninit/releases/download/3.3.3/pwninit \
    && chmod +x /usr/local/bin/pwninit \
    && /usr/local/bin/pwninit --version >/dev/null 2>&1 || note gh:pwninit
}

rm -rf /var/lib/apt/lists/*
