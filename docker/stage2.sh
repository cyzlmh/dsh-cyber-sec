#!/bin/bash
# stage2: 补装 Kali 源中缺失的工具（best-effort，失败记入 /missing-packages-stage2.txt）
MISS=/missing-packages-stage2.txt
: > "$MISS"
note() { echo "$1" >> "$MISS"; }

# ---- pip 系（kali 为 PEP668 环境；清华镜像加速） ----
PIP="pip3 install --break-system-packages --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple"
$PIP volatility3   || note pip:volatility3
$PIP prowler       || note pip:prowler
$PIP checkov       || note pip:checkov
$PIP ScoutSuite    || note pip:scoutsuite
$PIP cloudmapper   || note pip:cloudmapper
$PIP ROPGadget     || note pip:ropgadget
$PIP jwt-tool      || note pip:jwt-tool
$PIP kube-hunter   || note pip:kube-hunter

# ---- gem 系 ----
gem install zsteg --no-document || note gem:zsteg

# ---- Go 系（静态编译，装完弃工具链） ----
export GOPATH=/tmp/go GOPROXY=https://goproxy.cn,direct GOFLAGS=-mod=mod
apt-get update && apt-get install -y --no-install-recommends golang-go || note apt:golang-go
if command -v go >/dev/null; then
  goinstall() { go install "$1@latest" || note "go:$1"; }
  goinstall github.com/projectdiscovery/katana/cmd/katana
  goinstall github.com/projectdiscovery/httpx/cmd/httpx
  goinstall github.com/hahwul/dalfox/v2
  goinstall github.com/lc/gau/v2/cmd/gau
  goinstall github.com/tomnomnom/waybackurls
  goinstall github.com/jaeles-project/jaeles
  goinstall github.com/aquasecurity/kube-bench
  goinstall github.com/tenable/terrascan/cmd/terrascan
  cp -r /tmp/go/bin/* /usr/local/bin/ 2>/dev/null
fi

# ---- Rust 系 ----
apt-get install -y --no-install-recommends cargo rustc || note apt:cargo
if command -v cargo >/dev/null; then
  mkdir -p /root/.cargo
  cat > /root/.cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "ustc"
[source.ustc]
registry = "sparse+https://mirrors.ustc.edu.cn/crates.io-index/"
EOF
  cargo install rustscan --root /usr/local || note cargo:rustscan
  cargo install pwninit  --root /usr/local || note cargo:pwninit
  cargo install x8       --root /usr/local || note cargo:x8
fi

# ---- 脚本/仓库系 ----
curl -fsSL -o /usr/local/bin/linpeas.sh \
  https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh \
  && chmod +x /usr/local/bin/linpeas.sh || note script:linpeas

git clone --depth 1 https://github.com/devanshbatham/ParamSpider /opt/paramspider \
  && pip3 install --break-system-packages --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple -r /opt/paramspider/requirements.txt \
  && printf '#!/bin/sh\nexec python3 /opt/paramspider/paramspider.py "$@"\n' > /usr/local/bin/paramspider \
  && chmod +x /usr/local/bin/paramspider || note git:paramspider

# ---- 清理构建工具链 ----
apt-get purge -y golang-go cargo rustc 2>/dev/null
apt-get autoremove -y 2>/dev/null
rm -rf /var/lib/apt/lists/* /tmp/go /root/.cargo /root/.rustup
