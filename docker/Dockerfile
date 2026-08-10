# cyberstrike-kali —— CyberStrike 工具的 Kali 执行环境
# 构建: docker build -t cyberstrike-kali:latest docker/
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

# 使用清华镜像加速（国内网络拉 kali.download 很慢）
RUN sed -i 's|http://http.kali.org|http://mirrors.tuna.tsinghua.edu.cn|g; s|https://http.kali.org|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/kali.sources /etc/apt/sources.list 2>/dev/null || true

# 基础工具链
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git python3 python3-pip ruby \
    && rm -rf /var/lib/apt/lists/*

# 安全工具：逐包 best-effort 安装，缺失的包记入 /missing-packages.txt 而非中断构建
COPY packages.txt /tmp/packages.txt
RUN apt-get update && \
    while read -r p; do \
      [ -z "$p" ] && continue; \
      case "$p" in \#*) continue;; esac; \
      apt-get install -y --no-install-recommends "$p" >/dev/null 2>&1 \
        || echo "$p" >> /missing-packages.txt; \
    done < /tmp/packages.txt && \
    rm -rf /var/lib/apt/lists/*

# one_gadget 无 kali 包，走 gem
RUN gem install one_gadget --no-document 2>/dev/null || echo "gem:one_gadget" >> /missing-packages.txt

# 第二阶段：补装 Kali 源缺失的工具（pip/gem/go/cargo/脚本，best-effort）
COPY stage2.sh /tmp/stage2.sh
RUN bash /tmp/stage2.sh

# 第三阶段：修复 stage2 遗留（编译依赖、git 安装、release 二进制、瞬时网络重试）
COPY stage3.sh /tmp/stage3.sh
RUN bash /tmp/stage3.sh

# 第四阶段：收尾（python3-dev、npm、git 类、瞬时重试）
COPY stage4.sh /tmp/stage4.sh
RUN bash /tmp/stage4.sh

# 第五阶段：收尾2（pip 系统包冲突、老依赖剔除、网络抖动重试）
COPY stage5.sh /tmp/stage5.sh
RUN bash /tmp/stage5.sh

# 第六阶段：最后两项（cloudmapper、pwninit x86_64 静态二进制）
COPY stage6.sh /tmp/stage6.sh
RUN bash /tmp/stage6.sh

WORKDIR /work
CMD ["sleep", "infinity"]
