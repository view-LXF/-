# CTF 标准化 Linux 工具容器（v3.0 修复实机包名与 GDB 插件依赖，可直接 docker build）
# 构建：docker build -t ctf-workbench:latest ./docker
# 运行：docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "${PWD}:/workspace" ctf-workbench:latest

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONUTF8=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

# 1. 基础系统与二进制/取证/网络常用开源工具（全部核对 Ubuntu 24.04 官方 apt 包名）
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git vim nano jq file xxd hexedit \
    build-essential cmake gcc g++ gdb gdb-multiarch binutils patchelf elfutils \
    strace ltrace upx-ucl \
    python3 python3-pip python3-dev python3-venv \
    libgmp-dev libmpfr-dev libmpc-dev libfplll-dev libffi-dev libssl-dev \
    tshark tcpdump nmap netcat-openbsd socat dnsutils \
    binwalk libimage-exiftool-perl sleuthkit p7zip-full unzip zip xz-utils \
    ffmpeg sox zbar-tools poppler-utils ruby ruby-dev \
    && rm -rf /var/lib/apt/lists/*

# 2. 现代 Python 求解与分析库（剔除已废弃的 uncompyle6/hashpumpy，采用现代替代）
RUN pip3 install --no-cache-dir \
    pwntools \
    ROPgadget \
    pycryptodome \
    z3-solver \
    sympy \
    gmpy2 \
    fpylll \
    capstone \
    unicorn \
    keystone-engine \
    lief \
    requests \
    httpx \
    flask-unsign \
    hlextend \
    Pillow \
    numpy \
    scipy \
    volatility3

# 3. Ruby 常用辅助工具（seccomp-tools + zsteg）
RUN gem install --no-document seccomp-tools zsteg

# 4. 安装单文件零依赖 GEF（比新版 pwndbg 在精简镜像内更稳；如需 pwndbg 可按注释手动跑官方 setup.sh）
RUN curl -fsSL https://gef.blah.cat/py -o /opt/gef.py \
    && echo "source /opt/gef.py" >> /root/.gdbinit
# 可选替换为 pwndbg：
# RUN git clone --depth 1 https://github.com/pwndbg/pwndbg /opt/pwndbg && cd /opt/pwndbg && ./setup.sh

WORKDIR /workspace
CMD ["/bin/bash"]
