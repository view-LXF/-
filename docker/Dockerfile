# CTF 标准化 Linux 工具容器（解决 Windows/宿主机缺少 ELF 调试、取证与密码学原生库的问题）
# 构建：docker build -t ctf-workbench:latest ./docker
# 运行：docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "%cd%:/workspace" ctf-workbench:latest

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONUTF8=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

# 1. 基础系统与二进制/取证/网络常用开源工具
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git vim nano jq file xxd hexedit \
    build-essential gcc g++ gdb gdb-multiarch binutils patchelf elfutils \
    strace ltrace upx-ucl \
    python3 python3-pip python3-dev python3-venv \
    libgmp-dev libmpfr-dev libmpc-dev libfplll-dev libffi-dev libssl-dev \
    tshark tcpdump nmap netcat-openbsd socat dnsutils \
    binwalk exiftool sleuthkit p7zip-full unzip zip xz-utils \
    ffmpeg sox zbar-tools poppler-utils ruby ruby-dev \
    && rm -rf /var/lib/apt/lists/*

# 2. 常用 Python 求解与分析库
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
    Pillow \
    numpy \
    scipy \
    volatility3

# 3. Ruby 常用辅助工具（seccomp-tools + zsteg）
RUN gem install --no-document seccomp-tools zsteg

# 4. 可选：安装 pwndbg（如网络受限可注释掉以下 2 行）
RUN git clone --depth 1 https://github.com/pwndbg/pwndbg /opt/pwndbg \
    && echo "source /opt/pwndbg/gdbinit.py" >> /root/.gdbinit

WORKDIR /workspace
CMD ["/bin/bash"]
