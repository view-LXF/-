# CTF 可选 Linux 原生工具参考容器（v5.0）
# 状态：源码仓库可选参考配置（尚未在当前宿主实机构建，待按需实测）；install.ps1/install.sh 不会复制本目录。
# 默认离线只读挂载运行（不开放调试特权）：
#   docker run --rm -it -v "${PWD}/input:/input:ro" -v "${PWD}/work:/work" ctf-workbench:latest
# 单独批准的本地二进制动态调试模式（仅在可丢弃隔离环境开启 SYS_PTRACE）：
#   docker run --rm -it --cap-add=SYS_PTRACE -v "${PWD}/input:/input:ro" -v "${PWD}/work:/work" ctf-workbench:latest

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONUTF8=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

# 1. 基础系统与二进制/取证/网络常用开源工具（Ubuntu 24.04 官方 apt 包名）
# 注：默认镜像不含 SageMath 与 pwndbg，如需二者请在单独派生镜像或宿主中安装。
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

# 2. 固定主版本的 Python 求解与分析库（构建时可按需导出 pip freeze > versions.lock 留档对比）
RUN pip3 install --no-cache-dir \
    "pwntools>=4.13,<5.0" \
    "ROPgadget>=7.4,<8.0" \
    "pycryptodome>=3.20,<4.0" \
    "z3-solver>=4.13,<5.0" \
    "sympy>=1.13,<2.0" \
    "gmpy2>=2.2,<3.0" \
    "fpylll>=0.6,<1.0" \
    "capstone>=5.0,<6.0" \
    "unicorn>=2.1,<3.0" \
    "keystone-engine>=0.9,<1.0" \
    "lief>=0.15,<1.0" \
    "requests>=2.32,<3.0" \
    "httpx>=0.27,<1.0" \
    "flask-unsign>=1.2,<2.0" \
    "hlextend>=0.1,<1.0" \
    "Pillow>=10.4,<12.0" \
    "numpy>=1.26,<3.0" \
    "scipy>=1.13,<2.0" \
    "volatility3>=2.7,<3.0" \
    && pip3 freeze > /opt/python-versions.lock

# 3. Ruby 常用辅助工具（seccomp-tools + zsteg）
RUN gem install --no-document seccomp-tools zsteg

# 4. 可选 GDB 增强插件（GEF）：固定特定发布 tag 并校验 SHA-256（取消注释并填入实测核验的 tag 与 sha256 后启用）
# ARG GEF_TAG=2024.06
# ARG GEF_SHA256=<替换为官方 release 核验后的 SHA-256>
# RUN curl -fsSL "https://raw.githubusercontent.com/hugsy/gef/${GEF_TAG}/gef.py" -o /opt/gef.py \
#     && echo "${GEF_SHA256}  /opt/gef.py" | sha256sum -c - \
#     && echo "source /opt/gef.py" >> /root/.gdbinit

WORKDIR /work
CMD ["/bin/bash"]
