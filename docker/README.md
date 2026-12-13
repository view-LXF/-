# 可选 Linux 原生工具容器与 MCP 接入参考（v5.0）

> **重要定位说明**：
> 1. 本套件核心 10 个技能与 `ctf-toolkit` 直接安装在宿主 Antigravity 技能目录运行，**不依赖 Docker**；本 `docker/` 目录仅存在于源码仓库中供可选参考（`install.ps1` / `install.sh` 不会复制本目录）。
> 2. 当前 `Dockerfile` 尚未在本机实机构建，处于 **待构建验证** 状态；构建后建议比对 `/opt/python-versions.lock` 留档。

---

## 1. 环境能力清单对照（宿主 vs 默认镜像 vs 另备扩展）

| 能力类别 | 宿主直接可用（Python 3） | 本参考镜像默认包含 | 需另备/手动扩展 |
| :--- | :--- | :--- | :--- |
| 离线 7 件套工具箱（`ctf_cli.py`） | 完整可用（位平面扫描需可选装 `Pillow`） | 需挂载或复制入容器 | — |
| 原生 Linux 取证/反汇编 CLI | 取决于宿主 OS | `gdb`, `gdb-multiarch`, `patchelf`, `tshark`, `binwalk`, `libimage-exiftool-perl`, `sleuthkit`, `seccomp-tools`, `zsteg`, `sox`, `ffmpeg` | `radare2`, `r2ghidra`, `bkcrack`, `blutter`, `jadx`, `apktool` |
| Python 数学/仿真库 | 按需 `pip install` | `pwntools`, `ROPgadget`, `pycryptodome`, `z3-solver`, `sympy`, `gmpy2`, `fpylll`, `capstone`, `unicorn`, `hlextend`, `volatility3` | **SageMath**（体积大，镜像默认不含） |
| GDB 增强插件 | — | 默认纯净 GDB（`Dockerfile` 内提供带 SHA-256 校验的 **GEF** 启用模板） | **pwndbg**（需按官方独立脚本构建） |

---

## 2. 按最小权限原则运行容器

### 方式 A：常规静态/离线分析（默认推荐 — 无调试特权、输入只读）
```powershell
docker build -t ctf-workbench:latest .\docker
docker run --rm -it `
  -v "${PWD}\input:/input:ro" `
  -v "${PWD}\work:/work" `
  ctf-workbench:latest
```

### 方式 B：单独批准的二进制动态调试（仅在可丢弃隔离环境开启）
```powershell
# 仅当明确需要 GDB/ptrace 动态调试可疑副本时启用，且原始附件仍保持 :ro 只读
docker run --rm -it --cap-add=SYS_PTRACE `
  -v "${PWD}\input:/input:ro" `
  -v "${PWD}\work:/work" `
  ctf-workbench:latest
```

### 构建后实机校验命令
```bash
gdb --version && patchelf --version && seccomp-tools --version && tshark --version && exiftool -ver
python3 -c "import pwn, Crypto, z3, sympy, gmpy2, fpylll, unicorn, capstone, hlextend; print('ALL OK')"
```

---

## 3. MCP Server 按需接入与权限原则

参考 [mcp-examples.json](mcp-examples.json)：
- **最小连接原则**：仅启用当前任务需要的 MCP，不一次性全开；尽量固定明确发布版本而非浮动 `@latest`。
- **保留人工审批**：严禁通过关闭 MCP 审批弹窗来绕过确认；当用户拒绝授权或连接超时时安全停止并交付已完成分析。
- **区分读写边界**：Ghidra/IDA MCP 属于本地静态只读分析；Playwright/Burp MCP 会对外发包或改变会话状态，必须限于已明确授权的目标。
