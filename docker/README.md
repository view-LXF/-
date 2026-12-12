# CTF 容器环境与 MCP 配置说明

## 1. 一键构建 Linux CTF 工具容器

解决 Windows 宿主机缺少 `gdb`/`pwndbg`/`patchelf`/`seccomp-tools`/`tshark`/`binwalk`/`fpylll`/`zsteg` 等原生 Linux 工具的问题。

### PowerShell 构建与启动
```powershell
# 在本仓库根目录执行构建（如使用本机代理，可加 --build-arg HTTP_PROXY=http://host.docker.internal:7897）
docker build -t ctf-workbench:latest .\docker

# 挂载当前题目目录进入容器（开启 SYS_PTRACE 以支持 GDB/strace）
docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "${PWD}:/workspace" ctf-workbench:latest
```

### 验证容器内关键工具
```bash
gdb --version && checksec --version && seccomp-tools --version && tshark --version
python3 -c "import pwn, Crypto, z3, sympy, gmpy2, fpylll, unicorn, capstone; print('ALL OK')"
```

---

## 2. MCP Server 按需接入指南

参考 [mcp-examples.json](mcp-examples.json)：
- **Web 浏览器 / DOM / SPA 交互**：使用 Playwright MCP（或 Antigravity 内置浏览器子代理），避免手写模拟渲染。
- **二进制逆向（高收益）**：优先接入 **Ghidra Headless MCP**（免费无 GUI）或 **IDA Pro MCP**；详细踩坑记录（如 Ghidra 默认分析丢参、函数过大卡死）见 [../ctf-reverse/tools-mcp.md](../ctf-reverse/tools-mcp.md)。
- **协议级 Web 抓包**：需要精细 HTTP/1.1 或 HTTP/2 报文控制时再接入 Burp MCP；避坑要点见 [../ctf-web/tools-mcp.md](../ctf-web/tools-mcp.md)。
