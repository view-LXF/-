# CTF Pwn — 体检、环境对齐与调试规范

## 1. 静态体检标准命令

```bash
file ./chall
checksec --file=./chall
readelf -h -S -l ./chall
ldd ./chall
strings -n 6 ./chall | grep -inE "flag|sh|seccomp|glibc|go\.build"
```

关键关注项：
- **架构与位宽**：x86-64（前 6 参 `rdi, rsi, rdx, rcx, r8, r9`）、i386（栈传参）、ARM64（`x0-x7`）。
- **链接方式**：`statically linked` 通常体积较大且无外部 libc，优先查找程序内置符号与 syscall 指令；`dynamically linked` 必须核对目标 glibc 版本。
- **Seccomp 检查**：
  ```bash
  seccomp-tools dump ./chall
  ```
  若禁用 `execve`/`execveat`，需检查是否允许 `open`/`openat` + `read` + `write`（或 `sendfile`）以定位合法读取路径。

---

## 2. 题目 libc 与动态链接器对齐（最重要的一步）

很多 CTF 题本地通、远程不通，90% 是 glibc 版本不一致导致偏移或结构体布局不同。

### 识别题目 libc 版本
```bash
strings ./libc.so.6 | grep "GNU C Library"
# 或查看构建 ID
file ./libc.so.6
```

### 使用 `patchelf` 对齐本地副本（不改原文件）
```bash
cp ./chall ./work/chall_patched
chmod +x ./work/chall_patched

# 若题目同时提供了 ld-linux 和 libc.so.6
patchelf --set-interpreter ./ld-linux-x86-64.so.2 ./work/chall_patched
patchelf --replace-needed libc.so.6 ./libc.so.6 ./work/chall_patched
# 或设置 rpath
patchelf --set-rpath . ./work/chall_patched

# 校验生效情况
ldd ./work/chall_patched
```

> 若安装了 `pwninit`，可直接运行 `pwninit --bin ./chall --libc ./libc.so.6` 自动拉取匹配的 `ld` 与调试符号（debug symbols），极大方便 GDB 查看堆结构体（如 `p main_arena`、`heap`、`bins`）。

---

## 3. GDB + pwndbg 高效调试清单

### PIE 程序的相对断点
开启 PIE 时基址随机，先 `start` 让链接器完成加载后再打相对断点：
```gdb
start
piebase
b *$rebase(0x1234)
```

### 高频检查命令
```gdb
vmmap                 # 查看各段权限（rwx）与基址
telescope $rsp 30     # 查看栈帧布局与返回地址位置
canary                # 直接定位当前栈帧 Canary 与 TLS 位置
got                   # 查看 GOT 表绑定状态与 RELRO 保护
heap / vis_heap_chunks # 查看堆块元数据（size/prev_size/flags）
bins / tcachebins     # 查看 tcache、fastbin、unsorted/small/large bin 链表
find /s "flag"        # 内存搜索特征字符串
```

### x86-64 常见的 16 字节栈对齐问题
在 glibc 2.27+（Ubuntu 18.04+）中，部分库函数内部使用 SSE/MOVAPS 指令要求 `RSP % 16 == 0`。如果在函数调用边界触发 `SIGSEGV` 且停在 `movaps xmmword ptr [rsp + ...]`，检查调用前栈指针是否对齐 16 字节即可快速定位根因。

---

## 4. pwntools 标准化脚本骨架（分离本地与远程配置）

所有脚本统一放 `./work/`，通过命令行开关切换 `LOCAL` / `GDB` / `REMOTE`，并保证每次交互带明确 `timeout` 防止挂死：

```python
#!/usr/bin/env python3
"""CTF 二进制交互与调试脚本骨架。"""
import sys
from pwn import context, ELF, gdb, process, remote

BIN_PATH = "./work/chall_patched"
LIBC_PATH = "./libc.so.6"

context.binary = elf = ELF(BIN_PATH, checksec=False)
context.log_level = "info"
context.timeout = 5


def start():
    if "REMOTE" in sys.argv:
        host, port = sys.argv[2], int(sys.argv[3])
        return remote(host, port)
    if "GDB" in sys.argv:
        return gdb.debug([BIN_PATH], gdbscript="b *main\nc\n")
    return process([BIN_PATH])


def main():
    io = start()
    # 1. 确认基线交互与回显
    banner = io.recvline(timeout=3)
    print(f"[*] banner: {banner!r}")
    # 2. 按调试验证后的协议分步交互并校验中间状态
    io.close()


if __name__ == "__main__":
    main()
```

---

## 5. 常见卡壳排障表

| 现象 | 最常见根因 | 排查动作 |
| :--- | :--- | :--- |
| 本地通、远程秒断 | glibc 版本不匹配 / 远程有缓冲延迟 / 16 字节对齐差异 | 核对 libc 版本、`movaps` 对齐、改用 `recvuntil` 替代固定 `sleep` |
| `process()` 找不到 `libc` | `patchelf` 未生效或权限不足 | `ldd ./work/chall_patched` 与 `chmod +x` 检查 |
| GDB 无法显示符号/堆结构 | 缺少 glibc debug symbols 或未使用 pwndbg | 使用 `pwninit` 拉取 unstripped libc，或在本套件 Docker 容器内调试 |
| 触发 `SIGSYS` | 触碰了 Seccomp 禁用系统调用 | `seccomp-tools dump` 查看允许列表 |
| Go 程序崩溃在 `runtime.morestack` | Go 协程栈边界检测机制 | 切换到 `ctf-anti-ai-trap` 的 Go 架构分析流程 |
