---
name: ctf-forensics
description: >-
  CTF 数字取证、流量分析、磁盘/内存恢复、隐写术与硬件信号解码路由索引。覆盖 PCAP、USB/蓝牙外设流量、
  Windows/Linux 取证、Volatility 内存分析、文件系统恢复、图像/音频/视频/PDF 隐写及 3D 打印/硬件总线信号。
license: MIT
compatibility: Antigravity / Claude Code（Python 3；tshark/binwalk/exiftool/sleuthkit/volatility3 建议在 Linux/Docker 容器内运行）
metadata:
  author: Lukasz Jagiello (slimmed & hardened)
---

# CTF Forensics 路由索引（精简版）

> **使用纪律**：严禁盲目按文件扩展名猜测，先查魔数、熵值、零字节率与尾部附加数据；**严禁把几十/几百 MB 原始流量或日志直接喂入模型上下文**，必须用脚本流式降维。

## 1. 首三步快速分诊
1. **文件真身鉴定**：先运行本地工具 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" file <file>`（一次拿全：真实魔数 vs 扩展名、熵值、零字节率、内嵌签名、PNG 尾部 ZIP 切分与 ZIP 伪加密诊断/修复）。
2. **按载体走最短路径**：
   - **PNG/JPG**：PNG 直接跑 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" png <file> --fix-out ./work/fixed.png --bitplanes`（自动查全部 Chunk/文本块、IHDR 宽高 CRC 爆破修复、RGB 位平面扫描，彻底替代人工点 Stegsolve）；JPG 看 `exiftool` + `binwalk`。
   - **压缩包**：先判**伪加密**（`file_triage.py --fix-zip`）、注释、ZipCrypto 明文攻击（`bkcrack`，见 [domestic-forensics.md](domestic-forensics.md)）。
   - **PCAP**：`tshark -r x.pcap -q -z io,phs` 看协议占比 → `--export-objects http,./work/out`；USB HID 键鼠流量导出 hex 后直接跑 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" hid`；需要精确查专题先用 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" search "<关键词>" --skill ctf-forensics`。
   - **磁盘/内存**：先 `fls -r` / `strings` 定位线索，再挂镜像或跑 Volatility 3。

## 2. 专题参考路由表（按需读取）

| 取证方向 | 专题文件（先 `grep` 关键词再读区间） |
| :--- | :--- |
| **网络流量（HTTP/TLS 密钥提取/SMB/DNS 隧道/定时隐信道/NTLMv2/Timeroasting）** | [network.md](network.md)、[network-advanced.md](network-advanced.md) |
| **外设抓包（USB HID 键盘/鼠标绘图/LED 摩尔斯/蓝牙 RFCOMM）** | [peripheral-capture.md](peripheral-capture.md) |
| **磁盘与内存基础（Volatility 3/VMDK/OVA/Coredump/Docker/云存储/TrueCrypt）** | [disk-and-memory.md](disk-and-memory.md) |
| **文件系统与深度恢复（删除分区/ZFS/BTRFS/APFS/FAT16/ext2/XFS/RAID5/SQLite/ZIP 修复）** | [disk-advanced.md](disk-advanced.md)、[disk-recovery.md](disk-recovery.md) |
| **Windows 取证（EVTX/注册表/SAM/USN 日志/NTFS ADS/WMI/KAPE/PowerShell）** | [windows.md](windows.md) |
| **Linux 与应用取证（日志链/Docker 层/浏览器凭据/Git 对象恢复/KeePass/宏）** | [linux-forensics.md](linux-forensics.md) |
| **图像与通用隐写（PNG/JPEG/BMP/PDF/SVG/GIF/二维码/JXL/像素变换）** | [steganography.md](steganography.md)、[stego-image.md](stego-image.md) |
| **音频、视频与进阶隐写（FFT/DTMF/SSTV/DeepSound/帧差分/Cat Map/视频流）** | [stego-advanced.md](stego-advanced.md)、[stego-advanced-2.md](stego-advanced-2.md) |
| **国内高频专题（Web 管理端流量识别/bkcrack 明文恢复/中文编码隐写）** | [domestic-forensics.md](domestic-forensics.md) |
| **硬件信号与 3D 打印（VGA/HDMI/DP/UART/I2C/功耗侧信道/键盘声学/G-code）** | [signals-and-hardware.md](signals-and-hardware.md)、[3d-printing.md](3d-printing.md) |

## 3. 跨技能切换与反陷阱护栏
- **超大 PCAP / 海量日志（防上下文溢出与幻觉）**：文件大于数 MB 时**立即加载 `ctf-anti-ai-trap`**，使用流式滑动窗口降维并记录物理字节偏移。
- **跨方向转交**：提取出加密密文 → `ctf-crypto`；提取出可执行文件/固件 → `ctf-reverse`；纯编码/奇异文字/沙箱 → `ctf-misc`。
