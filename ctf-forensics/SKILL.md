---
name: ctf-forensics
description: >-
  CTF 数字取证、流量分析、磁盘/内存恢复、隐写术与硬件信号解码路由索引。覆盖 PCAP、USB/蓝牙外设流量、
  Windows/Linux 取证、Volatility 内存分析、文件系统恢复、图像/音频/视频/PDF 隐写、国内流量特征及 3D 打印/硬件信号。
license: MIT
metadata:
  author: Lukasz Jagiello (hardened v5.0)
  suite_version: "5.0"
---

# CTF Forensics 路由索引（v5.0）

> **对外分享**　公开版只用必要的脱敏摘录，保留原始材料不变。截图、文件路径、作者元数据和时区信息可能暴露身份，不随稿附原始镜像、聊天记录或流量文件。

> **使用纪律（L01 / F01 / G02）**：
> 1. **先看文件大小再选读取方式**：处理几十 MB 以上大流量/镜像/日志前先检查体积，按需设定流式采样预算（`--max-bytes`）并在报告中明确已覆盖范围，**严禁把大文件直接喂入模型上下文**。
> 2. **原件只读与结果分离**：导出尾部、修复 PNG 或修复 ZIP 伪加密时，输出必须指向新文件（绝不覆盖输入原件）；图片结构诊断、宽高修复与可选位平面扫描（需 `Pillow` 且默认有限像素采样）均独立记录状态。
> 3. **精准切片查阅**：先用 `python "$CTF_TOOLKIT/ctf_cli.py" search "<关键词>" --skill ctf-forensics` 获取精确章节行号与现代替代护栏提示。

## 1. 首三步快速分诊
1. **文件真身鉴定**：先查大小，再运行 `python "$CTF_TOOLKIT/ctf_cli.py" file <file>`（流式统计熵/零字节/全局内嵌签名、严格校验 PNG IEND 与 ZIP 真实中央目录、区分格式冲突）。
2. **按载体走最短路径**：
   - **PNG/JPG**：PNG 运行 `python "$CTF_TOOLKIT/ctf_cli.py" png <file> --fix-out ./work/fixed.png --bitplanes`（自动查全部 Chunk 与压缩 `iTXt`、爆破 IHDR 宽高 CRC、优先在修复副本上做有限位平面扫描；JPG 查 `exiftool` + `binwalk`）。
   - **压缩包**：先用 `ctf_cli.py file` 核实是否为真伪加密（再 `--fix-zip ./work/fixed.zip` 校验 CRC），真加密检查注释与 `bkcrack` 明文恢复（见 [domestic-forensics.md](domestic-forensics.md)）。
   - **PCAP**：`tshark -r x.pcap -q -z io,phs` 看协议层级 → `--export-objects http,./work/out`；USB HID 键鼠流量导出 hex 列后跑 `python "$CTF_TOOLKIT/ctf_cli.py" hid <hex_file> --mode keyboard|mouse`。
   - **磁盘/内存**：先用 `fls -r` / 分块 `strings` 定位线索，再按需挂只读镜像或跑 Volatility 3。

## 2. 专题参考路由表（按需切片读取）

| 取证方向 | 专题文件 |
| :--- | :--- |
| **网络流量（HTTP/TLS 密钥提取/SMB/DNS 隧道/定时隐信道/NTLMv2/Timeroasting）** | [network.md](network.md)、[network-advanced.md](network-advanced.md) |
| **外设抓包（USB HID 键盘/鼠标绘图/LED 摩尔斯/蓝牙 RFCOMM）** | [peripheral-capture.md](peripheral-capture.md) |
| **磁盘与内存基础（Volatility 3/VMDK/OVA/Coredump/Docker/云存储/TrueCrypt）** | [disk-and-memory.md](disk-and-memory.md) |
| **文件系统与深度恢复（删除分区/ZFS/BTRFS/APFS/FAT16/ext2/XFS/RAID5/SQLite/ZIP 修复）** | [disk-advanced.md](disk-advanced.md)、[disk-recovery.md](disk-recovery.md) |
| **Windows 取证（EVTX/注册表/SAM/USN 日志/NTFS ADS/WMI/KAPE/PowerShell）** | [windows.md](windows.md) |
| **Linux 与应用取证（日志链/Docker 层/浏览器凭据/Git 对象恢复/KeePass/宏）** | [linux-forensics.md](linux-forensics.md) |
| **图像与通用隐写（PNG/JPEG/BMP/PDF/SVG/GIF/二维码/JXL/像素变换）** | [steganography.md](steganography.md)、[stego-image.md](stego-image.md) |
| **音频、视频与进阶隐写（FFT/DTMF/SSTV/DeepSound/帧差分/Cat Map/视频流）** | [stego-advanced.md](stego-advanced.md)、[stego-advanced-2.md](stego-advanced-2.md) |
| **国内高频专题（Web 管理端流量识别/`bkcrack` 明文恢复/中文编码隐写）** | [domestic-forensics.md](domestic-forensics.md) |
| **硬件信号与 3D 打印（VGA/HDMI/DP/UART/I2C/功耗侧信道/键盘声学/G-code）** | [signals-and-hardware.md](signals-and-hardware.md)、[3d-printing.md](3d-printing.md) |

## 3. 跨技能转交、可选协作与环境说明
- **可选外部协作（T03）**：面对数百 MB 超大 PCAP/日志时，若本机另行安装了 `ctf-anti-ai-trap` 可选用其流式降维脚本；未安装时使用 `tshark` 过滤统计与分块 Python 脚本降维并注明覆盖范围。
- **跨方向转交**：提取出加密密文 → `ctf-crypto`；提取出可执行文件/固件 → `ctf-reverse`；纯编码/奇异文字/沙箱 → `ctf-misc`。
- **运行环境建议**：`file`/`png`(基础)/`hid` 纯 Python 3 零依赖；PNG 位平面扫描需可选安装 `Pillow`；`tshark`/`binwalk`/`exiftool`/`sleuthkit`/`volatility3` 需另配于宿主或 Linux 环境。
