# 国内 CTF 取证高频专题（流量协议特征 / ZIP 明文恢复 / 中文编码隐写）

补充海外通用取证手册中较少涉及、但国内赛事（强网杯、网鼎杯、CISCN、蓝帽杯、省赛/国赛）极高频出现的取证题型。

---

## 1. 常见 Web 管理端加密流量识别与复盘还原（PCAP 审计）

在流量取证题中，若 `tshark -r x.pcap -q -z io,phs` 发现大量 POST 往返同一脚本路径，按以下结构特征快速识别并编写 Python 解密脚本还原明文：

| 常见特征类型 | 典型流量指纹 | 还原思路 |
| :--- | :--- | :--- |
| **菜刀 / 蚁剑（AntSword）类** | POST 表单含 `eval` / `@ini_set("display_errors","0")` 或经 Base64/URL/ROT13/自定义偏移编码的多参数（主参数调用其余参数名） | 用 `tshark` 导出 HTTP POST body → URL 解码 → 查找主参数解码逻辑（常有去掉前 2 位随机字符再 Base64 解码的混淆器）→ 依次还原每条命令与回显 |
| **冰蝎（Behinder v2/v3/v4）类** | 固定 16 字节 AES-128 密钥（早期常见为 `md5(pass)[:16]`）；v2 首个 GET 请求协商 16 字节随机密钥并绑定 Cookie/Session；请求体与响应体通常为 Base64 编码的 AES-ECB/CBC 密文（或自定义 XOR） | ① 找首个密钥协商包或从附件源码提取 16 字节密钥；② 对每个 POST 请求/响应 Base64 解码后用 `pycryptodome` AES 解密并解压（注意 Java/PHP 变种的填充与分隔符） |
| **哥斯拉（Godzilla）类** | PHP/Java/ASP 流量中 Cookie 常带 `;` 尾缀，响应体常见 `md5(pass+key)` 前 16 位 + 密文 + 后 16 位的三段包装；支持 XOR_BASE64 / AES_BASE64 | ① 从流量或附件提取 `pass` 与 `key`；② 剥离响应前后各 16 字节校验头尾；③ 按对应 XOR/AES 算法解密并用 `gzip` 解压明文载荷 |

### 快速提取 HTTP POST 与响应对的 `tshark` 命令
```bash
tshark -r capture.pcapng -Y "http.request.method == POST" \
  -T fields -e frame.number -e tcp.stream -e http.request.uri -e http.file_data
```

---

## 2. 加密 ZIP 明文恢复（Known-Plaintext Attack / `bkcrack`）

当 ZIP 满足以下条件时，**无需字典爆破**即可直接还原内部密钥并解压全部文件：
1. 压缩包使用传统 **ZipCrypto（PKWARE Traditional）** 加密（`7z l -slt x.zip` 显示 `Method = ZipCrypto Deflate` 或 `Store`，而非 AES-256）；
2. 已知压缩包内**任意一个文件**中至少 **12 字节**连续明文（其中至少 8 字节连续），例如：
   - 压缩包内存在未加密的同名/常见格式文件（标准 PNG 头 `89504e470d0a1a0a0000000d49484452`、标准 XML/HTML/PDF 头、或题目另一份附件里存在的相同文件）。

### 标准 `bkcrack` 流程
```bash
# 1. 查看压缩包条目与加密方式
bkcrack -L challenge.zip

# 2. 方式 A：已知完整明文文件（如 README.txt / logo.png）
bkcrack -C challenge.zip -c target_in_zip.png -p plain.png

# 3. 方式 B：仅已知固定偏移字节（例如 PNG 16 字节文件头，偏移 0）
bkcrack -C challenge.zip -c secret.png -x 0 89504e470d0a1a0a0000000d49484452

# 4. 拿到 3 组内部密钥 (k0 k1 k2) 后直接解密任意文件或重置口令
bkcrack -C challenge.zip -k <k0> <k1> <k2> -c flag.txt -d ./work/flag.txt
bkcrack -C challenge.zip -k <k0> <k1> <k2> -U ./work/unlocked.zip newpass
```
> 坑点：若目标文件采用 `Deflate` 压缩（非 `Store`），只有文件头字节是不够的，必须用**完全一致压缩参数**压缩后的字节流，或先找 `Store` 模式条目/完整相同文件。

---

## 3. 国内 Misc / 取证高频特色编码与隐写识别表

遇到非英文乱码或中文词组串，先按形态快速匹配：

| 表面特征 | 对应类型 | 识别与处理方式 |
| :--- | :--- | :--- |
| `富强民主文明和谐自由平等...` | 核心价值观编码 | 12 组价值观词对应十六进制/Base 映射表解码 |
| `佛曰：...` / `如是我闻：...` / `新佛曰：...` | 与佛论禅（AES/RC4 固定密钥 + 汉字表） | 按固定字表转回密文后按对应固定密钥解密 |
| `嗷呜啊~` 四字组合 | 兽音译者 | 4 字符四进制映射还原 UTF-8 |
| 正常文本字节数远超可见字符数 | 零宽字符隐写（`U+200B/200C/200D/FEFF`）或 Unicode Tags/VS | 先跑 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" codec`，再用 Python 打印 `[hex(ord(c)) for c in text]` 检查不可见码位 |
| 文本末尾存在大量不可见空格/Tab | Snow / 空白字符隐写 | 读行尾 ` ` / `\t` 转二进制，或检查 `stegsnow` |
| PNG 图片显示不全 / 报错 CRC | IHDR 高度被改小 | 直接跑 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" png x.png --fix-out ./work/fixed.png` |
| USB 键盘流量 `usb.capdata` / `usbhid.data` | HID 键码击键记录 | `tshark` 导出 hex 后直接跑 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" hid` |
