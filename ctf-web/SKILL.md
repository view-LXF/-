---
name: ctf-web
description: >-
  CTF Web 漏洞分析与按需查阅路由索引。覆盖 HTTP/API、认证授权（JWT/OAuth/SAML）、注入（SQLi/NoSQLi/SSTI/XXE/命令注入）、
  SSRF、反序列化、客户端（XSS/CSP/DOM/走私）、Node.js 原型链、Web3 与 MCP 工具集成。仅在确认为 Web 题时加载，先映射攻击面再按专题文件查阅。
license: MIT
compatibility: Antigravity / Claude Code（Python 3 + curl；可选 Playwright/Burp MCP 及 Linux 容器）
metadata:
  author: Lukasz Jagiello (slimmed & hardened)
---

# CTF Web 路由索引（精简版）

> **使用纪律**：先抓一次正常请求/响应、读源码或 JS 确认信任边界，再用 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" search "<关键词>" --skill ctf-web` 定位精确章节行号按需阅读；**禁止通读上千行大文件或硬套冷门孤例**。

## 1. 首三步侦察（先证实再展开）
1. **映射边界**：`curl -sI <URL>` 看响应头/指纹，读前端 HTML/JS 路由、`robots.txt`、备份文件（`.git`/`.env`/`.bak`），有源码直接 `grep` 路由与危险 Sink。
2. **抓取基线**：捕获一次合法请求与一次错误请求的差异（状态码、长度、字段、Cookie/CSRF）。
3. **工具协同**：
   - 遇到响应中的多层编码/JWT/异常附件，先用本地工具 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" codec` 与 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" file` 快速解析。
   - 常规多步交互/会话维护使用 `curl -b/-c` 或 Python `requests.Session`（模板见 [python-requests.md](python-requests.md)），浏览器 DOM/SPA 题使用 Playwright MCP 或内置浏览器。
   - 遇到盲通道验证场景务必先做极短基线探针自检与稳定阈值校验，绝不手写无校验裸循环。
   - 登录认证先查源码/逻辑/注入/Pass-the-Hash，确认需口令测试时再依据证据定用户名与限额小字典。

## 2. 专题参考路由表（按需读取）

| 问题大类 | 专题文件（先 `grep` 关键词再读区间） |
| :--- | :--- |
| **SQL 注入** | [sql-injection.md](sql-injection.md) |
| **服务端基础（PHP 弱类型/LFI/SSTI/SSRF/XXE/GraphQL/命令注入）** | [server-side.md](server-side.md)、[server-side-2.md](server-side-2.md) |
| **代码执行与上传链（Upload/Polyglot/Wrapper/LaTeX）** | [server-side-exec.md](server-side-exec.md)、[server-side-exec-2.md](server-side-exec-2.md) |
| **反序列化与竞争条件（PHP/Java/Python/SoapClient）** | [server-side-deser.md](server-side-deser.md) |
| **进阶服务端（解析器差分/Nginx/WeasyPrint/MongoDB/Pongo2/RSC/Gopher）** | [server-side-advanced.md](server-side-advanced.md)、[server-side-advanced-2.md](server-side-advanced-2.md)、[server-side-advanced-3.md](server-side-advanced-3.md)、[server-side-advanced-4.md](server-side-advanced-4.md) |
| **客户端与浏览器（XSS/CSRF/CSP/DOM/Admin Bot/缓存投毒/走私）** | [client-side.md](client-side.md)、[client-side-advanced.md](client-side-advanced.md) |
| **认证授权（越权/IDOR/会话/密码重置/登录测试）** | [auth-and-access.md](auth-and-access.md)、[auth-and-access-2.md](auth-and-access-2.md) |
| **JWT / JWE 与身份基础设施（OAuth/OIDC/SAML/CI）** | [auth-jwt.md](auth-jwt.md)、[auth-infra.md](auth-infra.md) |
| **Node.js / 原型污染 / JS 沙箱逃逸（含 vm2）** | [node-and-prototype.md](node-and-prototype.md) |
| **国内高频架构审计（ThinkPHP/Webman/PHP 原生类/Spring/Java 生态）** | [domestic-frameworks.md](domestic-frameworks.md) |
| **常见 CVE 指纹与 Web3 合约前端** | [cves.md](cves.md)、[web3.md](web3.md) |
| **工具集成（Playwright/Burp MCP 避坑、Requests 模板、PAT 索引、长笔记）** | [tools-mcp.md](tools-mcp.md)、[python-requests.md](python-requests.md)、[pat-reference.md](pat-reference.md)、[field-notes.md](field-notes.md) |

## 3. 跨技能切换与反陷阱护栏
- **高对抗拦截**：遇到“看似已知 CVE 但公版 EXP 无效（源码魔改）”、多层反代 400/403 鉴权头剥离、连续报错 2 次无进展 → **立即加载 `ctf-anti-ai-trap`** 做源码 Diff 与逐跳头审计。
- **跨方向转交**：加密/签名数学题 → `ctf-crypto`；二进制附件 → `ctf-reverse` / `ctf-pwn`；日志/PCAP → `ctf-forensics`；CTFd 平台 API → [../ctf-misc/ctfd-navigation.md](../ctf-misc/ctfd-navigation.md)。
- **检索思路**：查同类题思路时仅用题名、报错原文或特有函数名搜索，不用泛词。
