---
name: awd-playbook
description: >-
  CTF AWD（Attack With Defense，攻防对抗赛）竞赛实战流程与服务加固手册。覆盖开局 30 分钟应急清单
  （全量备份、凭据重置、预置风险排查）、最小 diff 漏洞修补（Patch）纪律、通用 PHP 请求过滤（WAF）、
  Python3 文件完整性监控与自动回滚、异常常驻进程排查清理、流量抓包复盘与 PHP/JSP/Python 语言安全加固，
  以及授权竞赛环境的循环验证与状态记录规范。当用户提到 AWD、攻防赛、服务加固或 Patch 时加载本技能。
license: MIT
metadata:
  version: "2.0-cleaned"
---

# AWD Playbook（攻防赛 · 应急加固 / 审计 / 复盘 全流程）

> 本技能专注于授权 CTF AWD 竞赛场景：所有分析脚本、配置与状态记录统一放入 `./work/`，保持原备份只读；与 `ctf-playbook` 及 `ctf-web` 配合使用（漏洞成因分析参考 `ctf-web`，本技能负责 AWD 赛制下的快速加固、SLA 保障与回合制复盘）。

---

## 0. 赛制核心认知

- **同源对称环境**：各参赛队初始部署相同源码与服务配置，需同时兼顾服务可用性（通过赛方 Checker 检测，保证 SLA）与脆弱点修复。
- **回合制计分**：Flag 按固定周期（Round）动态刷新，得分由服务存活分（防守）与授权漏洞验证分（攻防得分）共同决定；服务异常宕机或功能损坏会持续扣分。
- **时间分配**：开局前 30 分钟优先稳住防守面（备份 → 改密 → 排查预置风险 → 关键修补 → 部署监控与抓包），中盘基于代码审计与流量分析持续迭代加固并整理复盘记录。

---

## 1. 开局 30 分钟应急清单（顺序执行，不跳步）

1. **全量备份源码与数据库**（备份务必放在 Web 根目录之外，防止被覆盖或通过 Web 下载）：
   ```bash
   tar -zcvf /tmp/src_backup_$(date +%s).tar.gz /var/www/html
   mysqldump -u root -p --all-databases > /tmp/db_backup_$(date +%s).sql
   # 同时建议通过 scp 拉取一份到本地工作目录 ./work/backup/
   ```
2. **立即重置默认凭据**：
   - 修改 SSH 密码、数据库 `root` 与业务账号密码（改完数据库密码后同步更新站点配置文件中的连接串并自测页面可用性）。
   - 修改 Web 后台默认管理员口令，排查弱口令账户。
3. **快速审计预置隐患文件**：
   - 在源码目录检索高危执行与解码函数，排查无业务语义的短文件、上传目录中的可执行脚本、近期被修改的异常文件、以及点号开头的隐藏脚本：
     ```bash
     grep -rnE "eval|assert|system|passthru|exec|shell_exec|base64_decode|str_rot13|gzinflate|call_user_func" /var/www/html --include="*.php" | grep -v vendor
     find /var/www/html -type f -name ".*" -o -mtime -1
     ```
4. **部署监控与流量留证**：启动文件完整性基线监控（§3.3）与本地 HTTP 流量抓包（§3.5），确保每一轮交互可追溯。
5. **建立授权环境清单**：仅根据赛方下发文档在 `./work/targets.txt` 中维护授权测试列表，绝不扫描或触碰赛场范围外的任何地址。

---

## 2. 漏洞审计优先级（AWD 视角）

在同源源码审计阶段，优先按风险等级排查以下五类高危入口（具体成因与利用/验证细节见 `ctf-web`）：

1. **命令执行 / 代码执行**：用户输入直达 `system`/`exec`/`eval` 或模板引擎渲染点。
2. **文件上传缺陷**：缺少扩展名白名单、未重命名文件、上传目录具备脚本解析权限或允许覆盖 `.htaccess`/`.user.ini`。
3. **SQL 注入**：参数直接拼接 SQL 语句导致凭据泄露或文件读写。
4. **任意文件包含 / 路径穿越**：`include`/`require`/`file_get_contents` 参数未做白名单或 `basename` + 目录前缀校验。
5. **反序列化 / SSRF / 逻辑越权**：Cookie、表单或内部探测端点触发危险对象构造或内网访问。

---

## 3. 防御加固线（保 SLA + 清隐患）

### 3.1 最小 Diff 修补（Patch）纪律
- **最小改动原则**：只修补触发漏洞的关键几行，**严禁破坏正常业务逻辑或接口返回格式**——赛方 Checker 会模拟常规用户请求，改挂业务等于每轮持续失分。
- **改前必备份、改后必自测**：
  ```bash
  cp /var/www/html/vuln.php /tmp/vuln.php.orig
  # 修改后先做语法检查，再 curl 验证页面与核心功能正常
  php -l /var/www/html/vuln.php
  ```
- **常见高危点标准修法**：
  - **SQL 注入**：数字参数强制 `(int)` 转型；字符串改用 PDO/mysqli 预处理参数绑定。
  - **命令执行**：移除危险系统调用，或改用固定白名单映射表 + `escapeshellarg()`。
  - **文件包含 / 文件读**：使用固定白名单数组校验 `in_array($page, ['home', 'about'], true)`，禁止路径穿越符号。
  - **文件上传**：严格后缀白名单（如 `['jpg', 'png', 'gif']`）+ 随机重命名 + 校验图像结构（`getimagesize`）+ 关闭上传目录脚本执行权限。

### 3.2 通用 PHP 请求过滤（轻量 WAF 模板）
可在框架统一入口文件顶部临时挂载 `require_once('/tmp/waf_guard.php');`（放 Web 根目录外），并按常见框架确认挂载点（如 WordPress `wp-config.php`、ThinkPHP/Laravel 入口 `public/index.php` 等）：

```php
<?php
// 轻量级 AWD 防护脚本：记录异常请求并拦截典型注入/脚本特征
// 注意：部署后务必立刻过一遍核心业务与登录流程，防止误杀赛方 Checker！
$rules = [
    'sqli' => '/(\bunion\b.{1,30}\bselect\b|\b(select|delete|update|insert|drop|truncate)\b.{1,30}\b(from|into|set|table|database)\b|\/\*.*?\*\/|\bsleep\s*\(|\bbenchmark\s*\()/is',
    'rce'  => '/(\b(system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|assert|eval)\s*\(|`[^`]+`|\$\([^)]+\))/is',
    'lfi'  => '/(\.\.\/|\.\.\\\\|php:\/\/|phar:\/\/|file:\/\/|expect:\/\/|data:\/\/)/is',
    'xss'  => '/<\s*script\b|on(error|load|click|mouseover)\s*=/is',
];

function awd_log_block($source, $key, $val, $ruleName) {
    $entry = sprintf(
        "[%s] %s %s %s.%s matched=%s val=%s\n",
        date('Y-m-d H:i:s'),
        $_SERVER['REMOTE_ADDR'] ?? '-',
        $_SERVER['REQUEST_URI'] ?? '-',
        $source,
        $key,
        $ruleName,
        substr($val, 0, 300)
    );
    @file_put_contents('/tmp/awd_waf.log', $entry, FILE_APPEND | LOCK_EX);
    http_response_code(403);
    exit('Blocked');
}

function awd_scan_array($source, $arr, $rules) {
    foreach ($arr as $k => $v) {
        $flat = is_array($v) ? json_encode($v) : (string)$v;
        foreach ($rules as $name => $pattern) {
            if (preg_match($pattern, $flat) === 1) {
                awd_log_block($source, (string)$k, $flat, $name);
            }
        }
    }
}

awd_scan_array('GET', $_GET, $rules);
awd_scan_array('POST', $_POST, $rules);
awd_scan_array('COOKIE', $_COOKIE, $rules);
```

- **避坑**：日志必须写入 `/tmp/` 等 Web 不可达路径；发现 Checker 被误拦时立刻根据 `/tmp/awd_waf.log` 放宽对应规则。

### 3.3 文件完整性监控与自动回滚（Python3 骨架）
在 Web 目录建立基线 SHA-256 与干净副本，定时巡检并在发现未授权新增/篡改/删除时自动隔离与恢复：

```python
#!/usr/bin/env python3
"""AWD Web 目录文件完整性监控与自动回滚脚本（放入 /tmp 运行）。"""
import hashlib
import os
import shutil
import time
from pathlib import Path

WEB_ROOT = Path("/var/www/html").resolve()
BACKUP_DIR = Path("/tmp/.awd_baseline_copy")
QUARANTINE_DIR = Path("/tmp/.awd_quarantine")
LOG_FILE = Path("/tmp/awd_fimon.log")
INTERVAL = 2.0


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def log(msg: str) -> None:
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def build_baseline() -> dict[str, str]:
    if BACKUP_DIR.exists():
        shutil.rmtree(BACKUP_DIR)
    shutil.copytree(WEB_ROOT, BACKUP_DIR, symlinks=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    baseline = {}
    for p in WEB_ROOT.rglob("*"):
        if p.is_file():
            rel = str(p.relative_to(WEB_ROOT))
            baseline[rel] = sha256_file(p)
    log(f"Baseline built: {len(baseline)} files")
    return baseline


def monitor(baseline: dict[str, str]) -> None:
    while True:
        current = set()
        for p in WEB_ROOT.rglob("*"):
            if not p.is_file():
                continue
            rel = str(p.relative_to(WEB_ROOT))
            current.add(rel)
            if rel not in baseline:
                dst = QUARANTINE_DIR / f"{int(time.time())}_{p.name}"
                shutil.move(str(p), str(dst))
                log(f"QUARANTINED new file: {rel} -> {dst}")
            elif sha256_file(p) != baseline[rel]:
                shutil.copy2(BACKUP_DIR / rel, p)
                log(f"RESTORED modified file: {rel}")

        for rel in set(baseline) - current:
            dst = WEB_ROOT / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(BACKUP_DIR / rel, dst)
            log(f"RESTORED deleted file: {rel}")

        time.sleep(INTERVAL)


if __name__ == "__main__":
    monitor(build_baseline())
```

> 自己更新合法 Patch 后，记得重启监控以刷新基线，避免把自己的补丁回滚掉。

### 3.4 异常常驻进程与持久化排查清理
若在防守中发现被写入定时重建隐藏文件的异常驻留进程，按以下顺序根治：
1. **重启解释器/服务进程**：检查异常长生命周期进程（`ps auxf`），重启 `php-fpm` / `apache2` / `nginx` 清除内存驻留循环。
2. **清理文件系统残留**：删除非基线隐藏文件（`find /var/www/html -name ".*"`），检查目录级配置（`.user.ini`、`.htaccess`）。
3. **排查系统持久化入口**：检查 `crontab -l`、`/etc/cron*`、`~/.ssh/authorized_keys` 及临时目录 `/tmp`、`/dev/shm`。
4. **关闭原入口漏洞**：未修补入口漏洞前清理无法根治，需同步打上 §3.1 的最小 Patch。

### 3.5 流量留证与防守复盘
持续抓包并按回合复盘外部对己方发起的请求，能最快发现尚未察觉的漏洞入口：
```bash
# 后台分片抓包（每 50MB 切分，防止撑爆磁盘）
tcpdump -i any -C 50 -W 10 -w /tmp/awd_cap.pcap port 80 or port 8080

# 快速汇总高频来源与异常请求 URI
tshark -r /tmp/awd_cap.pcap -Y http.request -T fields -e ip.src -e http.request.method -e http.request.uri | sort | uniq -c | sort -rn | head -n 40
```

---

## 4. 常见语言栈加固速查

- **PHP**：
  - 关闭不必要危险函数（`php.ini` 中配置 `disable_functions`，确认不影响业务功能）；关闭 `expose_php`、`display_errors`、`allow_url_include`。
  - 每次修改后必跑 `php -l <file>`。
- **Java / JSP（Tomcat）**：
  - 删除或禁用 `manager`/`host-manager` 默认管理端，修改弱口令；排查参数传入 `Runtime.getRuntime().exec`、`ProcessBuilder` 与反序列化组件（Fastjson/Jackson/Shiro/CommonsCollections）。
- **Python（Flask / Django）**：
  - 强制关闭 `app.debug = False`（防止 Werkzeug 调试控制台暴露）；禁止将用户输入直接拼入 Jinja2 模板字符串；移除不安全的 `pickle.loads` / `yaml.load`（改用 `yaml.safe_load`）。
- **Go / Node.js 微服务**：
  - **Go**：核对模板注入（`text/template` 换 `html/template`）、`filepath.Clean` 路径穿越与外部命令参数拼接；关闭 `/debug/pprof` 调试路由。
  - **Node.js**：排查 `eval`/`Function`/`child_process.exec`、深拷贝合并导致的原型污染（过滤 `__proto__`/`constructor`/`prototype`），核对依赖版本。
- **Linux 二进制（Pwn AWD 防守补丁）**：
  - 先备份原 ELF 并用 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" elf` 检查保护位与危险导入函数。
  - **最小原地修补**：缩小 `read` 长度立即数、将直调 `printf(buf)` 改为安全格式、在 `free(ptr)` 后补清零指针指令（详见 [../ctf-pwn/mitigations-and-internals.md](../ctf-pwn/mitigations-and-internals.md)）。
  - 每次 Patch 后务必在本地完整模拟赛方 Checker 正常交互，确保不改变合法输入输出的回显格式与退出码。

---

## 5. 赛中状态维护与协同规则

- **状态黑板 `./work/MEMORY.md`**：每轮更新三项核心信息——① 已确认并修复的漏洞列表（含备份路径与自测结果）；② 流量分析新发现的可疑入口；③ Checker 健康状态。
- **合规边界**：严格限定在赛事官方指定的测试与防守靶场范围内操作；控制并发与请求频率，不压垮己方或赛场基础服务。
- **专项协同**：具体 Web 漏洞成因与验证参考 `ctf-web`，复杂加密/逆向附件参考 `ctf-crypto` / `ctf-reverse`，反代协议差分或魔改源码比对可调用 `ctf-anti-ai-trap`。
