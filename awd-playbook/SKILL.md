---
name: awd-playbook
description: >-
  授权 CTF AWD（Attack With Defense，攻防对抗赛）竞赛应急加固与复盘手册。仅在用户明确指定为
  授权 AWD 攻防赛任务时加载（普通代码补丁审阅、单机配置咨询不触发本技能）。严格区分“只读审阅 /
  制定加固方案 / 获准实施”，覆盖权限隔离备份与恢复验证、版本化观测优先文件监控（scripts/awd_fimon.py）、
  脱敏观察优先 PHP 过滤脚本、最小 diff 修补、影响评估与全栈（含 ELF）防守复盘。
license: MIT
metadata:
  suite_version: "5.0"
  skill_version: "3.4"
---

# AWD Playbook（授权攻防赛 · 安全可恢复加固与复盘版 v5.0）

> **准入与三段式边界（A01）**：
> - **触发边界**：本技能仅适用于**明确授权的 CTF AWD 攻防赛环境**；普通业务补丁审阅或只要求出加固建议时，**严禁执行改密、服务重启、文件修改或启动后台监控**。
> - **三阶段分离**：始终按 **阶段 A（只读审阅与盘点）→ 阶段 B（制定加固与回退方案）→ 阶段 C（获准后分步实施与冒烟复测）** 推进，每项改动前必须先明确恢复点。

---

## 0. 授权范围核对与隔离工作目录（A01 / A05）

动手前必须先确认并落盘到当前任务的受限目录（权限 `0700`，**不把备份/基线/抓包裸放于全局可读写 `/tmp`**）：
```bash
export AWD_TASK_DIR="./work/awd_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$AWD_TASK_DIR"/{backup,state,logs,captures}
chmod 700 "$AWD_TASK_DIR" "$AWD_TASK_DIR"/{backup,state,logs,captures}
```
1. **核对授权与受管清单**：确认获准操作的己方服务主机、端口、Web 根目录、数据库实例、正常可写目录（如 `uploads/`、`cache/`、`logs/`）及 Checker 关键业务路径；绝不触碰赛场范围外任何地址。
2. **区分赛制约束**：得分依赖服务 SLA（Checker 存活检查）与漏洞修复质量，任何破坏正常业务或擅自停机的动作都可能直接失分。

---

## 1. 开局稳态准备清单（按序执行，变更前必留恢复点）

1. **只读盘点与带完整性校验的全量备份（A05）**：
   - 将源码与数据库备份至 `$AWD_TASK_DIR/backup/`（严格位于 Web 根目录之外，权限 `0600`），记录范围、时间与 SHA-256 摘要，并**在独立临时目录做一次解压/恢复演练核实备份可用**：
     ```bash
     tar -zcf "$AWD_TASK_DIR/backup/src_v0.tar.gz" /var/www/html
     sha256sum "$AWD_TASK_DIR/backup/src_v0.tar.gz" > "$AWD_TASK_DIR/backup/manifest.sha256"
     # 独立目录抽检备份可恢复性
     mkdir -p "$AWD_TASK_DIR/backup/verify_restore"
     tar -zxf "$AWD_TASK_DIR/backup/src_v0.tar.gz" -C "$AWD_TASK_DIR/backup/verify_restore"
     ```
   - 任务结束后按比赛留档策略清理敏感导出文件，同时保留仍需追溯的审核基线。
2. **只读排查预置隐患与隐藏配置**：
   - 在改动任何文件前，先只读枚举危险函数调用点、异常文件与合法隐藏配置（如 `.env`/`.htaccess`/`.user.ini`）：
     ```bash
     grep -rnE "eval|assert|system|passthru|exec|shell_exec|base64_decode|str_rot13|gzinflate|call_user_func" /var/www/html --include="*.php" | grep -v vendor
     find /var/www/html -type f \( -name ".*" -o -mtime -1 \)
     ```
3. **获准后重置默认凭据**：按受管清单修改默认 SSH、数据库与后台口令；修改数据库口令前先记录配置原文件摘要，改完同步更新业务配置并立即冒烟测试站点功能。
4. **建立审核基线与观测监控**：见 §3.3（默认 `observe` 只读观测，绝不自动误杀合法写入或补丁）。

---

## 2. 漏洞审计优先级（同源源码视角）

按影响面优先排查以下五类高危入口（具体成因见 `ctf-web`）：
1. **命令执行 / 代码执行**：外部输入直达 `system`/`exec`/`eval` 或模板渲染点。
2. **文件上传缺陷**：缺少后缀白名单、未重命名、上传目录允许脚本解析或覆盖配置。
3. **SQL 注入**：参数直接拼接 SQL 导致凭据泄露或文件读写。
4. **任意文件包含 / 路径穿越**：`include`/`require`/`file_get_contents` 未做白名单或目录前缀校验。
5. **反序列化 / SSRF / 逻辑越权**：Cookie、表单或内部探测接口触发危险对象反序列化或内网请求。

---

## 3. 防御加固线（观察优先、可审计、可回滚）

### 3.1 最小 Diff 修补（Patch）纪律
- **最小改动**：仅修补漏洞触发点，**不改动正常业务接口与返回结构**，避免破坏 Checker。
- **变更闭环**：备份单文件 → 暂停 enforce / 创建维护锁文件 → 施加 Patch → `php -l` 语法检查 → 逐项跑通登录/查询/上传/保存等正常样例 → 创建并审核新基线版本 `vN` → 解除维护锁。
- **常见修法速查**：
  - SQL 注入：数字参数 `(int)` 强转；字符串改用 PDO/mysqli 预处理绑定。
  - 命令执行：移除危险系统调用，或改用固定白名单映射 + `escapeshellarg()`。
  - 文件包含/读取：固定白名单 `in_array($page, ['home', 'about'], true)`。
  - 上传：后缀白名单 + 随机重命名 + `getimagesize` + 禁止上传目录脚本解析。

### 3.2 观察优先、严格脱敏的 PHP 临时过滤脚本（A06 / A07）
> **安全红线**：过滤脚本仅作根因修复前的**临时缓解措施**；默认处于 **`observe` 观察模式**（只记录命中、绝不首轮阻断合法请求），并内置一键禁用开关 `AWD_WAF_ENABLED`；**日志严禁记录参数值或 Cookie 原文**，避免敏感令牌泄露！

```php
<?php
// 放置在 Web 根目录外，如 $AWD_TASK_DIR/waf_guard.php（权限 0640），通过入口 require_once 引入
// 一键撤销：将 AWD_WAF_ENABLED 置 false 或移除入口 require_once
const AWD_WAF_ENABLED = true;
const AWD_WAF_MODE    = 'observe'; // 默认 'observe' 只记不拦；经正常业务全量回归确认零误报后再按需改 'block'
const AWD_WAF_LOG     = '/var/log/awd_guard/waf_events.log'; // 须为仅授权账户可读目录
const AWD_WAF_MAX_LOG = 10485760; // 10MB 日志上限防撑爆磁盘

if (!AWD_WAF_ENABLED) {
    return;
}

$awd_rules = [
    'sqli_union' => '/\bunion\b.{1,30}\bselect\b|\/\*.*?\*\/|\bsleep\s*\(|\bbenchmark\s*\(/is',
    'rce_func'   => '/\b(system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|assert|eval)\s*\(/is',
    'lfi_proto'  => '/(\.\.\/|\.\.\\\\|php:\/\/|phar:\/\/|file:\/\/|expect:\/\/|data:\/\/)/is',
    'xss_script' => '/<\s*script\b/is',
];

function awd_record_hit($source, $rule_name) {
    // 只记脚本定义的来源类型和规则名。请求路径和字段名也可能含有个人信息。
    $req_id = bin2hex(random_bytes(6));
    $line = sprintf(
        "[%s] req=%s mode=%s src=%s rule=%s\n",
        gmdate('Y-m-d\TH:i:s\Z'),
        $req_id,
        AWD_WAF_MODE,
        $source,
        $rule_name
    );
    $ok = false;
    if (!file_exists(AWD_WAF_LOG) || filesize(AWD_WAF_LOG) < AWD_WAF_MAX_LOG) {
        $ok = (file_put_contents(AWD_WAF_LOG, $line, FILE_APPEND | LOCK_EX) !== false);
    }
    if (!$ok) {
        // 写入失败绝不静默抑制，明确上报至 PHP 错误日志
        error_log("AWD_WAF_LOG_WRITE_FAILED req={$req_id} rule={$rule_name}");
    }
    if (AWD_WAF_MODE === 'block') {
        http_response_code(403);
        exit('Blocked by policy');
    }
}

function awd_inspect($source, $arr, $rules) {
    foreach ($arr as $v) {
        $flat = is_array($v) ? json_encode($v) : (string)$v;
        foreach ($rules as $name => $pattern) {
            if (preg_match($pattern, $flat) === 1) {
                awd_record_hit($source, $name);
                break;
            }
        }
    }
}

awd_inspect('GET', $_GET, $awd_rules);
awd_inspect('POST', $_POST, $awd_rules);
awd_inspect('COOKIE', $_COOKIE, $awd_rules);
```

### 3.3 版本化、观测优先的文件完整性监控（A02 / A03 / A04）
在 `awd-playbook` 目录运行 [scripts/awd_fimon.py](scripts/awd_fimon.py)。使用 Python 3.9+，将受限状态目录与站点目录分开，两者不可互相包含。先检查目录权限和清单中的 `skipped` 项，再批准基线。每次扫描只执行一轮。

```bash
# 1. 创建不可变基线版本 v1（排除合法写入目录，绝不覆盖已有历史版本）
python3 scripts/awd_fimon.py init-baseline \
  --web-root /var/www/html --state-dir "$AWD_TASK_DIR/state" \
  --version v1 --exclude uploads cache logs runtime

# 2. 人工核对清单后显式批准 v1（逐文件校验副本摘要）
python3 scripts/awd_fimon.py approve-baseline \
  --state-dir "$AWD_TASK_DIR/state" --version v1

# 3. 默认纯只读 observe 模式巡检（零文件改动；缺基线或未批准直接告警退出）
python3 scripts/awd_fimon.py scan \
  --web-root /var/www/html --state-dir "$AWD_TASK_DIR/state" \
  --version v1 --mode observe

# 4. 仅在明确授权且限定不可变代码子目录后，按需启用 enforce（发现维护锁文件自动降级为 observe）
python3 scripts/awd_fimon.py scan \
  --web-root /var/www/html --state-dir "$AWD_TASK_DIR/state" \
  --version v1 --mode enforce --immutable app config \
  --maintenance-lock "$AWD_TASK_DIR/state/.maintenance.lock"
```

扫描必须使用建基线时的站点目录。`enforce` 必须用 `--immutable` 指定至少一个相对路径，扫描时的 `--exclude` 只追加排除项。默认检查状态目录下的 `.maintenance.lock`，也可指定锁路径。

- 维护前先建锁并等待当前扫描结束。写入前会复查维护锁和现有文件内容，但复查与替换之间仍有时间差。发现锁后本轮不再执行新的隔离或恢复，之前的动作不会撤销。查看 `events` 确认实际操作。
- 发现文件与目录互换时报告 `type_conflict` 并保留现场。恢复缺失文件时，Windows 用不覆盖已有目标的重命名，Linux 和 macOS 用同目录硬链接。若路径被重新创建或文件系统不支持相应操作，报告 `restore_deleted` 错误，请人工核对。
- Linux 和 macOS 建基线时请用专属状态目录（`0700`），脚本不会更改已有目录的权限。新基线记录副本权限，审批与恢复时复核。仅权限变化时，查看 `permissions_changed` 中的 `expected_mode` 和 `actual_mode`。两种模式均只报告此差异，避免撤销人工收紧的权限。旧基线无权限记录，不能比较权限，恢复时沿用副本的普通权限位。
- 在上述系统替换已有文件时，普通权限位取现场与备份的交集。替换会改变属主或属组时停止该项。缺失目录按 `0700` 重建，缺失文件由运行账户创建。特殊权限位、访问控制列表和扩展属性不自动还原。恢复后核对服务账户能否正常读取，Windows 另查目录及文件的访问控制列表。
- 旧版基线的 `skipped` 若含 `read_error`，脚本拒绝批准。已批准的此类基线仅观察，报告 `baseline` 错误。先核对缺失项，再用可信副本另建版本并审核。

退出码 `0` 表示完成，仍需查看 `events`。`1` 表示存在逐项错误，核对 `errors` 和已经执行的操作。`2` 表示参数或运行失败。运行中按 Ctrl+C 正常中断时返回 `130`。中断会清理本次未完成的暂存副本，已完成的动作仍有效。请先核对当前状态，不要在扫描失败时自动重建基线。

### 3.4 异常清理与服务重启影响评估（A08）
严禁未核查影响就直接执行批量删除或强杀服务进程：
1. **留存现场**：记录 `ps auxf`、异常文件路径、SHA-256 与修改时间至 `$AWD_TASK_DIR/logs/`。
2. **逐项甄别合法配置**：核实 `.htaccess`、`.user.ini`、`.env`、`crontab` 与 `~/.ssh/authorized_keys` 是否为业务或赛方 Checker 必需项，**优先可逆移动隔离**而非直接删除。
3. **停机重启审批与回退**：仅在获准停机窗口执行平滑重启（`reload`/`restart`），重启后立即执行健康检查（端口 + 核心业务页面 + 写操作回测）；若健康检查失败，立即回退至最近已核验备份并恢复原服务配置。

### 3.5 流量留证与复盘
```bash
# 抓包落盘至受限任务目录并分片限额（每 50MB 切分，最多保留 10 片）
tcpdump -i any -C 50 -W 10 -w "$AWD_TASK_DIR/captures/awd_cap.pcap" port 80 or port 8080

# 复盘只汇总常见方法的次数，其他方法统一归类。不要随稿附原始流量。
tshark -r "$AWD_TASK_DIR/captures/awd_cap.pcap" -Y http.request -T fields -e http.request.method |
  awk '/^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/ {n[$0]++; next} {n["OTHER"]++} END {for (m in n) print m, n[m]}'
```

---

## 4. 全栈常见语言与二进制加固速查

- **PHP**：审慎配置 `disable_functions`（确认不误伤正常业务）、关闭 `expose_php`/`display_errors`/`allow_url_include`，改后必跑 `php -l`。
- **Java / JSP**：禁用默认 `manager`/`host-manager`，核对 JSON/反序列化白名单配置与鉴权拦截器路径匹配一致性。
- **Python（Flask / Django）**：关闭 `app.debug = False`，禁止用户输入拼入模板字符串，替换不安全 `yaml.load` 为 `yaml.safe_load`。
- **Go / Node.js**：Go 排查 `text/template` 与 `filepath.Clean` 边界、关闭 `/debug/pprof`；Node.js 防护深拷贝 `__proto__`/`constructor` 污染与命令拼接。
- **Linux 二进制（Pwn AWD）**：先在备份副本上跑 `python "$CTF_TOOLKIT/ctf_cli.py" elf <bin>`；仅做最小原地修补（见 [../ctf-pwn/mitigations-and-internals.md](../ctf-pwn/mitigations-and-internals.md)），修补后完整模拟正常交互校验回显与退出码。

---

## 5. 任务隔离状态记录与协同

- 使用当前任务独立记录 `$AWD_TASK_DIR/state.md`（不与单题解题共用状态文件），仅记录：已核验备份清单、已批准基线版本、已实施 Patch 及回测结果、待评估异常项；**严禁记录明文凭据、口令或完整会话令牌**。
- 具体漏洞原理查阅 `ctf-web` / `ctf-pwn`；若本机另行安装了 `ctf-anti-ai-trap`，可按需选用其源码差分与反代核查工具。
