<#
.SYNOPSIS
    分目录切换、带备份的 CTF-Agent-skills 安装与升级脚本（Windows PowerShell，v5.0）。
.DESCRIPTION
    解决 I01/I02/I03/I04：
    1. 将目标转为规范绝对路径，严格拒绝源目录与目标目录重合、互为父子或链接越界；
    2. 先复制到同级暂存目录并完成技能入口清单 + 跨目录无副作用 CLI 预检；
    3. 切换前将已有同名目录完整备份到带时间戳的备份目录，绝不无备份删除本地改动；
    4. 捕获错误后尝试回滚已切换目录与原用户级环境变量，并恢复当前会话的 Python 环境变量。
#>
param(
    [string]$TargetDir = (Join-Path $env:USERPROFILE ".gemini\config\skills"),
    [switch]$NoUserEnv,
    [string]$SimulateFailAt = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $MyInvocation.MyCommand.Path))
$ResolvedTarget = [System.IO.Path]::GetFullPath($TargetDir)

$Skills = @(
    "ctf-playbook",
    "awd-playbook",
    "ctf-web",
    "ctf-crypto",
    "ctf-reverse",
    "ctf-forensics",
    "ctf-misc",
    "ctf-pwn",
    "ctf-ai-osint",
    "ctf-writeup"
)
$ManagedItems = $Skills + @("ctf-toolkit")

function Assert-WriteupResources([string]$RootDir) {
    foreach ($rel in @("ctf-writeup/references/formats.md", "ctf-writeup/agents/openai.yaml", "ctf-writeup/scripts/check_publication.py")) {
        $file = Join-Path $RootDir $rel
        if (-not (Test-Path -LiteralPath $file -PathType Leaf) -or (Get-Item -LiteralPath $file).Length -eq 0) {
            throw "Missing or empty writeup resource: $rel"
        }
    }
}

function Resolve-RealPath([string]$PathStr) {
    $full = [System.IO.Path]::GetFullPath($PathStr)
    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full -Force
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            if ($item.Target) {
                $t = if ($item.Target -is [array]) { $item.Target[0] } else { $item.Target }
                if (-not [System.IO.Path]::IsPathRooted($t)) {
                    $t = Join-Path (Split-Path -Parent $full) $t
                }
                return [System.IO.Path]::GetFullPath($t)
            }
        }
    }
    return $full
}

function Test-PathOverlap([string]$A, [string]$B) {
    $na = (Resolve-RealPath $A).TrimEnd('\').ToLowerInvariant()
    $nb = (Resolve-RealPath $B).TrimEnd('\').ToLowerInvariant()
    if ($na -eq $nb) { return $true }
    if ($na.StartsWith($nb + "\")) { return $true }
    if ($nb.StartsWith($na + "\")) { return $true }
    return $false
}

# 保存会话原环境变量，finally 中无条件恢复（I04）
$OrigPyUtf8 = $env:PYTHONUTF8
$OrigPyNoBytecode = $env:PYTHONDONTWRITEBYTECODE
$OrigSessionToolkit = $env:CTF_TOOLKIT
$OrigUserEnvToolkit = if (-not $NoUserEnv) { [Environment]::GetEnvironmentVariable("CTF_TOOLKIT", "User") } else { $null }

$RunId = (Get-Date -Format "yyyyMMdd_HHmmss") + "_" + [Guid]::NewGuid().ToString("N").Substring(0, 12)
$StageDir = $null
$BackupDir = $null
$Swapped = New-Object System.Collections.Generic.List[string]
$BackedUp = New-Object System.Collections.Generic.List[string]
$UserEnvChanged = $false

try {
    # 1. 源目标重合及符号链接越界预检（I01）
    if (Test-PathOverlap $RepoRoot $ResolvedTarget) {
        throw "拒绝安装：源仓库目录 ($RepoRoot) 与目标目录 ($ResolvedTarget) 重合或互为父子，避免破坏源文件。"
    }
    if ((Test-Path -LiteralPath $ResolvedTarget) -and (-not (Test-Path -LiteralPath $ResolvedTarget -PathType Container))) {
        throw "目标路径已存在且不是目录: $ResolvedTarget"
    }

    # 2. 校验全部源清单完整存在
    foreach ($s in $Skills) {
        $sm = Join-Path (Join-Path $RepoRoot $s) "SKILL.md"
        if (-not (Test-Path -LiteralPath $sm -PathType Leaf) -or (Get-Item -LiteralPath $sm).Length -eq 0) {
            throw "Missing or empty skill entry: $sm"
        }
    }
    Assert-WriteupResources $RepoRoot
    $srcCli = Join-Path (Join-Path $RepoRoot "ctf-toolkit") "ctf_cli.py"
    if (-not (Test-Path -LiteralPath $srcCli -PathType Leaf)) {
        throw "源仓库缺少统一工具入口: $srcCli"
    }

    New-Item -ItemType Directory -Force -Path $ResolvedTarget | Out-Null
    $RealTarget = Resolve-RealPath $ResolvedTarget

    # 检查目标下已有同名受管项是否包含指向目标外的符号链接/联接点（I01）
    foreach ($item in $ManagedItems) {
        $dstPath = Join-Path $ResolvedTarget $item
        if (Test-Path -LiteralPath $dstPath) {
            $gi = Get-Item -LiteralPath $dstPath -Force
            if (-not $gi.PSIsContainer) {
                throw "Refusing to replace a non-directory: $dstPath"
            }
            if ($gi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                $linkReal = Resolve-RealPath $dstPath
                if (-not $linkReal.TrimEnd('\').ToLowerInvariant().StartsWith($RealTarget.TrimEnd('\').ToLowerInvariant() + "\")) {
                    throw "检测到目标中存在指向目录外的符号链接/联接点，拒绝破坏性替换: $dstPath -> $linkReal"
                }
            }
        }
    }

    # 3. 准备暂存目录并完整复制新版本（I02）
    # 仅在新建成功后记录清理路径，避免接管或删除其他安装留下的目录。
    $stagePath = Join-Path $ResolvedTarget ".ctf_skills_stage_$RunId"
    $StageDir = (New-Item -ItemType Directory -Path $stagePath -ErrorAction Stop).FullName

    Write-Host "Staging $($Skills.Count) CTF skills + ctf-toolkit into temporary directory..."
    foreach ($name in $ManagedItems) {
        if ($SimulateFailAt -and $SimulateFailAt -eq "stage:$name") {
            throw "Simulated failure during staging of $name"
        }
        $src = Join-Path $RepoRoot $name
        $dst = Join-Path $StageDir $name
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
    }

    # 4. 在暂存目录执行全套预检（验证全部技能入口 + 7 子命令帮助 + 无副作用功能样例，I02 / I04）
    $env:PYTHONUTF8 = "1"
    $env:PYTHONDONTWRITEBYTECODE = "1"
    foreach ($s in $Skills) {
        $stageSm = Join-Path (Join-Path $StageDir $s) "SKILL.md"
        if (-not (Test-Path -LiteralPath $stageSm -PathType Leaf) -or (Get-Item -LiteralPath $stageSm).Length -eq 0) {
            throw "Missing or empty skill entry: $stageSm"
        }
    }

    Assert-WriteupResources $StageDir
    $stageCli = Join-Path (Join-Path $StageDir "ctf-toolkit") "ctf_cli.py"
    Push-Location $env:TEMP
    try {
        foreach ($sub in @("search", "file", "png", "codec", "rsa", "elf", "hid")) {
            $helpOut = (& python $stageCli $sub --help 2>&1) -join "`n"
            if ($LASTEXITCODE -ne 0) {
                throw "暂存预检失败：子命令 $sub --help 返回 $LASTEXITCODE`n$helpOut"
            }
        }
        $searchOut = (& python $stageCli search "原型链污染" --skill ctf-web --top 1 2>&1) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $searchOut -notmatch "node-and-prototype\.md") {
            throw "暂存预检失败：双语检索未命中预期文件`n$searchOut"
        }
        $codecOut = (& python $stageCli codec --text "ZmxhZ3tva30=" 2>&1) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $codecOut -notmatch "flag\{ok\}") {
            throw "暂存预检失败：codec 无副作用样例未通过`n$codecOut"
        }
    } finally {
        Pop-Location
    }
    Write-Host "  [OK] Staging validation passed ($($Skills.Count) skills + 7 subcommands)."

    # 5. 依次备份和切换各受管目录（I01 / I02）
    $backupPath = Join-Path $ResolvedTarget ".ctf_skills_backup_$RunId"
    $BackupDir = (New-Item -ItemType Directory -Path $backupPath -ErrorAction Stop).FullName
    foreach ($name in $ManagedItems) {
        if ($SimulateFailAt -and $SimulateFailAt -eq "swap:$name") {
            throw "Simulated failure during swap of $name"
        }
        $livePath = Join-Path $ResolvedTarget $name
        $bakPath = Join-Path $BackupDir $name
        $stgPath = Join-Path $StageDir $name

        if (Test-Path -LiteralPath $livePath) {
            Move-Item -LiteralPath $livePath -Destination $bakPath -Force
            $BackedUp.Add($name)
        }
        Move-Item -LiteralPath $stgPath -Destination $livePath -Force
        $Swapped.Add($name)
        Write-Host "  [OK] Installed: $name"
    }

    # 6. 最终生效目录跨 CWD 复检（通过后才更新用户环境变量）
    Assert-WriteupResources $ResolvedTarget
    $liveCli = Join-Path (Join-Path $ResolvedTarget "ctf-toolkit") "ctf_cli.py"
    if ($SimulateFailAt -eq "verify:final") {
        throw "Simulated failure during final verification"
    }
    Push-Location $env:TEMP
    try {
        $finalOut = (& python $liveCli search "摩尔斯电码" --skill ctf-misc --top 1 2>&1) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $finalOut -notmatch "audio\.md") {
            throw "最终生效目录复检失败：`n$finalOut"
        }
    } finally {
        Pop-Location
    }

    $tkDst = Join-Path $ResolvedTarget "ctf-toolkit"
    if (-not $NoUserEnv) {
        [Environment]::SetEnvironmentVariable("CTF_TOOLKIT", $tkDst, "User")
        $UserEnvChanged = $true
        Write-Host "  [OK] User env CTF_TOOLKIT = $tkDst"
    }

    # 清理空暂存目录；若未产生任何旧版本备份则清理空备份目录，否则保留备份并告知路径
    if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force }
    if ($BackedUp.Count -eq 0) {
        if (Test-Path -LiteralPath $BackupDir) { [System.IO.Directory]::Delete($BackupDir, $false) }
        Write-Host "`n[PASS] Fresh installation completed and verified into: $ResolvedTarget"
    } else {
        Write-Host "`n[PASS] Upgrade completed and verified into: $ResolvedTarget"
        Write-Host "  [BACKUP] Previous version preserved at: $BackupDir"
    }
    exit 0
}
catch {
    Write-Host "`n[ERROR] Installation failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "[ROLLBACK] Restoring previous directories and environment..." -ForegroundColor Yellow

    if ($UserEnvChanged -and (-not $NoUserEnv)) {
        [Environment]::SetEnvironmentVariable("CTF_TOOLKIT", $OrigUserEnvToolkit, "User")
        Write-Host "  [ROLLBACK] Restored User env CTF_TOOLKIT."
    }

    # 撤回已移入的新目录
    for ($i = $Swapped.Count - 1; $i -ge 0; $i--) {
        $n = $Swapped[$i]
        $lp = Join-Path $ResolvedTarget $n
        if (Test-Path -LiteralPath $lp) {
            Remove-Item -LiteralPath $lp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    # 还原已备份的旧目录
    for ($i = $BackedUp.Count - 1; $i -ge 0; $i--) {
        $n = $BackedUp[$i]
        $bp = Join-Path $BackupDir $n
        $lp = Join-Path $ResolvedTarget $n
        if (Test-Path -LiteralPath $bp) {
            try {
                if (Test-Path -LiteralPath $lp) {
                    throw "目标目录仍存在，未覆盖: $lp"
                }
                Move-Item -LiteralPath $bp -Destination $lp -ErrorAction Stop
                Write-Host "  [ROLLBACK] Restored: $n"
            } catch {
                Write-Warning "还原 $n 失败，请检查备份 $bp。$($_.Exception.Message)"
            }
        }
    }
    if ($StageDir -and (Test-Path -LiteralPath $StageDir)) {
        Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($BackupDir -and (Test-Path -LiteralPath $BackupDir)) {
        try {
            # 只允许删除空目录。枚举失败或残留备份时不得递归清理。
            [System.IO.Directory]::Delete($BackupDir, $false)
        } catch {
            Write-Host "  [INFO] Residual backup preserved at: $BackupDir"
        }
    }
    exit 1
}
finally {
    # 始终恢复当前会话的临时环境变量，不污染调用方终端（I04）
    if ($null -eq $OrigPyUtf8) { Remove-Item Env:PYTHONUTF8 -ErrorAction SilentlyContinue } else { $env:PYTHONUTF8 = $OrigPyUtf8 }
    if ($null -eq $OrigPyNoBytecode) { Remove-Item Env:PYTHONDONTWRITEBYTECODE -ErrorAction SilentlyContinue } else { $env:PYTHONDONTWRITEBYTECODE = $OrigPyNoBytecode }
    if ($null -eq $OrigSessionToolkit) { Remove-Item Env:CTF_TOOLKIT -ErrorAction SilentlyContinue } else { $env:CTF_TOOLKIT = $OrigSessionToolkit }
}
