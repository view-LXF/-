<#
.SYNOPSIS
    一键将 CTF-Agent-skills 全部 9 个技能与 7 件套 ctf-toolkit 安装到本机 Antigravity 技能目录。
.DESCRIPTION
    默认安装至 $env:USERPROFILE\.gemini\config\skills\，不会影响已有其他技能（如 ctf-anti-ai-trap）。
    安装完成后自动设置用户级环境变量 CTF_TOOLKIT 并在无关目录执行自检，确保任意工作目录均可调用。
#>
param(
    [string]$TargetDir = (Join-Path $env:USERPROFILE ".gemini\config\skills")
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$Skills = @(
    "ctf-playbook",
    "awd-playbook",
    "ctf-web",
    "ctf-crypto",
    "ctf-reverse",
    "ctf-forensics",
    "ctf-misc",
    "ctf-pwn",
    "ctf-ai-osint"
)

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

Write-Host "Installing 9 CTF skills + ctf-toolkit into: $TargetDir"
foreach ($name in $Skills) {
    $src = Join-Path $RepoRoot $name
    $dst = Join-Path $TargetDir $name
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    Copy-Item -Path $src -Destination $dst -Recurse -Force
    Write-Host "  [OK] Skill: $name"
}

$tkSrc = Join-Path $RepoRoot "ctf-toolkit"
$tkDst = Join-Path $TargetDir "ctf-toolkit"
if (Test-Path $tkDst) { Remove-Item -Recurse -Force $tkDst }
Copy-Item -Path $tkSrc -Destination $tkDst -Recurse -Force
Write-Host "  [OK] Toolkit: ctf-toolkit"

# 写入当前用户级环境变量 CTF_TOOLKIT（不改动系统全局 PATH）
[Environment]::SetEnvironmentVariable("CTF_TOOLKIT", $tkDst, "User")
$env:CTF_TOOLKIT = $tkDst
Write-Host "  [OK] User env CTF_TOOLKIT = $tkDst"

# 切换到无关目录自检：验证无视 CWD 均可检索已安装的全部技能
$cli = Join-Path $tkDst "ctf_cli.py"
Push-Location $env:TEMP
try {
    $env:PYTHONUTF8 = "1"
    $env:PYTHONDONTWRITEBYTECODE = "1"
    $out = (python $cli search "原型链污染" --skill ctf-web --top 1) -join "`n"
    if ($LASTEXITCODE -ne 0 -or $out -notmatch "node-and-prototype\.md") {
        throw "Post-install verification failed: $out"
    }
    Write-Host "`n[PASS] Installation complete & verified from unrelated CWD ($env:TEMP)!"
} finally {
    Pop-Location
}
