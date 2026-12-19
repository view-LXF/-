#!/usr/bin/env bash
# 分目录切换、带备份的 CTF-Agent-skills 安装与升级脚本（Linux / macOS，v5.0）
# 解决 I01/I02/I03/I04：绝对路径转换、源目标重叠检查、暂存预检、完整备份与失败自动回滚。
set -euo pipefail

RAW_TARGET="${1:-$HOME/.gemini/config/skills}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SKILLS=(
  ctf-playbook awd-playbook ctf-web ctf-crypto ctf-reverse
  ctf-forensics ctf-misc ctf-pwn ctf-ai-osint ctf-writeup
)
MANAGED=("${SKILLS[@]}" "ctf-toolkit")

# 将目标转为规范绝对路径（支持相对路径、空格与中文目录，I03）
mkdir -p "$RAW_TARGET"
TARGET_DIR="$(cd "$RAW_TARGET" && pwd -P)"

# I01: 拒绝源目录与目标目录重合或互为父子
case "$TARGET_DIR/" in
  "$REPO_ROOT/"*) echo "[ERROR] 目标目录位于源仓库内或与源目录相同，拒绝安装。" >&2; exit 2 ;;
esac
case "$REPO_ROOT/" in
  "$TARGET_DIR/"*) echo "[ERROR] 源仓库位于目标目录内部，拒绝安装。" >&2; exit 2 ;;
esac

check_writeup_resources() {
  local rel
  for rel in ctf-writeup/references/formats.md ctf-writeup/agents/openai.yaml ctf-writeup/scripts/check_publication.py; do
    if [ ! -f "$1/$rel" ] || [ ! -s "$1/$rel" ]; then
      echo "[ERROR] Missing or empty writeup resource: $rel" >&2
      return 1
    fi
  done
}

# 校验源清单与目标越界符号链接
check_writeup_resources "$REPO_ROOT"
for s in "${SKILLS[@]}"; do
  if [ ! -f "$REPO_ROOT/$s/SKILL.md" ] || [ ! -s "$REPO_ROOT/$s/SKILL.md" ]; then
    echo "[ERROR] Missing or empty skill entry: $s/SKILL.md" >&2
    exit 2
  fi
done
[ -f "$REPO_ROOT/ctf-toolkit/ctf_cli.py" ] || { echo "[ERROR] 缺少 ctf-toolkit/ctf_cli.py" >&2; exit 2; }

for item in "${MANAGED[@]}"; do
  if { [ -e "$TARGET_DIR/$item" ] || [ -L "$TARGET_DIR/$item" ]; } && [ ! -d "$TARGET_DIR/$item" ]; then
    echo "[ERROR] Refusing to replace a non-directory: $TARGET_DIR/$item" >&2
    exit 2
  fi
  if [ -L "$TARGET_DIR/$item" ]; then
    link_real="$(cd -P "$(dirname "$TARGET_DIR/$item")" && python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$TARGET_DIR/$item")"
    case "$link_real/" in
      "$TARGET_DIR/"*) ;;
      *) echo "[ERROR] 目标项是指向目录外的符号链接，拒绝破坏性替换: $TARGET_DIR/$item -> $link_real" >&2; exit 2 ;;
    esac
  fi
done

TS="$(date +%Y%m%d_%H%M%S)"
STAGE_DIR="$(mktemp -d "$TARGET_DIR/.ctf_skills_stage_${TS}_XXXXXX")"
BACKUP_DIR="$TARGET_DIR/.ctf_skills_backup_${STAGE_DIR##*_stage_}"
SWAPPED=()
BACKED_UP=()

rollback() {
  echo "[ROLLBACK] 安装失败，正在还原旧版本目录..." >&2
  for ((i=${#SWAPPED[@]}-1; i>=0; i--)); do
    rm -rf "$TARGET_DIR/${SWAPPED[$i]}" || true
  done
  for ((i=${#BACKED_UP[@]}-1; i>=0; i--)); do
    local n="${BACKED_UP[$i]}"
    if [ -e "$TARGET_DIR/$n" ] || [ -L "$TARGET_DIR/$n" ] || ! mv "$BACKUP_DIR/$n" "$TARGET_DIR/$n"; then
      echo "[ERROR] 未能还原 $n，请检查备份 $BACKUP_DIR/$n" >&2
    fi
  done
  rm -rf "$STAGE_DIR" || true
}

# macOS 自带 Bash 在子 shell 失败时可能不触发父 shell 的 ERR。
# 在父进程退出时检查原始状态，成功提交所有目录后再解除。
on_exit() {
  local status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    rollback
  fi
  exit "$status"
}
trap on_exit EXIT

for item in "${MANAGED[@]}"; do
  cp -R "$REPO_ROOT/$item" "$STAGE_DIR/$item"
done

# I02 / I04: 在暂存目录执行全部技能入口 + 7 子命令帮助 + 无副作用跨 CWD 预检
for s in "${SKILLS[@]}"; do
  [ -f "$STAGE_DIR/$s/SKILL.md" ]
  [ -s "$STAGE_DIR/$s/SKILL.md" ]
done
check_writeup_resources "$STAGE_DIR"
STAGE_CLI="$STAGE_DIR/ctf-toolkit/ctf_cli.py"
(
  cd /tmp
  for sub in search file png codec rsa elf hid; do
    python3 "$STAGE_CLI" "$sub" --help >/dev/null
  done
  python3 "$STAGE_CLI" search "原型链污染" --skill ctf-web --top 1 | grep -q "node-and-prototype.md"
  python3 "$STAGE_CLI" codec --text "ZmxhZ3tva30=" | grep -q "flag{ok}"
)

# 对每个受管目录先备份再切换
mkdir "$BACKUP_DIR"
for item in "${MANAGED[@]}"; do
  if [ -e "$TARGET_DIR/$item" ] || [ -L "$TARGET_DIR/$item" ]; then
    mv "$TARGET_DIR/$item" "$BACKUP_DIR/$item"
    BACKED_UP+=("$item")
  fi
  mv "$STAGE_DIR/$item" "$TARGET_DIR/$item"
  SWAPPED+=("$item")
  echo "  [OK] Installed: $item"
done

# 最终复检
check_writeup_resources "$TARGET_DIR"
(cd /tmp && python3 "$TARGET_DIR/ctf-toolkit/ctf_cli.py" search "摩尔斯电码" --skill ctf-misc --top 1 | grep -q "audio.md")

trap - EXIT
rm -rf "$STAGE_DIR"
if [ "${#BACKED_UP[@]}" -eq 0 ]; then
  rmdir "$BACKUP_DIR" 2>/dev/null || true
  echo "[PASS] Fresh installation verified in: $TARGET_DIR"
else
  echo "[PASS] Upgrade verified in: $TARGET_DIR"
  echo "  [BACKUP] Previous version preserved at: $BACKUP_DIR"
fi
echo "Session usage: export CTF_TOOLKIT=\"$TARGET_DIR/ctf-toolkit\""
echo "Persistent (add to ~/.bashrc or ~/.zshrc): export CTF_TOOLKIT=\"$TARGET_DIR/ctf-toolkit\""
