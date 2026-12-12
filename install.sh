#!/usr/bin/env bash
# 一键将 CTF-Agent-skills 全部 9 个技能与 7 件套 ctf-toolkit 安装到 Antigravity / Claude Code 技能目录
set -euo pipefail

TARGET_DIR="${1:-$HOME/.gemini/config/skills}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILLS=(
  ctf-playbook awd-playbook ctf-web ctf-crypto ctf-reverse
  ctf-forensics ctf-misc ctf-pwn ctf-ai-osint
)

mkdir -p "$TARGET_DIR"
echo "Installing 9 CTF skills + ctf-toolkit into: $TARGET_DIR"

for name in "${SKILLS[@]}"; do
  rm -rf "$TARGET_DIR/$name"
  cp -R "$REPO_ROOT/$name" "$TARGET_DIR/$name"
  echo "  [OK] Skill: $name"
done

rm -rf "$TARGET_DIR/ctf-toolkit"
cp -R "$REPO_ROOT/ctf-toolkit" "$TARGET_DIR/ctf-toolkit"
echo "  [OK] Toolkit: ctf-toolkit"

# 切到无关目录自检
(cd /tmp && python3 "$TARGET_DIR/ctf-toolkit/ctf_cli.py" search "原型链污染" --skill ctf-web --top 1 | grep -q "node-and-prototype.md")
echo "[PASS] Installation complete & verified from /tmp!"
echo "Tip: export CTF_TOOLKIT=\"$TARGET_DIR/ctf-toolkit\""
