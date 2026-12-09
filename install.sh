#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${DEEP_AUDIT_REPO_URL:-https://github.com/ViryaZheng/deep-audit-suite.git}"
INSTALL_DIR="${DEEP_AUDIT_INSTALL_DIR:-$HOME/.local/share/deep-audit-suite}"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      echo "用法: curl -fsSL https://raw.githubusercontent.com/ViryaZheng/deep-audit-suite/main/install.sh | bash [-s -- --dry-run]"
      exit 0
      ;;
  esac
done

echo "=== 深度安全审计套件（glm-env-setup / whitebox-deep-audit / blackbox-deep-audit）安装器 ==="
echo "仓库源: $REPO_URL"
echo "安装目录: $INSTALL_DIR"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] 将克隆/更新到 $INSTALL_DIR"
  echo "[dry-run] 将软链 3 个中文 Skill 到 ~/.agents/skills/ 与 ~/.zcode/skills/（如目录存在或自动创建）"
  echo "[dry-run] 检查完成，未修改本地文件。"
  exit 0
fi

mkdir -p "$(dirname "$INSTALL_DIR")"
if [ -d "$INSTALL_DIR/.git" ]; then
  git -C "$INSTALL_DIR" pull --ff-only
else
  rm -rf "$INSTALL_DIR"
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

mkdir -p "$HOME/.agents/skills" "$HOME/.zcode/skills"
for skill in glm-env-setup whitebox-deep-audit blackbox-deep-audit; do
  ln -sfn "$INSTALL_DIR/skills/$skill" "$HOME/.agents/skills/$skill"
  ln -sfn "$INSTALL_DIR/skills/$skill" "$HOME/.zcode/skills/$skill"
done

echo "✅ 安装完成！已注册以下 3 个中文 Skill："
echo "   - glm-env-setup       （智谱模型环境一键配置）"
echo "   - whitebox-deep-audit （阶段 3｜白盒深度审计）"
echo "   - blackbox-deep-audit （阶段 4｜授权黑盒深度审计）"
echo ""
echo "👉 下一步：在 ZCode / Agent 中直接说「帮我用 glm-env-setup 配置智谱模型环境」即可开始！"
