#!/usr/bin/env bash
# Instabox 机器初始化：装 Node 22 + OpenClaw + 微信插件 + 桥服务，凭据放 /data（持久盘）。
# 在 Instabox 机器内以 root 运行：bash setup.sh [桥端口]
# 注意：
#   - 免费档 / 不持久、/data 才持久 → openclaw HOME 指向 /data/home
#   - 免费档 30 分钟空闲自动暂停会杀进程 → systemd 在 resume 后自动拉起（unit 已 enable）
#   - 扫码登录需在机器内跑一次 openclaw channels login（交互式，SSH 进去做）
set -euo pipefail

PORT="${1:-8787}"
BRIDGE_TOKEN="${BRIDGE_TOKEN:?缺少 BRIDGE_TOKEN 环境变量（自己生成：openssl rand -hex 24）}"
DATA=/data
HOME_DIR="$DATA/home"
BRIDGE_DIR="$DATA/bridge"

mkdir -p "$HOME_DIR" "$BRIDGE_DIR"

echo "==> 1/6 复制桥脚本"
cp "$(dirname "$0")/gateway_send.py" "$BRIDGE_DIR/gateway_send.py"

echo "==> 2/6 安装 Node 22（若已有可跳过）"
if ! command -v node >/dev/null 2>&1 || [ "$(node -v | cut -dv -f2 | cut -d. -f1)" -lt 22 ]; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
fi
node -v

echo "==> 3/6 安装 OpenClaw（若已有可跳过）"
export HOME="$HOME_DIR"
if ! command -v openclaw >/dev/null 2>&1; then
  npm install -g openclaw
fi
openclaw --version

echo "==> 4/6 安装并启用微信插件"
npx -y @tencent-weixin/openclaw-weixin-cli install || openclaw plugins install "@tencent-weixin/openclaw-weixin"
openclaw config set plugins.entries.openclaw-weixin.enabled true

echo "==> 5/6 写入 systemd unit（开机/唤醒自动拉起桥 + Gateway）"
cat > /etc/systemd/system/vd-weixin-bridge.service <<EOF
[Unit]
Description=virus-daily weixin bridge
After=network-online.target

[Service]
Environment=BRIDGE_TOKEN=${BRIDGE_TOKEN}
Environment=HOME=${HOME_DIR}
Environment=OPENCLAW_BIN=/usr/bin/openclaw
WorkingDirectory=${BRIDGE_DIR}
ExecStart=/usr/bin/python3 ${BRIDGE_DIR}/gateway_send.py --port ${PORT}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now vd-weixin-bridge
systemctl status vd-weixin-bridge --no-pager || true

echo "==> 6/6 完成。接下来（SSH 交互一次）："
echo "    1) openclaw channels login --channel openclaw-weixin   # 微信扫码（可能要输手机 PIN）"
echo "    2) openclaw gateway restart && openclaw channels status"
echo "    3) dashboard 里给端口 ${PORT} 开公开 HTTPS，记下域名，配到 Actions："
echo "       BRIDGE_URL=https://<公开域名> BRIDGE_TOKEN=${BRIDGE_TOKEN}"
echo "    4) 微信给 bot 发一条 hi（拿 context_token）后即可用 openclaw message send 测试"
