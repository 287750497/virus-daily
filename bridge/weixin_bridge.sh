#!/usr/bin/env bash
# Instabox 唤醒-推送桥（Actions 侧）
# 用途：每天推送时从 GitHub Actions 唤醒 Instabox 免费档机器，
#       通过公开端口把日报交给云端桥服务（gateway_send.py），再让机器继续睡。
# 依赖：instabox CLI（登录用 INSTABOX_API_KEY 或 device code），jq（可选）。
# 用法：
#   env MACHINE=<机器名或id> BRIDGE_URL=<https公开端口地址> BRIDGE_TOKEN=<桥令牌> \
#     TARGET=<ilink_user_id> MESSAGE_FILE=/tmp/daily.txt \
#     ./bridge/weixin_bridge.sh
# 退出码：0 成功；非 0 失败（Actions 里失败会标红，push_log 记 fail）。

set -euo pipefail

: "${MACHINE:?缺少 MACHINE（instabox 机器名或 id）}"
: "${BRIDGE_URL:?缺少 BRIDGE_URL（桥的公开端口 URL，如 https://xxxx.instabox.direct）}"
: "${BRIDGE_TOKEN:?缺少 BRIDGE_TOKEN（云端桥令牌，与 setup.sh 里生成的一致）}"
: "${TARGET:?缺少 TARGET（接收人 ilink_user_id）}"
MESSAGE_FILE="${MESSAGE_FILE:-/tmp/daily_message.txt}"
[ -f "$MESSAGE_FILE" ] || { echo "缺少消息文件 $MESSAGE_FILE" >&2; exit 1; }

IB_TIMEOUT="${IB_TIMEOUT:-120}"        # 等待机器唤醒/响应的总秒数
IB_POLL="${IB_POLL:-3}"                # 轮询间隔秒数

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

# 0. 检查 CLI 可用
command -v instabox >/dev/null 2>&1 || { log "未找到 instabox CLI，请先 npm i -g instabox 或用 npx"; exit 2; }

# 1. 看机器当前状态（不唤醒）
log "查询机器 ${MACHINE} 状态…"
STATE="$(instabox get "$MACHINE" --json 2>/dev/null | grep -o '"state"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/' || true)"
log "状态：${STATE:-unknown}"

# 2. 唤醒（官方 wake 只对"自己暂停"的机器有效；手动 suspend/stop 用 resume）。
#    resume 不计入 starts 配额；免费档 max-run 冷却期（连续触发 60-135m）会拦唤醒，
#    重试 3 次仍失败则放弃（push_log 记 fail，明天重试）。
log "唤醒机器…"
WAKE_OK=0
if instabox wake "$MACHINE" >/dev/null 2>&1; then
  WAKE_OK=1; log "wake 成功（机器已在运行）"
else
  for i in 1 2 3; do
    if instabox resume "$MACHINE" >/dev/null 2>&1; then WAKE_OK=1; break; fi
    log "resume 第 $i 次失败（可能在冷却期），${IB_POLL}s 后重试"
    sleep "$IB_POLL"
    [ "$i" = "3" ] && { log "冷却期未过，本轮放弃（push_log 会记 fail，明天重试）"; exit 3; }
  done
fi
[ "$WAKE_OK" = "1" ] || { log "唤醒失败"; exit 3; }

# 3. 等桥端口就绪（唤醒后 systemd 会自动拉起 gateway_send.py）
log "等待桥服务就绪（最长 ${IB_TIMEOUT}s）…"
DEADLINE=$(( $(date +%s) + IB_TIMEOUT ))
until HTTP_CODE="$(curl -s -o /dev/null -m 5 -w '%{http_code}' \
      -H "Authorization: Bearer ${BRIDGE_TOKEN}" "${BRIDGE_URL%/}/ping" 2>/dev/null)" && [ "$HTTP_CODE" = "200" ]; do
  now=$(date +%s)
  if [ "$now" -ge "$DEADLINE" ]; then
    log "桥服务未就绪（最后 HTTP ${HTTP_CODE:-n/a}），尝试 stop+start 一次…"
    instabox stop "$MACHINE" >/dev/null 2>&1 || true
    sleep "$IB_POLL"
    instabox start "$MACHINE" >/dev/null 2>&1 || { log "start 失败，放弃"; exit 4; }
    DEADLINE=$(( $(date +%s) + IB_TIMEOUT ))
    # 再等一轮；若仍不就绪则退出
    until HTTP_CODE="$(curl -s -o /dev/null -m 5 -w '%{http_code}' \
          -H "Authorization: Bearer ${BRIDGE_TOKEN}" "${BRIDGE_URL%/}/ping" 2>/dev/null)" && [ "$HTTP_CODE" = "200" ]; do
      now=$(date +%s)
      [ "$now" -ge "$DEADLINE" ] && { log "二次等待仍不就绪，放弃"; exit 5; }
      sleep "$IB_POLL"
    done
    break
  fi
  sleep "$IB_POLL"
done
log "桥服务就绪（/ping 200）"

# 4. 发送日报（Bearer 鉴权；桥内部调 openclaw message send）
log "发送日报到 ${TARGET} …"
PAYLOAD_FILE="$(mktemp)"
python3 - "$TARGET" "$MESSAGE_FILE" "$PAYLOAD_FILE" <<'PY'
import json, sys
target, path, out = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, encoding="utf-8") as f:
    data = json.dumps({"target": target, "message": f.read()}, ensure_ascii=False)
with open(out, "w", encoding="utf-8") as f:
    f.write(data)
PY
RESP="$(curl -sS -m 60 -X POST "${BRIDGE_URL%/}/send" \
  -H "Authorization: Bearer ${BRIDGE_TOKEN}" \
  -H 'content-type: application/json' \
  --data-binary @"$PAYLOAD_FILE" 2>&1)" || RESP="{\"error\":\"curl failed: $RESP\"}"
rm -f "$PAYLOAD_FILE"
log "桥响应：$(echo "$RESP" | head -c 400)"

echo "$RESP" | grep -q '"ok"[[:space:]]*:[[:space:]]*true' || { log "发送未成功"; exit 6; }

# 5. 让机器继续睡（省 CPU/内存计费；免费档本来也会 30 分钟后自动暂停）
if [ "${KEEP_AWAKE:-0}" != "1" ]; then
  log "让机器继续睡…"
  instabox suspend "$MACHINE" >/dev/null 2>&1 || log "suspend 失败（免费档 30 分钟后也会自动暂停，不影响结果）"
else
  log "KEEP_AWAKE=1，保持运行"
fi

log "✓ 全链路完成"
