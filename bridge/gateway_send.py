#!/usr/bin/env python3
"""云端桥服务：跑在 Instabox 机器上，接收 Actions 的 /send，转调 openclaw 发个人微信。

- 监听端口（默认 8787），需用 instabox 公开端口功能暴露为 HTTPS
- Bearer 令牌鉴权（环境变量 BRIDGE_TOKEN，与 Actions 侧 weixin_bridge.sh 一致）
- /ping  健康检查（200 = openclaw CLI 可用）
- /send  {"target": "<ilink_user_id>", "message": "..."} → openclaw message send
- 令牌 / 凭据只存在这台机器上，不出桥

运行方式（setup.sh 会装成 systemd unit）：
  BRIDGE_TOKEN=xxxx python3 /data/bridge/gateway_send.py --port 8787
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ.get("BRIDGE_TOKEN", "")
CHANNEL = os.environ.get("BRIDGE_CHANNEL", "openclaw-weixin")
OPENCLAW = os.environ.get("OPENCLAW_BIN", "openclaw")
SEND_TIMEOUT = int(os.environ.get("SEND_TIMEOUT", "90"))
MAX_MSG = 200_000  # 消息体上限（bytes），防止滥用

_last_result = {"at": "", "ok": None, "detail": ""}
_lock = threading.Lock()


def send_message(target: str, message: str) -> tuple[bool, str]:
    """调 openclaw message send；返回 (ok, 输出摘要)。"""
    cmd = [OPENCLAW, "message", "send", "--channel", CHANNEL,
           "--target", target, "--message", message]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=SEND_TIMEOUT)
        out = ((p.stdout or "") + (p.stderr or "")).strip()
        return p.returncode == 0, out[-600:]
    except FileNotFoundError:
        return False, f"未找到 {OPENCLAW}，请先安装 OpenClaw（setup.sh）"
    except subprocess.TimeoutExpired:
        return False, f"发送超时（>{SEND_TIMEOUT}s），可能 Gateway 未登录或网络问题"


class Handler(BaseHTTPRequestHandler):
    server_version = "vd-bridge/1.0"

    def _reply(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authed(self) -> bool:
        h = self.headers.get("authorization", "")
        return bool(TOKEN) and h == f"Bearer {TOKEN}"

    def do_GET(self):
        if self.path == "/ping":
            if not self._authed():
                return self._reply(401, {"ok": False, "error": "unauthorized"})
            ok = _last_result["ok"] is not False  # 上次失败不影响 ping，仅 CLI 在即可
            return self._reply(200, {"ok": ok, "channel": CHANNEL,
                                     "last": {k: _last_result[k] for k in ("at", "ok")}})
        return self._reply(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path != "/send":
            return self._reply(404, {"ok": False, "error": "not found"})
        if not self._authed():
            return self._reply(401, {"ok": False, "error": "unauthorized"})
        try:
            n = int(self.headers.get("content-length", "0"))
        except ValueError:
            return self._reply(400, {"ok": False, "error": "bad length"})
        if n <= 0 or n > MAX_MSG:
            return self._reply(400, {"ok": False, "error": f"body 0<size<= {MAX_MSG}"})
        try:
            j = json.loads(self.rfile.read(n).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self._reply(400, {"ok": False, "error": "bad json"})
        target = str(j.get("target") or "").strip()
        message = str(j.get("message") or "")
        if not target or not message:
            return self._reply(400, {"ok": False, "error": "target/message 必填"})
        with _lock:
            ok, detail = send_message(target, message)
            _last_result.update(at=time.strftime("%m-%d %H:%M:%S"), ok=ok, detail=detail)
        # 幂等失败重试由 Actions 侧 push.yml 的 --retry 决定，桥不自动重发，避免微信限频
        return self._reply(200 if ok else 502, {"ok": ok, "detail": detail})

    def log_message(self, fmt, *args):
        sys.stdout.write("[bridge] " + fmt % args + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("BRIDGE_PORT", "8787")))
    args = ap.parse_args()
    if not TOKEN:
        print("必须设置 BRIDGE_TOKEN 环境变量", file=sys.stderr)
        sys.exit(1)
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"[bridge] listening :{args.port} channel={CHANNEL}", flush=True)
    srv.serve_forever()
