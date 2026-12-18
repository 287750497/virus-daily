"""按管理端启用的推送目标分发日报；幂等键 = 日期 + 渠道 + 目标 id。纯标准库。"""
import base64
import hashlib
import hmac
import json
import os
import smtplib
import sys
import time
import urllib.parse
from email.mime.text import MIMEText

from common import ROOT, api_fetch, bj_now, export_config, http_fetch, load_json, log, settings
import store

CFG = settings()
TOKEN = os.environ.get("PUBLISH_TOKEN", "")


def daily_payload():
    p = os.path.join(ROOT, "data", "daily.json")
    d = load_json(p, None)
    if d:
        return d
    try:
        j, _ = api_fetch("/api/data/daily", CFG, TOKEN)
        return j.get("data")
    except Exception as e:
        log(f"读取日报失败：{e}", "WARN")
        return None


def build_text(d):
    s = d.get("summary", {}) if d else {}
    st = d.get("stats", {}) if d else {}
    date = bj_now().strftime("%Y-%m-%d")
    lines = [f"【毒情日报 {date}】Windows 病毒与威胁情报汇总",
             f"归档 {st.get('archived', 0)} 条 · 近两天新增 {st.get('recent', 0)} 条 · 活跃源 {st.get('sources', 0)} 个", ""]
    if s.get("text"):
        lines += ["AI/规则研判：", s["text"], ""]
    inc = (d.get("incidents") or [])[:3] if d else []
    if inc:
        lines.append("今日重点事件：")
        for i, x in enumerate(inc, 1):
            lines.append(f"{i}. [{x.get('tag', '')}] {x.get('title', '')}")
        lines.append("")
    cves = (d.get("cves") or [])[:5] if d else []
    if cves:
        lines.append("重点漏洞：")
        for x in cves:
            lines.append(f"· {x.get('id', '')} {x.get('t', '')[:90]}")
        lines.append("")
    lines.append("完整播报：https://virus.12388456.xyz/")
    return "\n".join(lines)


def split_at(s):
    return [x.strip() for x in str(s or "").replace("，", ",").split(",") if x.strip()]


def post_json(url, payload, headers=None):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    h = {"content-type": "application/json"}
    if headers:
        h.update(headers)
    raw, status = http_fetch(url, CFG, headers=h, method="POST", body=body)
    if status >= 400:
        raise RuntimeError(f"HTTP {status}: {raw[:200]!r}")
    return raw.decode("utf-8", "replace")


def send(t, text, high_only):
    typ, addr, secret, at = t.get("type"), t.get("addr", ""), t.get("secret", ""), t.get("at", "")
    ats = split_at(at) if high_only else []
    if typ == "wecom":
        p = {"msgtype": "text", "text": {"content": text, "mentioned_mobile_list": ats}}
        if "所有人" in str(at) and high_only:
            p["text"]["mentioned_list"] = ["@all"]
        return post_json(addr, p)
    if typ == "feishu":
        p = {"msg_type": "text", "content": {"text": text}}
        h = {}
        if secret:
            ts = str(int(time.time()))
            sign = base64.b64encode(hmac.new(f"{ts}\n{secret}".encode(), digestmod=hashlib.sha256).digest()).decode()
            h = {"x-lark-signature-timestamp": ts, "x-lark-signature": sign}
        return post_json(addr, p, h)
    if typ == "dingtalk":
        p = {"msgtype": "text", "text": {"content": text}, "at": {"atMobiles": ats}}
        url = addr
        if secret:
            ts = str(round(time.time() * 1000))
            sign = urllib.parse.quote(base64.b64encode(
                hmac.new(secret.encode(), f"{ts}\n{secret}".encode(), digestmod=hashlib.sha256).digest()).decode())
            url = f"{url}&timestamp={ts}&sign={sign}"
        return post_json(url, p)
    if typ == "qq":
        return post_json(addr, {"message": text, "target": at})
    if typ == "telegram":
        token, _, chat = addr.partition("|")
        return f"https://api.telegram.org/bot{token}/sendMessage", post_json(
            f"https://api.telegram.org/bot{token}/sendMessage",
            {"chat_id": chat.strip(), "text": text})
    if typ == "serverchan":
        key = addr.strip()
        url = f"https://sctapi.ftqq.com/{key}.send"
        body = urllib.parse.urlencode({"title": "毒情日报 " + bj_now().strftime("%m-%d"), "desp": text}).encode()
        raw, status = http_fetch(url, CFG, headers={"content-type": "application/x-www-form-urlencoded"},
                                 method="POST", body=body)
        return raw.decode("utf-8", "replace")
    if typ == "pushplus":
        return post_json("https://www.pushplus.plus/send",
                         {"token": addr.strip(), "title": "毒情日报", "content": text, "template": "txt"})
    if typ == "openclaw":
        return openclaw_send(t, text)
    if typ == "email":
        user, pwd = os.environ.get("MAIL_USER", ""), os.environ.get("MAIL_PASS", "")
        if not user or not pwd:
            raise RuntimeError("邮件渠道需 MAIL_USER / MAIL_PASS 环境变量")
        msg = MIMEText(text, "plain", "utf-8")
        msg["Subject"] = "毒情日报 " + bj_now().strftime("%Y-%m-%d")
        msg["From"], msg["To"] = user, addr
        with smtplib.SMTP_SSL(os.environ.get("MAIL_HOST", "smtp.qq.com"), 465, timeout=15) as s:
            s.login(user, pwd)
            s.sendmail(user, split_at(addr), msg.as_string())
        return "sent"
    raise RuntimeError(f"未实现的渠道 {typ}")


def report_push(name, channel, mode, status, detail):
    """推送结果回传 Worker（cfg:pushlog 环形缓冲），失败静默不影响推送主流程。"""
    try:
        base = (CFG.get("api_base") or "https://virus.12388456.xyz").rstrip("/")
        payload = json.dumps({
            "at": bj_now().strftime("%m-%d %H:%M"),
            "name": name, "channel": channel, "mode": mode,
            "status": status, "detail": str(detail)[:300],
        }, ensure_ascii=False).encode("utf-8")
        http_fetch(base + "/api/publish/pushlog", CFG,
                   headers={"content-type": "application/json",
                            "x-publish-token": TOKEN},
                   method="POST", body=payload)
    except Exception as e:
        log(f"推送日志回传失败（不影响推送）：{e}", "WARN")


def openclaw_send(t, text):
    """个人微信推送。两种桥：
    - 常驻桥：addr 直接是 http(s) 桥地址，POST /send + Bearer secret
    - instabox 免费档桥：addr 是桥地址，另配 wake=MACHINE（instabox 机器名/id），
      先跑 bridge/weixin_bridge.sh 唤醒→发→睡；本函数只负责直连（唤醒由外层做）。"""
    addr = t.get("addr", "").rstrip("/")
    secret = t.get("secret", "")
    at = t.get("at", "")
    wake = str(t.get("wake") or os.environ.get("OPENCLAW_WAKE_MACHINE") or "").strip()
    if wake:
        import subprocess
        env = dict(os.environ, MACHINE=wake, BRIDGE_URL=addr,
                   BRIDGE_TOKEN=secret, TARGET=at)
        msg_file = os.path.join(ROOT, "data", ".wx_msg.txt")
        with open(msg_file, "w", encoding="utf-8") as f:
            f.write(text)
        env["MESSAGE_FILE"] = msg_file
        script = os.path.join(ROOT, "bridge", "weixin_bridge.sh")
        log(f"instabox 唤醒推送：机器 {wake} → {addr}")
        p = subprocess.run(["bash", script], env=env,
                           capture_output=True, text=True, timeout=600)
        out = ((p.stdout or "") + (p.stderr or "")).strip()
        log(out[-800:])
        if p.returncode != 0:
            # prepare failed = iLink context_token 过期，需真人给 bot 发一条消息刷新（程序无法自动）
            if "prepare failed" in out:
                raise RuntimeError(
                    "⚠️微信 token 已过期：请在微信给 ClawBot 发任意一条消息刷新后再重推。"
                    f"instabox 桥失败 exit={p.returncode}：{out[-300:]}")
            raise RuntimeError(f"instabox 桥失败 exit={p.returncode}：{out[-300:]}")
        return out[-120:]
    if not addr:
        raise RuntimeError("openclaw 目标缺 addr（桥地址）")
    url = addr
    if not url.endswith(("send", "message")):
        url += "/send"
    return post_json(url, {"target": at, "message": text},
                     {"authorization": f"Bearer {secret}"} if secret else None)


def run(retry=False, test=False):
    store.init()
    remote, origin = export_config(CFG, TOKEN)
    targets = remote.get("targets") if isinstance(remote, dict) else []
    if not targets:
        targets = load_json(os.path.join(ROOT, "config", "targets.json"), [])
    if test:
        # 推送测试：只发指定目标（或全部启用目标）一条短消息，不写幂等日志、不影响正式推送
        only = os.environ.get("TEST_TARGET_NAME", "").strip()
        enabled = [t for t in targets
                   if t.get("on") and t.get("addr") and (not only or t.get("name") == only)]
        log(f"推送测试模式 · 目标 {len(enabled)} 个" + (f"（指定：{only}）" if only else ""))
        ok = fail = 0
        for t in enabled:
            try:
                r = send(t, f"【推送测试】{bj_now().strftime('%m-%d %H:%M')} 渠道连通正常。", False)
                if isinstance(r, tuple):
                    r = r[1]
                ok += 1
                log(f"✓ 测试消息已发 {t['name']}（{t.get('type')}）：{str(r)[:100]}")
                report_push(t.get("name", ""), t.get("type", ""), "test", "ok", str(r)[:120])
            except Exception as e:
                fail += 1
                log(f"✗ 测试失败 {t['name']}：{e}", "WARN")
                report_push(t.get("name", ""), t.get("type", ""), "test", "fail", str(e)[:200])
        log(f"推送测试完成：成功 {ok} / 失败 {fail}")
        if fail and not ok:
            raise SystemExit(1)
        return {"ok": ok, "fail": fail, "skip": 0}
    d = daily_payload()
    text = build_text(d)
    if not d:
        log("尚无日报数据，推送内容为基础提示（不伪装已推送情报）", "WARN")
    high_only = any(x.get("s") == "critical" or x.get("kev") for x in (d.get("cves") or [])) if d else False
    date = bj_now().strftime("%Y-%m-%d")
    enabled = [t for t in targets if t.get("on") and t.get("addr")]
    log(f"配置来源 {origin} · 目标 {len(targets)} 个（启用 {len(enabled)} 个）· @策略 {'开启(高危)' if high_only else '不@'}")
    ok = fail = skip = 0
    for t in enabled:
        key = store.push_key(date, t)
        if store.already_pushed(key) and not retry:
            skip += 1
            log(f"跳过 {t['name']}：今日已推送（幂等）")
            continue
        try:
            r = send(t, text, high_only)
            if isinstance(r, tuple):
                r = r[1]
            store.mark_push(key, t.get("type", ""), t.get("name", ""), "ok", str(r)[:120])
            report_push(t.get("name", ""), t.get("type", ""), "push", "ok", str(r)[:120])
            ok += 1
            log(f"✓ 已推送 {t['name']}（{t.get('type')}）")
        except Exception as e:
            store.mark_push(key, t.get("type", ""), t.get("name", ""), "fail", str(e))
            report_push(t.get("name", ""), t.get("type", ""), "push", "fail", str(e)[:200])
            fail += 1
            log(f"✗ 推送失败 {t['name']}：{e}", "WARN")
    result = {"ok": ok, "fail": fail, "skip": skip, "push": store.push_status_today()}
    with open(os.path.join(ROOT, "data", "push_status.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    log(f"推送完成：成功 {ok} / 失败 {fail} / 跳过 {skip}")
    return result


if __name__ == "__main__":
    run(retry="--retry" in sys.argv, test="--test" in sys.argv)
