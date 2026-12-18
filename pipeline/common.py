"""公共工具：配置、HTTP、日志。仅使用 Python 标准库。"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BJ = timezone(timedelta(hours=8))

RUN_LOG = []


def log(msg, level="INFO"):
    line = f"[{datetime.now(BJ):%H:%M:%S}] {level} {msg}"
    print(line, flush=True)
    RUN_LOG.append(line.split("] ", 1)[-1])
    return line


def bj_now():
    return datetime.now(BJ)


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        log(f"读取 {path} 失败：{e}", "WARN")
        return default


def settings():
    return load_json(os.path.join(ROOT, "config", "settings.json"), {})


def http_fetch(url, cfg, headers=None, method="GET", body=None, allowed_host=None, timeout=None):
    """带超时/退避重试的 HTTP；allowed_host 做域名白名单防绕过。timeout 可覆盖 cfg 默认值（秒）。"""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"非法协议：{url}")
    if allowed_host:
        host = (parsed.hostname or "").lower()
        allow = allowed_host.lower().lstrip(".")
        if host != allow and not host.endswith("." + allow):
            raise ValueError(f"域名不在白名单 {allowed_host}：{host}")
    if parsed.username or parsed.password:
        raise ValueError("URL 含 userinfo，拒绝请求")

    req_headers = {"User-Agent": cfg.get("user_agent", "VirusDaily/1.0"), "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    timeout = int(timeout or cfg.get("timeout", 15))
    retries = int(cfg.get("retries", 1))
    last = None
    for attempt in range(retries + 1):
        if attempt:
            time.sleep(min(2 ** attempt, 4))  # 退避，避免频繁请求
        try:
            req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(), r.status
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, TimeoutError) as e:
            last = e
            code = getattr(e, "code", "")
            log(f"HTTP {method} {url} 第 {attempt + 1} 次失败：{code} {e}", "WARN")
    raise RuntimeError(f"HTTP 失败（重试 {retries} 次）：{last}")


def api_fetch(path, cfg, token, method="GET", payload=None):
    """调用 Worker API；publish 类接口用 x-publish-token。"""
    base = os.environ.get("VD_API_BASE") or cfg.get("api_base", "https://virus.12388456.xyz")
    url = base.rstrip("/") + path
    headers = {"x-publish-token": token or ""}
    body = None
    if payload is not None:
        headers["content-type"] = "application/json"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    raw, status = http_fetch(url, cfg, headers=headers, method=method, body=body)
    try:
        return json.loads(raw.decode("utf-8")), status
    except ValueError:
        raise RuntimeError(f"API 返回非 JSON（HTTP {status}）：{raw[:200]!r}")


def export_config(cfg, token):
    """管理端配置（含真实密钥）优先；不可用时回落本地配置。"""
    if token:
        try:
            j, status = api_fetch("/api/config/export", cfg, token)
            if status == 200 and j.get("ok"):
                log("已从 Worker 拉取管理端配置（KV）")
                return j["config"], "kv"
        except Exception as e:
            log(f"拉取远端配置失败，回落本地：{e}", "WARN")
    local = load_json(os.path.join(ROOT, "config", "sources.json"), [])
    return {
        "sources": local,
        "targets": [],
        "ai": {},
        "cron": {},
        "opml": {"mode": "file", "url": "", "file": "rss/CustomRSS.opml"},
    }, "local"


def resolve_sources(local, remote, opml_cfg, cfg):
    """代码级源定义（含 url/parser）与管理端开关（按 domain 匹配）合并。"""
    by_domain = {}
    for r in (remote if isinstance(remote, list) else []):
        d = str(r.get("domain") or r.get("expected_domain") or "").lower().lstrip(".")
        if d:
            by_domain[d] = r
    sources = []
    for s in local:
        d = str(s.get("expected_domain") or "").lower().lstrip(".")
        r = by_domain.get(d) or by_domain.get(d.split(".")[0], None)
        on = bool(r.get("on")) if isinstance(r, dict) and "on" in r else bool(s.get("enabled", True))
        sources.append(dict(s, enabled=on))
    # OPML 里补充的订阅（若与已有 url 重复则跳过）
    opml_urls = load_opml_urls(opml_cfg, cfg)
    known = {s.get("url") for s in sources}
    for u, title in opml_urls:
        if u in known:
            continue
        host = urllib.parse.urlparse(u).hostname or ""
        if not host:
            continue
        sources.append({
            "id": "opml_" + str(abs(hash(u)) % 100000),
            "name": title or host, "kind": "rss", "parser": "rss", "url": u,
            "expected_domain": host, "tier": "媒体", "enabled": True,
        })
        known.add(u)
    return sources


def load_opml_urls(opml_cfg, cfg):
    """读 OPML 的 xmlUrl 列表；本地文件优先，远程 URL 仅在显式配置时使用。"""
    out = []
    opml_cfg = opml_cfg or {}
    path = os.path.join(ROOT, opml_cfg.get("file") or cfg.get("opml_file") or "rss/CustomRSS.opml")
    text = None
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
    url = opml_cfg.get("url") or ""
    if opml_cfg.get("mode") == "url" and url:
        try:
            raw, _ = http_fetch(url, cfg, allowed_host=None)
            text = raw.decode("utf-8", "replace")
            log(f"已加载远程 OPML：{url}")
        except Exception as e:
            log(f"远程 OPML 加载失败，使用本地：{e}", "WARN")
    if not text:
        return out
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(text)
        for node in root.iter("outline"):
            u = node.attrib.get("xmlUrl") or node.attrib.get("xmlurl")
            if u and u.startswith(("http://", "https://")):
                out.append((u, node.attrib.get("title") or node.attrib.get("text") or ""))
    except Exception as e:
        log(f"OPML 解析失败：{e}", "WARN")
    return out


def run_log_lines(limit=40):
    return RUN_LOG[-limit:]
