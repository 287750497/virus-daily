"""采集主流程：拉配置 → 多源采集 → 去重归档 → 预筛 → 研判 → 生成日报 → 发布到 Worker。"""
import json
import os
import re
import sys
from collections import defaultdict

import common
import sources
import store
from common import api_fetch, bj_now, export_config, load_json, log, log as _log, resolve_sources, run_log_lines, settings

CFG = settings()
TOKEN = os.environ.get("PUBLISH_TOKEN", "")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

STRONG = ["windows", "win32", "microsoft", "msrc", "ransom", "勒索", "lockbit", "blackcat",
          "trojan", "木马", "malware", "病毒", "挖矿", "botnet", "僵尸网络", "kev", "在野利用",
          "0day", "poc", "kernel", "office", "exchange", "rdp", "remote desktop", "smb",
          "active directory", "patch tuesday", "提权", "privilege escalation"]

TAGS = [("勒索", ["ransom", "勒索", "lockbit", "blackcat", "加密"]),
        ("木马/挖矿", ["trojan", "木马", "挖矿", "miner", "botnet", "僵尸网络"]),
        ("钓鱼", ["phishing", "钓鱼", "发票.exe"]),
        ("在野利用", ["kev", "在野利用", "0day", "exploited", "poc 已公开"]),
        ("官方公告", ["microsoft", "msrc", "patch tuesday", "补丁", "安全更新"])]


def tag_of(text):
    t = (text or "").lower()
    for tag, kws in TAGS:
        if any(k in t for k in kws):
            return tag
    return "漏洞"


def relevance(it):
    """Windows / 病毒 / 在野利用强相关命中数，用于排序事件与候选。"""
    blob = (it.get("title", "") + " " + it.get("summary", "")).lower()
    return sum(1 for k in STRONG if k in blob)


def prescreen(items, keywords, max_items=200):
    out = []
    for it in items:
        blob = (it.get("title", "") + " " + it.get("summary", "")).lower()
        if any(k in blob for k in keywords):
            out.append(it)
    out.sort(key=lambda x: (-relevance(x), severity(x) != "critical", not x.get("kev")))
    return out[:max_items]


def severity(it):
    if it.get("kev"):
        return "critical"
    r = (it.get("risk") or "").lower()
    if r in ("critical", "high", "mid"):
        return r
    blob = (it.get("title", "") + " " + it.get("summary", "")).lower()
    if "critical" in blob or "严重" in blob or "9.8" in blob:
        return "critical"
    if "high" in blob or "高危" in blob or "rce" in blob or "提权" in blob:
        return "high"
    return "mid"


def recent_flag(published):
    if not published:
        return False
    from datetime import date, datetime
    try:
        d = datetime.strptime(published, "%Y-%m-%d").date()
        return (date.today() - d).days <= 2
    except ValueError:
        return False


def build_cves(items, limit):
    seen, out = set(), []
    for it in items:
        m = CVE_RE.search(it.get("title", "") + " " + it.get("id", ""))
        cid = m.group(0).upper() if m else ""
        if not cid or cid in seen:
            continue
        seen.add(cid)
        out.append({
            "id": cid, "s": severity(it), "kev": bool(it.get("kev")),
            "d": it.get("published") or "", "t": re.sub(r"^" + re.escape(cid) + r"\s*[·:：-]?\s*", "", it.get("title", ""))[:220],
            "src": it.get("source", ""), "new": recent_flag(it.get("published")),
        })
        if len(out) >= limit:
            break
    return out


def build_incidents(items, limit):
    """按标签聚类同类条目，同一源只算一次热度。"""
    groups = defaultdict(list)
    for it in items:
        groups[tag_of(it.get("title", "") + " " + it.get("summary", ""))].append(it)
    out = []
    for tag, group in sorted(groups.items(), key=lambda kv: -(max(relevance(g) for g in kv[1]) * 10 + len(kv[1]))):
        head = max(group, key=lambda x: (relevance(x), severity(x) == "critical", x.get("kev", 0)))
        srcs = list(dict.fromkeys(g.get("source", "") for g in group if g.get("source")))
        out.append({
            "s": severity(head), "title": head.get("title", "")[:220],
            "sum": (head.get("summary") or "暂无摘要")[:260],
            "srcs": srcs[:6], "tag": tag, "n": len(srcs),
        })
        if len(out) >= limit:
            break
    return out


def ai_summary(items, ai):
    """三级降级：管理端/OpenAI 兼容配置 → Workers AI 兜底（Worker 代理）→ 规则摘要。"""
    days = int(CFG.get("summary_days", 5))
    top = items[: int(CFG.get("summary_max_items", 30))]
    api_url = ai.get("apiUrl") or os.environ.get("VD_AI_URL", "")
    model = ai.get("model") or os.environ.get("VD_AI_MODEL", "")
    key = os.environ.get(CFG.get("ai", {}).get("api_key_env", "VD_AI_KEY"), "") or ai.get("apiKey", "")
    if api_url and model and key:
        try:
            content = "你是 Windows 病毒与漏洞情报分析师。基于以下候选情报，输出 250-350 字中文风险研判，"
            content += "按「在野利用 → 严重 → 高危 → 中危」排序，指出最应优先处置的 2-3 个漏洞/事件与处置建议，不要编造未给出的信息：\n"
            for i, x in enumerate(top, 1):
                content += f"{i}. [{severity(x)}] {x.get('title', '')[:120]} | {x.get('source', '')}\n"
            payload = {"model": model, "messages": [{"role": "user", "content": content}], "temperature": 0.3}
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            raw, status = common.http_fetch(api_url, CFG, method="POST", body=body, timeout=45,
                                            headers={"content-type": "application/json", "authorization": f"Bearer {key}"})
            j = json.loads(raw)
            text = j["choices"][0]["message"]["content"].strip()
            if text:
                log(f"✓ AI 研判完成（{model}）")
                return {"model": model, "text": text,
                        "foot": f"基于近 {days} 天 {len(top)} 条候选 · {model} · {bj_now():%Y-%m-%d %H:%M:%S}"}
        except Exception as e:
            log(f"AI 研判失败（{model}），尝试 Workers AI 兜底：{e}", "WARN")
    elif api_url or model or key:
        log("AI 配置不完整（需 apiUrl+model+key 三者齐全），走默认 AI 兜底", "WARN")
    # Workers AI 兜底：走 Worker /api/publish/ai-summary（PUBLISH_TOKEN 鉴权，免费额度）
    if TOKEN:
        try:
            # 32B 模型处理 40+ 条输入会逼近默认 15s 超时；限 20 条 + 放宽到 45s，研判质量不受影响
            lines = [f"[{severity(x)}] {x.get('title', '')[:120]} | {x.get('source', '')}" for x in top[:20]]
            payload = json.dumps({"items": lines}, ensure_ascii=False).encode("utf-8")
            raw, status = common.http_fetch(
                (CFG.get("api_base") or "https://virus.12388456.xyz").rstrip("/") + "/api/publish/ai-summary",
                CFG, method="POST", body=payload, timeout=45,
                headers={"content-type": "application/json", "x-publish-token": TOKEN})
            j = json.loads(raw)
            if status == 200 and j.get("ok") and j.get("text"):
                m = j.get("model", "workers-ai")
                log(f"✓ AI 研判完成（Workers AI 兜底 {m}）")
                return {"model": m, "text": j["text"].strip(),
                        "foot": f"基于近 {days} 天 {min(len(top), 20)} 条候选 · {m}（CF 默认） · {bj_now():%Y-%m-%d %H:%M:%S}"}
            log(f"Workers AI 兜底失败（HTTP {status}：{j.get('error', '')}），降级规则摘要", "WARN")
        except Exception as e:
            log(f"Workers AI 兜底异常，降级规则摘要：{e}", "WARN")
    else:
        log("未设置 PUBLISH_TOKEN，无法走 Workers AI 兜底", "WARN")
    # 规则摘要（诚实标注）
    lines = []
    for x in top[:8]:
        lines.append(f"· [{ {'critical': '严重', 'high': '高危', 'mid': '中危'}[severity(x)] }] {x.get('title', '')[:110]}（{x.get('source', '')}）")
    text = (f"当前未配置 AI 且 Workers AI 兜底不可用，以下为按「在野利用 → 严重 → 高危 → 中危」排序的规则摘要，共 {len(top)} 条候选：\n"
            + "\n".join(lines)
            + f"\n建议优先处置在野利用与严重级条目，24 小时内完成补丁验证。")
    return {"model": "规则摘要（AI 均不可用）", "text": text,
            "foot": f"规则降级 · 近 {days} 天 {len(top)} 条候选 · 生成失败时保留上次摘要 · {bj_now():%Y-%m-%d %H:%M:%S}"}


def main():
    store.init()
    local_sources = load_json(os.path.join(common.ROOT, "config", "sources.json"), [])
    remote, origin = export_config(CFG, TOKEN)
    src_list = resolve_sources(local_sources, remote.get("sources"), remote.get("opml"), CFG)
    enabled = [s for s in src_list if s.get("enabled")]
    log(f"配置来源 {origin} · 信源 {len(src_list)} 个（启用 {len(enabled)} 个）")

    all_items = []
    active_sources = set()
    for s in enabled:
        try:
            got = sources.fetch_source(s, CFG, int(CFG.get("max_per_source", 40)))
            all_items.extend(got)
            if got:
                active_sources.add(s["name"])
        except Exception as e:
            log(f"✗ {s['name']} 采集失败（单源失败不阻断）：{e}", "WARN")
    all_items = all_items[: int(CFG.get("max_total", 400))]
    log(f"采集完成：{len(all_items)} 条 / {len(active_sources)} 个有效源")

    new = store.insert_items(all_items, int(CFG.get("retention_days", 365)), int(CFG.get("max_per_source_rows", 3000)))
    log(f"去重归档：新增 {len(new)} 条（唯一键去重）")
    store.log_run("采集", f"{len(all_items)} 条 / 新增 {len(new)} 条 / 有效源 {len(active_sources)}")

    keywords = [k.lower() for k in CFG.get("keywords", [])]
    candidates = prescreen(new, keywords, int(CFG.get("summary_max_items", 30)) * 3)
    if len(candidates) < 5:
        candidates = prescreen(store.recent_items(int(CFG.get("summary_days", 5)), 200), keywords, 100)
    log(f"关键词预筛：{len(all_items)} → {len(candidates)} 条候选")

    cves = build_cves(candidates, int(CFG.get("max_cves", 60)))
    incidents = build_incidents(candidates, int(CFG.get("max_incidents", 6)))
    summary = ai_summary(candidates, remote.get("ai") or {})
    st = store.stats()
    st["events"] = len(incidents)
    st["sources"] = max(st["sources"], len(active_sources))

    psp = os.path.join(common.ROOT, "data", "push_status.json")
    push_status = load_json(psp, None) if os.path.exists(psp) else None
    push = push_status.get("push") if push_status else store.push_status_today()
    daily = {
        "updatedAt": bj_now().strftime("%Y-%m-%d %H:%M"),
        "summary": summary, "stats": st, "incidents": incidents,
        "cves": cves, "push": push, "logs": run_log_lines(),
    }
    with open(os.path.join(common.ROOT, "data", "daily.json"), "w", encoding="utf-8") as f:
        json.dump(daily, f, ensure_ascii=False, indent=2)
    log(f"日报已生成：{len(cves)} 条漏洞 / {len(incidents)} 个事件 / 归档 {st['archived']} 条")

    if not TOKEN:
        log("未设置 PUBLISH_TOKEN，跳过发布（可用 --no-publish 静默）", "WARN")
        return daily
    j, status = api_fetch("/api/publish/daily", CFG, TOKEN, method="POST", payload=daily)
    if status != 200 or not j.get("ok"):
        raise RuntimeError(f"发布失败 HTTP {status}: {j}")
    log(f"✓ 已发布到 Worker（KV）：{j}")
    store.log_run("发布", f"日报已发布 · {len(cves)} 漏洞 / {len(incidents)} 事件")
    return daily


if __name__ == "__main__":
    main()
