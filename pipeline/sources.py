"""信源适配：RSS/Atom、CISA KEV、MSRC Updates、NVD 2.0。纯标准库。"""
import re
import xml.etree.ElementTree as ET
from datetime import timedelta

from common import bj_now, http_fetch, log

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _date(s):
    if not s:
        return ""
    s = str(s).strip()
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    # RFC 822: Wed, 16 Dec 2026 08:00:00 +0800
    m = re.search(r"(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})", s)
    if m:
        months = dict(Jan="01", Feb="02", Mar="03", Apr="04", May="05", Jun="06",
                      Jul="07", Aug="08", Sep="09", Oct="10", Nov="11", Dec="12")
        return f"{m.group(3)}-{months.get(m.group(2), '01')}-{int(m.group(1)):02d}"
    return ""


def _text(node, *names):
    for n in names:
        try:
            el = node.find(n)
        except SyntaxError:  # 未注册命名空间前缀（如 dc:date）
            continue
        if el is not None and (el.text or "").strip():
            return el.text.strip()
    return ""


def _strip_html(s):
    return re.sub(r"<[^>]+>", " ", s or "").strip()


def _mk(source_id, name, tier, title, link, published, summary="", kev=False, risk=""):
    cve = CVE_RE.search(title + " " + summary)
    iid = cve.group(0).upper() if cve else (link or title)[:180]
    return {
        "id": f"{source_id}:{iid}", "title": (title or "").strip()[:300],
        "link": link or "", "published": _date(published), "source": name,
        "tier": tier, "summary": _strip_html(summary)[:600], "kev": kev, "risk": risk,
    }


def parse_rss(raw, source):
    root = ET.fromstring(raw)
    items = []
    ns = {"a": "http://www.w3.org/2005/Atom"}
    # RSS 2.0
    for node in root.findall(".//item"):
        link = _text(node, "link")
        if not link:
            le = node.find("link")
            if le is not None:
                link = le.attrib.get("href", "")
        items.append(_mk(source["id"], source["name"], source.get("tier", "媒体"),
                         _text(node, "title"), link,
                         _text(node, "pubDate", "dc:date", "published"),
                         _text(node, "description", "summary", "content:encoded")))
    # Atom
    if not items:
        for node in root.findall(".//a:entry", ns):
            le = node.find("a:link", ns)
            link = le.attrib.get("href", "") if le is not None else ""
            te = node.find("a:title", ns)
            if te is not None:
                title = (te.text or "").strip()
            se = node.find("a:summary", ns) or node.find("a:content", ns)
            summary = (se.text or "") if se is not None else ""
            de = node.find("a:published", ns) or node.find("a:updated", ns)
            published = (de.text or "") if de is not None else ""
            items.append(_mk(source["id"], source["name"], source.get("tier", "媒体"),
                             title, link, published, summary))
    return items


def parse_kev(raw, source):
    import json
    data = json.loads(raw)
    vulns = data.get("vulnerabilities", [])
    vulns = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)
    out = []
    for v in vulns[: int(source.get("_limit", 60))]:
        cve = v.get("cveID", "")
        title = f"{cve} · {v.get('vulnerabilityName', '')}（{v.get('vendorProject', '')} {v.get('product', '')}）"
        summary = f"{v.get('shortDescription', '')} 已列入 CISA KEV 在野利用清单；勒索软件利用：{v.get('knownRansomwareCampaignUse', 'Unknown')}；建议 {v.get('requiredAction', '按厂商指引修复')}（截止 {v.get('dueDate', '—')}）"
        out.append(_mk(source["id"], source["name"], source.get("tier", "一手"),
                       title, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                       v.get("dateAdded", ""), summary, kev=True, risk="critical"))
    return out


def parse_msrc_updates(raw, source):
    import json
    data = json.loads(raw)
    rows = sorted(data.get("value", []), key=lambda x: x.get("CurrentReleaseDate", ""), reverse=True)
    out = []
    for v in rows[: int(source.get("_limit", 30))]:
        title = v.get("DocumentTitle") or v.get("Alias") or ""
        sev = v.get("Severity") or ""
        out.append(_mk(source["id"], source["name"], source.get("tier", "一手"),
                       title + (f"（{sev}）" if sev else ""), v.get("CvrfUrl", ""),
                       v.get("CurrentReleaseDate", ""),
                       f"微软安全更新 {v.get('ID', '')}，初始发布 {v.get('InitialReleaseDate', '')[:10]}",
                       risk="high" if str(sev).lower() in ("critical", "important") else ""))
    return out


def parse_nvd(raw, source):
    import json
    data = json.loads(raw)
    out = []
    for v in data.get("vulnerabilities", [])[: int(source.get("_limit", 50))]:
        c = v.get("cve", {})
        desc = ""
        for d in c.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        metrics = c.get("metrics", {})
        score, sev = 0.0, ""
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV2"):
            if metrics.get(key):
                cd = metrics[key][0].get("cvssData", {})
                score = float(cd.get("baseScore") or 0)
                sev = str(cd.get("baseSeverity") or "").lower()
                break
        risk = "critical" if score >= 9 or sev == "critical" else "high" if score >= 7 or sev == "high" else "mid"
        out.append(_mk(source["id"], source["name"], source.get("tier", "一手"),
                       f"{c.get('id', '')} · {desc[:180]}",
                       f"https://nvd.nist.gov/vuln/detail/{c.get('id', '')}",
                       c.get("published", ""), desc, risk=risk))
    return out


PARSERS = {"rss": parse_rss, "kev": parse_kev, "msrc_updates": parse_msrc_updates, "nvd": parse_nvd}


def fetch_source(source, cfg, limit):
    url = source["url"]
    if source.get("parser") == "nvd":
        # NVD 默认按发布时间升序返回历史数据，显式框定近 7 天
        end = bj_now()
        start = end - timedelta(days=7)
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}pubStartDate={start:%Y-%m-%d}T00:00:00.000&pubEndDate={end:%Y-%m-%d}T23:59:59.000"
    s = dict(source, _limit=limit)
    raw, status = http_fetch(url, cfg, allowed_host=source.get("expected_domain"))
    parser = PARSERS.get(source.get("parser") or "rss")
    if not parser:
        raise ValueError(f"未知解析器 {source.get('parser')}")
    items = parser(raw, s)
    if not isinstance(items, list):
        raise ValueError("解析器未返回列表")
    log(f"✓ {source['name']} HTTP {status} · {len(raw)}B · {len(items)} 条")
    return items
