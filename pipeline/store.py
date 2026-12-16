"""SQLite 归档 + 推送幂等日志。纯标准库。"""
import os
import sqlite3
from datetime import timedelta

from common import ROOT, bj_now, log

DB_PATH = os.path.join(ROOT, "data", "cves.db")


def conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=20)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c


def init():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS items (
          id TEXT PRIMARY KEY, source TEXT, tier TEXT, title TEXT, link TEXT,
          published TEXT, summary TEXT, kev INTEGER DEFAULT 0, risk TEXT,
          created_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_items_created ON items(created_at);
        CREATE INDEX IF NOT EXISTS idx_items_source ON items(source);
        CREATE TABLE IF NOT EXISTS push_log (
          idem_key TEXT PRIMARY KEY, channel TEXT, target TEXT, at TEXT,
          status TEXT, detail TEXT
        );
        CREATE TABLE IF NOT EXISTS run_log (
          at TEXT, stage TEXT, detail TEXT, status TEXT
        );
        """)


def insert_items(items, retention_days=365, max_per_source=3000):
    """唯一键去重，返回本次新增条目。"""
    now = bj_now().isoformat(timespec="seconds")
    new = []
    with conn() as c:
        for it in items:
            cur = c.execute(
                "INSERT OR IGNORE INTO items(id,source,tier,title,link,published,summary,kev,risk,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (it["id"], it.get("source", ""), it.get("tier", ""), it.get("title", ""),
                 it.get("link", ""), it.get("published", ""), it.get("summary", ""),
                 1 if it.get("kev") else 0, it.get("risk", ""), now),
            )
            if cur.rowcount:
                new.append(it)
        cutoff = (bj_now() - timedelta(days=retention_days)).isoformat(timespec="seconds")
        c.execute("DELETE FROM items WHERE created_at < ?", (cutoff,))
        # 每源最多保留 N 条，避免 db 膨胀
        for row in c.execute("SELECT source, COUNT(*) n FROM items GROUP BY source HAVING n > ?", (max_per_source,)):
            c.execute("DELETE FROM items WHERE id IN (SELECT id FROM items WHERE source=? ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
                      (row["source"], max_per_source))
    return new


def stats():
    with conn() as c:
        total = c.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        cutoff = (bj_now() - timedelta(days=2)).isoformat(timespec="seconds")
        recent = c.execute("SELECT COUNT(*) FROM items WHERE created_at >= ?", (cutoff,)).fetchone()[0]
        sources = c.execute("SELECT COUNT(DISTINCT source) FROM items").fetchone()[0]
    return {"archived": total, "recent": recent, "sources": sources}


def recent_items(days=5, limit=200):
    cutoff = (bj_now() - timedelta(days=days)).isoformat(timespec="seconds")
    with conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM items WHERE created_at >= ? ORDER BY "
            "CASE risk WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, created_at DESC LIMIT ?",
            (cutoff, limit))]


def push_key(date_str, target):
    return f"{date_str}|{target.get('type', 'unknown')}|{target.get('id', '')}"


def already_pushed(key):
    with conn() as c:
        return c.execute("SELECT 1 FROM push_log WHERE idem_key=? AND status='ok'", (key,)).fetchone() is not None


def mark_push(key, channel, target, status, detail=""):
    with conn() as c:
        c.execute("INSERT OR REPLACE INTO push_log(idem_key,channel,target,at,status,detail) VALUES(?,?,?,?,?,?)",
                  (key, channel, target, bj_now().isoformat(timespec="seconds"), status, str(detail)[:300]))
        c.execute("INSERT INTO run_log(at,stage,detail,status) VALUES(?,?,?,?)",
                  (bj_now().isoformat(timespec="seconds"), "推送", f"{channel} {target} {detail}"[:300], status))


def push_status_today():
    d = bj_now().strftime("%Y-%m-%d")
    with conn() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM push_log WHERE idem_key LIKE ? ORDER BY at DESC", (d + "|%",))]
    icons = {"email": "📧", "wecom": "👥", "feishu": "🕊", "dingtalk": "🔔", "qq": "🐧",
             "telegram": "🛰", "serverchan": "💬", "pushplus": "🔊", "openclaw": "💬"}
    return [{"icon": icons.get(r["channel"], "📨"), "name": r["target"],
             "status": ("✓ " + r["at"][11:16]) if r["status"] == "ok" else "✗ 失败",
             "ok": r["status"] == "ok"} for r in rows]


def log_run(stage, detail, status="ok"):
    with conn() as c:
        c.execute("INSERT INTO run_log(at,stage,detail,status) VALUES(?,?,?,?)",
                  (bj_now().isoformat(timespec="seconds"), stage, str(detail)[:300], status))
