/**
 * 毒情日报 · Worker（鉴权 + 配置 + 静态托管）
 * 无数据库查询（不用 D1），账号与配置存 KV，会话为 HMAC 签名 Cookie（无状态验签）。
 *
 * 公开接口：GET /health、/api/status、/api/data/daily
 * 鉴权接口：/api/auth/login|logout|me|change-password
 * 配置接口：GET|PUT /api/config/:key（登录可读，owner 可写）
 * 操作接口：POST /api/actions/run（owner，记录日志 / 触发 GitHub Actions）
 * 静态页面：/（用户端播报台）、/admin（管理后台）
 */
import { PAGES } from "./assets.js";

const COOKIE = "vd_session";
// Cloudflare Workers 的 Web Crypto PBKDF2 迭代上限为 100000，超过会直接抛异常(1101)
const ITERATIONS = 100000;
const enc = new TextEncoder();

// ---------- 基础工具 ----------
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });

function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  s += "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function bytesToB64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// 恒定时间比较，防计时攻击
function ctEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmacHex(msg, secret) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(msg));
  return toHex(new Uint8Array(sig));
}

async function pbkdf2(password, saltBytes, iterations = ITERATIONS) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" }, key, 256
  );
  return toHex(new Uint8Array(bits));
}

function newSalt() { return crypto.getRandomValues(new Uint8Array(16)); }

function passwordStrong(p) {
  if (typeof p !== "string" || p.length < 10) return false;
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length;
  return kinds >= 3;
}

function parseCookies(header) {
  header = header || ""; // 无 Cookie 时 headers.get 返回 null，默认值不生效
  const out = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function clientIp(request) {
  return request.headers.get("CF-Connecting-IP") || request.headers.get("x-forwarded-for") || "unknown";
}

// ---------- Cookie 会话 ----------
async function signSession(user, version, role, days, secret) {
  const exp = Math.floor(Date.now() / 1000) + days * 86400;
  const payload = bytesToB64url(enc.encode(JSON.stringify({ u: user, v: version, r: role, exp })));
  const sig = await hmacHex(payload, secret);
  return `${payload}.${sig}`;
}

async function verifySession(request, env) {
  const raw = parseCookies(request.headers.get("cookie"))[COOKIE];
  if (!raw) return null;
  const dot = raw.lastIndexOf(".");
  if (dot < 1) return null;
  const payload = raw.slice(0, dot);
  const sig = raw.slice(dot + 1);
  if (!ctEqual(sig, await hmacHex(payload, env.JWT_SECRET))) return null;

  let claim;
  try {
    claim = JSON.parse(new TextDecoder().decode(b64urlToBytes(payload)));
  } catch {
    return null;
  }
  if (!claim.u || !claim.v || claim.exp < Math.floor(Date.now() / 1000)) return null;

  const acct = await env.AUTH.get(`admin:${claim.u}`, "json");
  if (!acct) return null;
  // version 不一致 = 密码已改/账号已禁用，旧 Cookie 立即失效
  if (acct.version !== claim.v || acct.disabled) return null;
  return { user: acct.user, role: acct.role, version: acct.version };
}

function setCookieHeader(request, value, days, clear = false) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  if (clear) return `${COOKIE}=; HttpOnly${secure}; SameSite=Strict; Path=/; Max-Age=0`;
  return `${COOKIE}=${value}; HttpOnly${secure}; SameSite=Strict; Path=/; Max-Age=${days * 86400}`;
}

// ---------- 限流 ----------
async function rateLimited(env, ip) {
  const key = `rl:${ip}`;
  const rec = await env.AUTH.get(key, "json");
  const now = Date.now();
  if (rec && rec.until > now) return { limited: true, until: rec.until };
  return { limited: false, rec, key };
}
async function recordFail(env, ip, rec, key, maxFails, lockMinutes) {
  const now = Date.now();
  const count = (rec && rec.until > now ? rec.count : 0) + 1;
  if (count >= maxFails) {
    await env.AUTH.put(key, JSON.stringify({ count, until: now + lockMinutes * 60000 }),
      { expirationTtl: lockMinutes * 60 + 60 });
    return count;
  }
  await env.AUTH.put(key, JSON.stringify({ count, until: 0 }), { expirationTtl: 900 });
  return count;
}
async function clearFails(env, ip) { await env.AUTH.delete(`rl:${ip}`); }

// ---------- 账号 ----------
async function findInitialized(env) { return (await env.AUTH.get("meta:initialized")) === "1"; }
async function ensureFirstAdmin(env, password) {
  if (await findInitialized(env)) return false;
  if (!env.ADMIN_INIT_PASSWORD || !ctEqual(password, env.ADMIN_INIT_PASSWORD)) {
    throw Object.assign(new Error("FIRST_RUN"), { firstRun: true });
  }
  const salt = newSalt();
  const hash = await pbkdf2(password, salt);
  const acct = { user: "admin", salt: bytesToB64url(salt), hash, version: 1, role: "owner" };
  await env.AUTH.put("admin:admin", JSON.stringify(acct));
  await env.AUTH.put("meta:admins", JSON.stringify(["admin"]));
  await env.AUTH.put("meta:initialized", "1");
  return true;
}
async function authenticate(env, user, password) {
  const acct = await env.AUTH.get(`admin:${user}`, "json");
  if (!acct || acct.disabled) return null;
  const hash = await pbkdf2(password, b64urlToBytes(acct.salt));
  return ctEqual(hash, acct.hash) ? acct : null;
}

// ---------- 内置默认配置（未保存前返回，saved=false） ----------
const DEFAULTS = {
  sources: [
    { id: "s1", name: "Microsoft MSRC", kind: "cvrf", domain: "msrc.microsoft.com", tier: "一手", last: "", on: true },
    { id: "s2", name: "CISA KEV", kind: "json", domain: "cisa.gov", tier: "一手", last: "", on: true },
    { id: "s3", name: "NVD", kind: "json", domain: "nvd.nist.gov", tier: "一手", last: "", on: true },
    { id: "s4", name: "微步在线情报中心", kind: "html", domain: "x.threatbook.com", tier: "准官方", last: "", on: true },
    { id: "s5", name: "长亭漏洞库", kind: "html", domain: "stack.chaitin.com", tier: "准官方", last: "", on: true },
    { id: "s6", name: "阿里云高危漏洞库", kind: "html", domain: "avd.aliyun.com", tier: "准官方", last: "", on: true },
    { id: "s7", name: "斗象漏洞情报中心", kind: "json", domain: "vip.tophant.com", tier: "准官方", last: "", on: true },
    { id: "s8", name: "Palo Alto / Fortinet", kind: "rss", domain: "security.paloaltonetworks.com", tier: "一手", last: "", on: true },
    { id: "s9", name: "FreeBuf / 安全客", kind: "opml", domain: "freebuf.com", tier: "媒体", last: "", on: true },
    { id: "s10", name: "BleepingComputer", kind: "rss", domain: "bleepingcomputer.com", tier: "媒体", last: "", on: false },
    { id: "s11", name: "安全公众号（wechat2rss）", kind: "opml", domain: "rsshub.app", tier: "媒体", last: "", on: false },
  ],
  targets: [
    { id: "t1", name: "工作室企微群", type: "wecom", addr: "https://qyapi.weixin.qq.com/...key=****a1", at: "所有人", secret: "", on: false },
    { id: "t2", name: "安全运营群（飞书）", type: "feishu", addr: "https://open.feishu.cn/...hook/****b2", at: "张工", secret: "", on: false },
    { id: "t3", name: "我的邮箱", type: "email", addr: "ops@example.com", at: "", secret: "", on: false },
    { id: "t4", name: "我的微信（Server酱）", type: "serverchan", addr: "SCT****d4", at: "", secret: "", on: false },
    { id: "t5", name: "个人微信（OpenClaw）", type: "openclaw", addr: "http://127.0.0.1:5300", at: "文件传输助手", secret: "", on: false },
  ],
  ai: {
    apiUrl: "https://api.moonshot.cn/v1/chat/completions", model: "kimi-k3",
    days: 5, maxItems: 30, webSearch: false, degrade: "keep", apiKeySet: false,
  },
  cron: {
    collect: "0 */4 * * *", push: "35 0 * * *",
    retention: "365 天 · 每源最多 3000 条 · 超限自动清理 + VACUUM",
  },
  opml: { mode: "url", url: "", file: "rss/CustomRSS.opml" },
  logs: [],
};
const CONFIG_KEYS = new Set(["sources", "targets", "ai", "cron", "opml", "logs"]);
const WRITABLE_KEYS = new Set(["sources", "targets", "ai", "cron", "opml"]);

// 地址掩码：除邮箱外，含 Webhook / Token 的地址只回显前后片段
function maskAddr(addr, type) {
  const s = String(addr || "");
  if (!s) return "";
  if (type === "email" || s.includes("****")) return s;
  if (s.length <= 12) return s.slice(0, 4) + "****";
  return s.slice(0, Math.min(28, Math.floor(s.length * 0.6))) + "****" + s.slice(-4);
}
function publicTargets(list) {
  return (Array.isArray(list) ? list : []).map((t) => ({
    ...t, addr: maskAddr(t.addr, t.type), secret: t.secret ? "已配置" : "",
  }));
}
function publicAi(a) {
  const out = { ...(a || {}) };
  delete out.apiKey;
  out.apiKeySet = !!a?.apiKeySet;
  return out;
}
// 前端回传掩码时保留 KV 里的真实值，避免编辑一次就把密钥洗掉
async function mergeTargets(env, incoming) {
  const old = (await env.AUTH.get("cfg:targets", "json")) || DEFAULTS.targets;
  const byId = new Map((Array.isArray(old) ? old : []).map((t) => [String(t.id), t]));
  return (Array.isArray(incoming) ? incoming : []).map((t) => {
    const o = byId.get(String(t.id)) || {};
    let addr = String(t.addr || "");
    if (!addr || addr.includes("****")) addr = o.addr || "";
    let secret = String(t.secret || "");
    if (!secret || secret === "已配置") secret = o.secret || "";
    return { ...t, addr, secret };
  });
}

// ---------- 运行日志 ----------
function bjTime(ts) {
  return new Date(ts + 8 * 3600 * 1000).toISOString().slice(0, 16).replace("T", " ").slice(5);
}
async function appendLog(env, stage, detail, status = "ok") {
  const list = (await env.AUTH.get("cfg:logs", "json")) || [];
  list.push({ at: bjTime(Date.now()), stage, detail: String(detail).slice(0, 300), status, label: status === "fail" ? "失败" : status === "warn" ? "警告" : "成功" });
  const trimmed = list.slice(-80);
  await env.AUTH.put("cfg:logs", JSON.stringify(trimmed));
  return trimmed;
}

// ---------- 状态计算（纯计算 + 一次 KV 读，无 SQL） ----------
function cronFromKv(cfg) {
  const c = cfg || DEFAULTS.cron;
  return { collect: c.collect || DEFAULTS.cron.collect, push: c.push || DEFAULTS.cron.push };
}
async function statusPayload(env) {
  const cfg = await env.AUTH.get("cfg:cron", "json");
  const { collect, push } = cronFromKv(cfg);
  const now = Date.now();
  // collect: 每 4 小时 UTC 整点；push: UTC 00:35（北京 08:35）
  const step = 4 * 3600 * 1000;
  const nextCollectTs = Math.ceil(now / step) * step;
  const d = new Date(now);
  const utcMidnight = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 0, 35, 0);
  let nextPushTs = utcMidnight;
  if (nextPushTs <= now) nextPushTs += 86400000;
  return {
    ok: true, service: "virus-daily", kv: !!env.AUTH, d1: false,
    collectCron: collect, pushCron: push,
    nextCollect: bjTime(nextCollectTs), nextPush: bjTime(nextPushTs),
    serverTime: bjTime(now), saved: !!cfg,
  };
}

// ---------- GitHub Actions 触发（可选） ----------
async function triggerActions(env, action) {
  if (!env.GH_TOKEN || !env.GH_REPO) return { ok: false, msg: "未配置 GH_TOKEN / GH_REPO，本次仅记录操作日志，未触发流水线" };
  const wf = action === "push" ? (env.PUSH_WORKFLOW_FILE || "push.yml") : env.WORKFLOW_FILE || "daily.yml";
  const resp = await fetch(
    `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/${wf}/dispatches`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${env.GH_TOKEN}`,
        accept: "application/vnd.github+json",
        "user-agent": "virus-daily-auth",
        "content-type": "application/json",
      },
      body: JSON.stringify({ ref: "main", inputs: { action: action || "collect" } }),
    }
  );
  return resp.status === 204
    ? { ok: true, msg: "已触发 GitHub Actions" }
    : { ok: false, msg: `触发失败 HTTP ${resp.status}` };
}

// ---------- 静态页面 ----------
const PAGE_ROUTES = {
  "/": "index", "/index.html": "index", "/front": "index", "/front.html": "index",
  "/admin": "admin", "/admin/": "admin", "/admin.html": "admin",
};
function htmlResponse(name, method) {
  const body = PAGES[name];
  if (!body) return json({ ok: false, error: "页面未构建，请先运行 node build.mjs" }, 500);
  return new Response(method === "HEAD" ? null : body, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "public, max-age=60",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  });
}

// ---------- 路由 ----------
export default {
  // CF Cron 定时触发：UTC 整点跑采集，UTC 00:35 跑推送。
  // GitHub Actions 自带 schedule 在高峰期会被跳过，这里用 CF 的定时器兜底。
  async scheduled(controller, env, ctx) {
    const now = new Date();
    const utcHour = now.getUTCHours();
    const utcMin = now.getUTCMinutes();
    // 00:35 的 cron 触发推送；其余整点触发采集
    const action = (utcHour === 0 && utcMin >= 35) ? "push" : "collect";
    const label = action === "push" ? "CF定时·推送" : "CF定时·采集";
    // CF scheduled handler 必须用 waitUntil 包住异步操作，否则 handler 返回后 fetch/KV 写入会被提前取消
    ctx.waitUntil((async () => {
      try {
        const r = await triggerActions(env, action);
        await appendLog(env, "定时", `${label} · ${r.msg}`, r.ok ? "ok" : "warn");
      } catch (e) {
        await appendLog(env, "定时", `${label} 异常：${String(e?.message || e).slice(0, 120)}`, "fail");
      }
    })());
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const days = Number(env.SESSION_DAYS || 7);
    const maxFails = Number(env.MAX_FAILS || 5);
    const lockMinutes = Number(env.LOCK_MINUTES || 15);

    if (!env.JWT_SECRET) return json({ ok: false, error: "服务端未配置 JWT_SECRET" }, 500);

    // 采集流水线拉取完整配置（含真实密钥，仅 PUBLISH_TOKEN 可用）
    if (path === "/api/config/export" && method === "GET") {
      if (!env.PUBLISH_TOKEN || !ctEqual(String(request.headers.get("x-publish-token") || ""), env.PUBLISH_TOKEN)) {
        return json({ ok: false, error: "发布令牌无效或未配置 PUBLISH_TOKEN" }, 401);
      }
      const config = {};
      for (const key of ["sources", "targets", "ai", "cron", "opml"]) {
        config[key] = (await env.AUTH.get(`cfg:${key}`, "json")) ?? DEFAULTS[key];
      }
      // AI Key 单独存 secret:ai_key，仅导出给服务端流水线（浏览器 GET /api/config/ai 已脱敏）
      config.ai = { ...config.ai, apiKey: (await env.AUTH.get("secret:ai_key")) || "" };
      return json({ ok: true, config, note: "含明文密钥，仅供服务端流水线使用" });
    }

    // 采集流水线发布日报（不走浏览器会话，用独立 PUBLISH_TOKEN）
    if (path === "/api/publish/daily" && method === "POST") {
      if (!env.PUBLISH_TOKEN || !ctEqual(String(request.headers.get("x-publish-token") || ""), env.PUBLISH_TOKEN)) {
        return json({ ok: false, error: "发布令牌无效或未配置 PUBLISH_TOKEN" }, 401);
      }
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "请求格式错误" }, 400); }
      if (!body || typeof body !== "object" || Array.isArray(body)) return json({ ok: false, error: "日报数据必须是对象" }, 400);
      if (JSON.stringify(body).length > 900_000) return json({ ok: false, error: "日报数据超过 900KB 上限" }, 413);
      const data = {
        updatedAt: String(body.updatedAt || bjTime(Date.now()) + " (北京时间)"),
        summary: body.summary || {}, stats: body.stats || {},
        incidents: Array.isArray(body.incidents) ? body.incidents : [],
        cves: Array.isArray(body.cves) ? body.cves : [],
        push: Array.isArray(body.push) ? body.push : [],
        logs: Array.isArray(body.logs) ? body.logs.slice(0, 40) : [],
      };
      await env.AUTH.put("cfg:daily", JSON.stringify(data));
      await appendLog(env, "采集", `日报数据已发布 · ${data.cves.length} 条漏洞 / ${data.incidents.length} 个事件`);
      return json({ ok: true, msg: "日报已发布到 KV", cves: data.cves.length, incidents: data.incidents.length });
    }

    // 推送日志回传（流水线 PUBLISH_TOKEN）：环形缓冲 100 条，供管理端「日志」按钮查看
    if (path === "/api/publish/pushlog" && method === "POST") {
      if (!env.PUBLISH_TOKEN || !ctEqual(String(request.headers.get("x-publish-token") || ""), env.PUBLISH_TOKEN)) {
        return json({ ok: false, error: "发布令牌无效或未配置 PUBLISH_TOKEN" }, 401);
      }
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "请求格式错误" }, 400); }
      if (!body || typeof body !== "object" || Array.isArray(body)) return json({ ok: false, error: "日志数据必须是对象" }, 400);
      const rec = {
        at: String(body.at || bjTime(Date.now())),
        name: String(body.name || "").slice(0, 80),
        channel: String(body.channel || "").slice(0, 20),
        mode: String(body.mode || "").slice(0, 10),
        status: body.status === "fail" ? "fail" : "ok",
        detail: String(body.detail || "").slice(0, 300),
      };
      if (!rec.name) return json({ ok: false, error: "缺少 name" }, 400);
      const list = (await env.AUTH.get("cfg:pushlog", "json")) || [];
      list.push(rec);
      await env.AUTH.put("cfg:pushlog", JSON.stringify(list.slice(-100)));
      return json({ ok: true, msg: "推送日志已记录" });
    }

    // AI 研判兜底（流水线 PUBLISH_TOKEN）：管理端/环境变量都没配 AI 时走 Workers AI
    if (path === "/api/publish/ai-summary" && method === "POST") {
      if (!env.PUBLISH_TOKEN || !ctEqual(String(request.headers.get("x-publish-token") || ""), env.PUBLISH_TOKEN)) {
        return json({ ok: false, error: "发布令牌无效或未配置 PUBLISH_TOKEN" }, 401);
      }
      if (!env.AI) return json({ ok: false, error: "Worker 未绑定 Workers AI" }, 503);
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "请求格式错误" }, 400); }
      const items = Array.isArray(body?.items) ? body.items.slice(0, 20) : [];
      if (!items.length) return json({ ok: false, error: "缺少 items" }, 400);
      const content =
        "你是 Windows 病毒与漏洞情报分析师。基于以下候选情报，输出 250-350 字中文风险研判，" +
        "按「在野利用 → 严重 → 高危 → 中危」排序，指出最应优先处置的 2-3 个漏洞/事件与处置建议，不要编造未给出的信息：\n" +
        items.map((t, i) => `${i + 1}. ${String(t).slice(0, 130)}`).join("\n");
      try {
        const result = await env.AI.run("@cf/qwen/qwen2.5-coder-32b-instruct", {
          messages: [{ role: "user", content }],
          max_tokens: 700,
          temperature: 0.3,
        });
        const text = String(result?.response || "").trim();
        if (!text) return json({ ok: false, error: "AI 返回空内容" }, 502);
        return json({ ok: true, model: "@cf/qwen/qwen2.5-coder-32b-instruct", text });
      } catch (e) {
        return json({ ok: false, error: "AI 调用失败：" + String(e?.message || e).slice(0, 200) }, 502);
      }
    }

    if (path === "/health") return json({ ok: true, service: "virus-daily-auth", kv: !!env.AUTH, d1: false });
    if (path === "/favicon.ico") return new Response(null, { status: 204 });
    if (path === "/api/status" && (method === "GET" || method === "HEAD")) return json(await statusPayload(env));
    if (path === "/api/data/daily" && (method === "GET" || method === "HEAD")) {
      const val = await env.AUTH.get("cfg:daily", "json");
      return json({ ok: true, data: val ?? null, updated: !!val });
    }

    // 推送发送记录（登录可读；?name= 按目标名过滤，最新在前）
    if (path === "/api/pushlog" && method === "GET") {
      const s = await verifySession(request, env);
      if (!s) return json({ ok: false, error: "未登录" }, 401);
      const all = (await env.AUTH.get("cfg:pushlog", "json")) || [];
      const name = url.searchParams.get("name") || "";
      const rows = (name ? all.filter((r) => r.name === name) : all).slice(-100).reverse();
      return json({ ok: true, rows });
    }

    // 登录
    if (path === "/api/auth/login" && method === "POST") {
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "请求格式错误" }, 400); }
      const user = String(body.user || "").trim();
      const password = String(body.password || "");
      const ip = clientIp(request);

      const rl = await rateLimited(env, ip);
      if (rl.limited) {
        const mins = Math.ceil((rl.until - Date.now()) / 60000);
        return json({ ok: false, error: `尝试过多，请 ${mins} 分钟后再试` }, 429);
      }

      let acct, justInitialized = false;
      try {
        if (!(await findInitialized(env))) {
          if (user !== "admin") throw Object.assign(new Error("FIRST_RUN"), { firstRun: true });
          await ensureFirstAdmin(env, password);
          justInitialized = true;
          acct = await env.AUTH.get("admin:admin", "json");
        } else {
          acct = await authenticate(env, user, password);
        }
      } catch (e) {
        if (e.firstRun) {
          return json({
            ok: false,
            error: "首次使用：请先用环境变量 ADMIN_INIT_PASSWORD 设置的初始密码登录 admin",
            firstRun: true,
          }, 401);
        }
        throw e;
      }

      if (!acct) {
        const n = await recordFail(env, ip, rl.rec, rl.key, maxFails, lockMinutes);
        return json({ ok: false, error: "账号或密码错误", left: Math.max(0, maxFails - n) }, 401);
      }

      await clearFails(env, ip);
      const session = await signSession(acct.user, acct.version, acct.role, days, env.JWT_SECRET);
      await appendLog(env, "鉴权", `${acct.user} 登录成功（${acct.role}）`);
      return json(
        { ok: true, user: acct.user, role: acct.role, firstLogin: justInitialized },
        200,
        { "set-cookie": setCookieHeader(request, session, days) }
      );
    }

    if (path === "/api/auth/logout" && method === "POST") {
      return json({ ok: true }, 200, { "set-cookie": setCookieHeader(request, "", days, true) });
    }
    if (path === "/api/auth/me" && method === "GET") {
      const s = await verifySession(request, env);
      if (!s) return json({ ok: false, error: "未登录或会话已失效" }, 401);
      return json({ ok: true, ...s });
    }
    if (path === "/api/auth/change-password" && method === "POST") {
      const s = await verifySession(request, env);
      if (!s) return json({ ok: false, error: "会话已失效，请重新登录" }, 401);
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "请求格式错误" }, 400); }
      const oldPwd = String(body.oldPassword || "");
      const newPwd = String(body.newPassword || "");
      const confirm = String(body.confirmPassword || "");

      if (newPwd !== confirm) return json({ ok: false, error: "两次输入的新密码不一致" }, 400);
      if (!passwordStrong(newPwd)) return json({ ok: false, error: "新密码需≥10位，且包含大小写字母/数字/符号中至少3类" }, 400);
      const acct = await env.AUTH.get(`admin:${s.user}`, "json");
      const oldHash = await pbkdf2(oldPwd, b64urlToBytes(acct.salt));
      if (!ctEqual(oldHash, acct.hash)) return json({ ok: false, error: "当前密码不正确" }, 403);

      const salt = newSalt();
      acct.salt = bytesToB64url(salt);
      acct.hash = await pbkdf2(newPwd, salt);
      acct.version = (acct.version || 1) + 1; // 旧 Cookie 立即失效
      acct.passwordChangedAt = new Date().toISOString();
      await env.AUTH.put(`admin:${acct.user}`, JSON.stringify(acct));
      await appendLog(env, "鉴权", `${s.user} 修改密码，会话 version → ${acct.version}`);

      return json({ ok: true, msg: "密码已修改，请用新密码重新登录" }, 200,
        { "set-cookie": setCookieHeader(request, "", days, true) });
    }

    // 读配置（登录即可；密钥脱敏）
    if (path.startsWith("/api/config/") && method === "GET") {
      const s = await verifySession(request, env);
      if (!s) return json({ ok: false, error: "未登录" }, 401);
      const key = decodeURIComponent(path.slice("/api/config/".length));
      if (!CONFIG_KEYS.has(key)) return json({ ok: false, error: "未知配置键" }, 400);
      const val = await env.AUTH.get(`cfg:${key}`, "json");
      const saved = val !== null;
      let value = val ?? (DEFAULTS[key] ?? (key === "logs" ? [] : {}));
      if (key === "targets") value = publicTargets(value);
      if (key === "ai") value = publicAi(value);
      return json({ ok: true, key, value, saved, role: s.role });
    }

    // 写配置（仅 owner；logs / daily 由流水线写，前端不可写）
    if (path.startsWith("/api/config/") && method === "PUT") {
      const s = await verifySession(request, env);
      if (!s) return json({ ok: false, error: "未登录" }, 401);
      if (s.role !== "owner") return json({ ok: false, error: "只读账号无权修改" }, 403);
      const key = decodeURIComponent(path.slice("/api/config/".length));
      if (!WRITABLE_KEYS.has(key)) return json({ ok: false, error: "该配置键不允许从前端写入" }, 403);
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "请求格式错误" }, 400); }
      let value = body.value ?? body;
      if (key === "targets") value = await mergeTargets(env, value);
      if (key === "ai") {
        if (typeof value.apiKey === "string" && value.apiKey) {
          await env.AUTH.put("secret:ai_key", value.apiKey);
          value.apiKeySet = true;
        }
        delete value.apiKey;
      }
      await env.AUTH.put(`cfg:${key}`, JSON.stringify(value));
      return json({ ok: true, msg: "配置已保存（Workers KV）" });
    }

    // 触发采集/推送/重发（仅 owner），总是先留痕
    if (path === "/api/actions/run" && method === "POST") {
      const s = await verifySession(request, env);
      if (!s) return json({ ok: false, error: "未登录" }, 401);
      if (s.role !== "owner") return json({ ok: false, error: "只读账号无权触发" }, 403);
      let body;
      try { body = await request.json(); } catch { return json({ ok: false, error: "请求格式错误" }, 400); }
      const action = String(body.action || "collect");
      const allowed = new Set(["collect", "push", "ai", "dispatch", "retry", "test"]);
      if (!allowed.has(action)) return json({ ok: false, error: "未知操作" }, 400);
      const label = { collect: "立即采集", push: "生成并推送日报", ai: "试跑研判", dispatch: "手动触发", retry: "失败重发", test: "推送测试" }[action];
      const t = await triggerActions(env, action);
      const suffix = t.ok ? "已触发 GitHub Actions" : `${t.msg}（仅记录操作，不代表已实际执行）`;
      await appendLog(env, "操作",
        `${label}${body.name ? " · " + String(body.name).slice(0, 60) : ""}（由 ${s.user} 发起）· ${suffix}`,
        t.ok ? "ok" : "warn");
      return json({ ok: true, action, msg: t.msg, triggered: t.ok, data: null });
    }

    // 静态页面（GET / HEAD）
    if ((method === "GET" || method === "HEAD") && PAGE_ROUTES[path]) {
      return htmlResponse(PAGE_ROUTES[path], method);
    }

    return json({ ok: false, error: "Not Found" }, 404);
  },
};
