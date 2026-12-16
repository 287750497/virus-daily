/**
 * 把 ../site/*.html 打包成 src/assets.js，供 Worker 直接托管静态页面。
 * 用法：node build.mjs   （每次改完 site/ 页面后、deploy 前执行）
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const site = join(here, "..", "site");
const out = join(here, "src", "assets.js");

const files = { index: "index.html", admin: "admin.html" };
const pages = {};
for (const [name, file] of Object.entries(files)) {
  const html = readFileSync(join(site, file), "utf8");
  if (!html.includes("</html>")) throw new Error(`${file} 不是完整 HTML`);
  pages[name] = html;
  console.log(`[build] ${file} -> PAGES.${name} (${Buffer.byteLength(html)} bytes)`);
}
writeFileSync(out, `// 自动生成，请勿手改；由 build.mjs 从 site/ 生成\nexport const PAGES = ${JSON.stringify(pages)};\n`, "utf8");
console.log(`[build] 写入 ${out}`);
