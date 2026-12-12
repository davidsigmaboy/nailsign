import worker, { parseDeviceAttributes, buildProfile, resolveProxyTarget } from "../src/index.js";
import assert from "node:assert/strict";

const env = { SITE_URL: "https://example.github.io/nailsign/install.html" };

// Имитация ответа iOS: бинарный мусор CMS вокруг XML plist
const plist = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>PRODUCT</key><string>iPhone15,2</string>
<key>UDID</key><string>00008120-001A2B3C4D5E6F78</string>
<key>VERSION</key><string>22B83</string></dict></plist>`;
const body = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0xff, 0x06, 0x09]), Buffer.from(plist), Buffer.from([0xde, 0xad, 0xbe, 0xef])]);

const a = parseDeviceAttributes(body);
assert.equal(a.udid, "00008120-001A2B3C4D5E6F78");
assert.equal(a.product, "iPhone15,2");

// плохой UDID отклоняется
assert.equal(parseDeviceAttributes(Buffer.from(plist.replace("00008120-001A2B3C4D5E6F78", "<bad>x"))), null);

// профиль
const r1 = await worker.fetch(new Request("https://api.test/udid.mobileconfig"), env);
assert.equal(r1.headers.get("content-type"), "application/x-apple-aspen-config");
const p = await r1.text();
assert.match(p, /https:\/\/api\.test\/udid\/callback/);
assert.match(p, /Profile Service/);

// колбэк: 301 и UDID во фрагменте
const r2 = await worker.fetch(new Request("https://api.test/udid/callback", { method: "POST", body }), env);
assert.equal(r2.status, 301);
const loc = r2.headers.get("location");
assert.ok(loc.startsWith(env.SITE_URL + "#"));
assert.ok(loc.includes("udid=00008120-001A2B3C4D5E6F78"));

// мусор -> 400
const r3 = await worker.fetch(new Request("https://api.test/udid/callback", { method: "POST", body: "hello" }), env);
assert.equal(r3.status, 400);

// ---------- прокси ----------
const penv = { ALLOWED_ORIGIN: "https://davidsigmaboy.github.io", ANISETTE_HOSTS: "ani.example.org" };
const enc = (u) => "/p/" + encodeURIComponent(u);

// разрешённые
assert.ok(resolveProxyTarget(enc("https://gsa.apple.com/grandslam/GsService2/lookup"), penv));
assert.ok(resolveProxyTarget(enc("https://developerservices2.apple.com/services/QH65B2/listTeams.action"), penv));
assert.ok(resolveProxyTarget(enc("https://ani.example.org/v3/client_info"), penv));

// запрещённые: чужие хосты и обходные трюки
for (const bad of [
  "https://evil.com/",
  "https://gsa.apple.com.evil.com/",
  "https://evil.com/?https://gsa.apple.com/",
  "https://gsa.apple.com@evil.com/",
  "https://user:pw@gsa.apple.com/",
  "http://gsa.apple.com/",
  "https://gsa.apple.com:8443/",
  "https://169.254.169.254/latest/meta-data",
  "https://localhost/",
]) assert.equal(resolveProxyTarget(enc(bad), penv), null, "must block " + bad);
assert.equal(resolveProxyTarget("/p/not-a-url", penv), null);

// wss разрешён только когда запрошен WebSocket
assert.equal(resolveProxyTarget(enc("wss://ani.example.org/v3/provisioning_session"), penv), null);
assert.ok(resolveProxyTarget(enc("wss://ani.example.org/v3/provisioning_session"), penv, true));
assert.equal(resolveProxyTarget(enc("wss://evil.com/x"), penv, true), null);

// WebSocket к хосту Apple (не anisette) запрещён
const rWsApple = await worker.fetch(new Request("https://api.test" + enc("wss://gsa.apple.com/x"), { headers: { upgrade: "websocket" } }), penv);
assert.equal(rWsApple.status, 403);

// чужой Origin отклоняется
const rBad = await worker.fetch(new Request("https://api.test" + enc("https://gsa.apple.com/x"), { headers: { origin: "https://evil.com" } }), penv);
assert.equal(rBad.status, 403);

// чужой хост -> 403
const rHost = await worker.fetch(new Request("https://api.test" + enc("https://evil.com/")), penv);
assert.equal(rHost.status, 403);

// preflight
const rPre = await worker.fetch(new Request("https://api.test" + enc("https://gsa.apple.com/x"), { method: "OPTIONS" }), penv);
assert.equal(rPre.status, 204);
assert.equal(rPre.headers.get("access-control-allow-headers"), "*");

// проброс: подменяем fetch и проверяем, что ушло и что вернулось
let seen;
const realFetch = globalThis.fetch;
globalThis.fetch = async (u, init) => { seen = { u, init }; return new Response("<plist/>", { status: 200, headers: { "content-type": "text/x-xml-plist", "set-cookie": "a=b" } }); };
const rOk = await worker.fetch(new Request("https://api.test" + enc("https://gsa.apple.com/grandslam/GsService2"), {
  method: "POST", body: "payload", headers: { origin: "https://davidsigmaboy.github.io", cookie: "secret=1", "x-apple-i-md": "abc" },
}), penv);
globalThis.fetch = realFetch;
assert.equal(rOk.status, 200);
assert.equal(await rOk.text(), "<plist/>");
assert.equal(seen.u, "https://gsa.apple.com/grandslam/GsService2");
assert.equal(seen.init.method, "POST");
assert.equal(seen.init.headers.get("x-apple-i-md"), "abc");   // заголовки anisette доходят
assert.equal(seen.init.headers.get("cookie"), null);          // куки не пересылаются
assert.equal(seen.init.headers.get("origin"), null);
assert.equal(rOk.headers.get("set-cookie"), null);
assert.equal(rOk.headers.get("access-control-allow-origin"), "https://davidsigmaboy.github.io");

// ---------- хранилище IPA и manifest ----------
import { buildManifest } from "../src/index.js";
const store = new Map();
const kv = {
  async put(k, v) { store.set(k, typeof v === "string" ? Buffer.from(v) : Buffer.from(v)); },
  async get(k, opt) {
    const b = store.get(k); if (!b) return null;
    if (opt?.type === "json") return JSON.parse(b.toString());
    if (opt?.type === "stream") return new Blob([b]).stream();
    return b.toString();
  },
};
const pending = [];
const ctx = { waitUntil: (p) => pending.push(p) };
const kenv = { IPA: kv, ALLOWED_ORIGIN: "https://davidsigmaboy.github.io" };
const id = "0123456789abcdef0123456789abcdef";
const goodOrigin = { origin: "https://davidsigmaboy.github.io" };

const c0 = Buffer.from("AAAA"), c1 = Buffer.from("BBBBBB");
for (const [n, c] of [[0, c0], [1, c1]]) {
  const r = await worker.fetch(new Request(`https://api.test/ipa/${id}/${n}`, { method: "PUT", body: c, headers: goodOrigin }), kenv, ctx);
  assert.equal(r.status, 200);
}
// чужой origin нельзя
const rb = await worker.fetch(new Request(`https://api.test/ipa/${id}/0`, { method: "PUT", body: c0, headers: { origin: "https://evil.com" } }), kenv, ctx);
assert.equal(rb.status, 403);
// плохой id
const ri = await worker.fetch(new Request(`https://api.test/ipa/../x/0`, { method: "PUT", body: c0 }), kenv, ctx);
assert.notEqual(ri.status, 200);

// до done скачать нельзя
assert.equal((await worker.fetch(new Request(`https://api.test/ipa/${id}.ipa`), kenv, ctx)).status, 404);

// плохие метаданные
const rm = await worker.fetch(new Request(`https://api.test/ipa/${id}/done`, { method: "POST", headers: goodOrigin, body: JSON.stringify({ size: 10, chunks: 2, bundleId: "<x>", version: "1", title: "t" }) }), kenv, ctx);
assert.equal(rm.status, 400);

const rd = await worker.fetch(new Request(`https://api.test/ipa/${id}/done`, { method: "POST", headers: goodOrigin, body: JSON.stringify({ size: 10, chunks: 2, bundleId: "com.nailsign.app.TEAM1", version: "1.2", title: "nail & sign" }) }), kenv, ctx);
assert.equal(rd.status, 200);
assert.equal((await rd.json()).manifest, `https://api.test/m/${id}.plist`);

// manifest
const rman = await worker.fetch(new Request(`https://api.test/m/${id}.plist`), kenv, ctx);
const man = await rman.text();
assert.match(man, new RegExp(`<string>https://api\\.test/ipa/${id}\\.ipa</string>`));
assert.match(man, /software-package/);
assert.match(man, /nail &amp; sign/);                // экранирование
assert.match(man, /com\.nailsign\.app\.TEAM1/);

// IPA = куски подряд, нужный Content-Length
const rip = await worker.fetch(new Request(`https://api.test/ipa/${id}.ipa`), kenv, ctx);
assert.equal(rip.headers.get("content-length"), "10");
assert.equal(Buffer.from(await rip.arrayBuffer()).toString(), "AAAABBBBBB");
await Promise.all(pending);
const rh = await worker.fetch(new Request(`https://api.test/ipa/${id}.ipa`, { method: "HEAD" }), kenv, ctx);
assert.equal(rh.status, 200);

// без хранилища -> 503
assert.equal((await worker.fetch(new Request(`https://api.test/ipa/${id}.ipa`), {}, ctx)).status, 503);

console.log("all worker tests passed");
