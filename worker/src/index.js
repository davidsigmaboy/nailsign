// nailsign-api: тонкий сервер на Cloudflare Workers.
// Этап 1: выдача .mobileconfig и приём UDID. Пароли и данные Apple ID здесь НЕ обрабатываются.
// Ничего не пишем в логи и не храним.

const UDID_RE = /^[0-9A-Fa-f]{8}-?[0-9A-Fa-f]{16}$|^[0-9A-Fa-f]{40}$/;

function uuid() {
  return crypto.randomUUID().toUpperCase();
}

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function buildProfile(callbackUrl) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <dict>
    <key>URL</key>
    <string>${esc(callbackUrl)}</string>
    <key>DeviceAttributes</key>
    <array>
      <string>UDID</string>
      <string>PRODUCT</string>
      <string>VERSION</string>
    </array>
  </dict>
  <key>PayloadOrganization</key>
  <string>nailsign</string>
  <key>PayloadDisplayName</key>
  <string>nailsign: получение UDID</string>
  <key>PayloadDescription</key>
  <string>Передаёт nailsign только идентификатор устройства (UDID), модель и версию iOS.</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadUUID</key>
  <string>${uuid()}</string>
  <key>PayloadIdentifier</key>
  <string>app.nailsign.udid</string>
  <key>PayloadType</key>
  <string>Profile Service</string>
</dict>
</plist>
`;
}

// iOS присылает CMS-подпись, внутри которой лежит обычный XML plist. Достаём его по тексту.
export function parseDeviceAttributes(bytes) {
  const text = new TextDecoder("latin1").decode(bytes);
  const start = text.indexOf("<?xml");
  const end = text.indexOf("</plist>");
  if (start === -1 || end === -1) return null;
  const xml = text.slice(start, end + 8);
  const pick = (k) => {
    const m = xml.match(new RegExp(`<key>${k}</key>\\s*<string>([^<]*)</string>`));
    return m ? m[1] : "";
  };
  const udid = pick("UDID");
  if (!UDID_RE.test(udid)) return null;
  return { udid, product: pick("PRODUCT"), version: pick("VERSION") };
}

function cors(env, extra = {}) {
  return {
    "access-control-allow-origin": env.ALLOWED_ORIGIN || "*",
    "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
    "access-control-allow-headers": "*",
    "access-control-expose-headers": "*",
    ...extra,
  };
}

// --- CORS-прокси к Apple (формат isideload: <proxy_url><urlencoded original url>) ---
// Пропускаем ТОЛЬКО https и ТОЛЬКО перечисленные хосты, иначе Worker стал бы открытым прокси.
const APPLE_HOSTS = ["gsa.apple.com", "developerservices2.apple.com", "developer.apple.com", "idmsa.apple.com"];
const MAX_BODY = 2 * 1024 * 1024; // запросы к Apple маленькие; IPA через прокси не идёт
const STRIP_REQ = ["host", "origin", "referer", "cookie", "content-length", "connection", "accept-encoding", "x-forwarded-for", "x-real-ip"];

export function allowedHosts(env) {
  const extra = (env.ANISETTE_HOSTS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  return new Set([...APPLE_HOSTS, ...extra]);
}

export function resolveProxyTarget(pathname, env, allowWs = false) {
  // pathname вида /p/https%3A%2F%2Fgsa.apple.com%2F...
  let target;
  try {
    target = new URL(decodeURIComponent(pathname.slice("/p/".length)));
  } catch {
    return null;
  }
  if (target.protocol !== "https:" && !(allowWs && target.protocol === "wss:")) return null;
  if (target.username || target.password) return null;
  if (target.port && target.port !== "443") return null;
  if (!allowedHosts(env).has(target.hostname.toLowerCase())) return null;
  return target;
}

// Провижининг anisette идёт по WebSocket: браузер -> Worker -> anisette-сервер
async function handleWebSocket(request, env, target) {
  const upstreamUrl = target.toString().replace(/^wss:/, "https:");
  const resp = await fetch(upstreamUrl, { headers: { Upgrade: "websocket" } });
  const upstream = resp.webSocket;
  if (!upstream) return new Response("upstream refused websocket", { status: 502, headers: cors(env) });
  upstream.accept();
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  server.addEventListener("message", (e) => upstream.send(e.data));
  upstream.addEventListener("message", (e) => server.send(e.data));
  server.addEventListener("close", () => upstream.close());
  upstream.addEventListener("close", () => server.close());
  server.addEventListener("error", () => upstream.close());
  upstream.addEventListener("error", () => server.close());
  return new Response(null, { status: 101, webSocket: client });
}

async function handleProxy(request, env, url) {
  const origin = request.headers.get("origin");
  // Если задан ALLOWED_ORIGIN, чужие сайты не могут пользоваться прокси из браузера
  if (env.ALLOWED_ORIGIN && origin && origin !== env.ALLOWED_ORIGIN) {
    return new Response("forbidden origin", { status: 403, headers: cors(env) });
  }
  const isWs = (request.headers.get("upgrade") || "").toLowerCase() === "websocket";
  const target = resolveProxyTarget(url.pathname, env, isWs);
  // WebSocket разрешён только к anisette-серверам, не к хостам Apple
  if (isWs && target && !(env.ANISETTE_HOSTS || "").split(",").map((x) => x.trim().toLowerCase()).includes(target.hostname.toLowerCase())) {
    return new Response("host not allowed", { status: 403, headers: cors(env) });
  }
  if (isWs && target) return handleWebSocket(request, env, target);
  if (!target) return new Response("host not allowed", { status: 403, headers: cors(env) });

  const len = Number(request.headers.get("content-length") || 0);
  if (len > MAX_BODY) return new Response("body too large", { status: 413, headers: cors(env) });

  const headers = new Headers(request.headers);
  for (const h of STRIP_REQ) headers.delete(h);
  for (const h of [...headers.keys()]) if (h.startsWith("cf-") || h.startsWith("sec-")) headers.delete(h);

  const init = { method: request.method, headers, redirect: "manual" };
  if (!["GET", "HEAD"].includes(request.method)) init.body = await request.arrayBuffer();
  if (init.body && init.body.byteLength > MAX_BODY) return new Response("body too large", { status: 413, headers: cors(env) });

  const upstream = await fetch(target.toString(), init);
  const out = new Headers(upstream.headers);
  out.delete("set-cookie");
  for (const [k, v] of Object.entries(cors(env))) out.set(k, v);
  out.set("cache-control", "no-store");
  return new Response(upstream.body, { status: upstream.status, headers: out });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(env) });

    // 1) Профиль, который просит у iPhone его UDID
    if (url.pathname === "/udid.mobileconfig" && request.method === "GET") {
      return new Response(buildProfile(`${url.origin}/udid/callback`), {
        headers: {
          "content-type": "application/x-apple-aspen-config",
          "content-disposition": 'attachment; filename="nailsign-udid.mobileconfig"',
          "cache-control": "no-store",
        },
      });
    }

    // 2) iPhone присылает UDID сюда. Ответ обязан быть 301.
    if (url.pathname === "/udid/callback" && request.method === "POST") {
      const attrs = parseDeviceAttributes(new Uint8Array(await request.arrayBuffer()));
      const site = env.SITE_URL || "https://davidsigmaboy.github.io/nailsign/install.html";
      if (!attrs) return new Response("Не удалось прочитать UDID", { status: 400 });
      // UDID кладём во фрагмент (#...), он не уходит на сервер при открытии страницы и не попадает в логи
      const frag = new URLSearchParams(attrs).toString();
      return new Response(null, { status: 301, headers: { location: `${site}#${frag}`, "cache-control": "no-store" } });
    }

    // 3) Прокси к серверам Apple (для входа и Developer Services из браузера)
    if (url.pathname.startsWith("/p/")) return handleProxy(request, env, url);

    if (url.pathname === "/health") return new Response("ok", { headers: cors(env) });

    return new Response("nailsign-api", { status: 404, headers: cors(env) });
  },
};
