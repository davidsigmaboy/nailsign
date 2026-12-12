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
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    ...extra,
  };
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

    if (url.pathname === "/health") return new Response("ok", { headers: cors(env) });

    return new Response("nailsign-api", { status: 404, headers: cors(env) });
  },
};
