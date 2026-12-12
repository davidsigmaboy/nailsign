import worker, { parseDeviceAttributes, buildProfile } from "../src/index.js";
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

console.log("all worker tests passed");
