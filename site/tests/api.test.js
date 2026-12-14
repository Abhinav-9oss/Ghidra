const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const siteRoot = path.resolve(__dirname, "..");
const previousSecret = process.env.GHIDRA_TOKEN_SECRET;
const previousUrl = process.env.GHIDRA_ENGINE_URL;
const previousKey = process.env.GHIDRA_API_KEY;
const originalFetch = global.fetch;

function responseRecorder() {
  return {
    statusCode: 200,
    headers: {},
    body: undefined,
    setHeader(name, value) { this.headers[name] = value; },
    status(code) { this.statusCode = code; return this; },
    json(value) { this.body = value; return this; }
  };
}

function loadHandler(relativePath) {
  const fullPath = path.join(siteRoot, relativePath);
  delete require.cache[require.resolve(fullPath)];
  return require(fullPath);
}

test.after(() => {
  for (const [key, value] of [
    ["GHIDRA_TOKEN_SECRET", previousSecret],
    ["GHIDRA_ENGINE_URL", previousUrl],
    ["GHIDRA_API_KEY", previousKey]
  ]) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  global.fetch = originalFetch;
});

test("engine token endpoint rejects unsupported methods and invalid scopes", async () => {
  process.env.GHIDRA_TOKEN_SECRET = "unit-test-secret";
  const handler = loadHandler("api/engine-token.js");

  const wrongMethod = responseRecorder();
  await handler({ method: "GET", body: {} }, wrongMethod);
  assert.equal(wrongMethod.statusCode, 405);
  assert.equal(wrongMethod.headers.Allow, "POST");

  const invalidScope = responseRecorder();
  await handler({ method: "POST", body: { scope: "admin" } }, invalidScope);
  assert.equal(invalidScope.statusCode, 400);
});

test("engine token is short-lived, signed, and restricted to the requested scope", async () => {
  process.env.GHIDRA_TOKEN_SECRET = "unit-test-secret";
  const handler = loadHandler("api/engine-token.js");
  const res = responseRecorder();

  await handler({ method: "POST", body: { scope: "upload" } }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.headers["Cache-Control"], "no-store, max-age=0");
  assert.ok(res.body.token);
  const [payloadPart, signaturePart] = res.body.token.split(".");
  const expected = crypto.createHmac("sha256", process.env.GHIDRA_TOKEN_SECRET)
    .update(payloadPart).digest("base64url");
  assert.equal(signaturePart, expected);

  const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
  assert.equal(payload.scope, "upload");
  assert.ok(payload.exp > Math.floor(Date.now() / 1000));
  assert.ok(payload.exp <= Math.floor(Date.now() / 1000) + 120);
  assert.ok(payload.nonce);
});

test("engine endpoint reports an unconfigured backend without leaking secrets", async () => {
  delete process.env.GHIDRA_ENGINE_URL;
  delete process.env.GHIDRA_API_KEY;
  const handler = loadHandler("api/engine.js");
  const res = responseRecorder();

  await handler({ method: "GET" }, res);

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.configured, false);
  assert.equal(res.body.available, false);
  assert.equal(JSON.stringify(res.body).includes("unit-test-secret"), false);
});

test("engine endpoint exposes capabilities only after both backend checks succeed", async () => {
  process.env.GHIDRA_ENGINE_URL = "https://engine.example.test/";
  process.env.GHIDRA_API_KEY = "server-only-test-key";
  const handler = loadHandler("api/engine.js");
  const calls = [];
  global.fetch = async (url, options) => {
    calls.push({ url, options });
    if (url.endsWith("/health")) {
      return { ok: true, json: async () => ({ status: "ok" }) };
    }
    return {
      ok: true,
      json: async () => ({ version: "12.2", analysis: ["functions"] })
    };
  };
  const res = responseRecorder();

  await handler({ method: "GET" }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.available, true);
  assert.equal(res.body.engineUrl, "https://engine.example.test");
  assert.equal(calls.length, 2);
  assert.equal(calls[1].options.headers["X-API-Key"], "server-only-test-key");
  assert.equal(JSON.stringify(res.body).includes("server-only-test-key"), false);
});

test("engine endpoint returns unavailable when the backend is unhealthy", async () => {
  process.env.GHIDRA_ENGINE_URL = "https://engine.example.test";
  process.env.GHIDRA_API_KEY = "server-only-test-key";
  const handler = loadHandler("api/engine.js");
  global.fetch = async () => ({ ok: false, json: async () => ({}) });
  const res = responseRecorder();

  await handler({ method: "GET" }, res);

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.available, false);
  assert.equal(res.body.configured, true);
});

test("website inline JavaScript parses and key workspace controls exist", () => {
  const html = fs.readFileSync(path.join(siteRoot, "index.html"), "utf8");
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  const inlineScripts = scriptTags.filter(([, attributes, body]) =>
    !/\bsrc\s*=/.test(attributes) && body.trim()
  );

  assert.ok(inlineScripts.length > 0, "expected at least one inline application script");
  inlineScripts.forEach(([, , body], index) => {
    new vm.Script(body, { filename: `site-inline-${index}.js` });
  });
  assert.match(html, /id="view-full"/);
  assert.match(html, /id="runFullAnalysis"/);
  assert.match(html, /id="downloadReport"/);
  assert.match(html, /requestEngineToken\("delete:"\+state\.remoteJobId\)/);
  assert.match(html, /method:"DELETE"/);
});
