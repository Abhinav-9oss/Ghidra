const crypto = require("node:crypto");

function encode(value) {
  return Buffer.from(value).toString("base64url");
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed." });
  }
  const secret = process.env.GHIDRA_TOKEN_SECRET || "";
  if (!secret) return res.status(503).json({ error: "Engine token service is not configured." });

  const scope = typeof req.body?.scope === "string" ? req.body.scope : "";
  const validRead = /^read:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(scope);
  const validDelete = /^delete:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(scope);
  if (scope !== "upload" && !validRead && !validDelete) {
    return res.status(400).json({ error: "Invalid token scope." });
  }

  const expiresAt = Math.floor(Date.now() / 1000) + 120;
  const payload = encode(JSON.stringify({
    exp: expiresAt,
    scope,
    nonce: crypto.randomBytes(18).toString("base64url")
  }));
  const signature = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  return res.status(200).json({ token: payload + "." + signature, expiresAt });
};
