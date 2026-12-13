const ENGINE_URL = (process.env.GHIDRA_ENGINE_URL || "").replace(/\/+$/, "");
const API_KEY = process.env.GHIDRA_API_KEY || "";

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed." });
  }
  if (!ENGINE_URL || !API_KEY) {
    return res.status(503).json({
      available: false,
      configured: false,
      message: "The full Ghidra backend has not been configured for this deployment."
    });
  }
  try {
    const [healthResponse, capabilityResponse] = await Promise.all([
      fetch(ENGINE_URL + "/health", { signal: AbortSignal.timeout(10000) }),
      fetch(ENGINE_URL + "/v1/capabilities", {
        headers: { "X-API-Key": API_KEY },
        signal: AbortSignal.timeout(10000)
      })
    ]);
    if (!healthResponse.ok || !capabilityResponse.ok) {
      return res.status(503).json({
        available: false,
        configured: true,
        message: "The configured Ghidra backend is not ready."
      });
    }
    const [health, capabilities] = await Promise.all([
      healthResponse.json(), capabilityResponse.json()
    ]);
    return res.status(200).json({
      available: true,
      configured: true,
      engineUrl: ENGINE_URL,
      health,
      capabilities
    });
  } catch {
    return res.status(503).json({
      available: false,
      configured: true,
      message: "The configured Ghidra backend could not be reached."
    });
  }
};
