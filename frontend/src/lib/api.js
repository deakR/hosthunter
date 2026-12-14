const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";
const SCAN_TIMEOUT_MS = 35_000;

async function postJson(path, payload, fallbackError, signal) {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data?.detail?.[0]?.msg || data?.detail || data?.message || `${fallbackError} (${res.status})`;
    const requestError = new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    requestError.status = res.status;
    throw requestError;
  }
  return data;
}

export async function scanDomain(domain) {
  if (import.meta.env.DEV) performance.mark("hosthunter:T1-request-sent");
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), SCAN_TIMEOUT_MS);

  try {
    const data = await postJson("/scan", { domain }, "Scan failed", controller.signal);
    if (import.meta.env.DEV) performance.mark("hosthunter:T2-response-received");
    return data;
  } catch (error) {
    if (error.name === "AbortError") {
      const timeoutError = new Error("The scan timed out. Please try again.");
      timeoutError.code = "SCAN_TIMEOUT";
      throw timeoutError;
    }
    throw error;
  } finally {
    window.clearTimeout(timeoutId);
  }
}

export async function createSnapshot(scan, capturedAt = null) {
  const payload = capturedAt ? { scan, captured_at: capturedAt } : { scan };
  return postJson("/snapshot", payload, "Snapshot creation failed");
}

export async function compareSnapshots(first, second) {
  return postJson("/compare", { first, second }, "Snapshot comparison failed");
}
