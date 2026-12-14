export function resolveApiBase(env = import.meta.env) {
  const configured = env?.VITE_API_URL?.trim().replace(/\/+$/, "");
  if (configured) return configured;
  if (env?.DEV) return "http://127.0.0.1:8000";
  return "";
}

const API_BASE = resolveApiBase();
const SCAN_TIMEOUT_MS = 35_000;

async function requestJson(method, path, { payload, headers = {}, fallbackError, signal } = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers: {
      ...(payload !== undefined ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
    ...(payload !== undefined ? { body: JSON.stringify(payload) } : {}),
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
  if (import.meta.env?.DEV) performance.mark("hosthunter:T1-request-sent");
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), SCAN_TIMEOUT_MS);

  try {
    const data = await requestJson("POST", "/scan", {
      payload: { domain },
      fallbackError: "Scan failed",
      signal: controller.signal,
    });
    if (import.meta.env?.DEV) performance.mark("hosthunter:T2-response-received");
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
  return requestJson("POST", "/snapshot", { payload, fallbackError: "Snapshot creation failed" });
}

export async function compareSnapshots(first, second) {
  return requestJson("POST", "/compare", { payload: { first, second }, fallbackError: "Snapshot comparison failed" });
}

export async function fetchMonitors() {
  return requestJson("GET", "/monitors", { fallbackError: "Failed to load monitors" });
}

export async function createMonitor(domain, intervalMinutes = 60) {
  return requestJson("POST", "/monitors", {
    payload: { domain, interval_minutes: intervalMinutes },
    fallbackError: "Failed to add monitor",
  });
}

export async function deleteMonitor(monitorId) {
  return requestJson("DELETE", `/monitors/${monitorId}`, { fallbackError: "Failed to remove monitor" });
}

export async function runMonitorNow(monitorId) {
  return requestJson("POST", `/monitors/${monitorId}/run`, { fallbackError: "Monitor check failed" });
}

export async function acknowledgeAlert(alertId) {
  return requestJson("POST", `/monitors/alerts/${alertId}/ack`, { fallbackError: "Failed to acknowledge alert" });
}

function geminiHeaders(apiKey) {
  const clean = String(apiKey || "").trim();
  return clean ? { "X-Gemini-Api-Key": clean } : {};
}

export async function summarizeEvidence(scan, { comparison = null, alerts = null, apiKey = "" } = {}) {
  return requestJson("POST", "/ai/summarize", {
    payload: { scan, comparison, alerts },
    headers: geminiHeaders(apiKey),
    fallbackError: "AI summary failed",
  });
}

export async function chatEvidence(scan, messages, { comparison = null, alerts = null, apiKey = "" } = {}) {
  return requestJson("POST", "/ai/chat", {
    payload: { scan, messages, comparison, alerts },
    headers: geminiHeaders(apiKey),
    fallbackError: "AI chat failed",
  });
}
