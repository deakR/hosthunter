import { useCallback, useEffect, useState } from "react";
import {
  acknowledgeAlert,
  createMonitor,
  deleteMonitor,
  fetchMonitors,
  runMonitorNow,
} from "../../lib/api";
import { ResultsModuleShell } from "./ResultsModuleShell";
import { Status } from "../ui/Status";
import { EmptyNote } from "../ui/Section";

const CHECK_STATUS_LABEL = {
  alert_triggered: "Detected",
  suppressed_churn: "Partial",
  partial_withheld: "Partial",
  unchanged: "Complete",
  baseline: "Complete",
  error: "Error",
  pending: "Unknown",
};

const INTERVAL_OPTIONS = [
  { label: "Every 15 min", value: 15 },
  { label: "Hourly", value: 60 },
  { label: "Every 6 hr", value: 360 },
  { label: "Daily", value: 1440 },
];

export function MonitorView({ defaultDomain = "", standalone = false, onBack = null }) {
  const [domainInput, setDomainInput] = useState(defaultDomain);
  const [intervalMinutes, setIntervalMinutes] = useState(60);
  const [state, setState] = useState({ monitors: [], alerts: [], checks: [] });
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const refreshMonitors = useCallback(async () => {
    try {
      const data = await fetchMonitors();
      setState({
        monitors: Array.isArray(data?.monitors) ? data.monitors : [],
        alerts: Array.isArray(data?.alerts) ? data.alerts : [],
        checks: Array.isArray(data?.checks) ? data.checks : [],
      });
      setError(null);
    } catch (err) {
      setError(err?.message || "Unable to load SQLite monitor state.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    fetchMonitors()
      .then((data) => {
        if (!active) return;
        setState({
          monitors: Array.isArray(data?.monitors) ? data.monitors : [],
          alerts: Array.isArray(data?.alerts) ? data.alerts : [],
          checks: Array.isArray(data?.checks) ? data.checks : [],
        });
        setError(null);
      })
      .catch((err) => {
        if (!active) return;
        setError(err?.message || "Unable to load SQLite monitor state.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleAdd = async (event) => {
    event.preventDefault();
    if (!domainInput.trim()) return;
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      const monitor = await createMonitor(domainInput.trim(), intervalMinutes);
      setNotice(`Added ${monitor.domain} to SQLite watchlist (${monitor.interval_minutes} min schedule).`);
      if (!defaultDomain) setDomainInput("");
      await refreshMonitors();
    } catch (err) {
      setError(err?.message || "Failed to add domain monitor.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRunNow = async (monitor) => {
    setBusyId(monitor.id);
    setError(null);
    setNotice(null);
    try {
      const outcome = await runMonitorNow(monitor.id);
      setNotice(`${outcome.domain}: ${outcome.summary}`);
      await refreshMonitors();
    } catch (err) {
      setError(err?.message || "Monitor scan failed.");
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (monitorId) => {
    setBusyId(monitorId);
    setError(null);
    try {
      await deleteMonitor(monitorId);
      await refreshMonitors();
    } catch (err) {
      setError(err?.message || "Failed to delete monitor.");
    } finally {
      setBusyId(null);
    }
  };

  const handleAck = async (alertId) => {
    setBusyId(alertId);
    setError(null);
    try {
      await acknowledgeAlert(alertId);
      await refreshMonitors();
    } catch (err) {
      setError(err?.message || "Failed to acknowledge alert.");
    } finally {
      setBusyId(null);
    }
  };

  const unackCount = state.alerts.filter((item) => !item.acknowledged).length;

  return (
    <ResultsModuleShell
      kicker="SQLite · deterministic drift rules"
      title="Scheduled monitoring"
      desc="Periodically re-scans watched domains and evaluates changes strictly through compare.py if-else rules, firing alerts only on complete changes to DMARC, nameservers, TLS, or CDN routing while suppressing Cloudflare edge IP churn and withholding timed-out captures."
      status={
        <>
          <Status label={unackCount ? "Detected" : state.monitors.length ? "Complete" : "Informational"} />
          <span className="text-[13px] text-stone-600 dark:text-stone-400">
            {state.monitors.length} watched domain{state.monitors.length === 1 ? "" : "s"} · {unackCount} open alert{unackCount === 1 ? "" : "s"}
          </span>
        </>
      }
    >
      <div className="pt-6 flex flex-wrap items-center justify-between gap-4 border-b border-[#E2D8CA] dark:border-[#3B2B22] pb-6">
        <form onSubmit={handleAdd} className="flex flex-wrap items-end gap-3 flex-1">
          <div className="min-w-[210px] flex-1">
            <label htmlFor="monitor-domain-input" className="results-evidence-label block mb-1">
              Domain to watch
            </label>
            <input
              id="monitor-domain-input"
              type="text"
              value={domainInput}
              onChange={(event) => setDomainInput(event.target.value)}
              placeholder="example.com"
              className="w-full border border-[#D8CCBC] dark:border-[#3B2B22] bg-white dark:bg-[#191614] px-3 py-2 font-mono text-[12px] text-[#2A1D16] dark:text-[#F3EDE3]"
            />
          </div>
          <div>
            <label htmlFor="monitor-interval-select" className="results-evidence-label block mb-1">
              Interval
            </label>
            <select
              id="monitor-interval-select"
              value={intervalMinutes}
              onChange={(event) => setIntervalMinutes(Number(event.target.value))}
              className="border border-[#D8CCBC] dark:border-[#3B2B22] bg-white dark:bg-[#191614] px-3 py-2 font-mono text-[12px] text-[#2A1D16] dark:text-[#F3EDE3]"
            >
              {INTERVAL_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
          <button
            type="submit"
            disabled={submitting || !domainInput.trim()}
            className="px-4 py-2 text-[11px] font-semibold uppercase tracking-[0.08em] bg-[#2A1D16] text-[#FBF9F5] dark:bg-[#F3EDE3] dark:text-[#151311] disabled:opacity-45"
          >
            {submitting ? "Adding..." : "Watch domain"}
          </button>
        </form>

        {standalone && onBack && (
          <button
            type="button"
            onClick={onBack}
            className="text-[11px] font-medium uppercase tracking-[0.08em] text-[#655E57] dark:text-[#A89D92] hover:text-[#2A1D16] dark:hover:text-[#F3EDE3]"
          >
            ← Back to search
          </button>
        )}
      </div>

      {notice && (
        <div className="mt-4 px-3.5 py-2.5 border border-[#D9CEBF] dark:border-[#3B2B22] bg-[#FAF6F0] dark:bg-[#1C1816] text-[12px] text-[#2A1D16] dark:text-[#F3EDE3]">
          {notice}
        </div>
      )}
      {error && (
        <div className="mt-4 px-3.5 py-2.5 border border-[#9A603B]/40 bg-[#FAF4ED] dark:bg-[#241B15] text-[12px] text-[#8F5330] dark:text-[#E5B88E]">
          {error}
        </div>
      )}

      <div className="mt-6">
        <div className="results-evidence-label mb-3">Watched domains ({state.monitors.length})</div>
        {loading ? (
          <p className="text-[13px] text-stone-500">Loading monitors...</p>
        ) : state.monitors.length === 0 ? (
          <EmptyNote title="No watched domains yet" desc="Add a domain above to store a SQLite baseline and inspect conservative drift alerts." />
        ) : (
          <div className="divide-y divide-[#E2D8CA] dark:divide-[#3B2B22] border-y border-[#E2D8CA] dark:border-[#3B2B22]">
            {state.monitors.map((item) => (
              <div key={item.id} className="py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-3">
                    <span className="font-mono text-[13px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">
                      {item.domain}
                    </span>
                    <Status label={CHECK_STATUS_LABEL[item.last_status] || "Informational"} />
                    <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500">
                      {item.last_status} · every {item.interval_minutes}m
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-stone-500">
                    {item.last_checked_at ? `Last checked ${item.last_checked_at}` : "Not checked yet"}
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    disabled={busyId === item.id}
                    onClick={() => handleRunNow(item)}
                    className="px-3 py-1.5 border border-[#CDBA9E] dark:border-[#513C2F] text-[10px] font-semibold uppercase tracking-[0.08em] text-[#2A1D16] dark:text-[#F3EDE3] disabled:opacity-45"
                  >
                    {busyId === item.id ? "Checking..." : "Run check now"}
                  </button>
                  <button
                    type="button"
                    disabled={busyId === item.id}
                    onClick={() => handleDelete(item.id)}
                    className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[#8F5330] dark:text-[#E5B88E] disabled:opacity-45"
                  >
                    Remove
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="mt-8">
        <div className="results-evidence-label mb-3">Drift alerts ({state.alerts.length})</div>
        {state.alerts.length === 0 ? (
          <EmptyNote title="No drift alerts" desc="Alerts fire only when complete captures confirm DMARC, nameserver, TLS, or routing changes." />
        ) : (
          <div className="divide-y divide-[#E2D8CA] dark:divide-[#3B2B22] border-y border-[#E2D8CA] dark:border-[#3B2B22]">
            {state.alerts.map((alert) => (
              <div key={alert.id} className="py-3.5 flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <Status label={alert.severity === "high" ? "Detected" : "Partial"} />
                    <span className="font-mono text-[11px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">{alert.domain}</span>
                    <span className="text-[13px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">{alert.title}</span>
                    <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500">{alert.rule}</span>
                  </div>
                  <p className="mt-1 font-mono text-[11px] text-stone-600 dark:text-stone-400 break-all">{alert.detail}</p>
                </div>
                {!alert.acknowledged ? (
                  <button
                    type="button"
                    disabled={busyId === alert.id}
                    onClick={() => handleAck(alert.id)}
                    className="px-2.5 py-1 border border-[#D8CCBC] dark:border-[#3B2B22] text-[10px] font-semibold uppercase tracking-[0.08em]"
                  >
                    Acknowledge
                  </button>
                ) : (
                  <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-stone-400">Acknowledged</span>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {state.checks.length > 0 && (
        <div className="mt-8">
          <div className="results-evidence-label mb-3">Recent check log</div>
          <div className="divide-y divide-[#E2D8CA] dark:divide-[#3B2B22] border-y border-[#E2D8CA] dark:border-[#3B2B22]">
            {state.checks.slice(0, 12).map((chk) => (
              <div key={chk.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <div className="flex items-center gap-3">
                  <Status label={CHECK_STATUS_LABEL[chk.status] || "Informational"} />
                  <span className="text-[#2A1D16] dark:text-[#F3EDE3]">{chk.summary}</span>
                </div>
                <div className="font-mono text-[10px] text-stone-500">
                  alerts {chk.alert_count} · suppressed {chk.suppressed_count} · withheld {chk.withheld_count} · {chk.checked_at}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </ResultsModuleShell>
  );
}
