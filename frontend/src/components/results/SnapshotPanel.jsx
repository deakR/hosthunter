import { useCallback, useEffect, useId, useMemo, useState } from "react";
import { compareSnapshots, createSnapshot } from "../../lib/api";
import {
  clearSnapshots,
  deleteSnapshot,
  listSnapshots,
  parseSnapshotImport,
  saveSnapshot,
  snapshotId,
  summarizeComparison,
  validateComparisonPair,
} from "../../lib/snapshotStore";
import { ResultsModuleShell } from "./ResultsModuleShell";
import { Status } from "../ui/Status";
import { EmptyNote } from "../ui/Section";

const CATEGORY_STATUS_MAP = {
  changed: { statusLabel: "Detected", display: "Changed" },
  partially_comparable: { statusLabel: "Partial", display: "Partially comparable" },
  unavailable: { statusLabel: "Unavailable", display: "Unavailable" },
  unchanged: { statusLabel: "Complete", display: "Unchanged" },
};

const FIELD_STATUS_MAP = {
  changed: "Detected",
  added: "Detected",
  removed: "Partial",
  inconclusive: "Unknown",
  unavailable: "Unavailable",
  unchanged: "Complete",
};

function formatFieldValue(value) {
  if (value === null || value === undefined || value === "") return "None";
  if (Array.isArray(value)) {
    return value.length ? value.map((item) => formatFieldValue(item)).join(", ") : "Empty";
  }
  if (typeof value === "object") {
    return JSON.stringify(value);
  }
  return String(value);
}

function formatSnapshotOption(snapshot) {
  const hash = String(snapshot?.content_hash || "").slice(0, 12);
  return `${snapshot.domain} · ${snapshot.captured_at} · ${hash}`;
}

function downloadSnapshotJson(snapshot) {
  const safeDomain = String(snapshot.domain || "snapshot").replace(/[^a-z0-9.-]/gi, "_");
  const safeTime = String(snapshot.captured_at || "captured").replace(/[:]/g, "-");
  const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${safeDomain}-${safeTime}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function FieldDiffRow({ row }) {
  const hasScalarChange =
    row.added.length === 0 &&
    row.removed.length === 0 &&
    (row.old !== undefined || row.new !== undefined);
  const statusLabel = row.inconclusive ? "Unknown" : FIELD_STATUS_MAP[row.state] || "Informational";

  return (
    <div className="py-3.5 border-b border-[#E2D8CA] dark:border-[#3B2B22] last:border-b-0">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-mono text-[12px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">
            {row.field}
          </span>
          <Status label={statusLabel} />
          <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500 dark:text-stone-400">
            {row.state}
          </span>
          {row.inconclusive && (
            <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-[#9A603B] dark:text-[#CDBA9E]">
              Inconclusive
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3 font-mono text-[10px] text-stone-500 dark:text-stone-400">
          {row.source && <span>source: {row.source}</span>}
          <span>
            status: {row.old_status || "unknown"} → {row.new_status || "unknown"}
          </span>
        </div>
      </div>

      {hasScalarChange && (
        <div className="mt-2 grid sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] gap-2 items-baseline font-mono text-[11.5px]">
          <div className="text-stone-600 dark:text-stone-400 break-words">
            <span className="text-[10px] uppercase tracking-[0.08em] text-stone-500 mr-2">Old</span>
            {formatFieldValue(row.old)}
          </div>
          <span className="hidden sm:inline text-stone-400" aria-hidden="true">→</span>
          <div className="text-[#2A1D16] dark:text-[#F3EDE3] break-words">
            <span className="text-[10px] uppercase tracking-[0.08em] text-[#9A603B] dark:text-[#CDBA9E] mr-2">New</span>
            {formatFieldValue(row.new)}
          </div>
        </div>
      )}

      {row.added.length > 0 && (
        <div className="mt-2 font-mono text-[11.5px] text-[#2A1D16] dark:text-[#F3EDE3] break-words">
          <span className="text-[10px] uppercase tracking-[0.08em] text-[#9A603B] dark:text-[#CDBA9E] mr-2">
            Added
          </span>
          {row.added.map((item) => formatFieldValue(item)).join(", ")}
        </div>
      )}

      {row.removed.length > 0 && (
        <div className="mt-1.5 font-mono text-[11.5px] text-stone-600 dark:text-stone-400 break-words">
          <span className="text-[10px] uppercase tracking-[0.08em] text-stone-500 mr-2">
            Removed
          </span>
          {row.removed.map((item) => formatFieldValue(item)).join(", ")}
        </div>
      )}

      {row.reason && (
        <p className="mt-2 text-[12px] leading-relaxed text-[#655E57] dark:text-[#A89D92]">
          Reason: {row.reason}
        </p>
      )}
    </div>
  );
}

export function SnapshotView({
  domain = "",
  currentScan = null,
  standalone = false,
  onBack = null,
  refreshToken = 0,
  onSaveSnapshot = null,
  onComparisonReady = null,
}) {
  const [snapshots, setSnapshots] = useState([]);
  const [loadingList, setLoadingList] = useState(true);
  const [listError, setListError] = useState(null);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState(null);

  const [{ firstId, secondId }, setPair] = useState({ firstId: "", secondId: "" });
  const setFirstId = useCallback((id) => setPair((prev) => ({ ...prev, firstId: id })), []);
  const setSecondId = useCallback((id) => setPair((prev) => ({ ...prev, secondId: id })), []);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState(null);
  const [comparison, setComparison] = useState(null);

  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importError, setImportError] = useState(null);

  const fileInputId = useId();
  const pasteInputId = useId();
  const selectAId = useId();
  const selectBId = useId();

  const scopeDomain = standalone ? null : domain;

  const applySnapshots = useCallback((items) => {
    setSnapshots(items);
    const hasId = (id) => Boolean(id) && items.some((item) => snapshotId(item) === id);
    const newestId = items[0] ? snapshotId(items[0]) : "";
    const previousId = items.length >= 2 ? snapshotId(items[1]) : newestId;

    setPair((prev) => {
      const validDistinct =
        hasId(prev.firstId) && hasId(prev.secondId) && prev.firstId !== prev.secondId;
      if (validDistinct) return prev;
      return {
        firstId: hasId(prev.firstId) && prev.firstId !== newestId ? prev.firstId : previousId,
        secondId: hasId(prev.secondId) && prev.secondId !== previousId ? prev.secondId : newestId,
      };
    });
  }, []);

  const reloadSnapshots = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const items = await listSnapshots(scopeDomain);
      applySnapshots(items);
    } catch (err) {
      setListError(err?.message || "Unable to read local snapshot storage.");
    } finally {
      setLoadingList(false);
    }
  }, [scopeDomain, applySnapshots]);

  useEffect(() => {
    let active = true;
    listSnapshots(scopeDomain)
      .then((items) => {
        if (!active) return;
        setListError(null);
        applySnapshots(items);
      })
      .catch((err) => {
        if (!active) return;
        setListError(err?.message || "Unable to read local snapshot storage.");
      })
      .finally(() => {
        if (active) setLoadingList(false);
      });
    return () => {
      active = false;
    };
  }, [scopeDomain, refreshToken, applySnapshots]);

  const handleSaveCurrent = async () => {
    if (!currentScan) return;
    setSaving(true);
    setNotice(null);
    setListError(null);
    try {
      const saved = onSaveSnapshot
        ? await onSaveSnapshot()
        : await saveSnapshot(await createSnapshot(currentScan));
      await reloadSnapshots();
      setNotice(`Saved snapshot ${String(saved.content_hash || "").slice(0, 12)} for ${saved.domain}.`);
    } catch (err) {
      setListError(err?.message || "Failed to save snapshot.");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (id) => {
    setListError(null);
    setNotice(null);
    try {
      await deleteSnapshot(id);
      if (firstId === id) setFirstId("");
      if (secondId === id) setSecondId("");
      setComparison(null);
      await reloadSnapshots();
    } catch (err) {
      setListError(err?.message || "Failed to delete snapshot.");
    }
  };

  const handleClearAll = async () => {
    setListError(null);
    setNotice(null);
    try {
      await clearSnapshots(scopeDomain);
      setFirstId("");
      setSecondId("");
      setComparison(null);
      await reloadSnapshots();
    } catch (err) {
      setListError(err?.message || "Failed to clear snapshots.");
    }
  };

  const importJsonString = async (rawText) => {
    setImportError(null);
    setNotice(null);
    try {
      const parsed = parseSnapshotImport(rawText);
      const saved = await saveSnapshot(parsed);
      setImportText("");
      setImportOpen(false);
      await reloadSnapshots();
      if (!standalone && scopeDomain && saved.domain.toLowerCase() !== scopeDomain.toLowerCase()) {
        setNotice(`Imported snapshot for ${saved.domain}. Open Snapshots in the top navigation to view all domains.`);
      } else {
        setNotice(`Imported snapshot ${String(saved.content_hash || "").slice(0, 12)} for ${saved.domain}.`);
      }
    } catch (err) {
      setImportError(err?.message || "Unable to import snapshot JSON.");
    }
  };

  const handleFileChange = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    await importJsonString(text);
    event.target.value = "";
  };

  const snapshotA = useMemo(
    () => snapshots.find((item) => snapshotId(item) === firstId) || null,
    [snapshots, firstId],
  );
  const snapshotB = useMemo(
    () => snapshots.find((item) => snapshotId(item) === secondId) || null,
    [snapshots, secondId],
  );
  const pairValidation = useMemo(
    () => validateComparisonPair(snapshotA, snapshotB),
    [snapshotA, snapshotB],
  );

  const handleCompare = async () => {
    if (!pairValidation.valid) {
      setCompareError(pairValidation.reason);
      return;
    }
    setComparing(true);
    setCompareError(null);
    try {
      const result = await compareSnapshots(snapshotA, snapshotB);
      setComparison(result);
      onComparisonReady?.(result);
    } catch (err) {
      setCompareError(err?.message || "Snapshot comparison failed.");
    } finally {
      setComparing(false);
    }
  };

  const summary = useMemo(
    () => (comparison ? summarizeComparison(comparison) : null),
    [comparison],
  );

  return (
    <ResultsModuleShell
      kicker={standalone ? "Saved evidence · snapshots" : "Evidence history · snapshots"}
      title="Snapshots & comparison"
      desc={
        standalone
          ? "Inspect locally stored domain snapshots, import or export JSON records, and compare two captures from the same domain."
          : `Locally persisted captures for ${domain}. Save normalized evidence to compare infrastructure changes across scans.`
      }
      status={
        <>
          <Status label={snapshots.length > 0 ? "Complete" : "Informational"} />
          <span className="text-[13px] text-stone-600 dark:text-stone-400">
            {snapshots.length} saved snapshot{snapshots.length === 1 ? "" : "s"}
          </span>
        </>
      }
      lead={
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-4">
            {currentScan && (
              <button
                type="button"
                onClick={handleSaveCurrent}
                disabled={saving}
                className="px-3.5 py-2 border border-[#2A1D16] dark:border-[#CDBA9E] bg-[#2A1D16] dark:bg-[#F3EDE3] text-[#F3EDE3] dark:text-[#0D0B09] text-[11px] font-semibold uppercase tracking-[0.08em] disabled:opacity-50 transition-opacity"
              >
                {saving ? "Saving snapshot..." : "Save current scan"}
              </button>
            )}
            <label
              htmlFor={fileInputId}
              className="cursor-pointer px-3 py-2 border border-[#CDBA9E] dark:border-[#4A382B] text-[11px] font-semibold uppercase tracking-[0.08em] text-[#2A1D16] dark:text-[#F3EDE3] hover:border-[#9A603B] transition-colors"
            >
              Import JSON file
              <input
                id={fileInputId}
                type="file"
                accept=".json,application/json"
                onChange={handleFileChange}
                className="sr-only"
              />
            </label>
            <button
              type="button"
              onClick={() => {
                setImportOpen((open) => !open);
                setImportError(null);
              }}
              className="text-[11px] font-semibold uppercase tracking-[0.08em] text-[#9A603B] dark:text-[#CDBA9E] hover:text-[#2A1D16] dark:hover:text-[#F3EDE3] transition-colors"
            >
              {importOpen ? "Close paste input" : "Paste JSON"}
            </button>
          </div>
          <div className="flex items-center gap-4">
            {snapshots.length > 0 && (
              <button
                type="button"
                onClick={handleClearAll}
                className="text-[11px] font-semibold uppercase tracking-[0.08em] text-stone-500 hover:text-[#2A1D16] dark:text-stone-400 dark:hover:text-[#F3EDE3] transition-colors"
              >
                Clear all
              </button>
            )}
            {onBack && (
              <button
                type="button"
                onClick={onBack}
                className="text-[11px] font-semibold uppercase tracking-[0.08em] text-[#655E57] hover:text-[#2A1D16] dark:text-[#A89D92] dark:hover:text-[#F3EDE3] transition-colors"
              >
                ← Back to search
              </button>
            )}
          </div>
        </div>
      }
    >
      {notice && (
        <div className="mt-5 px-3.5 py-2.5 border border-[#CDBA9E] dark:border-[#4A382B] bg-[#FAF9F6] dark:bg-[#191512] text-[12px] text-[#2A1D16] dark:text-[#F3EDE3]">
          {notice}
        </div>
      )}

      {(listError || importError) && (
        <div className="mt-5 px-3.5 py-2.5 border border-[#9A603B]/50 bg-[#FFF8E7] dark:bg-signal/10 text-[12px] text-[#2A1D16] dark:text-[#F3EDE3]">
          {listError || importError}
        </div>
      )}

      {importOpen && (
        <div className="mt-6 py-5 border-y border-[#E2D8CA] dark:border-[#3B2B22]">
          <label
            htmlFor={pasteInputId}
            className="block text-[10px] font-semibold uppercase tracking-[0.11em] text-[#9A603B] dark:text-[#CDBA9E]"
          >
            Paste exported snapshot JSON
          </label>
          <textarea
            id={pasteInputId}
            rows={5}
            value={importText}
            onChange={(event) => setImportText(event.target.value)}
            placeholder='{"snapshot_version":"1.0","domain":"example.com","captured_at":"...","content_hash":"...","normalized":{"categories":{}}}'
            className="mt-2.5 w-full p-3 border border-[#CDBA9E] dark:border-[#4A382B] bg-[#FAF9F6] dark:bg-[#191512] font-mono text-[11px] text-[#2A1D16] dark:text-[#F3EDE3] focus:outline-none focus:border-[#9A603B]"
          />
          <div className="mt-3 flex items-center gap-3">
            <button
              type="button"
              onClick={() => importJsonString(importText)}
              className="px-3.5 py-1.5 border border-[#2A1D16] dark:border-[#CDBA9E] text-[11px] font-semibold uppercase tracking-[0.08em] text-[#2A1D16] dark:text-[#F3EDE3]"
            >
              Import JSON
            </button>
          </div>
        </div>
      )}

      <section className="mt-8" aria-labelledby="saved-snapshots-heading">
        <div className="flex items-baseline justify-between gap-4 pb-3 border-b border-[#CDBA9E] dark:border-[#4A382B]">
          <h3
            id="saved-snapshots-heading"
            className="text-[11px] font-semibold uppercase tracking-[0.11em] text-[#9A603B] dark:text-[#CDBA9E]"
          >
            Saved captures
          </h3>
          <span className="font-mono text-[10px] text-stone-500 dark:text-stone-400">
            IndexedDB · hosthunter-snapshots
          </span>
        </div>

        {loadingList ? (
          <p className="py-6 text-[13px] text-stone-500 dark:text-stone-400">Loading saved snapshots...</p>
        ) : snapshots.length === 0 ? (
          <div className="mt-4">
            <EmptyNote
              title="No saved snapshots yet"
              desc={
                currentScan
                  ? "Save the current scan above or import an exported snapshot JSON file to start tracking changes."
                  : "Run a domain scan and save a snapshot, or import an exported snapshot JSON file above."
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-[#E2D8CA] dark:divide-[#3B2B22]">
            {snapshots.map((snapshot) => {
              const id = snapshotId(snapshot);
              const isA = firstId === id;
              const isB = secondId === id;
              return (
                <div
                  key={id}
                  className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <span className="font-mono text-[13px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">
                        {snapshot.domain}
                      </span>
                      <span className="font-mono text-[11px] text-stone-500 dark:text-stone-400">
                        {snapshot.captured_at}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10.5px] text-stone-500 dark:text-stone-400">
                      <span>hash: {String(snapshot.content_hash || "").slice(0, 12)}</span>
                      <span>normalizer: {snapshot.normalizer_version || "unknown"}</span>
                      {snapshot.schema_version && <span>schema: {snapshot.schema_version}</span>}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 shrink-0">
                    <button
                      type="button"
                      onClick={() => setFirstId(id)}
                      aria-pressed={isA}
                      className={`px-2 py-1 border font-mono text-[10px] uppercase tracking-[0.08em] transition-colors ${
                        isA
                          ? "border-[#2A1D16] dark:border-[#F3EDE3] bg-[#2A1D16] dark:bg-[#F3EDE3] text-[#F3EDE3] dark:text-[#0D0B09]"
                          : "border-[#CDBA9E] dark:border-[#4A382B] text-stone-600 dark:text-stone-300"
                      }`}
                    >
                      Set A
                    </button>
                    <button
                      type="button"
                      onClick={() => setSecondId(id)}
                      aria-pressed={isB}
                      className={`px-2 py-1 border font-mono text-[10px] uppercase tracking-[0.08em] transition-colors ${
                        isB
                          ? "border-[#2A1D16] dark:border-[#F3EDE3] bg-[#2A1D16] dark:bg-[#F3EDE3] text-[#F3EDE3] dark:text-[#0D0B09]"
                          : "border-[#CDBA9E] dark:border-[#4A382B] text-stone-600 dark:text-stone-300"
                      }`}
                    >
                      Set B
                    </button>
                    <button
                      type="button"
                      onClick={() => downloadSnapshotJson(snapshot)}
                      className="text-[11px] font-medium uppercase tracking-[0.08em] text-[#9A603B] dark:text-[#CDBA9E] hover:text-[#2A1D16] dark:hover:text-[#F3EDE3]"
                    >
                      Export JSON
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(id)}
                      className="text-[11px] font-medium uppercase tracking-[0.08em] text-stone-500 hover:text-[#2A1D16] dark:text-stone-400 dark:hover:text-[#F3EDE3]"
                    >
                      Delete
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {snapshots.length >= 2 && (
        <section className="mt-10 pt-6 border-t border-[#CDBA9E] dark:border-[#4A382B]" aria-labelledby="compare-heading">
          <h3
            id="compare-heading"
            className="text-[11px] font-semibold uppercase tracking-[0.11em] text-[#9A603B] dark:text-[#CDBA9E]"
          >
            Compare two snapshots
          </h3>

          <div className="mt-4 grid md:grid-cols-2 gap-4">
            <div>
              <label
                htmlFor={selectAId}
                className="block font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500 dark:text-stone-400 mb-1.5"
              >
                Snapshot A (baseline)
              </label>
              <select
                id={selectAId}
                value={firstId}
                onChange={(event) => setFirstId(event.target.value)}
                className="w-full px-3 py-2 border border-[#CDBA9E] dark:border-[#4A382B] bg-[#FAF9F6] dark:bg-[#191512] font-mono text-[11.5px] text-[#2A1D16] dark:text-[#F3EDE3]"
              >
                <option value="">Select Snapshot A</option>
                {snapshots.map((item) => {
                  const id = snapshotId(item);
                  return (
                    <option key={id} value={id}>
                      {formatSnapshotOption(item)}
                    </option>
                  );
                })}
              </select>
            </div>

            <div>
              <label
                htmlFor={selectBId}
                className="block font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500 dark:text-stone-400 mb-1.5"
              >
                Snapshot B (comparison)
              </label>
              <select
                id={selectBId}
                value={secondId}
                onChange={(event) => setSecondId(event.target.value)}
                className="w-full px-3 py-2 border border-[#CDBA9E] dark:border-[#4A382B] bg-[#FAF9F6] dark:bg-[#191512] font-mono text-[11.5px] text-[#2A1D16] dark:text-[#F3EDE3]"
              >
                <option value="">Select Snapshot B</option>
                {snapshots.map((item) => {
                  const id = snapshotId(item);
                  return (
                    <option key={id} value={id}>
                      {formatSnapshotOption(item)}
                    </option>
                  );
                })}
              </select>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={handleCompare}
              disabled={comparing || !pairValidation.valid}
              className="px-4 py-2 border border-[#2A1D16] dark:border-[#CDBA9E] bg-[#2A1D16] dark:bg-[#F3EDE3] text-[#F3EDE3] dark:text-[#0D0B09] text-[11px] font-semibold uppercase tracking-[0.08em] disabled:opacity-45 transition-opacity"
            >
              {comparing ? "Comparing snapshots..." : "Compare snapshots"}
            </button>
            {!pairValidation.valid && (
              <span className="text-[12px] text-stone-500 dark:text-stone-400">
                {pairValidation.reason}
              </span>
            )}
          </div>

          {compareError && (
            <div className="mt-4 px-3.5 py-2.5 border border-[#9A603B]/50 bg-[#FFF8E7] dark:bg-signal/10 text-[12px] text-[#2A1D16] dark:text-[#F3EDE3]">
              {compareError}
            </div>
          )}

          {comparison && summary && (
            <div className="mt-8 pt-6 border-t border-[#E2D8CA] dark:border-[#3B2B22] space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-3">
                    <Status label={summary.comparable ? "Complete" : "Unavailable"} />
                    <span className="text-[14px] font-semibold text-[#2A1D16] dark:text-[#F3EDE3]">
                      {!summary.comparable
                        ? "Snapshots are not comparable"
                        : summary.identicalEvidence
                          ? "Evidence is identical across both snapshots"
                          : "Comparison complete"}
                    </span>
                  </div>
                  {comparison.reason && (
                    <p className="text-[12.5px] text-[#655E57] dark:text-[#A89D92]">
                      {comparison.reason}
                    </p>
                  )}
                </div>

                {comparison.comparator_version && (
                  <span className="font-mono text-[10px] text-stone-500 dark:text-stone-400">
                    comparator v{comparison.comparator_version}
                  </span>
                )}
              </div>

              {(comparison.earlier || comparison.later) && (
                <div className="grid sm:grid-cols-2 gap-4 py-3 border-y border-[#E2D8CA] dark:border-[#3B2B22] font-mono text-[11px] text-stone-600 dark:text-stone-400">
                  {comparison.earlier && (
                    <div>
                      <span className="text-[10px] uppercase tracking-[0.08em] text-[#9A603B] dark:text-[#CDBA9E] mr-2">
                        Earlier
                      </span>
                      {comparison.earlier.captured_at} · {String(comparison.earlier.content_hash || "").slice(0, 12)}
                    </div>
                  )}
                  {comparison.later && (
                    <div>
                      <span className="text-[10px] uppercase tracking-[0.08em] text-[#9A603B] dark:text-[#CDBA9E] mr-2">
                        Later
                      </span>
                      {comparison.later.captured_at} · {String(comparison.later.content_hash || "").slice(0, 12)}
                    </div>
                  )}
                </div>
              )}

              {summary.comparable && (
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 py-2 border-b border-[#E2D8CA] dark:border-[#3B2B22]">
                  <div>
                    <div className="text-[10px] uppercase tracking-[0.1em] text-stone-500">Changed</div>
                    <div className="font-mono text-[18px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">
                      {summary.counts.changed}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-[0.1em] text-stone-500">Partial</div>
                    <div className="font-mono text-[18px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">
                      {summary.counts.partially_comparable}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-[0.1em] text-stone-500">Unavailable</div>
                    <div className="font-mono text-[18px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">
                      {summary.counts.unavailable}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-[0.1em] text-stone-500">Unchanged</div>
                    <div className="font-mono text-[18px] font-medium text-[#2A1D16] dark:text-[#F3EDE3]">
                      {summary.counts.unchanged}
                    </div>
                  </div>
                </div>
              )}

              {summary.categories.length > 0 && (
                <div className="space-y-6">
                  {summary.categories.map((category) => {
                    const meta = CATEGORY_STATUS_MAP[category.state] || {
                      statusLabel: "Informational",
                      display: category.state,
                    };
                    const visibleFields = category.fields.filter(
                      (field) =>
                        field.state !== "unchanged" ||
                        field.inconclusive ||
                        field.added.length > 0 ||
                        field.removed.length > 0 ||
                        field.reason,
                    );
                    return (
                      <div key={category.name} className="pt-2">
                        <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#CDBA9E] dark:border-[#4A382B]">
                          <div className="flex items-center gap-3">
                            <span className="font-mono text-[12px] font-medium uppercase tracking-[0.06em] text-[#2A1D16] dark:text-[#F3EDE3]">
                              {category.name}
                            </span>
                            <Status label={meta.statusLabel} />
                          </div>
                          <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500 dark:text-stone-400">
                            {meta.display}
                          </span>
                        </div>

                        {visibleFields.length > 0 ? (
                          <div>
                            {visibleFields.map((row) => (
                              <FieldDiffRow key={`${category.name}-${row.field}`} row={row} />
                            ))}
                          </div>
                        ) : (
                          <p className="py-3 text-[12px] text-stone-500 dark:text-stone-400">
                            {category.state === "unchanged"
                              ? "All comparable fields matched across both snapshots."
                              : category.state === "unavailable"
                                ? "Category evidence was unavailable for comparison."
                                : "No field-level differences recorded."}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </ResultsModuleShell>
  );
}
