const DB_NAME = "hosthunter-snapshots";
const STORE_NAME = "snapshots";
const DB_VERSION = 1;

export function snapshotId(snapshot) {
  const domain = String(snapshot?.domain || "").trim().toLowerCase();
  const capturedAt = String(snapshot?.captured_at || "").trim();
  const contentHash = String(snapshot?.content_hash || "").trim();
  return `${domain}::${capturedAt}::${contentHash}`;
}

export function sortSnapshotsNewestFirst(snapshots) {
  return [...(snapshots || [])].sort((a, b) => {
    const timeA = Date.parse(a?.captured_at || "");
    const timeB = Date.parse(b?.captured_at || "");
    if (Number.isFinite(timeA) && Number.isFinite(timeB) && timeA !== timeB) {
      return timeB - timeA;
    }
    const textOrder = String(b?.captured_at || "").localeCompare(String(a?.captured_at || ""));
    if (textOrder !== 0) return textOrder;
    return snapshotId(a).localeCompare(snapshotId(b));
  });
}

export function filterSnapshotsByDomain(snapshots, domain) {
  const list = [...(snapshots || [])];
  const target = String(domain || "").trim().toLowerCase();
  if (!target) return list;
  return list.filter((item) => String(item?.domain || "").trim().toLowerCase() === target);
}

export function parseSnapshotImport(jsonText) {
  if (typeof jsonText !== "string" || !jsonText.trim()) {
    throw new Error("Snapshot JSON cannot be empty.");
  }
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error("Snapshot import is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Snapshot JSON must be an object.");
  }
  if (typeof parsed.domain !== "string" || !parsed.domain.trim()) {
    throw new Error("Snapshot JSON is missing a valid domain.");
  }
  if (typeof parsed.captured_at !== "string" || !parsed.captured_at.trim()) {
    throw new Error("Snapshot JSON is missing captured_at.");
  }
  if (typeof parsed.content_hash !== "string" || !parsed.content_hash.trim()) {
    throw new Error("Snapshot JSON is missing content_hash.");
  }
  const categories = parsed.normalized?.categories;
  if (!categories || typeof categories !== "object" || Array.isArray(categories)) {
    throw new Error("Snapshot JSON is missing normalized.categories.");
  }
  return parsed;
}

export function validateComparisonPair(first, second) {
  if (!first || !second) {
    return { valid: false, reason: "Select two snapshots to compare." };
  }
  if (snapshotId(first) === snapshotId(second)) {
    return { valid: false, reason: "Select two different snapshots to compare." };
  }
  const firstDomain = String(first.domain || "").trim().toLowerCase();
  const secondDomain = String(second.domain || "").trim().toLowerCase();
  if (firstDomain !== secondDomain) {
    return { valid: false, reason: "Snapshots must belong to the same domain to compare." };
  }
  return { valid: true };
}

export function summarizeComparison(comparison) {
  const counts = {
    changed: 0,
    partially_comparable: 0,
    unavailable: 0,
    unchanged: 0,
  };
  const categories = [];
  const rows = [];
  const rawCategories =
    comparison?.categories && typeof comparison.categories === "object" ? comparison.categories : {};

  for (const [categoryName, categoryData] of Object.entries(rawCategories)) {
    const state = categoryData?.state || "unavailable";
    if (Object.hasOwn(counts, state)) {
      counts[state] += 1;
    }
    const rawFields =
      categoryData?.fields && typeof categoryData.fields === "object" ? categoryData.fields : {};
    const fields = Object.entries(rawFields).map(([fieldName, fieldData]) => ({
      category: categoryName,
      field: fieldName,
      state: fieldData?.state || "unavailable",
      old: fieldData?.old,
      new: fieldData?.new,
      old_status: fieldData?.old_status,
      new_status: fieldData?.new_status,
      source: fieldData?.source || null,
      added: Array.isArray(fieldData?.added) ? fieldData.added : [],
      removed: Array.isArray(fieldData?.removed) ? fieldData.removed : [],
      inconclusive: Boolean(fieldData?.inconclusive),
      reason: fieldData?.reason || null,
    }));
    categories.push({ name: categoryName, state, fields });
    for (const row of fields) {
      if (row.state !== "unchanged" || row.inconclusive || row.added.length > 0 || row.removed.length > 0) {
        rows.push(row);
      }
    }
  }

  return {
    comparable: Boolean(comparison?.comparable),
    reason: comparison?.reason || null,
    identicalEvidence: Boolean(comparison?.identical_evidence),
    counts,
    categories,
    rows,
  };
}

function openSnapshotsDb() {
  const idb = globalThis.indexedDB;
  if (!idb) {
    return Promise.reject(new Error("IndexedDB is unavailable in this environment."));
  }
  return new Promise((resolve, reject) => {
    const request = idb.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: "id" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Failed to open snapshot storage."));
  });
}

function requestToPromise(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("IndexedDB request failed."));
  });
}

async function withStore(mode, run) {
  const db = await openSnapshotsDb();
  const tx = db.transaction(STORE_NAME, mode);
  const store = tx.objectStore(STORE_NAME);

  const txDone = new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("Snapshot storage transaction failed."));
    tx.onabort = () => reject(tx.error || new Error("Snapshot storage transaction aborted."));
  });

  try {
    const [value] = await Promise.all([Promise.resolve(run(store)), txDone]);
    return value;
  } catch (err) {
    try {
      tx.abort();
    } catch {
      throw err;
    }
    throw err;
  } finally {
    db.close();
  }
}

export async function saveSnapshot(snapshot) {
  const record = { ...snapshot, id: snapshotId(snapshot) };
  await withStore("readwrite", (store) => requestToPromise(store.put(record)));
  return record;
}

export async function listSnapshots(domain = null) {
  const all = await withStore("readonly", (store) => requestToPromise(store.getAll()));
  return sortSnapshotsNewestFirst(filterSnapshotsByDomain(all, domain));
}

export async function deleteSnapshot(id) {
  await withStore("readwrite", (store) => requestToPromise(store.delete(id)));
}

export async function clearSnapshots(domain = null) {
  const target = String(domain || "").trim().toLowerCase();
  if (!target) {
    await withStore("readwrite", (store) => requestToPromise(store.clear()));
    return;
  }
  await withStore("readwrite", async (store) => {
    const all = await requestToPromise(store.getAll());
    const matching = filterSnapshotsByDomain(all, target);
    await Promise.all(matching.map((item) => requestToPromise(store.delete(item.id))));
  });
}
