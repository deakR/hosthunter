import test from "node:test";
import assert from "node:assert/strict";
import {
  snapshotId,
  sortSnapshotsNewestFirst,
  filterSnapshotsByDomain,
  parseSnapshotImport,
  validateComparisonPair,
  summarizeComparison,
  saveSnapshot,
  listSnapshots,
  deleteSnapshot,
  clearSnapshots,
} from "./snapshotStore.js";

function makeSnapshot(overrides = {}) {
  return {
    snapshot_version: "1.0",
    domain: "example.com",
    captured_at: "2026-12-14T05:00:00Z",
    schema_version: "1.0",
    normalizer_version: "1.0",
    analysis_version: "1.0",
    content_hash: "abcdef1234567890",
    normalized: { categories: { dns: {} } },
    raw: {},
    ...overrides,
  };
}

test("snapshotId produces a deterministic lowercase id from domain, captured_at, and content_hash", () => {
  const first = makeSnapshot({ domain: "Example.COM", captured_at: "2026-12-14T05:00:00Z", content_hash: "hash1" });
  const second = makeSnapshot({ domain: "example.com", captured_at: "2026-12-14T05:00:00Z", content_hash: "hash1" });
  const third = makeSnapshot({ domain: "example.com", captured_at: "2026-12-14T06:00:00Z", content_hash: "hash2" });

  assert.equal(snapshotId(first), snapshotId(second));
  assert.notEqual(snapshotId(first), snapshotId(third));
});

test("sortSnapshotsNewestFirst orders descending by captured_at without mutating input", () => {
  const oldest = makeSnapshot({ captured_at: "2026-12-10T00:00:00Z", content_hash: "h1" });
  const middle = makeSnapshot({ captured_at: "2026-12-12T00:00:00Z", content_hash: "h2" });
  const newest = makeSnapshot({ captured_at: "2026-12-14T00:00:00Z", content_hash: "h3" });
  const input = [oldest, newest, middle];

  const sorted = sortSnapshotsNewestFirst(input);

  assert.deepEqual(
    sorted.map((s) => s.content_hash),
    ["h3", "h2", "h1"],
  );
  assert.deepEqual(
    input.map((s) => s.content_hash),
    ["h1", "h3", "h2"],
  );
});

test("filterSnapshotsByDomain matches case-insensitively and returns all when domain is omitted", () => {
  const list = [
    makeSnapshot({ domain: "Example.com", content_hash: "h1" }),
    makeSnapshot({ domain: "other.org", content_hash: "h2" }),
    makeSnapshot({ domain: "example.com", content_hash: "h3" }),
  ];

  assert.equal(filterSnapshotsByDomain(list, "EXAMPLE.COM").length, 2);
  assert.equal(filterSnapshotsByDomain(list, "").length, 3);
  assert.equal(filterSnapshotsByDomain(list, null).length, 3);
});

test("parseSnapshotImport accepts valid snapshots and rejects malformed payloads", () => {
  const valid = makeSnapshot();
  assert.deepEqual(parseSnapshotImport(JSON.stringify(valid)), valid);

  assert.throws(() => parseSnapshotImport(""), /empty/i);
  assert.throws(() => parseSnapshotImport("{bad json"), /valid JSON/i);
  assert.throws(() => parseSnapshotImport("[]"), /object/i);
  assert.throws(() => parseSnapshotImport(JSON.stringify({ captured_at: "2026-01-01", content_hash: "h", normalized: { categories: {} } })), /domain/i);
  assert.throws(() => parseSnapshotImport(JSON.stringify({ domain: "a.com", content_hash: "h", normalized: { categories: {} } })), /captured_at/i);
  assert.throws(() => parseSnapshotImport(JSON.stringify({ domain: "a.com", captured_at: "2026-01-01", normalized: { categories: {} } })), /content_hash/i);
  assert.throws(() => parseSnapshotImport(JSON.stringify({ domain: "a.com", captured_at: "2026-01-01", content_hash: "h" })), /normalized\.categories/i);
});

test("validateComparisonPair rejects missing, identical, and cross-domain pairs", () => {
  const a1 = makeSnapshot({ domain: "example.com", captured_at: "2026-12-10T00:00:00Z", content_hash: "h1" });
  const a2 = makeSnapshot({ domain: "EXAMPLE.COM", captured_at: "2026-12-14T00:00:00Z", content_hash: "h2" });
  const other = makeSnapshot({ domain: "other.com", captured_at: "2026-12-14T00:00:00Z", content_hash: "h3" });

  assert.equal(validateComparisonPair(a1, null).valid, false);
  assert.equal(validateComparisonPair(a1, { ...a1 }).valid, false);
  assert.equal(validateComparisonPair(a1, other).valid, false);
  assert.deepEqual(validateComparisonPair(a1, a2), { valid: true });
});

test("summarizeComparison aggregates category state counts and changed or inconclusive field rows", () => {
  const comparison = {
    comparable: true,
    identical_evidence: false,
    categories: {
      dns: {
        state: "changed",
        fields: {
          a_records: {
            state: "changed",
            old: ["1.1.1.1"],
            new: ["2.2.2.2"],
            old_status: "observed",
            new_status: "observed",
            source: "dns",
            added: ["2.2.2.2"],
            removed: ["1.1.1.1"],
            inconclusive: false,
          },
          ns_records: {
            state: "unchanged",
            old: ["ns1.example.com"],
            new: ["ns1.example.com"],
            old_status: "observed",
            new_status: "observed",
            source: "dns",
          },
        },
      },
      whois: {
        state: "partially_comparable",
        fields: {
          registrar: {
            state: "inconclusive",
            old: "Example Registrar",
            new: null,
            old_status: "observed",
            new_status: "timeout",
            source: "whois",
            inconclusive: true,
            reason: "WHOIS timed out in later snapshot",
          },
        },
      },
      ssl: { state: "unchanged", fields: {} },
      cdn: { state: "unavailable", fields: {} },
    },
  };

  const summary = summarizeComparison(comparison);

  assert.equal(summary.comparable, true);
  assert.equal(summary.identicalEvidence, false);
  assert.deepEqual(summary.counts, {
    changed: 1,
    partially_comparable: 1,
    unavailable: 1,
    unchanged: 1,
  });
  assert.equal(summary.rows.length, 2);
  assert.equal(summary.rows[0].field, "a_records");
  assert.deepEqual(summary.rows[0].added, ["2.2.2.2"]);
  assert.equal(summary.rows[1].field, "registrar");
  assert.equal(summary.rows[1].inconclusive, true);
  assert.equal(summary.rows[1].reason, "WHOIS timed out in later snapshot");
});

function installFakeIndexedDb() {
  const records = new Map();

  function makeReq(executor) {
    const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
    queueMicrotask(() => {
      try {
        req.result = executor(req);
        req.onsuccess?.({ target: req });
      } catch (err) {
        req.error = err;
        req.onerror?.({ target: req });
      }
    });
    return req;
  }

  const fakeIdb = {
    open() {
      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore() {},
        close() {},
        transaction() {
          const tx = {
            oncomplete: null,
            onerror: null,
            onabort: null,
            abort() {
              tx.onabort?.();
            },
            objectStore() {
              return {
                put: (value) => makeReq(() => {
                  records.set(value.id, value);
                  queueMicrotask(() => tx.oncomplete?.());
                  return value.id;
                }),
                getAll: () => makeReq(() => {
                  const list = [...records.values()];
                  queueMicrotask(() => tx.oncomplete?.());
                  return list;
                }),
                delete: (id) => makeReq(() => {
                  records.delete(id);
                  queueMicrotask(() => tx.oncomplete?.());
                  return undefined;
                }),
                clear: () => makeReq(() => {
                  records.clear();
                  queueMicrotask(() => tx.oncomplete?.());
                  return undefined;
                }),
              };
            },
          };
          return tx;
        },
      };
      return makeReq((req) => {
        req.result = db;
        req.onupgradeneeded?.();
        return db;
      });
    },
  };

  const previous = globalThis.indexedDB;
  globalThis.indexedDB = fakeIdb;
  return () => {
    globalThis.indexedDB = previous;
  };
}

test("IndexedDB persistence saves, lists by domain newest-first, deletes, and clears per domain", async (t) => {
  const restore = installFakeIndexedDb();
  t.after(restore);

  const older = makeSnapshot({ domain: "example.com", captured_at: "2026-12-10T00:00:00Z", content_hash: "h1" });
  const newer = makeSnapshot({ domain: "example.com", captured_at: "2026-12-14T00:00:00Z", content_hash: "h2" });
  const other = makeSnapshot({ domain: "other.org", captured_at: "2026-12-13T00:00:00Z", content_hash: "h3" });

  await saveSnapshot(older);
  await saveSnapshot(other);
  await saveSnapshot(newer);

  const exampleList = await listSnapshots("EXAMPLE.COM");
  assert.deepEqual(
    exampleList.map((s) => s.content_hash),
    ["h2", "h1"],
  );

  await deleteSnapshot(snapshotId(older));
  const afterDelete = await listSnapshots("example.com");
  assert.deepEqual(
    afterDelete.map((s) => s.content_hash),
    ["h2"],
  );

  await clearSnapshots("example.com");
  assert.equal((await listSnapshots("example.com")).length, 0);
  assert.equal((await listSnapshots()).length, 1);

  await clearSnapshots();
  assert.equal((await listSnapshots()).length, 0);
});
