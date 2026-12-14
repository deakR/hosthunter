import test from "node:test";
import assert from "node:assert/strict";
import { resolveApiBase } from "./api.js";

test("resolveApiBase returns trimmed VITE_API_URL with trailing slashes stripped", () => {
  assert.equal(
    resolveApiBase({ VITE_API_URL: "  https://api.hosthunter.example///  ", DEV: true }),
    "https://api.hosthunter.example",
  );
});

test("resolveApiBase defaults to local FastAPI port in Vite dev mode", () => {
  assert.equal(resolveApiBase({ DEV: true }), "http://127.0.0.1:8000");
  assert.equal(resolveApiBase({ VITE_API_URL: "   ", DEV: true }), "http://127.0.0.1:8000");
});

test("resolveApiBase uses same-origin empty string in production when VITE_API_URL is unset", () => {
  assert.equal(resolveApiBase({ DEV: false }), "");
  assert.equal(resolveApiBase({}), "");
  assert.equal(resolveApiBase(undefined), "");
});
