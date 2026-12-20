// Execute the rendered upload form with a recording network and minimal DOM.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const [script] = fs.readFileSync(0, "utf8").match(/(?<=<script>)[\s\S]*?(?=<\/script>)/);
const [mode, ...names] = process.argv.slice(2);
const elements = new Map();
function element(id) {
  if (!elements.has(id)) {
    elements.set(id, {
      addEventListener(type, fn) { this[type] = fn; },
      children: [],
      appendChild(child) { this.children.push(child); },
      classList: {add() {}, remove() {}},
    });
  }
  return elements.get(id);
}
const location = new URL("https://example.test//reports/");
if (mode === "signed") location.href = "https://example.test/data?serv-link=fixture";
const files = names.map((name) => ({name, size: mode === "empty" ? 0 : 1024}));
if (mode === "resume-fallback") files[0].size = 2 ** 30 + 1;
const calls = [];
let timers = 0;
let reloads = 0;
let completeUpload;
const pendingTimers = new Map();
function schedule(callback) {
  pendingTimers.set(++timers, callback);
  return timers;
}
function unschedule(id) { pendingTimers.delete(id); }
function runTimers() {
  for (const [id, callback] of [...pendingTimers]) {
    pendingTimers.delete(id);
    callback();
  }
}
location.reload = () => { reloads++; };
const progress = element("upload-progress");
const status = element("upload-status");
let received = 256;
vm.runInNewContext(script, {
  AbortController,
  crypto: require("node:crypto").webcrypto,
  document: {getElementById: element, createElement: () => ({})},
  window: {location, setTimeout: schedule, clearTimeout: unschedule},
  setTimeout: schedule,
  clearTimeout: unschedule,
  async fetch(url, {method, body, headers, redirect}) {
    assert.equal(redirect, "error");
    if (method === "HEAD") {
      assert.equal(headers["Serv-Upload-ID"], calls.at(-1).headers["Serv-Upload-ID"]);
      assert.equal(url, calls.at(-1).url.href);
      return {status: 204, headers: {get: () => String(received)}};
    }
    assert.equal(method, "POST");
    assert.match(headers["Serv-Upload-ID"], /^[a-f0-9]{32}$/);
    assert.equal(headers["Content-Type"], "application/octet-stream");
    calls.push({url: new URL(url, location), body, headers});
    if (mode === "progress" || (mode === "pending" && calls.length === 2)) {
      await new Promise(resolve => { completeUpload = resolve; });
    }
    if (mode === "empty") {
      assert.match(status.textContent, /waiting for server confirmation/);
    }
    if (mode === "partial" && calls.length === 2) {
      return {status: 413, json: async () => { throw new Error("plain HTTP error"); }};
    }
    if (mode === "lost") throw new TypeError("connection closed");
    if (mode === "invalid-json") {
      return {status: 201, json: async () => { throw new Error("response ended early"); }};
    }
    if (mode === "missing-result") return {status: 201, json: async () => ({files: []})};
    if (mode === "invalid-busy") {
      return {status: 503, json: async () => ({files: [{name: body.name, status: "error"}]})};
    }
    if (mode === "uncertain" || mode === "busy") {
      const status = mode === "busy" ? 503 : 500;
      return {status, json: async () => ({uploaded: 0, failed: 1, files: [
        {name: body.name, status: "error", message: mode === "busy" ? "retry upload" : "publication unconfirmed"},
      ]})};
    }
    const result = {name: body.name, status: "uploaded"};
    const payload = {uploaded: 1, failed: 0, files: [result]};
    if (mode === "signed") result.name = "data";
    if (mode === "missing-name") delete result.name;
    if (mode === "wrong-name") result.name = "other.txt";
    if (mode === "contradictory-counts") payload.failed = 1;
    if (mode === "hashed-name") result.name = "report_" + "a".repeat(64);
    return {status: 201, json: async () => payload};
  },
});
element("upload-zone").drop({dataTransfer: {files}});
setImmediate(async () => {
  if (mode === "reject") {
    assert.equal(calls.length, 0);
    return;
  }
  if (mode === "signed") {
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url.href, location.href);
    assert.equal(calls[0].body.name, "local-name");
    assert.equal(status.textContent, "Uploaded 1, failed 0.");
    assert.match(element("upload-results").children[0].textContent, /data: uploaded/);
    assert.equal(pendingTimers.size, 0);
    return;
  }
  if (mode === "progress") {
    assert.equal(progress.hidden, false);
    assert.equal(progress.value, 0);
    runTimers();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(progress.value, 25);
    assert.match(status.textContent, /large file.*25% received/);
    received = 1024;
    runTimers();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(progress.value, 100);
    assert.match(status.textContent, /waiting for server confirmation/);
    assert.equal(pendingTimers.size, 0);
    completeUpload();
    await new Promise(resolve => setImmediate(resolve));
    assert.match(status.textContent, /Uploaded 1, failed 0/);
  }
  if (mode === "pending") {
    assert.equal(calls.length, 1);
    assert.equal(pendingTimers.size, 1);
    element("upload-zone").drop({dataTransfer: {files: [{name: "second", size: 1024}]}});
    assert.equal(calls.length, 2);
    runTimers();
    assert.equal(reloads, 0, "page reloaded during next upload");
    completeUpload();
    await new Promise(resolve => setImmediate(resolve));
    runTimers();
    assert.equal(reloads, 1, "completed upload did not refresh the listing");
    return;
  }
  if (mode === "partial") {
    assert.equal(pendingTimers.size, 0);
    assert.equal(progress.hidden, true);
    assert.match(status.textContent, /Uploaded 1, failed 1/);
  }
  if (["lost", "invalid-json", "missing-result", "missing-name", "wrong-name", "contradictory-counts", "uncertain", "invalid-busy", "busy", "partial"].includes(mode)) {
    const row = element("upload-results").children.at(-1);
    if (mode === "partial") {
      assert.equal(status.textContent, "Uploaded 1, failed 1.");
      assert.match(row.textContent, /HTTP 413/);
    } else if (mode === "busy") {
      assert.equal(status.textContent, "Uploaded 0, failed 1.");
      assert.match(row.textContent, /retry upload/);
    } else {
      assert.equal(status.textContent, "Uploaded 0, failed 0, unconfirmed 1.");
      assert.match(row.textContent, /report.*check the destination before retrying/i);
    }
    assert.equal(progress.hidden, true);
    assert.equal(pendingTimers.size, 0, "unexpected retry or refresh");
    runTimers();
    assert.equal(reloads, 0);
  }
  if (mode === "hashed-name") {
    assert.equal(status.textContent, "Uploaded 1, failed 0.");
    assert.match(element("upload-results").children[0].textContent, /report_a{64}: uploaded/);
  }
  assert.equal(calls.length, files.length);
  for (const [index, call] of calls.entries()) {
    assert.equal(call.url.origin, location.origin);
    assert.equal(call.url.pathname, location.pathname + encodeURIComponent(files[index].name));
    assert.equal(call.body, files[index]);
  }
});
