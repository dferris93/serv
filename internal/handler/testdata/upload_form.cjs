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
      appendChild() {},
      classList: {add() {}, remove() {}},
    });
  }
  return elements.get(id);
}
const location = new URL("https://example.test//reports/");
const files = names.map((name) => ({name}));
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
  for (const [id, callback] of pendingTimers) {
    pendingTimers.delete(id);
    callback();
  }
}
location.reload = () => { reloads++; };
class FormData {
  fields = [];
  append(name, file) {
    this.fields.push([name, file]);
  }
}
vm.runInNewContext(script, {
  document: {getElementById: element, createElement: () => ({})},
  window: {location, setTimeout: schedule, clearTimeout: unschedule},
  FormData,
  setTimeout: schedule,
  clearTimeout: unschedule,
  async fetch(url, {body, redirect}) {
    calls.push({url: new URL(url, location), body, redirect});
    if (mode === "pending" && calls.length === 2) {
      await new Promise(resolve => { completeUpload = resolve; });
    }
    if (mode === "partial") {
      return {status: 207, text: async () => JSON.stringify({
        uploaded: 1, failed: 1,
        files: [{name: names[0], status: "uploaded"}, {name: names[1], status: "error"}],
      })};
    }
    return {text: async () => JSON.stringify({uploaded: 1, files: [{status: "uploaded"}]})};
  },
});
element("upload-zone").drop({dataTransfer: {files}});
setImmediate(async () => {
  if (mode === "reject") {
    assert.equal(calls.length, 0);
    return;
  }
  for (const call of calls) assert.equal(call.redirect, "error");
  if (mode === "pending") {
    assert.equal(calls.length, 1);
    assert.equal(pendingTimers.size, 1);
    element("upload-zone").drop({dataTransfer: {files: [{name: "second"}]}});
    assert.equal(calls.length, 2);
    runTimers();
    assert.equal(reloads, 0, "page reloaded during next upload");
    completeUpload();
    await new Promise(resolve => setImmediate(resolve));
    runTimers();
    assert.equal(reloads, 1, "completed upload did not refresh the listing");
    return;
  }
  if (mode === "multipart" || mode === "partial") {
    assert.equal(calls.length, 1);
    const [{url, body}] = calls;
    assert.equal(url.origin, location.origin);
    assert.equal(url.pathname, location.pathname);
    assert.deepEqual(body.fields, files.map(file => ["files", file]));
    if (mode === "partial") {
      assert.equal(timers, 0);
      assert.match(element("upload-status").textContent, /failed 1/);
    }
    return;
  }
  assert.equal(calls.length, files.length);
  for (const [index, call] of calls.entries()) {
    assert.equal(call.url.origin, location.origin);
    assert.equal(call.url.pathname, location.pathname + encodeURIComponent(files[index].name));
    assert.equal(call.body, files[index]);
  }
});
