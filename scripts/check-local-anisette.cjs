"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const html = fs.readFileSync(path.join(__dirname, "../src/web/index.html"), "utf8");
const provider = fs.readFileSync(path.join(__dirname, "../vendor/isideload/src/anisette/remote_v3/mod.rs"), "utf8");
const defaultUrl = provider.match(/pub const DEFAULT_ANISETTE_V3_URL: &str = "([^"]+)"/)[1];
assert.equal(defaultUrl, "https://mac-ani.jkcoxson.com");

const embedded = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const block = embedded.match(/const ANISETTE_EXTERNAL_PRESETS = \[[\s\S]*?function selectedAnisetteUrl\(\) \{[\s\S]*?\n\}/)[0];
const options = [];
const fields = {
  "anisette-mode": { value: "external" },
  "anisette-preset-wrap": { hidden: false },
  "anisette-preset": {
    value: "",
    dataset: {},
    replaceChildren() { options.length = 0; },
    appendChild(opt) { options.push(opt); },
  },
  "anisette-url": { value: "https://custom.example/v3" },
  "anisette-local-status": { hidden: false },
  "anisette-local-note": { hidden: false, textContent: "" },
};
const context = {
  $: id => fields[id],
  locale: "ko",
  t: x => x,
  document: { createElement: () => ({ value: "", textContent: "" }) },
  state: { anisette: { url: "https://custom.example/v3", default_url: defaultUrl } },
};
vm.createContext(context);
vm.runInContext(block, context);

assert.equal(context.classifyAnisetteMode("https://ani.sidestore.io", defaultUrl), "external");
assert.equal(context.classifyAnisetteMode("https://new.ani.sidestore.io", defaultUrl), "external");
assert.equal(context.classifyAnisetteMode("https://ani.iloader.app", defaultUrl), "external");
assert.equal(context.classifyAnisetteMode(defaultUrl, defaultUrl), "external");
assert.equal(context.classifyAnisetteMode("http://127.0.0.1:6969", defaultUrl), "local");
assert.equal(context.classifyAnisetteMode("http://127.0.0.1:8788", defaultUrl), "local");
assert.equal(context.classifyAnisetteMode("https://custom.example/v3", defaultUrl), "custom");

context.syncAnisettePresetOptions("external", "https://ani.sidestore.io", defaultUrl);
assert.equal(fields["anisette-preset-wrap"].hidden, false);
assert.equal(context.selectedAnisetteUrl(), "https://ani.sidestore.io");
assert(options.some(opt => opt.value === "https://new.ani.sidestore.io"));
assert(options.some(opt => opt.value === "https://ani.iloader.app"));

fields["anisette-mode"].value = "local";
context.syncAnisettePresetOptions("local", "http://127.0.0.1:6969", defaultUrl);
assert.equal(fields["anisette-preset-wrap"].hidden, false);
assert.equal(context.selectedAnisetteUrl(), "http://127.0.0.1:6969");
context.updateAnisetteLocalHint("local", "http://127.0.0.1:6969");
assert.equal(fields["anisette-local-status"].hidden, true);
assert.equal(fields["anisette-local-note"].hidden, false);

context.syncAnisettePresetOptions("local", "http://127.0.0.1:8788", defaultUrl);
assert.equal(context.selectedAnisetteUrl(), "http://127.0.0.1:8788");
context.updateAnisetteLocalHint("local", "http://127.0.0.1:8788");
assert.equal(fields["anisette-local-status"].hidden, false);
assert.equal(fields["anisette-local-note"].hidden, false);

fields["anisette-mode"].value = "custom";
context.syncAnisettePresetOptions("custom", "https://custom.example/v3", defaultUrl);
assert.equal(fields["anisette-preset-wrap"].hidden, true);
assert.equal(context.selectedAnisetteUrl(), "https://custom.example/v3");

for (const label of [
  "External Anisette server",
  "Local Anisette server",
  "Server list",
  "Local Docker anisette-server-rs (127.0.0.1:6969)",
  "AltKeeper built-in local server (127.0.0.1:8788)",
  "Custom URL",
  "Local server: ",
]) {
  assert(html.includes(JSON.stringify(label) + ":"), "Korean translation missing: " + label);
}
assert(html.includes('id="anisette-local-status"'));
assert(html.includes('id="anisette-preset"'));
console.log("Local/external/custom Anisette preset dropdown and Korean status UI OK");
