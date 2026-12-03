"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

// This dashboard is shipped as include_str!(\"web/index.html\"), not a separate JS file.
// Compile its exact embedded script to catch JavaScript regressions that cargo test misses.
const html = fs.readFileSync(path.join(__dirname, "../src/web/index.html"), "utf8");
const embedded = html.match(/<script>([\s\S]*?)<\/script>/);
assert(embedded, "embedded dashboard JavaScript missing");
new vm.Script(embedded[1], { filename: "src/web/index.html" });

for (const snippet of [
  '<html lang="ko">',
  'id="language-select"',
  'function applyStatic()',
  'function profilesText(n)',
  'locale === "ko"',
  'data-i18n="Your apps"',
  'data-i18n="Send test notification"',
  'data-i18n="Sign and install"',
  'data-i18n="Discord failure notifications"',
  '.action-row { justify-content: flex-start; align-items: stretch; flex-wrap: nowrap; }',
  'flex: 1 1 0; min-width: 0; max-width: 184px;',
  '.action-row { gap: 6px; }',
  'word-break: keep-all; overflow-wrap: anywhere;',
  'justify-content: center; text-align: center;',
  'class="row action-row"',
  'id="extension-choice"',
  'id="extension-list"',
  'id="ext-confirm"',
  'id="ext-all"',
  'id="ext-none"',
  '"/api/install/inspect?customize="',
  'id="install-display-name"',
  'id="install-bundle-id"',
  'data-i18n="New app name (optional)"',
  'data-i18n="New Bundle ID (optional)"',
  '"/api/install/confirm"',
  'function showExtensionOptions(info)',
  'function updateExtensionSummary()',
  'const KO =',
]) {
  assert(html.includes(snippet), "Missing localized/responsive UI: " + snippet);
}
for (const id of [
  "btn-due", "btn-all", "btn-preview",
  "auto-enable", "auto-disable",
  "discord-save", "discord-clear", "discord-test",
  "btn-install", "btn-login", "btn-code",
]) {
  assert(html.includes('id="' + id + '"'), "Missing control: " + id);
}
// Under 420px, action groups must stay on one row and divide the available
// card width into three compact button slots without overflowing.
const iphoneMiniContent = 375 - 2 * 16 - 2 * 16 - 2;
assert((iphoneMiniContent - 2 * 6) / 3 > 90, "iPhone mini action buttons should fit 3 across");
assert(html.includes('#code-form .row { justify-content: flex-start; flex-wrap: nowrap; gap: 8px; }'));
assert(html.includes('<div class="row" style="margin-top:10px">'));

// Safari icon and already-approved Discord test stay intact through localization.
assert(html.includes('rel="apple-touch-icon"'));
assert(html.includes('rel="icon"'));
assert(html.includes('"/api/discord/test"'));
console.log("Localized dashboard JavaScript syntax, actions, labels and layout OK");

{
  const context = vm.createContext({ locale: "en", t: x => x, days: n => String(n) });
  for (const name of ["profileDate", "profileExpiryText"]) {
    const fn = embedded[1].match(new RegExp("function " + name + "\\([^)]*\\) \\{[\\s\\S]*?\\r?\\n\\}"));
    assert(fn, "missing profile expiry formatter: " + name);
    vm.runInContext(fn[0], context);
  }
  const expiry = vm.runInContext(`profileExpiryText({
    status: "compatible", days: 4,
    effective: "2026-12-06T21:30:12Z", latest: "2026-12-09T21:30:31Z",
  })`, context);
  assert.match(expiry.effective, /Effective profile expiry.*Dec 7, 2026.*6:30:12/);
  assert.match(expiry.latest, /Latest profile expiry.*Dec 10, 2026.*6:30:31/);
  assert.equal(vm.runInContext(
    'profileExpiryText({status:"no_match",latest:"2026-12-09T21:30:29Z"}).effective', context),
  "No compatible profile");
  assert.equal(vm.runInContext('profileExpiryText({status:"unknown"}).effective', context),
    "Effective expiry unavailable");
  assert(html.includes('"Effective profile expiry": "실제 호환 프로파일 만료일"'));
  console.log("Effective and latest expiry display, missing matches and KST dates OK");
}

// Waiting must be distinct from failure, remain understandable in both UI
// languages, and expose an authenticated cancellation action.
{
  const fn = embedded[1].match(/function jobMessage\([^)]*\) \{[\s\S]*?\r?\n\}/);
  assert(fn, "missing job status formatter");
  const context = vm.createContext({ t: x => x });
  vm.runInContext(fn[0], context);
  assert.match(vm.runInContext('jobMessage({running:true,waiting_for_phone:true})', context), /Waiting for iPhone response/);
  assert.equal(vm.runInContext('jobMessage({running:true,waiting_for_phone:true,cancel_requested:true})', context), "Stopping the wait…");
  assert.match(vm.runInContext('jobMessage({running:false,canceled:true,ok:false})', context), /Waiting canceled/);
  assert.equal(vm.runInContext('jobMessage({running:false,ok:true})', context), "Done.");
  assert.match(vm.runInContext('jobMessage({running:false,ok:false})', context), /did not complete successfully/);
  assert(html.includes('id="btn-cancel-wait"'));
  assert(html.includes('"/api/renew/cancel-wait"'));
  assert(html.includes('"대기 취소"'));
  console.log("Pending iPhone response, cancellation and completion UI OK");
}

// Installation progress stays next to the IPA controls, including its final
// failure/success. A later renewal moves the same panel back without copying
// log nodes or losing the reader's scroll position.
{
  const nodes = { "app-job-slot": {}, "install-job-slot": {}, "job": { scrollTop: 42 } };
  for (const id of ["app-job-slot", "install-job-slot"]) {
    nodes[id].append = panel => { panel.parentElement = nodes[id]; };
  }
  nodes.job.parentElement = nodes["app-job-slot"];
  const context = vm.createContext({ $: id => nodes[id], t: x => x, uploading: false });
  for (const name of ["placeJob", "installHint"]) {
    const fn = embedded[1].match(new RegExp("function " + name + "\\([^)]*\\) \\{[\\s\\S]*?\\r?\\n\\}"));
    assert(fn, "missing installation UI helper: " + name);
    vm.runInContext(fn[0], context);
  }
  vm.runInContext('placeJob({kind:"install",running:true})', context);
  assert.equal(nodes.job.parentElement, nodes["install-job-slot"]);
  vm.runInContext('placeJob({kind:"install",running:false,ok:false})', context);
  assert.equal(nodes.job.parentElement, nodes["install-job-slot"]);
  assert.equal(nodes.job.scrollTop, 42);
  vm.runInContext('placeJob({kind:"renew",running:true})', context);
  assert.equal(nodes.job.parentElement, nodes["app-job-slot"]);
  const hint = vm.runInContext('installHint({busy:true,job:{kind:"install",running:true}})', context);
  assert(hint.includes("Signing and installing"));
  assert.equal(vm.runInContext('installHint({busy:true,job:{kind:"install",running:false}})', context), "Checking…");
}

// Exercise the actual dashboard functions with controlled responses. An edit
// must survive polling, and a snapshot started before an action must not paint
// over the newer state once another refresh has been requested.
async function checkDashboardState() {
  const controls = { "auto-time": { value: "" }, "auto-days": { value: "" }, "auto-register-missing": { checked: false } };
  for (const control of Object.values(controls)) {
    control.listeners = {};
    control.addEventListener = (event, fn) => { control.listeners[event] = fn; };
  }
  const pending = [], rendered = [], timers = new Map();
  let nextTimer = 0;
  const context = vm.createContext({
    document: { getElementById: id => controls[id] },
    fetch: (_path, options) => new Promise((resolve, reject) => {
      pending.push({ resolve, reject, signal: options.signal });
      options.signal?.addEventListener("abort", () => reject(new Error("aborted")));
    }),
    AbortController,
    setTimeout: (fn, delay) => { timers.set(++nextTimer, { fn, delay }); return nextTimer; },
    clearTimeout: id => timers.delete(id),
    render: s => rendered.push(s.version),
    banner() {}, t: x => x,
  });
  const source = embedded[1];
  // Run only the draft declaration/helper/listeners: the full browser render
  // needs many unrelated DOM controls.
  const helper = source.match(/function syncAutoRenewInputs\(auto\) \{[\s\S]*?\r?\n\}\r?\nfor \(const id of \["auto-time", "auto-days", "auto-register-missing"\]\) \{[\s\S]*?\r?\n\}/);
  assert(helper);
  vm.runInContext('const $ = id => document.getElementById(id); let autoDraftDirty = false, autoSavePending = false;\n' + helper[0], context);
  vm.runInContext('syncAutoRenewInputs({time:"21:17",min_days:3})', context);
  controls["auto-time"].value = "22:30";
  controls["auto-time"].listeners.input();
  controls["auto-days"].value = "5";
  controls["auto-days"].listeners.change();
  vm.runInContext('syncAutoRenewInputs({time:"21:17",min_days:3})', context);
  assert.equal(controls["auto-time"].value, "22:30");
  assert.equal(controls["auto-days"].value, "5");
  vm.runInContext('autoSavePending = true; syncAutoRenewInputs({time:"21:17",min_days:3})', context);
  assert.equal(controls["auto-time"].value, "22:30", "an old response after save must not reset the draft");
  vm.runInContext('syncAutoRenewInputs({time:"22:30",min_days:5})', context);
  assert.equal(controls["auto-time"].value, "22:30");
  assert.equal(vm.runInContext('autoDraftDirty', context), false, "server confirmation clears the draft");
  controls["auto-register-missing"].checked = true;
  controls["auto-register-missing"].listeners.change();
  vm.runInContext('syncAutoRenewInputs({time:"22:30",min_days:5,register_missing_app_ids:false})', context);
  assert.equal(controls["auto-register-missing"].checked, true, "polling must not reset the checkbox draft");
  vm.runInContext('autoSavePending = true; syncAutoRenewInputs({time:"22:30",min_days:5,register_missing_app_ids:true})', context);
  assert.equal(vm.runInContext('autoDraftDirty', context), false, "checkbox save confirmation clears the draft");

  const api = source.match(/async function api\(path, body, signal\) \{[\s\S]*?\r?\n\}/);
  const refresh = source.match(/async function refresh\(\) \{[\s\S]*?\r?\n\}/);
  assert(api && refresh);
  vm.runInContext('let timer = null, refreshInFlight = false, refreshQueued = false;\n' + api[0] + '\n' + refresh[0], context);
  const snapshot = version => ({ version, busy:false, phone:{checking:false}, login:{phase:""}, job:{running:false} });
  const reply = (request, version) => request.resolve({ ok:true, json:async () => snapshot(version) });
  const first = vm.runInContext('refresh()', context);
  await vm.runInContext('refresh()', context);
  assert.equal(pending.length, 1, "concurrent refresh should share one active request");
  reply(pending[0], "older");
  await first;
  assert.deepEqual(rendered, [], "queued refresh must suppress the stale response");
  const queued = [...timers.values()].find(t => t.delay === 0);
  assert(queued, "queued refresh should start immediately");
  queued.fn();
  assert.equal(pending.length, 2);
  reply(pending[1], "newer");
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(rendered, ["newer"]);
  const nextPoll = [...timers.values()].find(t => t.delay === 15000);
  assert(nextPoll, "polling should continue after a response");
  nextPoll.fn();
  assert.equal(pending.length, 3);
  const timeout = [...timers.values()].find(t => t.delay === 10000);
  assert(timeout, "status requests need a timeout");
  timeout.fn();
  await new Promise(resolve => setImmediate(resolve));
  assert(pending[2].signal.aborted);
  assert([...timers.values()].some(t => t.delay === 15000), "polling should recover after timeout");
}
checkDashboardState().catch(error => { console.error(error); process.exitCode = 1; });

// Exercise restart recovery, failure retries, bounded output and hidden tabs.
async function checkLogPolling() {
  const view = { textContent:"before restart", scrollTop:0, clientHeight:100, scrollHeight:100 };
  const requests = [], responses = [], timers = [], pendingTimers = new Map();
  let id = 0;
  const document = { hidden:false };
  const context = vm.createContext({
    $: name => { assert.equal(name, "logs-view"); return view; }, document,
    AbortController,
    api: async name => {
      requests.push(name);
      const response = responses.shift();
      if (response instanceof Error) throw response;
      assert(response, "unexpected log request");
      return response;
    },
    setTimeout: (_fn, delay) => { timers.push(delay); pendingTimers.set(++id, delay); return id; },
    clearTimeout: id => pendingTimers.delete(id),
  });
  const poll = embedded[1].match(/async function pollLogs\(\) \{[\s\S]*?\r?\n\}/);
  assert(poll);
  vm.runInContext('let logSeq = 100;\n' + poll[0], context);
  responses.push({seq:2,lines:[]}, {seq:3,lines:["startup","ready","listening"]});
  await vm.runInContext('pollLogs()', context);
  assert.deepEqual(requests.splice(0), ["/api/logs?since=100", "/api/logs?since=0"]);
  assert.equal(view.textContent, "before restart\nstartup\nready\nlistening");
  assert.equal(vm.runInContext('logSeq', context), 3);
  assert.equal(view.scrollTop, view.scrollHeight);

  view.scrollTop = 10; view.scrollHeight = 1000;
  responses.push({seq:4,lines:["next"]});
  await vm.runInContext('pollLogs()', context);
  assert.deepEqual(requests.splice(0), ["/api/logs?since=3"]);
  assert.equal(view.scrollTop, 10, "polling must not disturb a reader scrolling back");

  responses.push({seq:1,lines:[]}, new Error("temporarily offline"));
  await vm.runInContext('pollLogs()', context);
  assert.equal(vm.runInContext('logSeq', context), 4);
  assert.deepEqual(requests.splice(0), ["/api/logs?since=4", "/api/logs?since=0"]);

  responses.push({seq:2005,lines:Array.from({length:2005}, (_,i) => "line " + i)});
  await vm.runInContext('pollLogs()', context);
  assert.equal(view.textContent.split("\n").length, 2000);
  assert(view.textContent.startsWith("line 5\n"));
  requests.length = 0;
  document.hidden = true;
  await vm.runInContext('pollLogs()', context);
  assert.deepEqual(requests, []);
  assert([...pendingTimers.values()].every(delay => delay === 2000), "abort timers must be cleared");
  assert.equal(timers.filter(delay => delay === 2000).length, 5, "polling must continue after failures or hidden tabs");
}

async function checkLogCopy() {
  const notices = [], copied = [];
  let removed = 0;
  const field = {value:"", style:{}, select(){}, setSelectionRange(){}, remove(){ removed++; }};
  const context = vm.createContext({
    $: id => { assert.equal(id, "logs-view"); return {textContent:"KST log sample"}; },
    navigator:{}, window:{isSecureContext:false}, t:x => x,
    document:{
      createElement: tag => { assert.equal(tag, "textarea"); return field; },
      body:{append: node => assert.equal(node, field)},
      execCommand: command => { assert.equal(command, "copy"); copied.push(field.value); return true; },
    },
    banner: (...args) => notices.push(args),
  });
  const copy = embedded[1].match(/async function copyLogs\(\) \{[\s\S]*?\r?\n\}/);
  assert(copy);
  vm.runInContext(copy[0], context);
  await vm.runInContext('copyLogs()', context);
  assert.deepEqual(copied, ["KST log sample"]);
  assert.equal(removed, 1, "HTTP clipboard fallback must remove the temporary field");
  assert.equal(notices.at(-1)[2], "good");
  context.document.execCommand = () => false;
  await vm.runInContext('copyLogs()', context);
  assert.equal(removed, 2);
  assert.equal(notices.at(-1)[2], "bad");
  context.navigator.clipboard = {writeText: async text => copied.push(text)};
  context.window.isSecureContext = true;
  await vm.runInContext('copyLogs()', context);
  assert.equal(copied.length, 2);
  assert.equal(removed, 2, "HTTPS should use the Clipboard API directly");
  assert.equal(notices.at(-1)[2], "good");
}
Promise.all([checkLogPolling(), checkLogCopy()]).then(() => {
  console.log("Server log restart recovery, retention, scrolling and HTTP/HTTPS copy OK");
}).catch(error => { console.error(error); process.exitCode = 1; });

// Polling must not replace a draft or an edit made while saving addresses.
async function checkPhoneAddresses() {
  const controls = {"phone-addresses":{value:""}, "phone-addresses-save":{disabled:false}};
  const requests = [], notices = [];
  let resolveSave, fail = false;
  const context = vm.createContext({
    $: id => { assert(controls[id], id); return controls[id]; },
    banner: (...args) => notices.push(args), t:x => x, refresh(){},
    api: async (url, body) => {
      requests.push({url, body});
      if (fail) throw new Error("Save at most two iPhone addresses.");
      return await new Promise(resolve => { resolveSave = resolve; });
    },
  });
  const sync = embedded[1].match(/function syncPhoneAddresses\(config\) \{[\s\S]*?\r?\n\}/);
  const save = embedded[1].match(/async function savePhoneAddresses\(\) \{[\s\S]*?\r?\n\}/);
  assert(sync && save);
  vm.runInContext('let addressDraftDirty = false, addressPending = null, addressSaving = false;\n' + sync[0] + '\n' + save[0], context);
  vm.runInContext('syncPhoneAddresses({addresses:["10.7.0.2:49152"]})', context);
  assert.equal(controls["phone-addresses"].value, "10.7.0.2:49152");
  controls["phone-addresses"].value = " 10.7.0.3:49152 \n\n";
  vm.runInContext('addressDraftDirty = true; syncPhoneAddresses({addresses:["10.7.0.2:49152"]})', context);
  assert.equal(controls["phone-addresses"].value, " 10.7.0.3:49152 \n\n");
  const pending = vm.runInContext('savePhoneAddresses()', context);
  assert.equal(controls["phone-addresses-save"].disabled, true);
  assert.equal(requests[0].url, "/api/phone-addresses");
  assert.equal(JSON.stringify(requests[0].body), JSON.stringify({addresses:["10.7.0.3:49152"]}));
  await vm.runInContext('savePhoneAddresses()', context);
  assert.equal(requests.length, 1, "duplicate save is blocked");
  resolveSave({addresses:["10.7.0.3:49152"]});
  await pending;
  vm.runInContext('syncPhoneAddresses({addresses:["10.7.0.2:49152"]})', context);
  assert.equal(controls["phone-addresses"].value, "10.7.0.3:49152", "stale status must not undo a save");
  vm.runInContext('syncPhoneAddresses({addresses:["10.7.0.3:49152"]})', context);
  assert.equal(vm.runInContext('addressDraftDirty', context), false);

  const second = vm.runInContext('savePhoneAddresses()', context);
  controls["phone-addresses"].value = "10.7.0.4:49152";
  vm.runInContext('addressDraftDirty = true; addressPending = null', context);
  resolveSave({addresses:["10.7.0.3:49152"]});
  await second;
  vm.runInContext('syncPhoneAddresses({addresses:["10.7.0.3:49152"]})', context);
  assert.equal(controls["phone-addresses"].value, "10.7.0.4:49152", "preserve edits during save");
  fail = true;
  await vm.runInContext('savePhoneAddresses()', context);
  assert.equal(controls["phone-addresses"].value, "10.7.0.4:49152");
  assert.equal(controls["phone-addresses-save"].disabled, false);
  assert(notices.some(args => args[2] === "bad"));
  fail = false;
  controls["phone-addresses"].value = "";
  const clear = vm.runInContext('savePhoneAddresses()', context);
  assert.equal(requests.at(-1).body.addresses.length, 0);
  resolveSave({addresses:[]});
  await clear;
  vm.runInContext('syncPhoneAddresses({addresses:[]})', context);
  assert.equal(controls["phone-addresses"].value, "");
  assert.equal(vm.runInContext('addressDraftDirty', context), false);
  console.log("Saved phone address drafts, save confirmation, errors and clearing OK");
}
checkPhoneAddresses().catch(error => { console.error(error); process.exitCode = 1; });



require("./check-jit-ui.cjs");
