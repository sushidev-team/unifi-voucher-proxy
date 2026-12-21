// Browser smoke test of the bundled files with a synthetic IPC boundary.
// The Rust tests cover the actual listener, storage and authorization.
import { strict as assert } from "node:assert";
import { chromium } from "playwright";

const browser = await chromium.launch({ channel: "chrome", headless: true });
const page = await browser.newPage({ viewport: { width: 1110, height: 784 }, locale: "de-AT" });
page.setDefaultTimeout(7500);
const errors = [];
page.on("pageerror", error => errors.push(String(error)));

await page.addInitScript(() => {
  const state = {
    port: 8080, login: false, busy: false, running: false, pending: false, tokens: [],
    host: "", pin: "", version: "0.1.0", requests: 0, failures: 0
  };
  window.checks=0;
  const events = [];
  function log(action, token = "-") {
    events.unshift({ action, token, ts: new Date().toISOString(), id: events.length + 1, status: 200, outcome: "ok" });
  }
  async function invoke(cmd, { request } = {}) {
    if (cmd === "check_controller") return ++window.checks>1;
    if (cmd === "discover_proxies") return ["https://desk.local:443"];
    if (cmd === "suggest_port") return 8100;
    if (cmd === "diagnose") return {anonymous:{expected:401,actual:401}, "/metrics":{expected:200,actual:200}};
    if (cmd === "software_update") return {version:"0.3.0",notes:"<test>",installable:true};
    if (cmd !== "manage") throw new Error("Unexpected command");
    switch (request.op) {
      case "status":
        return structuredClone(state);
      case "calendar":return state.jobs || [];
      case "preview":{
        const start=Math.floor(Date.now()/1000)+3600, due=start-1800;
        return {digest:"mock-review",rows:[
          {title:"Design Workshop",recipient:"alex@example.test",starts:start,due,reason:"queued"},
          {title:"Online · Zoom",starts:start+3600,reason:"online"},
          {title:"Lunch",starts:start+7200,reason:"none"},
          {title:"Workshop",starts:start+10800,reason:"location"},
        ]};
      }
      case "secure":state.security=request.security;return;
      case "tune":state.tokens[0].policy=request.policy;return;
      case "rotate":return "new-mock-token";
      case "schedule":
        if(request.digest!=="mock-review")throw new Error("review");
        state.jobs=[{starts:2000000000,due:1999998200,recipient:"guest@example.org",reason:"queued"}];return;
      case "clearCalendar":state.jobs=[];return;
      case "history":
        return { rows: events.filter(e => !request.token || e.token === request.token), more: false };
      case "issue":
        state.tokens.push({ ...request.client, created: new Date().toISOString(), state: "active" });
        log("token:create", request.client.name);
        return "uvp_SyntheticTestToken";
      case "save":
        Object.assign(state, request.settings);
        log("settings:save");
        return;
      case "start":
        state.busy = state.running = true;
        log("service:start");
        state.requests++;
        log("sites:list", state.tokens[0].name);
        return;
      case "stop":
        state.busy = state.running = false;
        log("service:stop");
        return;
      case "revoke":
        state.tokens.find(t => t.name === request.name).state = "revoked";
        log("token:revoke", request.name);
        return;
      default:
        throw new Error(request.op);
    }
  }
  window.__TAURI__ = { core: { invoke } };
});

try {
  await page.goto(new URL("../ui/index.html", import.meta.url).href);
  await page.waitForSelector("#setup-proxy:visible");
  assert.ok(await page.isDisabled("#toggle"));
  await page.waitForSelector("#guide:visible");
  await page.click("#skip-guide");
  await page.reload();
  await page.waitForSelector("#setup-proxy:visible");
  assert.ok(await page.isHidden("#guide"));
  await page.click('[data-tab="config"]');
  await page.click("#restart-guide");
  await page.click("#find-proxy");
  await page.waitForSelector("#discovered-0");
  assert.equal(await page.textContent("#discovered-0"),"https://desk.local:443");
  await page.click("#guide-action");
  await page.click("#port-hint button");
  assert.equal(await page.inputValue("#port"),"8100");
  assert.equal(await page.inputValue("#host"),"");
  await page.fill("#host", "console.example.test");
  await page.fill("#api-key", "fake");
  await page.click("#connection button.primary");
  await page.waitForFunction(() => document.querySelector("#setup-proxy").textContent.includes(translations.de.newToken));
  assert.equal(await page.textContent("#guide-number"),"2 / 4");
  await page.click("#guide-action");
  await page.fill("#name", "Empfang-iPad");
  await page.fill("#sites", "default");
  await page.click("#client-form .primary");
  await page.waitForSelector("#issued[open]");
  assert.equal(await page.textContent("#value"), "uvp_SyntheticTestToken");
  await page.click("#issued .close");
  await page.waitForFunction(() => !document.querySelector("#value").textContent);
  assert.equal(await page.textContent("#guide-number"),"3 / 4");
  await page.click("#guide-action");
  await page.waitForSelector('#toggle[aria-pressed="true"]');
  await page.waitForFunction(()=>document.querySelector("#guide-action").textContent===translations.de.retry);
  assert.equal(await page.evaluate(()=>window.checks),1);
  await page.click("#guide-action");
  await page.waitForFunction(()=>document.querySelector("#guide-number").textContent==="4 / 4");
  assert.match(await page.textContent("#guide-help"),/127\.0\.0\.1:8100/);
  await page.click("#guide-action");
  await page.waitForSelector("#guide",{state:"hidden"});
  await page.waitForFunction(() => document.querySelector("#toast").textContent.includes(translations.de.reachable));
  const tops = await page.locator(".stats article").evaluateAll(items => items.map(e => e.offsetTop));
  assert.equal(new Set(tops).size, 1);
  await page.click('[data-tab="clients"]');
  await page.click("#token-list button");
  await page.waitForSelector("#history table");
  assert.equal(await page.inputValue("#filter"), "Empfang-iPad");
  await page.setViewportSize({ width: 740, height: 580 });
  for (const tab of ["home", "clients", "log", "config"]) {
    await page.click('[data-tab="' + tab + '"]');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), tab);
  }
  assert.equal(await page.isDisabled("#host"), true);
  await page.click("#check-update");
  await page.waitForSelector("#install-update");
  assert.equal(await page.isDisabled("#install-update"), true);
  assert.match(await page.textContent("#update-result"), /<test>/);
  await page.click('[data-tab="diagnostics"]');
  await page.click("#diagnose");
  await page.waitForSelector("#results table");
  assert.equal(await page.locator("#results .pill:not(.bad)").count(),2);
  await page.click('[data-tab="home"]');
  await page.click("#toggle");
  await page.waitForSelector("#probe", { state: "hidden" });
  await page.click('[data-tab="clients"]');
  await page.locator("#token-list button").nth(1).click();
  await page.fill("#daily","20");
  await page.click("#client-form .primary");
  await page.locator("#token-list button").nth(1).click();
  assert.equal(await page.inputValue("#daily"),"20");
  await page.keyboard.press("Escape");
  await page.locator("#token-list button").nth(2).click();
  await page.click("#rotate-dialog .danger");
  await page.waitForSelector("#issued[open]");
  assert.equal(await page.textContent("#value"),"new-mock-token");
  await page.keyboard.press("Escape");
  await page.click('[data-tab="security"]');
  await page.selectOption("#mode","enterprise");
  assert.ok(await page.isVisible("#ca-file"));
  await page.selectOption("#mode","local");
  await page.fill("#retention","30");
  await page.click("#security-form button");
  await page.waitForFunction(()=>document.querySelector("#protection").textContent.includes("30"));
  await page.click('[data-tab="calendar"]');
  await page.click("#sample");
  await page.waitForSelector("#preview-rows table");
  assert.match(await page.textContent("#preview-count"),/1 \/ 4/);
  assert.ok(await page.isHidden("#schedule"));
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  if(process.env.UVP_TEST_SHOT)await page.screenshot({path:process.env.UVP_TEST_SHOT,fullPage:true});
  await page.setInputFiles("#ics",{name:"example.ics",mimeType:"text/calendar",buffer:Buffer.from("BEGIN:VCALENDAR")});
  await page.fill("#domain","example.org");
  await page.click("#review");
  await page.waitForSelector("#schedule:visible");
  await page.fill("#location","Vienna");
  assert.ok(await page.isHidden("#schedule"));
  await page.click("#review");
  for(const [id,value] of Object.entries({smtp:"smtp.example.org",sender:"info@example.org","smtp-user":"guest","smtp-pass":"test",ssid:"Guest","mail-token":"test"}))await page.fill("#"+id,value);
  await page.check("#consent");
  await page.click("#activate");
  await page.waitForSelector("#disarm:visible");
  await page.click("#disarm");
  await page.waitForSelector("#jobs .empty");
  await page.click('[data-tab="clients"]');
  await page.click("#token-list .red");
  await page.click("#revoke");
  await page.waitForSelector("#token-list .empty");
  await page.check("#show-old");
  await page.waitForSelector("#token-list .bad");
  const locales = await page.evaluate(() => Object.keys(translations));
  assert.equal(locales.length,28);
  assert.deepEqual(await page.evaluate(() =>
    ["ja-JP", "zh", "zh-Hans", "zh-Hant", "zh-HK", "zh-Hans-TW", "zh_TW"].map(languageFor)),
    ["ja", "zh-CN", "zh-CN", "zh-TW", "zh-TW", "zh-CN", "zh-TW"]);
  await page.click('[data-tab="config"]');
  await page.click("#restart-guide");
  for (const locale of locales) {
    await page.click("#language summary");
    await page.click('[data-lang="'+locale+'"]');
    await page.waitForFunction(lang => document.documentElement.lang === lang && document.querySelector("#setup-proxy:not([hidden])") && document.querySelector("summary img").naturalWidth > 0,locale);
    const valid=await page.evaluate(() =>
      Object.keys(translations.en).every(key => typeof t[key]==="string" && t[key].length) &&
      [...document.querySelectorAll("[data-i]")].every(e=>e.textContent.trim()) &&
      document.documentElement.scrollWidth <= window.innerWidth);
    assert.ok(valid,locale);
  }
  assert.deepEqual(errors, []);
  console.log("Desktop UI smoke test passed.");
} finally {
  await browser.close();
}
