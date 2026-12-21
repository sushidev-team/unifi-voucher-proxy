"use strict";

const $ = id => document.getElementById(id);
const invoke = (op, args = {}) => window.__TAURI__.core.invoke("manage", { request: { op, ...args } });
const languages = Object.keys(translations);
function languageFor(tag) {
  if (languages.includes(tag)) return tag;
  const parts = tag?.toLowerCase().split(/[-_]/) ?? [];
  const base = parts[0];
  if (base === "zh") {
    const traditional = parts.includes("hant") ||
      (!parts.includes("hans") && parts.some(part => ["tw", "hk", "mo"].includes(part)));
    return traditional ? "zh-TW" : "zh-CN";
  }
  return base === "pt" ? "pt-PT" : languages.includes(base) ? base : null;
}
const locale = languageFor(localStorage.getItem("locale")) || navigator.languages.map(languageFor).find(Boolean) || "en";
const t = translations[locale];
document.documentElement.lang = locale;
const picker=$("language");
picker.querySelector("summary img").src="flags/"+locale+".svg";
picker.querySelector("summary span").textContent=locale.toUpperCase();
for (const lang of languages) {
  const button = document.createElement("button");
  const img = document.createElement("img");
  img.className="flag";
  img.alt="";
  img.src="flags/"+lang+".svg";
  button.lang=lang;
  button.dataset.lang=lang;
  button.append(img,new Intl.DisplayNames([lang], {type:"language"}).of(lang));
  if (lang===locale) button.setAttribute("aria-current","true");
  button.onclick=()=>{
    picker.open=false;
    if (lang===locale) return;
    localStorage.setItem("locale",lang);
    location.reload();
  };
  $("languages").append(button);
}
document.addEventListener("click", e=>{ if (!picker.contains(e.target)) picker.open=false; });
picker.onkeydown=e=>{
  if (e.key==="Escape") { picker.open=false; picker.querySelector("summary").focus(); }
};
const titles = { calendar:t.calendar, security:t.security, home:t.home, clients:t.tokens, log:t.log, config:t.settings, diagnostics:t.diagnostics };
const rights = { "sites:read":t.site+" · "+t.read, "vouchers:read":t.vouchers+" · "+t.read,
  "vouchers:create":t.voucherCreate, "vouchers:revoke":t.voucherRevoke };
const actions = {
  "service:open":t.opens, "service:check":t.test, "settings:save":t.settings+" · "+t.saved,
  "settings:login-on":t.login+" ✓", "settings:login-off":t.login+" ✕",
  "service:start":t.start, "service:stop":t.stop, "service:diagnose":t.diagnostics,
  "update:check":t.updates, "update:install":t.install, "token:create":t.newToken,
  "token:revoke":t.token+" · "+t.revoke, "sites:list":rights["sites:read"],
  "vouchers:list":rights["vouchers:read"], "vouchers:create":t.voucherCreate, "vouchers:revoke":t.voucherRevoke
};
for (const el of document.querySelectorAll("[data-i]")) el.textContent = t[el.dataset.i];
for (const el of document.querySelectorAll("[data-label]")) {
  el.title=t[el.dataset.label];
  el.setAttribute("aria-label",el.title);
}
for (const el of document.querySelectorAll("[data-right]")) el.textContent=rights[el.dataset.right];
for (const el of document.querySelectorAll("[data-optional]")) el.placeholder=t.optional;
for (const days of [7,30,90,365]) {
  const caption=new Intl.NumberFormat(locale,{style:"unit",unit:"day",unitDisplay:"long"}).format(days);
  $("days").add(new Option(caption,days,days===30,days===30));
}
$("days").add(new Option(t.unlimited,""));
const date = value => new Date(value).toLocaleString(locale, {dateStyle:"short", timeStyle:"medium"});
function errorMessage(error) {
  const reason=String(error);
  if (Object.hasOwn(t,reason)) return t[reason];
  if (/Port|port/.test(reason)) return t.badPort;
  if (/Schlüsselspeicher/.test(reason)) return t.keyring;
  if (/Name|name/.test(reason)) return t.unique;
  if (/stoppen|läuft bereits/.test(reason)) return t.stopFirst;
  if (/Controllerwechsel/.test(reason)) return t.revoke+" · "+t.all+" · "+t.tokens;
  return t.badInput;
}
let pendingVersion=null, updating=false;
let statusData, tab = "home", filter = "", pages = [null], lastId, selected, editing = false;
let timer, revision = 0, pending = false, launchingUntil = 0;

function node(tag, text, cls) {
  const item = document.createElement(tag);
  if (text != null) item.textContent = text;
  if (cls) item.className = cls;
  return item;
}

function icon(id) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg","svg");
  const use = document.createElementNS(svg.namespaceURI,"use");
  use.setAttribute("href","#" + id);
  svg.append(use);
  return svg;
}

function notify(text) {
  clearTimeout(timer);
  $("toast").textContent = text;
  $("toast").hidden = false;
  timer = setTimeout(() => { $("toast").hidden = true; }, 3500);
}

function failure(error) {
  const dialog = document.querySelector("dialog[open]");
  if (dialog) {
    dialog.querySelector(".dialog-error")?.remove();
    const alert = node("p",errorMessage(error),"dialog-error");
    alert.setAttribute("role","alert");
    dialog.firstElementChild.append(alert);
  } else {
    $("fault").textContent = errorMessage(error);
    $("fault").hidden = false;
  }
}

async function change(op, args, done) {
  if (pending) return;
  pending = true;
  revision++;
  $("fault").hidden = true;
  const buttons = [...document.querySelectorAll("button:not(:disabled)")];
  buttons.forEach(b => b.disabled = true);
  try {
    const value = await invoke(op,args);
    done?.(value);
  } catch (error) {
    failure(error);
    if (op === "login") $("login").checked = statusData.login;
  } finally {
    pending = false;
    buttons.forEach(b => b.disabled = false);
    await refresh();
  }
}

function empty(container, symbol, heading, detail) {
  const box = node("div",null,"empty");
  box.append(icon(symbol),node("strong",heading),node("div",detail));
  container.replaceChildren(box);
}

function table(container, headers) {
  const grid = node("table");
  const row = grid.createTHead().insertRow();
  headers.forEach(h => row.append(node("th",h)));
  const body = grid.createTBody();
  container.replaceChildren(grid);
  return (...columns) => {
    const tr = body.insertRow();
    for (const column of columns) tr.insertCell().append(column);
  };
}

function label(text, below) {
  const result = node("div",text);
  if (below) result.append(node("small",below));
  return result;
}

function showEvents(container, events, full = false) {
  if (!events.length) return empty(container,"clock",t.empty,"");
  const add = table(container,[t.action,t.token,t.result,t.time]);
  for (const e of events) {
    const info = [e.site, e.count != null ? "× "+e.count : null, full && e.target].filter(Boolean).join(" · ");
    const ok = ["ok","verified"].includes(e.outcome);
    const result = node("div");
    result.append(node("span",ok ? t.ok : (e.status || "–") + " · " + t.errors, ok ? "pill" : "pill bad"));
    if (!ok) result.append(node("small",e.outcome));
    if (ok && full && e.elapsed != null) result.append(node("small",e.status + " · " + e.elapsed + " ms"));
    add(label(Object.hasOwn(actions,e.action) ? actions[e.action] : e.action,info),
      e.token === "-" ? "—" : e.token, result, date(e.ts));
  }
}

function showClients() {
  const visible = statusData.tokens.filter(t => t.state === "active" || $("show-old").checked);
  const list = $("token-list");
  if (!visible.length) return empty(list,"key",t.noTokens,t.newToken);
  const add = table(list,[t.name,t.rights,t.status,t.last,t.action]);
  for (const item of visible) {
    const tools = node("div",null,"actions");
    const history = node("button",t.log,"link");
    history.onclick = () => openLog(item.name);
    tools.append(history);
    if (item.state === "active") {
      const revoke = node("button",t.revoke,"link red");
      revoke.onclick = () => {
        selected = item.name;
        const last = statusData.tokens.filter(c => c.state === "active").length === 1;
        $("warning").textContent = item.name + (last && statusData.running ? " · " + t.lastToken : "");
        $("confirm").showModal();
      };
      deviceActions(tools,item);
      tools.append(revoke);
    }
    const state = node("div");
    state.append(node("span",t[item.state], item.state === "active" ? "pill" : "pill bad"));
    state.append(node("small",item.revoked ? date(item.revoked) : item.expires ? date(item.expires) : t.unlimited));
    add(label(item.name,t.created+" · "+date(item.created)),
      label(item.sites[0] === "*" ? t.all : item.sites.join(", "),item.scopes.map(r => rights[r]).join(", ")),
      state,item.last ? date(item.last) : "—",tools);
  }
}

let guideMode = localStorage.getItem("setupGuide");
let checkedRun = null, checkingRun = null, passed = false;

function setGuide(open) {
  guideMode=open ? "active" : "closed";
  localStorage.setItem("setupGuide",guideMode);
  checkedRun=null;
  $("discovery").hidden=true;
  navigate("home");
}

$("skip-guide").onclick=()=>setGuide(false);
$("restart-guide").onclick=()=>setGuide(true);

function renderGuide(data, count, transition) {
  if (guideMode===null && !data.host) {
    guideMode="active";
    localStorage.setItem("setupGuide",guideMode);
  }
  const visible=guideMode==="active";
  $("guide").hidden=!visible;
  $("grant-hint").hidden=!visible;
  $("key-guide").hidden=!visible || data.busy;
  $("open-count").textContent=String(data.opens ?? 0);
  if (!data.running) checkedRun=null;
  if (!visible || tab!=="home") return;
  const run=data.started || String(data.port);
  const step=!data.host ? 1 : !count ? 2 : !data.running || checkedRun!==run || !passed ? 3 : 4;
  $("guide-number").textContent=step+" / 4";
  $("progress").value=step;
  const action=$("guide-action");
  action.disabled=Boolean(transition);
  const info=(title,detail,help,text,click)=>{
    $("guide-title").textContent=title;
    $("guide-detail").textContent=detail;
    $("guide-help").textContent=help;
    action.textContent=text;
    action.onclick=click;
  };
  if(step===1) {
    info(t.setup,t.whyProxy,t.getStarted,t.address+" →",()=>navigate("config"));
  } else if(step===2) {
    info(t.newToken,t.reception,t.once,t.newToken+" →",()=>$("create").click());
  } else if(step===3) {
    if (!data.running) {
      info(t.start,t.getStarted,networkMode(data)+" · "+$("endpoint").textContent,t.start,()=>$("toggle").click());
    } else {
      const failed=checkedRun===run && !passed;
      info(t.test,failed?t.unreachable:t.checking+" …",
        failed?[t.address,t.key,t.pin].join(" · "):data.host,failed?t.retry:t.checking,()=>$("probe").click());
      action.disabled=!failed || checkingRun!==null || Boolean(transition);
      if (!failed && !transition && checkingRun===null) $("probe").click();
    }
  } else {
    info("WiFi Vouchers · "+t.setupAddProxyTitle,t.onboardingProxyNote,
      [t.setupProfileName,t.addModeProxy,t.setupProxyName,t.addProxyAddress+" ("+$("endpoint").textContent+" · "+networkMode(data)+")",t.addProxyToken,t.setupAddProxyAndConnect].join(" → "),
      t.finish+" ✓",()=>setGuide(false));
  }
}

async function suggestPort() {
  const preferred=Number($("port").value);
  const reserved=Number($("metrics").value)||null;
  $("port-hint").hidden=true;
  if (tab!=="config" || !preferred || preferred>65535 || statusData.busy) return;
  try {
    const port=await window.__TAURI__.core.invoke("suggest_port",{preferred,reserved});
    if (tab!=="config" || preferred!==Number($("port").value) || reserved!==(Number($("metrics").value)||null) || statusData.busy) return;
    if (port!==preferred) {
      const use=node("button",t.port+" · "+port,"link");
      use.type="button";
      use.onclick=()=>{
        editing=true;
        $("port").value=String(port);
        $("port-hint").hidden=true;
      };
      $("port-hint").replaceChildren(t.badPort,use);
      $("port-hint").hidden=false;
    }
  } catch { notify(t.badPort); }
}
$("port").onchange=suggestPort;
$("metrics").onchange=suggestPort;
$("find-proxy").onclick=async () => {
  const box=$("discovery");
  const button=$("find-proxy");
  button.disabled=true;
  box.hidden=false;
  box.textContent="mDNS · "+t.checking+" …";
  try {
    const endpoints=await window.__TAURI__.core.invoke("discover_proxies");
    box.replaceChildren(node("p",endpoints.length?t.confirmHost:"mDNS · _uvp._tcp · "+t.none));
    if (endpoints.length) box.append(node("p","WiFi Vouchers → "+t.addModeProxy+" · "+t.addProxyHint));
    endpoints.forEach((endpoint,i)=>{
      const row=node("div",null,"bar");
      const address=node("code",endpoint);
      address.id="discovered-"+i;
      const button=node("button",t.copy);
      button.onclick=()=>copy(address.id,button);
      row.append(address,button);
      box.append(row);
    });
  } catch { box.textContent="mDNS · "+t.unreachable; }
  finally {button.disabled=false;}
};

function renderStatus(data) {
  const count = data.tokens.filter(t => t.state === "active").length;
  if (data.running || data.error) launchingUntil = 0;
  const starting = Date.now() < launchingUntil || (data.busy && !data.running);
  const transition = data.stopping || starting || data.pending;
  $("total").textContent = count;
  $("requests").textContent = data.requests.toLocaleString(locale);
  $("failures").textContent = data.failures.toLocaleString(locale);
  securityStatus(data,starting);
  $("home").classList.toggle("online",data.running);
  $("service").textContent = data.stopping ? t.checking : starting ? t.startWait :
    data.pending ? t.checking : data.running ? t.running : data.host ? t.stopped : t.setup;
  const toggle = $("toggle");
  const setup=$("setup-proxy");
  const configured=Boolean(data.host && (count || renewable(data)));
  setup.hidden=configured || data.running || transition;
  setup.textContent=(data.host ? t.newToken : t.setup)+" →";
  toggle.disabled=Boolean(transition || (!data.running && !configured));
  toggle.title=toggle.disabled && !configured ? setup.textContent : "";
  toggle.setAttribute("aria-pressed",String(data.running));
  $("probe").hidden = !data.running || transition;
  toggle.replaceChildren(icon(data.running ? "stop" : "play"),data.running ? t.stop : t.start);
  if (data.error && $("fault").hidden && !data.running) failure(data.error);
  $("version").textContent = "UniFi Proxy Server · v" + data.version;
  $("checked").textContent = t.refresh+" · " + new Date().toLocaleTimeString(locale);
  $("locked").hidden = !(data.busy || starting);
  $("connection").disabled = data.busy || starting;
  $("login").checked = data.login;
  $("login").disabled = !data.login && (!data.host || !count);
  $("build-version").textContent="UniFi Proxy Server · v"+data.version;
  $("install-update").disabled=Boolean(data.busy || starting || updating);
  $("test-title").textContent=data.running?t.offline+" + "+t.service:t.offline;
  $("copy-metrics").hidden=!data.metricsPort;
  $("metrics-url").textContent=data.metricsPort?"http://127.0.0.1:"+data.metricsPort+"/metrics":t.none;
  if (!editing) {
    $("metrics").value=data.metricsPort || "";
    $("host").value = data.host;
    $("port").value = data.port;
    $("pin").value = data.pin;
    $("api-key").placeholder = data.host ? t.keyHint : t.key;
    $("api-key").required = !data.host;
  }
  renderGuide(data,count,transition);
  if (transition) setTimeout(refresh, 550);
}

async function refresh() {
  if (pending) return;
  const current = ++revision;
  try {
    const data = await invoke("status");
    if (current !== revision) return;
    statusData = data;
    renderStatus(data);
    if (tab === "clients") return showClients();
    if (tab === "calendar") {
      const jobs = await invoke("calendar");
      if (current===revision) renderJobs(jobs);
      return;
    }
    if (tab === "security" || tab === "config" || tab === "diagnostics") return;
    const full = tab === "log";
    const events = await invoke("history", {token:full && filter ? filter : null, before:full ? pages.at(-1) : null});
    if (current !== revision) return;
    if (!full) return showEvents($("recent"),events.rows.slice(0,5));
    const options = [new Option(t.all,""),new Option(t.service,"-")];
    for (const t of data.tokens) options.push(new Option(t.name,t.name));
    $("filter").replaceChildren(...options);
    $("filter").value = filter;
    showEvents($("history"),events.rows,true);
    lastId = events.rows.at(-1)?.id;
    $("previous").disabled = pages.length === 1;
    $("next").disabled = !events.more;
    $("pager").hidden = pages.length === 1 && !events.more;
  } catch (error) { if (current === revision) failure(error); }
}

function navigate(to) {
  if (tab === "config" && to !== tab) {
    $("api-key").value = "";
    editing = false;
  }
  if(tab==="calendar" && to!==tab) resetImport();
  tab = to;
  for (const id of Object.keys(titles)) $(id).hidden = id !== tab;
  $("page-title").textContent = titles[tab];
  $("create").hidden = tab !== "home" && tab !== "clients";
  document.querySelectorAll("[data-tab]").forEach(b => {
    if (b.dataset.tab === tab) b.setAttribute("aria-current","page");
    else b.removeAttribute("aria-current");
  });
  $("fault").hidden = true;
  window.scrollTo(0,0);
  refresh().then(()=>{
    if (tab==="config" && to===tab && guideMode==="active" && statusData && !statusData.busy) {
      $("host").focus();
      suggestPort();
    }
  });
}

function openLog(token = "") {
  filter = token;
  pages = [null];
  navigate("log");
}

function copy(id, button) {
  const value = $(id).textContent;
  Promise.resolve().then(() => navigator.clipboard.writeText(value)).then(() => {
    const original = [...button.childNodes];
    button.textContent = t.copied;
    setTimeout(() => button.replaceChildren(...original),1600);
  }).catch(() => {
    const range = document.createRange();
    range.selectNodeContents($(id));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    notify(t.copy+" · Ctrl/Cmd+C");
  });
}

document.querySelectorAll("[data-tab]").forEach(b => {
  b.onclick = () => b.dataset.tab === "log" ? openLog() : navigate(b.dataset.tab);
});
document.querySelectorAll(".close").forEach(b => b.onclick = () => b.closest("dialog").close());
document.querySelectorAll("dialog").forEach(d => d.addEventListener("close",() => d.querySelector(".dialog-error")?.remove()));
$("refresh-button").onclick = () => { $("fault").hidden = true; refresh(); };
$("see-all").onclick = () => openLog();
$("filter").onchange = e => openLog(e.target.value);
$("previous").onclick = () => { pages.pop(); window.scrollTo(0,0); refresh(); };
$("next").onclick = () => { pages.push(lastId); window.scrollTo(0,0); refresh(); };
$("show-old").onchange = showClients;
$("setup-proxy").onclick=()=>statusData.host ? $("create").click() : navigate("config");
$("toggle").onclick = () => {
  if (statusData.running) return change("stop");
  if (!statusData.host) return navigate("config");
  if (!renewable(statusData) && !statusData.tokens.some(t => t.state === "active")) return $("create").click();
  change("start",{},() => { launchingUntil = Date.now() + 5000; });
};
$("probe").onclick = async () => {
  $("fault").hidden = true;
  if (checkingRun!==null) return;
  checkingRun=statusData.started || String(statusData.port);
  $("probe").disabled = true;
  $("probe").textContent = t.checking;
  try {
    passed=await window.__TAURI__.core.invoke("check_controller");
    if (passed) {
      notify(t.reachable);
    } else {
      failure("unreachable");
    }
  } catch (error) { passed=false; failure(error); }
  finally {
    checkedRun=checkingRun;
    checkingRun=null;
    $("probe").textContent = t.test;
    $("probe").disabled = false;
    refresh();
  }
};
$("create").onclick = () => editDevice();
$("client-form").onsubmit = e => {
  e.preventDefault();
  const client = {
    name: $("name").value.trim(), sites: $("sites").value.split(",").map(s => s.trim()),
    scopes: new FormData(e.target).getAll("scope"), days: Number($("days").value) || null
  };
  client.policy=devicePolicy();
  if (editingToken) return change("tune",{name:client.name,policy:client.policy,days:client.days},()=>{
    $("new-client").close(); notify(t.saved);
  });
  change("issue",{client},token => {
    $("new-client").close();
    $("value").textContent = token;
    $("issued").showModal();
  });
};
$("issued").onclose = () => { $("value").textContent = ""; };
$("revoke").onclick = () => change("revoke",{name:selected},() => { $("confirm").close(); notify(t.revoked); });
$("copy-token").onclick = e => copy("value", e.currentTarget);
$("copy-endpoint").onclick = e => copy("endpoint", e.currentTarget);
$("settings-form").oninput = () => { editing = true; };
$("settings-form").onsubmit = e => {
  e.preventDefault();
  const settings = {host:$("host").value.trim(), port:Number($("port").value), pin:$("pin").value.trim(),metricsPort:Number($("metrics").value)||null};
  const key = $("api-key").value;
  $("api-key").value = "";
  change("save",{settings,key},() => { editing = false; navigate("home"); notify(t.saved); });
};
$("login").onchange = e => change("login",{enable:e.target.checked},() => notify(t.saved));
$("copy-metrics").onclick=e=>copy("metrics-url",e.currentTarget);
$("monitor-config").onclick=()=>{ navigate("config"); $("metrics").focus(); };
$("diagnose").onclick=async () => {
  const button=$("diagnose");
  button.disabled=true;
  const box=$("results");
  box.replaceChildren(node("p",t.checking+" …","empty"));
  try {
    const results=await window.__TAURI__.core.invoke("diagnose");
    const add=table(box,[t.action,t.expected,t.result]);
    const labels={health:"/healthz",anonymous:"∅ · /proxy/info",authorized:t.token+" · /proxy/info",policy:"/sites/default/clients"};
    for (const [name,r] of Object.entries(results)) {
      const match=r.actual===r.expected;
      add((labels[name] ? t.offline+" · "+labels[name] : "127.0.0.1 · "+name),r.expected,
        node("span",r.actual || t.unreachable,match?"pill":"pill bad"));
    }
  } catch (e) { box.replaceChildren(node("p",errorMessage(e),"empty")); }
  finally {button.disabled=false;}
};
async function update(expected=null) {
  if (updating) return;
  updating=true;
  $("check-update").disabled=true;
  $("install-update").hidden=true;
  pendingVersion=null;
  const result=$("update-result");
  result.textContent=(expected?t.install:t.checking)+" …";
  try {
    const release=await window.__TAURI__.core.invoke("software_update",{expected});
    if (expected) result.textContent=t.restart;
    else if (!release) result.textContent=t.current;
    else {
      result.textContent=["v"+release.version,release.notes,release.installable?"":t.blocked].filter(Boolean).join(" · ");
      if (release.installable) {
        pendingVersion=release.version;
        $("install-update").hidden=false;
        $("install-update").textContent=t.install+" · v"+pendingVersion;
      }
    }
  } catch (e) {
    const messages={updateOffline:t.unreachable,updateInvalid:t.invalid,updateChanged:t.retry,updateBlocked:t.blocked,
      updateFailed:t.error,updateUnavailable:t.unavailable,stopFirst:t.stopFirst};
    result.textContent=messages[e] || t.error;
  } finally {
    updating=false;
    $("check-update").disabled=false;
    await refresh();
  }
}
$("check-update").onclick=()=>update();
$("install-update").onclick=()=>{ if (pendingVersion) update(pendingVersion); };
window.addEventListener("DOMContentLoaded",()=>navigate("home"));
setInterval(() => { if (!document.hidden && !document.querySelector("dialog[open]")) refresh(); },5000);
document.addEventListener("visibilitychange",() => { if (!document.hidden) refresh(); });
