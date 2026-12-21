// Render the real bundled UI. Only the Tauri IPC layer uses sample data.
import { strict as assert } from "node:assert";
import { mkdir, readFile, stat } from "node:fs/promises";
import { chromium } from "playwright";
import { resolve } from "node:path";

const out=resolve(process.argv[2] || "target/screenshots");
const version=(await readFile(new URL("../Cargo.toml",import.meta.url),"utf8")).match(/^version = "([^"]+)"/m)[1];
await mkdir(out,{recursive:true});
const browser=await chromium.launch({channel:"chrome", headless:true});
try {
  const page=await browser.newPage({viewport:{width:900,height:754},locale:"de-AT",timezoneId:"Europe/Vienna"});
  page.setDefaultTimeout(7500);
  page.on("pageerror",error=>{throw error;});
  await page.clock.setFixedTime(new Date("2026-12-19T13:42:00Z"));
  await page.addInitScript(version=>{
    localStorage.setItem("locale",location.hash.slice(1));
    let live=false;
    const tokens=["iPad-01","Lobby"].map(name=>({name,state:"active"}));
    window.__TAURI__={core:{async invoke(cmd,{request}){
      if(cmd!=="manage")throw new Error(cmd);
      switch(request.op){
        case "status":return {port:8080,metricsPort:9090,host:"https://console.example",pin:"",version,
          running:live,busy:live,tokens,requests:live?18:0,failures:0};
        case "start":live=true;return;
        case "history":{
          const data=live?[["sites:list","Lobby"],["service:start","-"]]:[["token:create","Lobby"],["token:create","iPad-01"]];
          return {rows:data.map(([action,token],i)=>({id:3-i,action,token,ts:new Date(Date.now()-(i+1)*60000).toISOString(),outcome:"ok",status:200})),more:false};
        }
        default:throw new Error(request.op);
      }
    }}};
  },version);
  const target=new URL("../ui/index.html",import.meta.url);
  await page.goto(target.href);
  const codes=await page.evaluate(()=>Object.keys(translations));
  assert.equal(codes.length,28);
  for (const code of codes){
    target.search="?preview="+code;
    target.hash=code;
    await page.goto(target.href);
    await page.waitForSelector("#toggle:enabled");
    await page.evaluate(()=>document.fonts.ready);
    assert.equal(await page.getAttribute("html","lang"),code);
    for(const mode of ["start","running","token"]){
      if(mode==="running"){
        await page.click("#toggle");
        await page.mouse.move(1,1);
        await page.waitForSelector('#toggle[aria-pressed="true"]');
      }
      await page.waitForSelector("#recent tbody tr");
      assert.ok(await page.evaluate(()=>[...document.images].every(img=>img.naturalWidth>0) &&
        document.documentElement.scrollWidth<=window.innerWidth &&
        document.querySelector("#recent").getBoundingClientRect().bottom < document.querySelector("nav").getBoundingClientRect().top),code);
      const path=resolve(out,mode+"-"+code+".png");
      if (mode==="token") {
        await page.click("#create");
        await page.fill("#name","Hotel-01");
        await page.fill("#sites","lobby");
        await page.check('[value="vouchers:create"]');
        await page.mouse.move(1,1);
        const dialog=page.locator("#new-client");
        assert.ok(await dialog.evaluate(el=>el.scrollHeight<=el.clientHeight+1),code);
        await dialog.screenshot({path,animations:"disabled"});
      } else {
        await page.screenshot({path, animations:"disabled"});
      }
      assert.ok((await stat(path)).size<=200*1024,path);
    }
  }
  console.log(`Generated ${codes.length * 3} localized preview screenshots.`);
} finally {
  await browser.close();
}
