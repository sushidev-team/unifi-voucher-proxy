import { strict as assert } from "node:assert";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const script=fileURLToPath(new URL("../scripts/catalog.mjs",import.meta.url));
const version=(await readFile(new URL("../Cargo.toml",import.meta.url),"utf8")).match(/^version = "([^"]+)"/m)[1];
const dir=await mkdtemp(join(tmpdir(),"uvp-catalog-"));
try {
  const artifact=join(dir,"test.exe");
  await writeFile(artifact,"dummy");
  const run=(...items)=>spawnSync(process.execPath,[script,"staged",...items],{cwd:dir,encoding:"utf8"});
  const item="windows/aarch64/test.exe";
  assert.notEqual(run(item).status,0);
  const signature=v=>Buffer.from("fixture\nfixture\ntrusted comment: timestamp:0\tversion:"+v+"\nfixture\n").toString("base64");
  await writeFile(artifact+".sig",signature("0.0.0"));
  assert.notEqual(run(item).status,0);
  await writeFile(artifact+".sig",signature(version));
  assert.notEqual(run(item,item).status,0);
  assert.notEqual(run("linux/aarch64/test.exe").status,0);
  assert.equal(run(item).status,0);
  const [entry]=JSON.parse(await readFile(join(dir,"staged","catalog.json")));
  assert.equal(entry.version,version);
  assert.equal(entry.file,`unifi-proxy-server-windows-aarch64-${version}.exe`);
  assert.equal(await readFile(join(dir,"staged",entry.file),"utf8"),"dummy");
  assert.notEqual(run(item).status,0);
  console.log("Update catalog checks passed.");
} finally {
  await rm(dir,{recursive:true,force:true});
}
