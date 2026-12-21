// Stage signed release files for the read-only GetVouchers Cloud package API.
// Never read a private key, execute an installer, or change a published catalog.
import { readFile, mkdir, writeFile, copyFile, constants, lstat } from "node:fs/promises";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

const [destination, ...artifacts] = process.argv.slice(2);
if (!destination || !artifacts.length) {
  throw Error("Usage: node scripts/catalog.mjs NEW_DIRECTORY target/arch/path/to/artifact ...");
}
const manifest = await readFile(fileURLToPath(new URL("../Cargo.toml", import.meta.url)), "utf8");
const version = manifest.match(/^version = "(\d+\.\d+\.\d+)"$/m)?.[1];
if (!version) throw Error("Expected a stable version in desktop/Cargo.toml");
const files = new Set();
const releases = [];
for (const item of artifacts) {
  const match = /^(windows|darwin|linux)\/(aarch64|x86_64)\/(.+)$/.exec(item);
  if (!match) throw Error("Expected target/arch/path");
  const [, target, arch, path] = match;
  const extension = { windows:"exe", darwin:"app.tar.gz", linux:"AppImage" }[target];
  const file = `unifi-proxy-server-${target}-${arch}-${version}.${extension}`;
  if (files.has(file)) throw Error("Duplicate platform");
  files.add(file);
  const artifact = await lstat(path);
  if (!basename(path).endsWith("."+extension) || !artifact.isFile() ||
      artifact.size < 1 || artifact.size > 256*1024*1024) throw Error("Invalid artifact");
  const signature = (await readFile(path+".sig","utf8")).trim();
  const raw = Buffer.from(signature,"base64");
  const comment = raw.toString("utf8").split(/\r?\n/)[2];
  // Format preflight only. The Tauri client verifies both signatures before installing.
  if (signature.length>4096 || raw.toString("base64")!==signature ||
      !comment?.startsWith("trusted comment: ") ||
      !comment.split("\t").includes("version:"+version)) throw Error("Expected version-bound Tauri signature");
  releases.push({package:"unifi-proxy-server",target,arch,version,file,signature,notes:""});
}
await mkdir(destination);
for (const [i,release] of releases.entries()) {
  await copyFile(artifacts[i].split("/").slice(2).join("/"),join(destination,release.file),constants.COPYFILE_EXCL);
}
await writeFile(join(destination,"catalog.json"),JSON.stringify(releases,null,2)+"\n",{flag:"wx"});
console.log(`Staged ${releases.length} release(s) for ${version}.`);
