// Public metadata shared by the isolated signing and publishing jobs.
import { readFileSync, lstatSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';

export const repo = 'sushidev-team/unifi-voucher-proxy';
export const version = readFileSync(new URL('../Cargo.toml', import.meta.url), 'utf8')
  .match(/^version = "(\d+\.\d+\.\d+)"$/m)?.[1];
if (!version || !/^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(version)) throw Error('Stable desktop version required');
export const tag = 'desktop-v' + version;
export const packages = [
  ['windows','x86_64','exe'], ['windows','aarch64','exe'],
  ['darwin','x86_64','app.tar.gz'], ['darwin','aarch64','app.tar.gz'],
  ['linux','x86_64','AppImage'], ['linux','x86_64','deb'],
].map(([target,arch,format]) => ({
  target, arch, format,
  file: ['unifi-proxy-server',target,arch,version].join('-') + '.' + format,
}));

export function assertRelease(event, env) {
  const r = event.release;
  if (env.GITHUB_EVENT_NAME !== 'release' || event.action !== 'published' ||
      env.GITHUB_REPOSITORY !== repo || event.repository?.full_name !== repo ||
      env.GITHUB_REF !== 'refs/tags/' + tag || r?.tag_name !== tag ||
      r.draft !== false || r.prerelease !== false || !r.published_at ||
      !Number.isSafeInteger(r.id) || !/^[0-9a-f]{40}$/.test(env.GITHUB_SHA ?? '')) {
    throw Error('Expected the published stable desktop release for this exact version');
  }
}
export function guard() {
  assertRelease(JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH,'utf8')), process.env);
}
export function regular(path, max = 256 * 1024 * 1024) {
  const s = lstatSync(path);
  if (!s.isFile() || !s.size || s.size > max) throw Error('Missing or invalid release file');
  return s.size;
}
export function decode(value) {
  if (!value || value.length > 4096) throw Error('Missing or invalid signature metadata');
  const bytes = Buffer.from(value,'base64');
  if (bytes.toString('base64') !== value) throw Error('Invalid signing metadata encoding');
  return bytes.toString('utf8');
}
export function publicKey(encoded) {
  const text = decode(encoded);
  if (!/^untrusted comment: [^\r\n]+\r?\n[A-Za-z0-9+/]{56}\r?\n?$/.test(text)) throw Error('Invalid Tauri public key');
  const key = text.split(/\r?\n/)[1];
  if (Buffer.from(key,'base64').subarray(0,2).toString('hex') !== '4564') throw Error('Expected a minisign public key');
  // Only export the public key bytes, never a caller-provided free-form comment.
  return 'untrusted comment: UniFi Proxy Server public key\n' + key + '\n';
}
export function signatureAt(path) {
  regular(path, 4096);
  const signature = readFileSync(path,'utf8').trim();
  const lines = decode(signature).trimEnd().split(/\r?\n/);
  if (lines.length !== 4 || !lines[0].startsWith('untrusted comment: ') ||
      !lines[2].startsWith('trusted comment: ') ||
      lines[2].slice(17).split('\t').filter(s=>s.startsWith('version:')).join() !== 'version:' + version ||
      !/^[A-Za-z0-9+/]{99}=$/.test(lines[1]) ||
      !/^[A-Za-z0-9+/]{86}==$/.test(lines[3])) throw Error('Invalid or unbound Tauri signature');
  return signature;
}

// Verify the actual bytes and the signed trusted comment with the pinned public key.
// Only public inputs are passed to minisign.
export function verifyAll(directory, encodedKey) {
  const tmp = mkdtempSync(join(tmpdir(), 'proxy-verify-'));
  try {
    const key = join(tmp, 'public.key');
    writeFileSync(key, publicKey(encodedKey));
    for (const {file} of packages) {
      const path = resolve(directory,file);
      regular(path);
      const sig = join(tmp, file+'.minisig');
      writeFileSync(sig, decode(signatureAt(path+'.sig')).trimEnd()+'\n');
      execFileSync('minisign',['-Vm',path,'-p',key,'-x',sig],{stdio:'ignore',env:{PATH:process.env.PATH}});
    }
  } finally { rmSync(tmp,{recursive:true,force:true}); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    guard();
    publicKey(process.env.UVP_UPDATE_PUBLIC_KEY);
    if (process.argv[2] === 'verify') verifyAll('signed',process.env.UVP_UPDATE_PUBLIC_KEY);
    else if (process.argv[2] === 'version') console.log(version);
    else throw Error('Unknown mode');
  } catch {
    console.error('Desktop release identity, public key or artifact verification failed.');
    process.exitCode = 1;
  }
}
