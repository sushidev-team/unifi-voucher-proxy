// Invoked only by the protected updater-signing job. No credentials in argv or logs.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, constants } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { guard, packages, version, regular, signatureAt } from './release.mjs';

try {
  guard();
  const key = process.env.TAURI_SIGNING_PRIVATE_KEY;
  const password = process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD;
  if (!key || !password) throw Error();
  const signer = fileURLToPath(new URL('../node_modules/@tauri-apps/cli/tauri.js',import.meta.url));
  mkdirSync('signed',{mode:0o700});
  for (const {file} of packages) {
    const original = join('packages',file);
    const dest = join('signed',file);
    regular(original);
    copyFileSync(original,dest,constants.COPYFILE_EXCL);
    execFileSync(process.execPath,[signer,'signer','sign','--app-version',version,dest],{
      env:{PATH:process.env.PATH,HOME:process.env.HOME,
        TAURI_SIGNING_PRIVATE_KEY:key,TAURI_SIGNING_PRIVATE_KEY_PASSWORD:password},
      stdio:'ignore',timeout:120000,
    });
    signatureAt(dest+'.sig');
  }
} catch {
  console.error('Release signing failed. Check the protected signing environment and package set.');
  process.exitCode = 1;
}
