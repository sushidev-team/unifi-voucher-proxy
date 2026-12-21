// Release-only publisher. Same Fairu GraphQL contract as WiFi Vouchers.
// The API token is sent only to the fixed GraphQL origin, never to storage.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { guard, packages, version, tag, regular, publicKey, verifyAll } from './release.mjs';

export async function digest(body, limit) {
  const hash = createHash('sha256');
  let size = 0;
  for await (const chunk of body) {
    size += chunk.length;
    if (size > limit) throw Error('Oversized transfer');
    hash.update(chunk);
  }
  return {size,sha256:hash.digest('hex')};
}

function transfer(value) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.port) throw Error('Invalid transfer');
  return url.href;
}

export function permanent(url, id, file) {
  if (!/^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(id) ||
      !['files.fairu.app','fairu.app'].some(host => url === 'https://' + host + '/' + id + '/' + file)) {
    throw Error('Unexpected public download location');
  }
  return url;
}

export class Fairu {
  constructor(tenant, token, request = fetch) {
    if (!/^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(tenant) || !token) throw Error('Missing Fairu configuration');
    this.tenant = tenant;
    this.token = token;
    this.request = request;
  }

  async api(query, variables) {
    const response = await this.request('https://fairu.app/graphql', {
      method:'POST', redirect:'error', signal:AbortSignal.timeout(60000),
      headers:{tenant:this.tenant, Authorization:'Bearer ' + this.token, 'Content-Type':'application/json', Accept:'application/json'},
      body:JSON.stringify({query,variables}),
    });
    if (!response.ok) throw Error('Fairu API unavailable');
    const result = await response.json();
    if (result.errors?.length || !result.data) throw Error('Fairu API rejected operation');
    return result.data;
  }

  async find(folder,name,type) {
    const matches = [];
    for (let page=1; page<=1000; page++) {
      const {fairuFolder} = await this.api(
        'query Entries($folder:ID,$page:Int){fairuFolder(folder:$folder,page:$page,perPage:100){data{... on FairuFolder{__typename id name} ... on FairuAsset{__typename id name}} paginatorInfo{hasMorePages}}}',
        {folder,page});
      if (!Array.isArray(fairuFolder?.data)) throw Error('Unavailable folder');
      matches.push(...fairuFolder.data.filter(entry=>entry.name === name));
      if (!fairuFolder.paginatorInfo?.hasMorePages) {
        if (!matches.length) return null;
        if (matches.length !== 1 || matches[0].__typename !== type || !matches[0].id) throw Error('Conflicting Fairu entries');
        return matches[0].id;
      }
    }
    throw Error('Folder pagination limit exceeded');
  }

  async folder(name,parent=null) {
    const id = await this.find(parent,name,'FairuFolder');
    if (id) return id;
    const {createFairuFolder} = await this.api(
      'mutation Folder($data:FairuFolderDTO!){createFairuFolder(data:$data){id}}',{data:{name,parent}});
    if (!createFairuFolder?.id) throw Error('Cannot create folder');
    return createFairuFolder.id;
  }

  async publish(item,folder,dir) {
    if (!packages.includes(item)) throw Error('Unlisted artifact');
    const {target,arch,format,file} = item;
    const path = join(dir,file);
    const expected = await digest(createReadStream(path),regular(path));
    let id = await this.find(folder,file,'FairuAsset');
    if (!id) {
      const {createFairuUploadLink:link} = await this.api(
        'mutation Upload($filename:String!,$folder:ID,$fileSize:Int){createFairuUploadLink(filename:$filename,folder:$folder,fileSize:$fileSize,type:STANDARD){id upload_url sync_url mime}}',
        {filename:file,folder,fileSize:expected.size});
      if (!link?.id) throw Error('Missing upload ID');
      const upload = transfer(link.upload_url);
      const sync = transfer(link.sync_url);
      const sent = await this.request(upload,{
        method:'PUT',redirect:'error',signal:AbortSignal.timeout(600000),duplex:'half',
        headers:{'Content-Type':link.mime || 'application/octet-stream','Content-Length':String(expected.size)},
        body:createReadStream(path),
      });
      if (!sent.ok) throw Error('Storage refused upload');
      const synced = await this.request(sync,{redirect:'error',signal:AbortSignal.timeout(120000)});
      if (!synced.ok) throw Error('Asset sync failed');
      id = link.id;
    }

    // Existing versions are immutable. Never replace a different file on retry.
    for (let n=0; n<12; n++) {
      const {fairuFile:asset} = await this.api('query Asset($id:ID!){fairuFile(id:$id){url blocked has_error}}',{id});
      if (asset?.blocked || asset?.has_error) throw Error('Blocked or failed release file');
      if (asset?.url) {
        const url = permanent(asset.url,id,file);
        const response = await this.request(url,{redirect:'error',signal:AbortSignal.timeout(300000)});
        if (response.status !== 200 || !response.body) throw Error('Public download unavailable');
        const actual = await digest(response.body,expected.size);
        if (actual.size !== expected.size || actual.sha256 !== expected.sha256) throw Error('Download checksum mismatch');
        return {target,arch,format,filename:file,fileId:id,url,...actual};
      }
      await sleep(5000);
    }
    throw Error('Asset not ready');
  }
}

export async function publishAll(client,dir,output) {
  const root = await client.folder('UniFi Proxy Server');
  const release = await client.folder('v'+version,root);
  const folders = new Map();
  const downloads = [];
  for (const item of packages) {
    const platform = {windows:'Windows',darwin:'macOS',linux:'Linux'}[item.target];
    if (!folders.has(platform)) folders.set(platform,await client.folder(platform,release));
    downloads.push(await client.publish(item,folders.get(platform),dir));
    console.log('Verified ' + item.file);
  }
  await mkdir(output);
  await writeFile(join(output,'proxy-downloads.json'),JSON.stringify({version,downloads},null,2)+'\n',{flag:'wx'});
  await writeFile(join(output,'SHA256SUMS'),downloads.map(d=>d.sha256+'  '+d.filename+'\n').join(''),{flag:'wx'});
  await writeFile(join(output,'links.md'),'## UniFi Proxy Server '+tag+'\n\n'+
    downloads.map(d=>'- ['+d.filename+']('+d.url+')').join('\n')+'\n',{flag:'wx'});
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    guard();
    verifyAll('signed',process.env.UVP_UPDATE_PUBLIC_KEY);
    await publishAll(new Fairu(process.env.FAIRU_TENANT_ID,process.env.FAIRU_TENANT_SECRET),'signed','public-release');
    await writeFile('public-release/proxy-update.pub',publicKey(process.env.UVP_UPDATE_PUBLIC_KEY),{flag:'wx'});
  } catch {
    // Network exceptions and GraphQL bodies can contain temporary credentials.
    console.error('Fairu publication or verification failed. No download manifest was published.');
    process.exitCode = 1;
  }
}
