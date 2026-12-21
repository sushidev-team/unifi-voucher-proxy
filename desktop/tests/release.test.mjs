import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, writeFileSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {assertRelease, repo, tag, packages, version, publicKey, signatureAt} from '../scripts/release.mjs';
import {Fairu, digest, permanent, publishAll} from '../scripts/fairu.mjs';
import {requireApproval} from '../scripts/require-approval.mjs';

const env = {GITHUB_EVENT_NAME:'release', GITHUB_REPOSITORY:repo, GITHUB_REF:'refs/tags/'+tag, GITHUB_SHA:'a'.repeat(40)};
const event = {action:'published',repository:{full_name:repo},release:{id:123,published_at:'2026-01-01',tag_name:tag,draft:false,prerelease:false}};
const id = '12345678-0000-0000-0000-000000000001';
const item = packages[0];
const url = 'https://files.fairu.app/'+id+'/'+item.file;
const dir = t=>{
  const path = mkdtempSync(join(tmpdir(),'proxy-test-'));
  t.after(()=>rmSync(path,{recursive:true,force:true}));
  return path;
};

test('only a published, stable release of this application and revision is eligible',()=>{
  assertRelease(event,env);
  for (const change of [{draft:true},{prerelease:true},{published_at:null},{tag_name:'v'+version},{tag_name:tag+'-rc.1'}]) {
    assert.throws(()=>assertRelease({...event,release:{...event.release,...change}},env));
  }
  for (const key of Object.keys(env)) assert.throws(()=>assertRelease(event,{...env,[key]:'other'}));
  assert.throws(()=>assertRelease({...event,action:'edited'},env));
  assert.throws(()=>assertRelease({...event,repository:{full_name:'fork/other'}},env));
});

test('only explicit owner approval for the selected release environment is accepted',()=>{
  const approval = {state:'approved', user:{id:3373530}, environments:[{name:'proxy-apple'},{name:'proxy-windows'}]};
  const other = {...approval,user:{id:12, login:'leganz'}};
  for (const name of ['proxy-windows','proxy-apple']) requireApproval(name,[approval]);
  for (const history of [null, [], [other], [approval,other], [{...approval,state:'rejected'}], [{...approval,user:null}]]) {
    assert.throws(()=>requireApproval('proxy-apple',history));
  }
  assert.throws(()=>requireApproval('proxy-updater',[approval]));
  assert.throws(()=>requireApproval('staging',[{...approval,environments:[{name:'staging'}]}]));
});

test('ordinary CI is unsigned and release-only jobs separate signing, Fairu and release write access',()=>{
  const workflow = name=>readFileSync(new URL('../../.github/workflows/'+name+'.yml',import.meta.url),'utf8');
  assert.match(JSON.parse(readFileSync(new URL('../package.json',import.meta.url))).scripts.build,/--no-sign/);
  assert.doesNotMatch(workflow('desktop'),/secrets\.|id-token: write|environment:|sign-release|fairu\.mjs/);
  const release = workflow('desktop-release');
  assert.match(release,/release:\s+types: \[published\]/);
  assert.doesNotMatch(release,/workflow_dispatch|pull_request|secrets: inherit/);
  const [build,mac,sign,upload,publish] = release.split(/^  (?:sign-mac|sign-updates|fairu|publish):/m);
  assert.doesNotMatch(build,/secrets\./);
  assert.match(mac,/environment: proxy-apple/);
  assert.match(sign,/environment: proxy-updater/);
  assert.doesNotMatch(sign,/FAIRU|MAC_P12/);
  assert.match(upload,/environment: proxy-fairu/);
  assert.doesNotMatch(upload,/PRIVATE_KEY|MAC_P12/);
  assert.match(publish,/contents: write/);
  assert.doesNotMatch(publish,/checkout@|secrets\.|--clobber/);
  assert.match(workflow('windows-sign'),/environment: proxy-windows/);
  for (const [job,environment,operation] of [
    [mac,'proxy-apple','secrets.PROXY_MAC_P12'], [sign,'proxy-updater','secrets.PROXY_TAURI_PRIVATE_KEY'],
    [upload,'proxy-fairu','1password/load-secrets-action'], [workflow('windows-sign'),'proxy-windows','azure/login@'],
  ]) {
    const check = job.indexOf('node desktop/scripts/require-approval.mjs '+environment);
    assert.ok(check >= 0 && check < job.indexOf(operation));
    assert.match(job,/actions: read/);
  }
  for (const step of (release+workflow('windows-sign')).matchAll(/uses: (?!\.\/)(\S+)/g)) assert.match(step[1],/@[a-f0-9]{40}$/);
});

test('metadata preflight rejects malformed and unbound signatures without using a private key',t=>{
  const path = join(dir(t),'mock.sig');
  const b64 = v=>Buffer.from(v).toString('base64');
  const save = v=>writeFileSync(path,b64('untrusted comment: format test\n'+b64(Buffer.alloc(74))+
    '\ntrusted comment: timestamp:123\tfile:sample\tversion:'+v+'\n'+b64(Buffer.alloc(64))+'\n'));
  save(version);
  assert.ok(signatureAt(path));
  save('0.0.0-bad');
  assert.throws(()=>signatureAt(path));
  assert.throws(()=>publicKey(b64('not a public key')));
  const data = Buffer.alloc(42);
  data.write('Ed');
  assert.doesNotMatch(publicKey(b64('untrusted comment: freeform\n'+b64(data))),/freeform/);
  assert.throws(()=>publicKey(b64('untrusted comment: wrong format\n'+b64(Buffer.alloc(42)))));
  assert.throws(()=>publicKey(''));
});

test('Fairu API token stays on the API. Upload, sync, public digest and identical retry work',async t=>{
  const temp=dir(t);
  writeFileSync(join(temp,item.file),'data');
  let uploaded=0, synced=0, content='data';
  const client = new Fairu(id,'fake-only',async (uri,options)=>{
    assert.equal(options.redirect,'error');
    if (uri==='https://fairu.app/graphql') {
      assert.equal(options.headers.Authorization,'Bearer fake-only');
      const {query,variables}=JSON.parse(options.body);
      if (query.includes('query Entries')) return Response.json({data:{fairuFolder:{
        data:synced?[{name:item.file,id,__typename:'FairuAsset'}]:[],paginatorInfo:{hasMorePages:false},
      }}});
      if (query.includes('mutation Upload')) {
        assert.equal(variables.fileSize,4);
        return Response.json({data:{createFairuUploadLink:{id,upload_url:'https://example.invalid/put',sync_url:'https://example.invalid/sync'}}});
      }
      assert.match(query,/query Asset/);
      return Response.json({data:{fairuFile:{url,blocked:false,has_error:false}}});
    }
    assert.equal(options.headers?.Authorization,undefined);
    assert.equal(options.headers?.tenant,undefined);
    if (uri==='https://example.invalid/put') {
      assert.equal(options.method,'PUT');
      assert.equal((await digest(options.body,4)).size,4);
      uploaded++;
    } else if (uri==='https://example.invalid/sync') synced++;
    else { assert.equal(uri,url); return new Response(content); }
    return new Response(null);
  });
  const result = await client.publish(item,id,temp);
  assert.equal(result.size,4);
  assert.deepEqual(await client.publish(item,id,temp),result);
  content='oops';
  await assert.rejects(client.publish(item,id,temp),/checksum/);
  assert.equal(uploaded,1);
  assert.equal(synced,1);
  await assert.rejects(client.publish({...item,file:'test.key'},id,temp),/Unlisted/);
  for (const other of [url+'?token=bad',url+'#bad',url.replace('.app/','.app.evil/'),url.replace('https','http')]) {
    assert.throws(()=>permanent(other,id,item.file));
  }
});

test('publish all six allowed packages grouped by version and system',async t=>{
  const path=join(dir(t),'metadata');
  const folders=[];
  await publishAll({
    async folder(name,parent) { folders.push([name,parent]); return name; },
    async publish({target,arch,format,file}) { return {target,arch,format,filename:file,url:'https://example.invalid/'+file}; },
  },'ignored',path);
  assert.equal(new Set(packages.map(p=>p.file)).size,6);
  assert.deepEqual(folders,[['UniFi Proxy Server',undefined],['v'+version,'UniFi Proxy Server'],
    ...['Windows','macOS','Linux'].map(platform=>[platform,'v'+version])]);
  assert.equal(JSON.parse(readFileSync(join(path,'proxy-downloads.json'))).downloads.length,6);
});
