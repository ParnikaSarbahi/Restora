import test from 'node:test';
import assert from 'node:assert/strict';
import { File } from 'node:buffer';
import { readFile } from 'node:fs/promises';
import { processJob } from '../worker.mjs';
import { hash } from '../engine.mjs';
const fixture = async name => new File([await readFile(new URL('../demo/'+name, import.meta.url))],name);
test('corrected extension export preserves bytes', async () => {
 const input = await fixture('wrong-extension.bin');
 const result = await processJob({mode:'inspect',files:[input]});
 assert.equal(result.report.extensionMismatches,1);
 assert.equal(result.report.correctedCopies,1);
 const copy = result.downloads.find(d=>d.name==='wrong-extension.pdf');
 assert.ok(copy);
 assert.equal(await hash(copy.data),await hash(new Uint8Array(await input.arrayBuffer())));
});
test('demo comparison reports all four change categories',async()=>{
 const {report}=await processJob({mode:'compare',files:[await fixture('older.zip'),await fixture('newer.zip')]});
 for(const key of ['added','missing','modified','unchanged']) assert.equal(report[key],1);
});
test('demo trusted manifest matches older archive',async()=>{
 const expected=JSON.parse(await readFile(new URL('../demo/trusted-manifest.json',import.meta.url),'utf8'));
 const {report}=await processJob({mode:'verify',files:[await fixture('older.zip')],expected});
 assert.equal(report.manifestVerification.valid,true);
});
test('PDF boundary extraction reproduces original demo PDF',async()=>{
 const {downloads}=await processJob({mode:'recover',files:[await fixture('pdf-with-extra-bytes.pdf')]});
 const copy=downloads.find(d=>d.name==='candidate.pdf');
 assert.ok(copy);
 assert.deepEqual(copy.data,new Uint8Array(await (await fixture('sample.pdf')).arrayBuffer()));
});
