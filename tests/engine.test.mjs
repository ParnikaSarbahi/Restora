import test from 'node:test';import assert from 'node:assert/strict';import * as E from '../engine.mjs';const data=new TextEncoder().encode('hello');
test('signature and hash',async()=>{assert.equal(E.identify(new TextEncoder().encode('%PDF-1.7')),'PDF');assert.equal(await E.hash(data),'2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');});
test('zip roundtrip',async()=>{const rows=await E.readZip(E.makeZip([{name:'a.txt',data}]));assert.equal(rows[0].status,'verified');assert.deepEqual(rows[0].data,data);});
test('corrupt entry rejected',async()=>{const b=E.makeZip([{name:'a.txt',data}]);b[35]^=1;assert.equal((await E.readZip(b))[0].status,'failed');});
test('unsafe paths rejected',()=>{assert.throws(()=>E.makeZip([{name:'../a',data}]));assert.equal(E.safePath('/a'),false);});
test('comparison',()=>{assert.deepEqual(E.compare([{name:'a',sha256:'1'}],[{name:'a',sha256:'2'}]),[{name:'a',status:'modified'}]);});
test('encryption roundtrip and tamper',async()=>{const b=await E.encrypt(data,'test password');assert.deepEqual(await E.decrypt(b,'test password'),data);await assert.rejects(E.decrypt(b,'wrong'));b[40]^=1;await assert.rejects(E.decrypt(b,'test password'));});
test('PDF boundary candidate',()=>{const b=new TextEncoder().encode('prefix%PDF-1.4\nstartxref\n10\n%%EOFjunk');assert.equal(E.pdfCandidate(b).removed,10);assert.throws(()=>E.pdfCandidate(data));});
