const {test}=require('node:test'),a=require('node:assert/strict'),I=require('../core.js'),fs=require('node:fs'),crypto=require('node:crypto');
const db=fs.readFileSync('./data/index.bin'),meta=JSON.parse(fs.readFileSync('./data/meta.json'));
test('validated snapshot, unique ordered keys and aligned metadata',()=>{
  a.equal(db.length,17*meta.count);a.equal(crypto.createHash('sha256').update(db).digest('hex'),meta.sha256);
  a.equal(meta.count,meta.counts.reduce((x,y)=>x+y));for(let i=17;i<db.length;i+=17)a.ok(db.compare(db,i,i+16,i-17,i-1)<0)
});
test('refanged pasted data and retained lines',()=>{
 const p=I.parse('login: example.org.\nEXAMPLE[.]org\n  hxxps[:]//WWW[.]example[.]net/a\n10.2.2.2\n192.0.2.4:80');
 a.equal(p.rows.length,4);a.deepEqual(p.rows[0].lines,[1,2]);a.equal(p.rows[1].value,'https://www.example.net/a');a.ok(p.rows[2].private);
});
test('reject unwanted schemes in classification and bad IPs',()=>{for(const s of ['javascript:alert(1)','256.0.0.1','01.02.03.04','<b>html</b>','127.0.1','2026-12-20 00:12:34'])a.equal(I.classify(s),null)});
test('IPv6 + IDNA + JSON',()=>{
 a.equal(I.classify('[2001:db8::1]').type,'IPv6');a.ok(I.classify('測試.台灣').host.startsWith('xn--'));a.equal(I.parse('{"ip":"10.0.0.2","domain":"test.example.org"}').rows.length,2)
});
test('public index exact match, subdomain scope, shorteners are contextual',async()=>{
 const result=await I.match(I.classify('https://bit.ly/sample'),db,new Set());
 a.equal(result.status,'notice');a.equal((await I.match(I.classify('demo.bit.ly'),db,new Set())).status,'miss');
});
test('custom match and no safety claims on missing coverage',async()=>{
 const v='a'.repeat(64);const h=I.classify(v);
 a.equal((await I.match(h,db,new Set())).status,'unknown');a.equal((await I.match(h,db,new Set([v]))).status,'hit');
 a.equal((await I.match(I.classify('8.8.8.8'),null,new Set())).status,'unknown')
});
test('private and reserved examples stay separate',async()=>{
 for(const s of ['::1','127.0.0.1','192.0.2.42','x.test','10.1.1.1'])a.equal((await I.match(I.classify(s),db,new Set())).status,'local');
});
test('defanged export strips URL credentials, fragments and paths',async()=>{
 const r=await I.match(I.parse('https://abc:xyz@example.org/a?q=private#id').rows[0],db,new Set());
 const csv=I.csv(I.exportRows([r]));a.match(csv,/hxxps/);a.doesNotMatch(csv,/abc|private|xyz|#id/);a.equal(I.csvCell('=1+1'),'"\'=1+1"')
});
test('bounded intake',()=>{a.equal(I.parse('example.net\nexample.org',1).skipped,1);a.throws(()=>I.parse('a'.repeat(2100001)))})
