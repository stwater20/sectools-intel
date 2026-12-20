const {test}=require('node:test'),a=require('node:assert/strict'),I=require('../core.js'),fs=require('node:fs'),crypto=require('node:crypto');
const db=fs.readFileSync('./data/index.bin'),meta=JSON.parse(fs.readFileSync('./data/meta.json'));
test('validated snapshot, unique ordered keys and aligned metadata',()=>{
  a.equal(db.length,18*meta.count);a.equal(crypto.createHash('sha256').update(db).digest('hex'),meta.sha256);
  a.equal(meta.version,2);a.equal(meta.count,meta.sizes.ip+meta.sizes.file+meta.sizes.domain);
  const flags=Object.keys(meta.feeds).map(()=>0);
  for(let i=0;i<db.length;i+=18){
    if(i)a.ok(db.compare(db,i,i+16,i-18,i-2)<0);
    a.ok(db[i+16]&&db[i+16]<128);
    if(db[i+16]&8)a.ok(db[i+17]>=2);
    for(let bit=0;bit<7;bit++)if(db[i+16]&(1<<bit))flags[bit]++;
  }
  a.deepEqual(flags,['phish','logger','short','ipsum','npa','adi','eset'].map(n=>meta.feeds[n].count));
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
 a.equal((await I.match(h,db,new Set())).status,'miss');a.equal((await I.match(h,db,new Set([v]))).status,'hit');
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
test('CSV columns isolate unquoted URLs and preserve quoted comma paths and line numbers',()=>{
  const p=I.parse('url,host,ip\nhttps://example.org/login,bad.site,192.0.2.1\n"https://example.org/a,b!",bad.site,192.0.2.2');
  a.deepEqual(p.rows.map(x=>x.value),['https://example.org/login','bad.site','192.0.2.1','https://example.org/a,b!','192.0.2.2']);
  a.deepEqual(p.rows[1].lines,[2,3]);
  a.deepEqual(I.parse('https://example.org,bad.site').rows.map(r=>r.value),['https://example.org/','bad.site']);
  a.deepEqual(I.parse('{"url":"https://example.org/a,b","ip":"192.0.2.4"}').rows.map(r=>r.value),['https://example.org/a,b','192.0.2.4']);
});
test('a standalone URL retains significant trailing punctuation for exact matches',async()=>{
  const url='https://example.org/a(b)?sig=abc!';
  const p=I.parse(url+'\n'+url.slice(0,-1));
  a.equal(p.rows.length,2);
  a.equal((await I.match(p.rows[0],db,new Set([url]))).status,'hit');
  a.notEqual((await I.match(p.rows[1],db,new Set([url]))).status,'hit');
});
test('display and safe export keep domains beginning with http intact',async()=>{
  a.equal(I.defang('httpbin.org'),'httpbin[.]org');
  a.equal(I.defang('https://httpbin.org/'),'hxxps://httpbin[.]org/');
  const r=await I.match(I.parse('httpbin.org').rows[0],db,new Set());
  a.equal(I.exportRows([r])[0].indicator,'httpbin[.]org');
});
test('IPv4-mapped IPv6 is atomic, normalized and private, even inside text',()=>{
  const p=I.parse('::ffff:192.168.1.2\n[::ffff:c0a8:102]\nsource ::ffff:192.168.1.2\nsource [::ffff:192.168.1.2]:443');
  a.equal(p.rows.length,1);
  a.equal(p.rows[0].n,4);
  a.equal(p.rows[0].value,'::ffff:c0a8:102');
  a.equal(p.rows[0].private,true);
  a.equal(p.rows[0].type,'IPv6');
});
function appHarness(){
  const vm=require('node:vm');
  const nodes=new Map();
  function fake(tag){
    return {tag,value:'',children:[],attrs:{},append(...xs){this.children.push(...xs)},
      replaceChildren(...xs){this.children=xs},setAttribute(k,v){this.attrs[k]=v},
      showModal(){this.open=true},focus(){},isConnected:true};
  }
  const getElementById=id=>{if(!nodes.has(id))nodes.set(id,fake(id));return nodes.get(id)};
  const ctx=vm.createContext({document:{getElementById,createElement:fake},Intel:I,fetch:()=>new Promise(()=>{})});
  vm.runInContext(fs.readFileSync('./app.js','utf8'),ctx);
  return {ctx,get:getElementById};
}
test('an older file read cannot overwrite changed input or a more recent file',async()=>{
  const {ctx,get}=appHarness();
  let resolve;
  const file={size:100,text:()=>new Promise(r=>{resolve=r})};
  const pending=ctx.readFile(file);
  get('paste').value='';get('paste').oninput();
  resolve('old.example');await pending;
  a.equal(get('paste').value,'');
  const again=ctx.readFile(file);
  await ctx.readFile({size:20,text:async()=>'new.example'});
  resolve('old-again.example');await again;
  a.equal(get('paste').value,'new.example');
});
test('custom list textarea opts out of autocomplete and text assistance',()=>{
  const {get}=appHarness();get('custom').onclick();
  const input=get('body').children.find(e=>e.tag==='textarea');
  a.equal(input.autocomplete,'off');a.equal(input.spellcheck,false);
  for(const name of ['data-gramm','data-gramm_editor','data-enable-grammarly'])a.equal(input.attrs[name],'false');
});

test('handoff uses only counters and handles overlapping sources',()=>{
  const rows=[{n:3,type:'URL',value:'https://secret.example/account?q=private',sources:['PhishIndex','自訂清單'],status:'hit'},
    {n:2,type:'URL',value:'private',sources:['PhishIndex'],status:'notice'}];
  const counts=I.breakdown(rows);
  a.equal(counts.total,5);a.equal(counts.overlap,1);a.equal(counts.publicMatches,2);
  a.deepEqual(counts.counts,[['URL',2]]);
  a.doesNotMatch(I.summaryText(rows,false),/secret|account|private|https/);
  a.match(I.summaryText(rows,true),/示範摘要/);
});
test('source ranges use UTF-16 indices aligned with browser textarea',()=>{
  const text='中文\n🔎 demo\nlast';
  a.equal(text.slice(...I.sourceRange(text,2)),'🔎 demo');
  a.equal(text.slice(...I.sourceRange(text,3)),'last');
  a.equal(I.sourceRange(text,4),null);
});

const record=async (value,mask,n=0)=>Buffer.concat([Buffer.from((await I.hash(value)).slice(0,16)),Buffer.from([mask,n])]);
test('history alone is contextual and a multi-source hit retains every reason',async()=>{
  const h='unit.safety.info',r=I.classify(h);
  const notice=await I.match(r,await record(h,48),new Set());
  a.equal(notice.status,'notice');a.equal(notice.sources.length,2);
  a.ok(I.byProvider(notice,'tw'));a.ok(I.byProvider(notice,'multi'));
  const overlap=await I.match(r,await record(h,17),new Set([h]));
  a.equal(overlap.status,'hit');a.equal(overlap.sources.length,3);
  a.match(overlap.reason,/歷史/);a.match(overlap.reason,/PhishIndex/);
  a.equal(I.breakdown([overlap]).overlap,1);
});
test('ESET exact file hash matches and unavailable coverage is disclosed',async()=>{
 for(const n of [32,40,64]){
   const h='1'.repeat(n),r=I.classify(h);
   const hit=await I.match(r,await record('file:'+h,64),new Set());
   a.equal(hit.status,'hit');a.ok(I.byProvider(hit,'eset'));
   const unavailable=await I.match(r,new Uint8Array(),new Set(),false,{eset:{ok:false,count:0}});
   a.equal(unavailable.status,'unknown');
 }
});
test('two IP sources are a notice, three are a hit, IPv6 stays out of scope',async()=>{
 const h='8.8.8.8',r=I.classify(h);
 for(const [n,status] of [[2,'notice'],[3,'hit']])a.equal((await I.match(r,await record(h,8,n),new Set())).status,status);
 a.equal((await I.match(I.classify('2606:4700:4700::1111'),db,new Set())).status,'unknown');
});
