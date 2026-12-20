'use strict';
const $=id=>document.getElementById(id);
const el=(tag,msg,cls)=>{const node=document.createElement(tag);if(msg!=null)node.textContent=msg;if(cls)node.className=cls;return node};
const btn=(label,fn,cls='outline')=>{const b=el('button',label,cls);b.type='button';b.onclick=fn;return b};
const link=(label,url)=>{const a=el('a',label);a.href=url;a.target='_blank';a.rel='noopener noreferrer';return a};
const nf=n=>n.toLocaleString('en-US');
const types={all:'全部',hit:'清單命中',notice:'需留意',miss:'未命中',local:'保留位址',unknown:'未涵蓋'};
const demo='hxxps://signin[.]example[.]org/verify\n192.0.2.14\nbit[.]ly\n44d88612fea8a8f36de82e1278abb02f\n192.0.2.14\niana.org';
const exampleWatch=new Set(['signin.example.org','44d88612fea8a8f36de82e1278abb02f']);
let buf=null,meta=null,watch=new Set(),rows=[],isDemo=true,filter='all',order='',invert=1,page=0,notes='',generation=0;
let kind='',coverageNote='';
const perPage=25;
function notify(msg){$('notice').textContent=msg;$('notice').hidden=!msg}
function open(title,...kids){
  $('mt').textContent=title;$('body').replaceChildren(...kids);
  if(!$('modal').open)$('modal').showModal();
}
function closeModal(){$('modal').close()}
$('close').onclick=closeModal;
$('modal').onclose=()=>$('body').replaceChildren();
$('modal').onclick=e=>{if(e.target===$('modal')){const r=e.target.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)closeModal()}};
function paragraph(msg){return el('p',msg)}
const h=msg=>el('h3',msg);
function toTime(s){return new Date(s).toLocaleString('zh-TW',{timeZone:'Asia/Taipei',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false})}
async function load(){
  try{
    const m=await fetch('data/meta.json?v=2',{cache:'no-cache'}).then(r=>r.json());
    const b=new Uint8Array(await fetch('data/index.bin?v='+m.sha256,{cache:'default'}).then(r=>{if(!r.ok)throw Error();return r.arrayBuffer()}));
    const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),n=>n.toString(16).padStart(2,'0')).join('');
    if(m.version!==2||!m.feeds||!m.sizes||b.length!==m.count*18||digest!==m.sha256)throw Error();
    meta=m;buf=b;
    $('kpi').textContent=nf(m.count);$('phCount').textContent=nf(m.sizes.domain);$('ipCount').textContent=nf(m.sizes.ip);
    $('hashCount').textContent=nf(m.sizes.file);$('twCount').textContent='含台灣 '+nf(m.sizes.taiwan);
    $('fresh').textContent=toTime(m.updated)+' 更新 · 台北';
    $('state').textContent=(Date.now()-Date.parse(m.updated)>48*3600000?'索引超過 48 小時':Object.values(m.feeds).some(s=>!s.ok)?'部分來源更新延遲':'公開情資索引');
  }catch{
    $('state').textContent='無法驗證公開索引';$('fresh').textContent='重新整理頁面再試';
    $('kpi').textContent='—';
  }
}
const loaded=load();
function shown(ignoreKind=false){
 const provider=$('provider').value;
 const q=$('q').value.trim().toLowerCase();
 const rr=rows.filter(r=>Intel.byProvider(r,provider)&&(ignoreKind||!kind||kind===r.type)&&(filter==='all'||filter===r.status)&&(!q||[r.value,Intel.defang(r.value),r.type,...r.sources].join(' ').toLowerCase().includes(q)));
 if(order)rr.sort((a,b)=>invert*(order==='n'?a.n-b.n:String(a[order]).localeCompare(String(b[order]),'zh-TW')));
 return rr;
}
function byType(){
 const {counts,unique}=Intel.breakdown(shown(true));
 const box=$('kinds');box.replaceChildren();box.hidden=!kind&&counts.length<2;
 if(box.hidden)return;
 if(kind&&!counts.some(([k])=>k===kind))counts.push([kind,0]);
 const choice=(value,name,n)=>{
   const item=btn(name,()=>{kind=value;page=0;render();$('kinds').querySelector('[aria-pressed=true]')?.focus({preventScroll:true})},'typeChoice');
   item.setAttribute('aria-pressed',String(value===kind));
   item.title=name+' · '+n+' 個，佔目前結果 '+Math.round(100*n/Math.max(1,unique))+'%';
   const bar=el('span',null,'typeBar'),fill=el('span');
   fill.style.width=100*n/Math.max(unique,1)+'%';bar.append(fill);
   item.append(el('b',nf(n)),bar);box.append(item);
 };
 choice('','全部類型',unique);
 for(const [name,n] of counts)choice(name,name,n);
}
function render(){
 $('resultTitle').textContent=isDemo?'比對範例':'比對結果';
 $('summary').textContent=notes;
 $('footnote').textContent=isDemo?'示範清單含兩筆模擬命中，不代表真實威脅。點選任一列查看依據。':'網域比對完整主機名稱。台灣涉詐歷史紀錄只提示查證，清單未命中不代表安全。';
 const result=shown();$('export').disabled=$('digest').disabled=!result.length;byType();
 const tabs=$('filters');tabs.replaceChildren();
 for(const [key,label] of Object.entries(types)){
   const n=key==='all'?rows.length:rows.filter(r=>r.status===key).length;
   if(!n&&key!=='all')continue;
   const b=btn(label,()=>{page=0;filter=key;kind='';render();$('filters').querySelector('[aria-pressed=true]')?.focus({preventScroll:true})},'');
   b.append(el('span',n));b.setAttribute('aria-pressed',key===filter);tabs.append(b);
 }
 const table=el('table');table.setAttribute('aria-label','指標結果');const tr=table.createTHead().insertRow();
 for(const [k,v] of [['value','威脅指標'],['type','類型'],['status','比對結果'],['sources','來源'],['n','次數'],['','']]){
   const th=el('th');if(k)th.append(btn(v+(order===k?(invert===1?' ↑':' ↓'):''),()=>{invert=order===k?-invert:1;order=k;page=0;render()},''));tr.append(th)
 }
 const block=table.createTBody();
 for(const r of result.slice(page*perPage,(page+1)*perPage)){
   const tr=block.insertRow();tr.onclick=()=>detail(r);
   const val=btn(Intel.defang(Intel.redacted(r)),()=>{},'indicator');
   tr.insertCell().append(val);
   tr.insertCell().append(el('span',r.type,'tag'));
   tr.insertCell().append(el('span',types[r.status],'status '+r.status));
   tr.insertCell().append(el('span',r.sources.join(' · ')||'—','src'));
   tr.insertCell().textContent=r.n;
   tr.insertCell().append(el('span','›','details'));
 }
 $('resultList').replaceChildren(result.length?table:paragraphEmpty());
 const pg=$('paging');pg.replaceChildren();
 if(result.length>perPage){
   const flip=n=>{page+=n;render();$('results').scrollIntoView({block:'start'})};
   const prev=btn('上一頁',()=>flip(-1)),next=btn('下一頁',()=>flip(1));
   prev.disabled=!page;next.disabled=(page+1)*perPage>=result.length;
   pg.append(prev,el('span',(page+1)+' / '+Math.ceil(result.length/perPage)),next)
 }
}
function paragraphEmpty(){return el('p',!rows.length?'貼上內容或載入範例，開始第一筆比對。':'這組條件沒有符合的指標，請調整搜尋或篩選。','empty')}
function resetView(){$('provider').value='';kind='';filter='all';order='';page=0;$('q').value=''}
$('provider').onchange=()=>{page=0;filter='all';kind='';render()};
$('q').oninput=()=>{page=0;render()};
function editor(){
 const s=$('paste').value;
 $('size').textContent=s.length?nf(s.length)+' 字元':'TXT / CSV / JSON · 2 MB';
 const n=Math.min(60000,Math.max(6,s.split('\n').length));$('gutter').textContent=Array.from({length:n},(_,i)=>i+1).join('\n');
 $('gutter').scrollTop=$('paste').scrollTop;
}
$('paste').onscroll=()=>{$('gutter').scrollTop=$('paste').scrollTop};
let pendingRead=0;
function change(){
 pendingRead++;generation++;$('run').disabled=false;notify('');editor();
 if(rows.length){rows=[];isDemo=false;notes='';resetView();render()}
}
$('paste').oninput=change;
async function run(example=false,jump=true){
 pendingRead++;const seq=++generation;
 const raw=example?demo:$('paste').value;
 if(!raw.trim()){notify('請先輸入一筆指標或載入範例。');$('paste').focus();return}
 notify('');$('run').disabled=true;
 try{
   const parsed=Intel.parse(raw);
   if(!parsed.rows.length){notify('未找到支援的指標。請檢查格式或參考範例。');return}
   await loaded;if(generation!==seq)return;
   const out=[];
   for(let i=0;i<parsed.rows.length;i+=128){
     if(generation!==seq)return;
     out.push(...await Promise.all(parsed.rows.slice(i,i+128).map(r=>Intel.match(r,buf,example?exampleWatch:watch,example,meta?.feeds))));
   }
   if(generation!==seq)return;
   isDemo=example;rows=out;resetView();
   notes=nf(rows.length)+' 個不重複指標 · '+nf(rows.reduce((s,r)=>s+r.n-1,0))+' 筆重複';
   if(parsed.ignored)notes+=' · '+nf(parsed.ignored)+' 行未辨識';
   coverageNote=[parsed.skipped?'已達 3,000 個指標上限，請拆分檔案後再比對。':'',!buf?'索引載入失敗，僅顯示本機清單和可辨識的欄位。':Object.values(meta.feeds).some(s=>!s.ok)?'部分來源更新延遲，請查看資料來源。':''].filter(Boolean).join(' ');
   notify(coverageNote);render();
   if(jump&&$('results').getBoundingClientRect().top>innerHeight*.63)$('results').scrollIntoView({block:'start',behavior:'smooth'});
 }catch(e){notify(e.message)}
 finally{if(generation===seq)$('run').disabled=false}
}
$('run').onclick=()=>run();
$('paste').onkeydown=e=>{if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){e.preventDefault();run()}};
$('sample').onclick=()=>{$('paste').value=demo;change();run(true)};
$('clear').onclick=()=>{$('paste').value='';change();rows=[];notes='';isDemo=false;resetView();render();$('paste').focus()};
async function fileToText(f){
 if(!f||f.size>2000000)throw Error('請選擇小於 2 MB 的文字檔。');
 const t=await f.text();if(t.includes('\0'))throw Error('請使用 UTF-8 文字檔。');return t
}
async function readFile(f){
 if(!f)return;
 const id=++pendingRead;
 try{
   const text=await fileToText(f);
   if(id!==pendingRead)return;
   $('paste').value=text;change();$('paste').focus()
 }catch(e){if(id===pendingRead)notify(e.message)}
}
$('import').onclick=()=>$('files').click();
$('files').onchange=e=>{readFile(e.target.files[0]);e.target.value=''};
$('work').ondragover=e=>{e.preventDefault();$('work').classList.add('drop')};
$('work').ondragleave=()=>$('work').classList.remove('drop');
$('work').ondrop=e=>{e.preventDefault();$('work').classList.remove('drop');readFile(e.dataTransfer.files[0])};
$('custom').onclick=()=>{
 const a=el('textarea');a.value=Array.from(watch).join('\n');a.placeholder='每行一個網域、IP、完整網址或雜湊…';a.spellcheck=false;a.autocomplete='off';a.setAttribute('aria-label','自訂清單');
 for(const key of ['data-gramm','data-gramm_editor','data-enable-grammarly'])a.setAttribute(key,'false');
 const status=paragraph('');status.setAttribute('role','alert');
 const picker=el('input');picker.type='file';picker.accept='.txt,.csv,.json,.tsv';picker.hidden=true;
 let customRead=0;
 a.oninput=()=>{customRead++;applyButton.disabled=false;status.textContent=''};
 picker.onchange=async()=>{
   const file=picker.files[0];if(!file)return;
   picker.value='';const seq=++customRead;applyButton.disabled=true;status.textContent='讀取中…';
   try{
     const text=await fileToText(file);if(seq!==customRead||!a.isConnected)return;
     a.value=text;status.textContent='';
   }catch(e){if(seq===customRead)status.textContent=e.message}
   finally{if(seq===customRead)applyButton.disabled=false}
 };
 const actions=el('div',null,'row');
 const apply=()=>{
  try{
   const parsed=Intel.parse(a.value,20000);
   if(parsed.skipped)throw Error('自訂清單最多 20,000 個不重複指標。');
   if(a.value.trim()&&!parsed.rows.length)throw Error('找不到支援的指標。');
   watch=new Set(parsed.rows.map(x=>x.value));
   $('customLabel').textContent=watch.size?'自訂清單 · '+nf(watch.size)+' 筆':'加入自訂比對清單';
   closeModal();if($('paste').value.trim())run(false,false)
  }catch(e){status.textContent=e.message}
 };
 const applyButton=btn('套用清單',apply,'primary');
 actions.append(btn('選取檔案',()=>picker.click()),btn('移除清單',()=>{customRead++;a.value='';apply()}),applyButton);
 open('自訂比對清單',paragraph('清單會取代之前的內容，只保存在這個分頁。完整網址須完全相符，網域則比對完整主機名稱。'),a,picker,status,actions);
};
function detail(r){
 const val=el('code',Intel.defang(Intel.redacted(r)));const actions=el('div',null,'row');
 let revealed=false;
 if(r.type==='URL')actions.append(btn('顯示完整內容',e=>{revealed=!revealed;val.textContent=Intel.defang(revealed?r.value:Intel.redacted(r));e.currentTarget.textContent=revealed?'隱藏路徑':'顯示完整內容'}));
 actions.append(btn('複製顯示內容',async e=>{const b=e.currentTarget;try{await navigator.clipboard.writeText(val.textContent);b.textContent='已複製'}catch{b.textContent='請手動複製'}}));
 const kids=[el('span',types[r.status],'status '+r.status),val,actions,h('判讀依據'),paragraph(r.reason),paragraph((r.sources.join('、')||'無命中來源')+'　·　出現 '+r.n+' 次　·　原文第 '+r.lines.join('、')+' 行'+(r.n>10?'（最多列出十行）':''))];
 if(!isDemo&&$('paste').value){
   const anchors=el('div',null,'anchors');
   for(const line of r.lines)anchors.append(btn('第 '+line+' 行',()=>{
     const area=$('paste'),range=Intel.sourceRange(area.value,line);
     if(!range)return;
     closeModal();area.focus({preventScroll:true});area.setSelectionRange(...range);
     area.scrollTop=Math.max(0,(line-1)*parseFloat(getComputedStyle(area).lineHeight)-area.clientHeight/2);
     area.scrollIntoView({block:'center'});
   },'lineRef'));
   kids.push(h('回到原文'),anchors);
 }
 if(r.flags?.length)kids.push(paragraph('補充特徵　'+r.flags.join('、')));
 if(!r.private&&r.status!=='local'&&!isDemo){
    const item=r.host||r.value;
    const vt='https://www.virustotal.com/gui/'+(r.type.startsWith('IP')||/^[\d.]+$/.test(item)||item.includes(':')?'ip-address':r.host?'domain':'file')+'/'+encodeURIComponent(item);
    kids.push(btn('選擇外部查詢',()=>open('將離開本機分析',paragraph('點選下方連結會將這個主機名稱、IP 或雜湊交給 VirusTotal，可能成為社群可查詢的資料。請勿傳送機密或個人資料。網址只取主機名稱。'),el('code',Intel.defang(item)),link('同意並前往 VirusTotal',vt),btn('返回詳細資料',()=>detail(r))),'link'));
 }
 open(r.type+' 指標詳情',...kids);
}
$('digest').onclick=()=>{
 const data=shown(),stats=Intel.breakdown(data);
 const text=[Intel.summaryText(data,isDemo),meta?'公開索引時間　'+new Date(meta.updated).toLocaleString('zh-TW',{timeZone:'Asia/Taipei'})+'（台北）':'',coverageNote].filter(Boolean).join('\n');
 const dist=el('div',null,'distribution');
 for(const [k,n] of Object.entries(stats.states)){
   if(!n)continue;
   const row=el('div'),track=el('span',null,'track'),meter=el('span',null,'tone-'+k);
   meter.style.width=100*n/stats.unique+'%';track.append(meter);
   row.append(el('span',types[k]),track,el('strong',nf(n)));dist.append(row);
 }
 const preview=el('code',text,'summaryPreview');
 const copy=btn('複製統計摘要',async e=>{
   const b=e.currentTarget;
   try{await navigator.clipboard.writeText(text);b.textContent='已複製摘要'}
   catch{const r=document.createRange();r.selectNodeContents(preview);const s=window.getSelection();s.removeAllRanges();s.addRange(r);b.textContent='已選取，請手動複製'}
 },'primary');
 open(isDemo?'調查摘要 · 示範':'調查摘要',paragraph('涵蓋目前篩選的所有頁面。複製內容只含統計與索引資訊，省略原文、指標及搜尋詞。'),dist,preview,copy);
};
$('export').onclick=()=>{
 const safe=el('input');safe.type='checkbox';safe.checked=true;
 const label=el('label');label.append(safe,' 中和連結，隱藏網址路徑、參數及帳密');
 const exportFile=fmt=>{
  const data=Intel.exportRows(shown(),safe.checked);
  const blob=new Blob([fmt==='csv'?Intel.csv(data):JSON.stringify(data,null,2)],{type:fmt==='csv'?'text/csv;charset=utf-8':'application/json'});
  const u=URL.createObjectURL(blob);const a=el('a');a.href=u;a.download='sectools-'+(isDemo?'sample-':'')+'ioc.'+fmt;a.click();setTimeout(()=>URL.revokeObjectURL(u),15000);closeModal()
 };
 const choices=el('div',null,'row');choices.append(btn('下載 CSV',()=>exportFile('csv'),'primary'),btn('下載 JSON',()=>exportFile('json')));
 open('匯出'+(isDemo?'範例':'篩選結果'),paragraph('包含所有符合目前條件的 '+shown().length+' 筆指標。即使遮罩後，IP 與網域仍可能具有敏感性。'),label,choices)
};
$('help').onclick=()=>open('如何比對指標',h('01　貼入或匯入'),paragraph('接受 UTF-8 純文字、CSV、JSON 或日誌，每批 2 MB 以內，最多 3,000 個不同的指標。支援 IPv4、IPv6、網域、HTTP(S)、MD5、SHA-1、SHA-256 和常見的 hxxp、[.] 寫法。'),h('02　核對來源'),paragraph('按下開始比對或 ⌘ / Ctrl + Enter。網址會抽出主機名稱比對，不會連線到該網址。雜湊比對 ESET 研究資料，IPv6 需另加自訂清單。依狀態與指標類型篩選，點選結果可回到原文行號。'),h('03　匯出與清除'),paragraph('「調查摘要」只複製統計。「匯出結果」可另存目前篩選的指標。清空輸入不會移除自訂清單，請另按移除清單或重新整理分頁。'));
$('privacy').onclick=()=>open('本機處理範圍',paragraph('比對程式在分頁內處理文字、檔案和自訂清單，不把它們寫入網址或瀏覽器資料庫。Cloudflare 代理可能另加入網站統計腳本。機密資料請在受信任的離線環境處理。'),paragraph('只有在你確認並點選外部查詢時，選定的主機名稱、IP 或雜湊才會交給該服務。下載檔與剪貼簿請自行保管。'));
$('sources').onclick=()=>{
 const list=el('div',null,'feedStats');
 const refs=[
   ['npa','警政署 165','https://data.gov.tw/dataset/176455'],
   ['adi','數位產業署','https://data.gov.tw/dataset/165027'],
   ['eset','ESET 檔案雜湊','https://github.com/eset/malware-ioc'],
   ['phish','PhishIndex 網域','https://github.com/PhishIndex/phishindex-blocklist'],
   ['logger','PhishIndex IP 記錄服務','https://github.com/PhishIndex/phishindex-blocklist'],
   ['short','PhishIndex 短網址','https://github.com/PhishIndex/phishindex-blocklist'],
   ['ipsum','IPsum','https://github.com/stamparm/ipsum']
 ];
 for(const [name,label,url] of refs){
   const f=meta?.feeds[name],row=el('div');
   const period=f?.detail?.first?' · 紀錄 '+f.detail.first+' 至 '+f.detail.last:'';
   const checked=f?.checked?(f.ok?'已擷取 ':'沿用 ')+toTime(f.checked):'未載入';
   row.append(link(label,url),el('strong',f?nf(f.count):'—'),el('small',checked+period,f?.ok?'':'delayed'));list.append(row);
 }
 const hash=meta?.feeds.eset.detail;
 open('資料來源與涵蓋範圍',paragraph('台北時間每天 02:23、08:23、14:23、20:23 排程更新。以下是成功擷取時間，來源本身可能較久才更新。各來源可重疊。'),link('查看自動更新紀錄','https://github.com/stwater20/sectools-intel/actions/workflows/pages.yml'),list,
   paragraph(meta?nf(meta.sizes.multiple)+' 個指標有兩個以上公開來源收錄。IPsum 收錄兩份清單重疊的 IPv4 時只標「需留意」，三份以上列為清單命中。':'目前無法驗證索引。'),
   link('每週收錄量紀錄','data/weekly.json'),h('台灣歷史紀錄'),paragraph('警政署 165 每月更新，數位產業署不定期更新。僅核對完整網域，省略路徑、萬用字元及部分共用服務。歷史紀錄無法判斷域名目前的持有人或使用狀態。'),
   paragraph('警政署 2026「165反詐騙諮詢專線_遭停止解析涉詐網站」及數位發展部數位產業署 2026「數位發展部數位產業署聲請詐騙網域名稱停止解析網址清單」依政府資料開放授權條款第 1 版釋出，遵守條款者得利用。'),
   link('政府資料開放授權條款與顯名聲明','data/NOTICE.txt'),
   h('檔案與網域'),paragraph(hash?.['.sha256']?'ESET 研究清單含 MD5 '+nf(hash['.md5'])+'、SHA-1 '+nf(hash['.sha1'])+'、SHA-256 '+nf(hash['.sha256'])+' 筆。同一檔案可能有三種雜湊。':'ESET 僅比對公開研究中的檔案雜湊。'),
   paragraph('PhishIndex 包含 PhishDestroy、PhishTank 與 URLAbuse 等上游資料。短網址本身不代表惡意。'),
   link('ESET 授權','data/ESET-LICENSE.txt'),link('URLAbuse · CC BY 4.0','https://creativecommons.org/licenses/by/4.0/'),link('PhishIndex 授權','data/PhishIndex-LICENSE.txt'),link('其他授權','data/external_licenses.txt'));
};
editor();run(true,false);
