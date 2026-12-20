/* Local indicator normalization. No lookup URL is fetched from this module. */
'use strict';
const Intel = (() => {
  const rx = /(?:https?|hxxps?)(?::|\[:\])\/\/[^\s<>"'，；。、（）【】]+|(?<![\da-z_-])(?:[a-f\d]{64}|[a-f\d]{40}|[a-f\d]{32})(?![a-z\d_-])|(?<![\w.:])\[?(?:[a-f\d]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[a-f\d]{0,4})(?!\.\d)\]?(?![\w:])|(?<![\w.-])(?:[a-z\d_-]{1,63}\.){1,64}(?:[a-z]{2,63}|xn--[a-z0-9-]+|\d{1,3})(?![\w-]|\.[\w-])/gi;
  const refang = s => s.replace(/\[\.\]|\(\.\)|\[\s*dot\s*\]|。(?=[a-z0-9])/ig,'.').replace(/\[:\]/g,':').replace(/\bhxxp(s?):\/\//gi,'http$1://');
  const defang = s=>s.replace(/^http(?=s?:\/\/)/i,'hxxp').replace(/\./g,'[.]');
  const private4=s=>/^(?:0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(?:1[6-9]|2\d|3[01])\.|^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|^192\.0\.(?:0|2)\.|^198\.(?:18|19)\.|^198\.51\.100\.|^203\.0\.113\.|^(?:22[4-9]|23\d|24\d|25[0-5])\./.test(s);
  function classify(s){
    s=refang(s.trim());
    // Path and query punctuation are significant in exact URL watchlists.
    if(!/^https?:\/\//i.test(s))s=s.replace(/[},。;!?，、)]+$/g,'');
    if(!s||s.length>4096)return null;
    const raw=s.toLowerCase();
    if(/^[\da-f]+$/.test(raw)&&[32,40,64].includes(raw.length))return {type:({32:'MD5',40:'SHA-1',64:'SHA-256'})[raw.length],value:raw,host:'',private:false};
    if(raw.includes(':')&&!raw.includes('/')&&(!raw.includes('.')||raw.indexOf(':')!==raw.lastIndexOf(':'))){
      try{const v=new URL('http://['+raw.replace(/^\[|\]$/g,'')+']/').hostname.slice(1,-1);
        if(!v.includes(':'))return null;
        return {type:'IPv6',value:v,host:v,private:/^(::(?:1|ffff:.*)?|f[cd].*|fe[89ab].*|ff.*|2001:db8:.*)$/.test(v)};
      }catch{return null}
    }
    const isURL=/^https?:\/\//i.test(s);
    if(!isURL&&s.endsWith('.')&&!/^\d/.test(s))return classify(s.replace(/\.+$/,''));
    if(!isURL&&(!raw.includes('.')||/[\/\\@\s:#?]/.test(s)))return null;
    if(!isURL&&/^[0-9.]+$/.test(s)&&(s.split('.').length!==4||s.split('.').some(n=>+n>255||String(+n)!==n)))return null;
    try{
      const u=new URL(isURL?s:'http://'+s);
      const h=u.hostname.toLowerCase().replace(/\.$/,'').replace(/^\[|\]$/g,'');
      const ipv4=/^\d+(\.\d+){3}$/.test(h);
      const ipv6=h.includes(':');
      if(!ipv4&&!ipv6&&(!h.includes('.')||h.length>253||h.split('.').some(l=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))))return null;
      if(!isURL&&ipv4&&h!==raw)return null;
      const local=ipv4?private4(h):ipv6?classify(h)?.private:/(^|\.)(?:localhost|local|lan|onion|internal|home|test|invalid|example|corp|arpa)$|(^|\.)example\.(?:com|net|org)$/.test(h);
      const flags=[];
      if(u.username||u.password)flags.push('含登入資訊');
      if(/(^|\.)xn--/.test(h))flags.push('國際化網域');
      if(isURL&&u.protocol==='http:')flags.push('未加密連結');
      const val=isURL?u.href:h;
      return {type:isURL?'URL':ipv4?'IPv4':'網域',value:val,host:h,private:!!local,flags};
    }catch{return null}
  }
  // Scan each field separately so URLs never swallow neighboring CSV indicators.
  // A quoted field may contain commas. JSON strings are already delimited by rx.
  function* columns(line){
    if(!line.includes(',') || line.startsWith('{') || /^\[\s*["{]/.test(line)){yield line;return}
    let start=0,quoted=false;
    for(let j=0;j<line.length;j++){
      if(line[j]==='"'){
        if(quoted&&line[j+1]==='"'){j++;continue}
        quoted=!quoted;
      }else if(!quoted&&line[j]===','){
        yield line.slice(start,j).trim();start=j+1;
      }
    }
    yield line.slice(start).trim();
  }
  function parse(str,limit=3000){
    const found=new Map();let total=0,ignored=0,skipped=0;
    if(str.length>2100000)throw Error('請分批貼上，每批最多 2 百萬字元。');
    const add=(v,i)=>{total++;if(found.has(v.value)){const old=found.get(v.value);old.n++;if(old.lines.length<10&&!old.lines.includes(i))old.lines.push(i)}
      else if(found.size<limit)found.set(v.value,{...v,n:1,lines:[i]});else skipped++};
    let i=0;
    for(const input of str.split(/\r?\n/)){
      ++i;const line=refang(input.trim());if(!line||line.startsWith('#'))continue;
      if(i>60000) throw Error('單批最多 60,000 行，請分檔處理。');
      let hits=0;
      for(const column of columns(line)){
        if(!column)continue;
        const cell=column.startsWith('"')&&column.endsWith('"')?column.slice(1,-1).replace(/""/g,'"'):column;
        const hasSpace=/\s/.test(cell);
        const whole=cell.length<4097&&!hasSpace&&!cell.includes('"')?classify(cell):null;
        if(whole){hits++;add(whole,i);continue}
        for(const m of cell.matchAll(rx)){
          if(m[0].length>4096)continue;
          const token=hasSpace&&/^https?:\/\//i.test(m[0])?m[0].replace(/[},。;!?，、)]+$/g,''):m[0];
          const v=classify(token);if(v){hits++;add(v,i)}
        }
      }
      if(!hits)ignored++;
    }
    return {rows:[...found.values()],total,ignored,skipped};
  }
  function find(buf,hash) {
    let lo=0, hi=buf.length/17-1;
    while(lo<=hi){const mid=(lo+hi)>>>1;let diff=0;
      for(let i=0;i<16;i++){diff=hash[i]-buf[mid*17+i];if(diff!==0)break}
      if(!diff)return buf[mid*17+16];if(diff>0)lo=mid+1;else hi=mid-1;
    }return 0;
  }
  async function hash(s){return new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))}
  async function match(r,buf,local,example=false){
    const sources=[];let status='miss', reason='不在這份清單中，仍需其他證據確認。';
    const localHit=local.has(r.value)||local.has(r.host);
    const address=r.host;
    if(localHit){sources.push(example?'示範清單':'自訂清單');status='hit';reason=(local.has(r.value)?'完整指標':'主機名稱')+'符合'+sources[0]+'。'}
    if(!r.private&&address&&!address.includes(':')){
      const val=buf?find(buf,await hash(address)):0;
      if(val>0){
        sources.push(val>=7?'IPsum × '+(val-4):'PhishIndex');
        if(!localHit){
          status=val===3?'notice':'hit';
          reason=val>=7?'IPsum 的 '+(val-4)+' 份來源收錄這個 IP。':val===3?'這是短網址服務。短網址本身不代表惡意。':val===2?'PhishIndex 將此主機列為 IP 記錄服務。':'主機名稱與 PhishIndex 的惡意網域清單完全相符。';
        }
      }else if(!localHit&&!buf){status='unknown';reason='公開索引尚未就緒，請稍後再試。'}
    }else if(!localHit){
      if(r.private){status='local';reason='私有、保留或文件範例位址，略過公開清單。'}
      else if(local.size===0){status='unknown';reason='這類指標需要匯入自訂清單才能比對。'}
      else reason='只在自訂清單比對，沒有相符項目。';
    }
    return {...r,status,reason,sources}
  }
  function redacted(row){
    if(row.type!=='URL')return row.value;
    const u=new URL(row.value);return u.origin+((u.pathname!=='/'||u.search||u.hash)?'/…':'/');
  }
  function csvCell(x){let s=String(x??'');if(/^\s*[-+@=]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'}
  function exportRows(rows,safe=true){return rows.map(r=>({indicator:safe?defang(redacted(r)):r.value,type:r.type,matches:r.sources.join(' | '),status:r.status,count:r.n,lines:r.lines.join(' '),note:r.reason}))}
  function csv(rows){const keys=Object.keys(rows[0]);return '\ufeff'+[keys,...rows.map(r=>keys.map(k=>r[k]))].map(line=>line.map(csvCell).join(',')).join('\r\n')}
  // Counts only. Do not interpolate IOC values, source strings or raw input.
  function breakdown(rows){
    const counts=new Map(),states={hit:0,notice:0,miss:0,local:0,unknown:0};
    let total=0,custom=0,publicMatches=0,overlap=0;
    for(const r of rows){
      total+=r.n;
      counts.set(r.type,1+(counts.get(r.type)||0));states[r.status]++;
      const watch=r.sources.some(s=>s==='自訂清單'||s==='示範清單');
      const list=r.sources.some(s=>s==='PhishIndex'||s.startsWith('IPsum'));
      if(watch)custom++;
      if(list)publicMatches++;
      if(watch&&list)overlap++;
    }
    return {total,unique:rows.length,custom,publicMatches,overlap,states,counts:[...counts].sort((a,b)=>b[1]-a[1])};
  }
  function summaryText(rows,sample){
    const b=breakdown(rows);
    return [sample?'SecTools Intel · 示範摘要（含模擬命中）':'SecTools Intel · 調查摘要',
      '目前篩選共 '+b.unique+' 個指標，出現 '+b.total+' 次，重複 '+(b.total-b.unique)+' 次。',
      b.counts.map(([k,n])=>k+' '+n).join('　'),
      '命中 '+b.states.hit+'　需留意 '+b.states.notice+'　未命中 '+b.states.miss+'　保留位址 '+b.states.local+'　未涵蓋 '+b.states.unknown,
      '公開清單收錄 '+b.publicMatches+'（含短網址服務）　'+(sample?'示範':'自訂')+'清單收錄 '+b.custom+'　兩者重疊 '+b.overlap,
      '清單收錄不等於惡意，未命中也不代表安全。'].join('\n');
  }
  function sourceRange(text,line){
    let start=0;
    for(let i=1;i<line;i++){start=text.indexOf('\n',start)+1;if(!start)return null;}
    const end=text.indexOf('\n',start);
    return [start,end<0?text.length:end];
  }
  return {summaryText,breakdown,sourceRange,classify,refang,defang,parse,find,match,redacted,exportRows,csv,csvCell,hash}
})();
if(typeof module!=='undefined')module.exports=Intel;
