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
    let lo=0, hi=buf.length/18-1;
    while(lo<=hi){const mid=(lo+hi)>>>1;let diff=0;
      for(let i=0;i<16;i++){diff=hash[i]-buf[mid*18+i];if(diff!==0)break}
      if(!diff)return buf[mid*18+16]|(buf[mid*18+17]<<8);if(diff>0)lo=mid+1;else hi=mid-1;
    }return 0;
  }
  async function hash(s){return new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))}
  async function match(r,buf,local,example=false,feeds=null){
    const sources=[],notes=[];
    let status='miss';
    const localHit=local.has(r.value)||!!r.host&&local.has(r.host);
    if(localHit){
      sources.push(example?'示範清單':'自訂清單');status='hit';
      notes.push((local.has(r.value)?'完整指標':'主機名稱')+'符合'+sources[0]+'。');
    }
    const isFile=['MD5','SHA-1','SHA-256'].includes(r.type);
    const address=isFile?'file:'+r.value:r.host;
    const isIP=/^\d+(\.\d+){3}$/.test(address);
    if(r.private||(!isFile&&address.includes(':'))){
      if(!localHit){
        if(r.private){status='local';notes.push('私有、保留或文件範例位址，略過公開清單。');}
        else if(!local.size){status='unknown';notes.push('IPv6 需要匯入自訂清單才能比對。');}
        else notes.push('IPv6 只在自訂清單比對，沒有相符項目。');
      }
    }else if(!buf){
      if(!localHit)status='unknown';
      notes.push('無法驗證公開索引，未查詢公開清單。');
    }else{
      const val=find(buf,await hash(address)),mask=val&255,score=val>>>8;
      const add=(label,reason,hit=false)=>{
        sources.push(label);notes.push(reason);
        if(hit)status='hit';else if(status!=='hit')status='notice';
      };
      if(mask&1)add('PhishIndex','完整主機名稱出現在 PhishIndex 的惡意網域清單。',true);
      if(mask&2)add('PhishIndex · IP 記錄','該服務可以記錄點擊者的 IP。',true);
      if(mask&4)add('PhishIndex · 短網址','短網址服務可隱藏目的地，本身不代表惡意。');
      if(mask&8)add('IPsum × '+score,'IPsum 有 '+score+' 份來源收錄這個 IPv4。'+(score===2?'兩份重疊僅列為需留意。':''),score>=3);
      if(mask&16)add('警政署 165','網域曾列入警政署 165 涉詐網站停止解析紀錄。');
      if(mask&32)add('數位產業署','網域曾列入數位產業署通報的電商涉詐停止解析清單。');
      if(mask&48)notes.push('歷史紀錄不代表目前仍受管制或有害，請查證最新用途。');
      if(mask&64)add('ESET','完整的 '+r.type+' 值與 ESET 研究發布的檔案雜湊相符。請結合檔案來源與其他證據判讀。',true);
      const relevant=isFile?['eset']:isIP?['ipsum']:['phish','logger','short','npa','adi'];
      if(feeds&&relevant.some(k=>!feeds[k]?.ok)){
        if(!localHit&&relevant.every(k=>!feeds[k]?.count))status='unknown';
        notes.push('部分相關來源延遲或未載入，請查看資料來源與涵蓋範圍。');
      }
      if(status==='miss')notes.push('在可用清單未找到相符項目，仍需其他證據確認。');
    }
    return {...r,status,reason:notes.join(''),sources};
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
      const list=r.sources.some(s=>s!=='自訂清單'&&s!=='示範清單');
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
      '公開清單收錄 '+b.publicMatches+'（含歷史紀錄與短網址）　'+(sample?'示範':'自訂')+'清單收錄 '+b.custom+'　兩者重疊 '+b.overlap,
      '清單收錄不等於惡意，未命中也不代表安全。'].join('\n');
  }
  function sourceRange(text,line){
    let start=0;
    for(let i=1;i<line;i++){start=text.indexOf('\n',start)+1;if(!start)return null;}
    const end=text.indexOf('\n',start);
    return [start,end<0?text.length:end];
  }
  function byProvider(r,provider){
    if(!provider)return true;
    const groups=new Set(r.sources.map(s=>s.startsWith('PhishIndex')?'phish':s.startsWith('IPsum')?'ipsum':
      s==='警政署 165'?'npa':s==='數位產業署'?'adi':s==='ESET'?'eset':'local'));
    if(provider==='multi')return [...groups].filter(k=>k!=='local').length>1;
    return provider==='tw'?(groups.has('npa')||groups.has('adi')):groups.has(provider);
  }
  return {byProvider,summaryText,breakdown,sourceRange,classify,refang,defang,parse,find,match,redacted,exportRows,csv,csvCell,hash}
})();
if(typeof module!=='undefined')module.exports=Intel;
