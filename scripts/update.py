"""Build an exact-match defensive index. Indicator strings never enter the web app."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request, urlopen
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'data'
TW = timezone(timedelta(hours=8))
PH = 'https://raw.githubusercontent.com/PhishIndex/phishindex-blocklist/main/Data/'
FEEDS = {
    # Stable bit, URL, minimum unique count, fallback lifetime in days
    'phish': (1, PH+'Malicious%20Domains/txt/all_domains.txt', 15000, 3),
    'logger': (2, PH+'IP%20Logger%20Domains/ip_logger_domains.txt', 10, 7),
    'short': (4, PH+'URL%20Shorteners/url_shorteners.txt', 10, 7),
    'ipsum': (8, 'https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt', 500, 3),
    'npa': (16, 'https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/0624B22D-088C-4AC0-997B-A878DC1F0D1C/download', 1000, 45),
    'adi': (32, 'https://www-api.moda.gov.tw/OpenData/Files/16352', 25, 45),
    'eset': (64, 'https://codeload.github.com/eset/malware-ioc/zip/refs/heads/master', 500, 21)
}
WIDTH = 18
LIMIT = 52_000_000
LIVE = 'https://intel.sectools.tw/data/'
HOST = re.compile(r'(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}')
# Avoid treating a reference to a service homepage as an indicator for all tenants.
SHARED = set('google.com www.google.com sites.google.com docs.google.com forms.gle github.com github.io facebook.com www.facebook.com youtube.com line.me linktr.ee bit.ly t.co pages.dev vercel.app netlify.app wordpress.com blogspot.com notion.site'.split())


def fetch(url, limit=LIMIT):
    req = Request(url, headers={'User-Agent':'SecTools-Intel/2.0 (+https://intel.sectools.tw/)'})
    with urlopen(req, timeout=38) as res:
        if not res.url.startswith('https://'):
            raise ValueError('HTTPS required')
        content = res.read(limit + 1)
        if not content or len(content)>limit:
            raise ValueError('Unexpected source size')
        return content


def key(text):
    return hashlib.sha256(text.encode('ascii')).digest()[:16]


def host(value):
    if not isinstance(value,str) or len(value)>300:
        return None
    try:
        label=value.strip().lower().rstrip('.').encode('idna').decode()
    except UnicodeError:
        return None
    return label if HOST.fullmatch(label) else None


def local_domains(name, raw):
    # Extract only an explicit hostname. Do not generalize a URL, wildcard or path.
    text=raw.decode('utf-8-sig')
    out={}
    dates=[]
    if name=='npa':
        rows=csv.DictReader(io.StringIO(text))
        field='網域'
    else:
        rows=json.loads(text)
        field='網域名稱'
    for row in rows:
        h=host(row.get(field))
        if not h or h in SHARED:
            continue
        if name=='npa':
            roc=str(row.get('民國年月','')).strip()
            if not re.fullmatch(r'\d{5}',roc): continue
            month=str(1911+int(roc[:3]))+'-'+roc[3:]
        else:
            stamp=str(row.get('停止解析日期','')).strip()
            if not re.fullmatch(r'\d{8}',stamp): continue
            month=stamp[:4]+'-'+stamp[4:6]
        if month[5:]<'01' or month[5:]>'12' or month<'2020-01' or month>datetime.now(TW).strftime('%Y-%m'):
            continue
        dates.append(month)
        out[key(h)]=0
    return out, {'first':min(dates),'last':max(dates)} if dates else {}


def file_hashes(raw):
    lengths={'.md5':32,'.sha1':40,'.sha256':64}
    counts={k:0 for k in lengths}
    out={}
    read_total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if len(z.infolist())>15000: raise ValueError('Unexpected archive size')
        if z.read('malware-ioc-master/LICENSE').strip() != (ROOT/'ESET-LICENSE.txt').read_bytes().strip():
            raise ValueError('ESET license changed, review before publishing')
        for info in z.infolist():
            suffix=Path(info.filename).suffix.lower()
            if suffix not in lengths: continue
            read_total+=info.file_size
            if info.file_size>4_000_000 or read_total>20_000_000:
                raise ValueError('Oversize hash list')
            for line in z.read(info).decode('utf-8-sig').splitlines():
                digest=line.strip().lower()
                if len(digest)!=lengths[suffix] or not re.fullmatch('[a-f0-9]+',digest):
                    continue
                token=key('file:'+digest)
                if token not in out:
                    counts[suffix]+=1
                    out[token]=0
    if not all(counts.values()):raise ValueError('Missing hash format')
    return out,counts


def parse(name, raw):
    if name in ('npa','adi'):return local_domains(name,raw)
    if name=='eset':return file_hashes(raw)
    out={}
    for line in raw.decode('utf-8-sig').splitlines():
        val=line.strip()
        if not val or val.startswith(('#','!')): continue
        if name=='ipsum':
            fields=val.split()
            if len(fields)!=2 or not re.fullmatch(r'[0-9]{1,5}',fields[1]) or int(fields[1])<2:continue
            try: ip=ipaddress.IPv4Address(fields[0])
            except ValueError:continue
            if ip.is_global and not ip.is_multicast:
                out[key(str(ip))]=min(255,int(fields[1]))
        else:
            h=host(val)
            if h:out[key(h)]=0
    return out,({'two':sum(1 for v in out.values() if v==2)} if name=='ipsum' else {})


def ingest(name):
    bit,url,minimum,_=FEEDS[name]
    for attempt in range(2):
        try:
            items,detail=parse(name,fetch(url))
            if len(items)<minimum: raise ValueError('Unexpectedly few indicators')
            return items,dict(count=len(items),detail=detail,checked=datetime.now(timezone.utc).isoformat(timespec='seconds'),ok=True)
        except Exception as err:
            print('::warning::Source unavailable',name,type(err).__name__)
            if not attempt:time.sleep(3)
    return None


def prior(meta,b,name,now):
    # Only reuse a complete, integrity-checked, recent data slice. Never execute remote content.
    if meta.get('version')!=2 or len(b)!=meta['count']*WIDTH or hashlib.sha256(b).hexdigest()!=meta['sha256']:
        return None
    bit,_,minimum,days=FEEDS[name]
    old=meta['feeds'][name]
    if not old['checked'] or not timedelta(0)<=now-datetime.fromisoformat(old['checked'])<=timedelta(days=days):
        return None
    data={b[i:i+16]:(b[i+17] if name=='ipsum' else 0) for i in range(0,len(b),WIDTH) if b[i+16]&bit}
    if len(data)!=old['count'] or len(data)<minimum: return None
    return data,{**old,'ok':False}


def fallback(missing,now):
    found={}
    for remote in (True,False):
        if not missing:break
        try:
            if remote:
                meta=json.loads(fetch(LIVE+'meta.json',20000))
                if not re.fullmatch('[a-f0-9]{64}',meta['sha256']):continue
                b=fetch(LIVE+'index.bin?v='+meta['sha256'],22_000_000)
            else:
                meta=json.loads((ROOT/'meta.json').read_bytes())
                b=(ROOT/'index.bin').read_bytes()
            for name in list(missing):
                result=prior(meta,b,name,now)
                if result:
                    found[name]=result
                    missing.remove(name)
        except Exception as err:
            print('::warning::Previous index unavailable',type(err).__name__)
    for name in missing:
        found[name]=({},dict(count=0,detail={},checked=None,ok=False))
    return found


def combine(groups):
    merged={}
    for name,(items,_) in groups.items():
        flag=FEEDS[name][0]
        for k,score in items.items():
            mask,old=merged.get(k,(0,0))
            merged[k]=(mask|flag,max(score,old))
    data=b''.join(k+bytes(merged[k]) for k in sorted(merged))
    sizes={'ip':0,'file':0,'domain':0,'taiwan':0,'multiple':0}
    for mask,_ in merged.values():
        sizes['file' if mask&64 else 'ip' if mask&8 else 'domain']+=1
        if mask&48:sizes['taiwan']+=1
        if sum(bool(mask&n) for n in (7,8,16,32,64))>=2:sizes['multiple']+=1
    return data,sizes


def main():
    with ThreadPoolExecutor(max_workers=5) as ex:
        groups=dict(zip(FEEDS,ex.map(ingest,FEEDS)))
    now=datetime.now(timezone.utc)
    missing=[n for n,v in groups.items() if not v]
    if len(missing)>3:raise RuntimeError('Too few valid feeds, keep previous site')
    groups.update(fallback(missing,now))
    if not groups['phish'][0] or not groups['ipsum'][0]:
        raise RuntimeError('Missing core coverage, keep last site')
    b,sizes=combine(groups)
    if len(b)>22_000_000:raise ValueError('Oversize index')
    feeds={name:v[1] for name,v in groups.items()}
    meta=dict(version=2,updated=now.isoformat(timespec='seconds'),count=len(b)//WIDTH,
              sizes=sizes,feeds=feeds,sha256=hashlib.sha256(b).hexdigest())
    ROOT.mkdir(exist_ok=True)
    for name,content in [('index.bin',b),('meta.json',(json.dumps(meta,indent=2)+'\n').encode())]:
        temp=ROOT/(name+'.tmp')
        temp.write_bytes(content)
        temp.replace(ROOT/name)
    print('Exact indicators:',meta['count'],sizes,'refreshed:',[s for s in feeds if feeds[s]['ok']])


if __name__=='__main__':main()
