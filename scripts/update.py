"""Prepare compact exact-match domain/IP intelligence for offline matching."""
import hashlib, ipaddress, json, os, re, sys
from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request, urlopen
from datetime import datetime, timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]/"data"
ROOT.mkdir(exist_ok=True)
PH="https://raw.githubusercontent.com/PhishIndex/phishindex-blocklist/main/Data/"
IP="https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
sources=[(PH+"Malicious%20Domains/txt/all_domains.txt", 1, 15000),
         (PH+"IP%20Logger%20Domains/ip_logger_domains.txt", 2, 10),
         (PH+"URL%20Shorteners/url_shorteners.txt", 3, 10),
         (IP, 4, 500)]
def ingest(spec):
    url,kind,minimum=spec
    req=Request(url,headers={'User-Agent':'SecTools-Intel static data refresh/1.0'})
    with urlopen(req,timeout=50) as res:
        content=res.read(50*1024*1024+1)
        if len(content)>50*1024*1024: raise ValueError("Excessive source size")
    out={}
    for item in content.decode("utf-8-sig").splitlines():
        h=item.strip().lower().rstrip('.')
        if not h or h.startswith(('#','!')):continue
        score=kind
        if kind==4:
            parts=h.split()
            if len(parts)!=2 or not parts[1].isdigit() or int(parts[1])<3:continue
            try: ip=ipaddress.IPv4Address(parts[0])
            except ValueError: continue
            if not ip.is_global: continue
            h=str(ip)
            score=4+min(250,int(parts[1]))
        else:
            try: h=h.encode("idna").decode()
            except UnicodeError:continue
            if not re.fullmatch(r'(?=.{3,253}$)(?:[a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}',h):continue
        out[hashlib.sha256(h.encode()).digest()[:16]]=score
    if len(out)<minimum:raise ValueError(f"Abnormally small source {kind}: {len(out)}")
    return out
def main():
    with ThreadPoolExecutor(max_workers=4) as ex: groups=list(ex.map(ingest,sources))
    merged={}
    for g in reversed(groups):merged.update(g)
    b=b''.join(k+bytes([v]) for k,v in sorted(merged.items()))
    if len(b)>22_000_000: raise ValueError('oversize index')
    counts=[sum(1 for v in merged.values() if v==i) for i in [1,2,3]]
    counts.append(len(merged)-sum(counts))
    metadata=dict(version=1,updated=datetime.now(timezone.utc).isoformat(timespec='seconds'),
        count=len(merged),counts=counts,sha256=hashlib.sha256(b).hexdigest(),sources=[s[0] for s in sources])
    for name,content in [('index.bin',b),('meta.json',(json.dumps(metadata,indent=2)+'\n').encode())]:
        tmp=ROOT/(name+'.tmp');tmp.write_bytes(content);tmp.replace(ROOT/name)
    print(metadata)
if __name__=='__main__': main()
