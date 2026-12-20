"""Keep 12 weekly public coverage summaries without committing multi-megabyte indexes."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'data'
FIELDS = ['domain','ip','file','taiwan','multiple']


def add(history, date, sizes):
    if not all(type(sizes.get(k)) is int and 0<=sizes[k]<=2_000_000 for k in FIELDS):
        raise ValueError('Invalid count')
    if history and date < datetime.fromisoformat(history[-1]['date']).date()+timedelta(days=7):
        return history
    return history[-11:] + [dict(date=date.isoformat(), **{k:sizes[k] for k in FIELDS})]


def main():
    target=ROOT/'weekly.json'
    old=json.loads(target.read_bytes()) if target.exists() else []
    save='--save' in sys.argv
    if save:
        counts=json.loads(os.environ['COUNTS'])
    else:
        meta=json.loads((ROOT/'meta.json').read_bytes())
        if not all(i['ok'] for i in meta['feeds'].values()):
            return
        counts=meta['sizes']
    history=add(old,datetime.now(timezone(timedelta(hours=8))).date(),counts)
    if history==old: return
    if save:
        target.write_text(json.dumps(history,indent=2)+'\n')
    else:
        with open(os.environ['GITHUB_OUTPUT'],'a') as f:
            print('counts='+json.dumps(counts,separators=(',',':')),file=f)


if __name__=='__main__': main()
