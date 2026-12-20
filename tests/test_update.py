from datetime import datetime, timedelta, timezone
import hashlib
import json
from unittest import TestCase
from unittest.mock import patch
from scripts import update as f


class IndexTests(TestCase):
    def test_local_data_defensive_parsing(self):
        raw="民國年月,網域\n11412,a.tld\n11412,b.tld/path\n11412,https://c.tld/\n11412,bit.ly\n11412,*.tld\n11413,other.tld"
        items,period=f.parse('npa',raw.encode())
        self.assertEqual(list(items),[f.key('a.tld')])
        self.assertEqual(period,{'first':'2025-12','last':'2025-12'})
        items,_=f.parse('adi',json.dumps([{'網域名稱':'A.TLD.','停止解析日期':'20250205'}]).encode())
        self.assertEqual(list(items),[f.key('a.tld')])

    def test_no_private_addresses_or_singletons(self):
        items,detail=f.parse('ipsum',b'127.0.0.1 9\n224.0.0.1 3\n8.8.8.8 2\n1.1.1.1 1')
        self.assertEqual(items,{f.key('8.8.8.8'):2})
        self.assertEqual(detail['two'],1)

    def test_reuse_only_intact_and_recent_slices(self):
        data={f.key('a.tld'):0}
        buf,sizes=f.combine({'npa':(data,{}),'adi':(data,{})})
        now=datetime.now(timezone.utc)
        meta=dict(version=2,sha256=hashlib.sha256(buf).hexdigest(),count=1,
                  feeds={'npa':dict(checked=now.isoformat(),count=1,ok=True)})
        self.assertEqual(buf[16],48)
        self.assertEqual((sizes['taiwan'],sizes['multiple']),(1,1))
        with patch.dict(f.FEEDS,{'npa':(16,'https://example.invalid',1,45)}):
            saved,status=f.prior(meta,buf,'npa',now)
            self.assertEqual(saved,data)
            self.assertFalse(status['ok'])
            self.assertIsNone(f.prior(meta,buf+b'!', 'npa',now))
            self.assertIsNone(f.prior(meta,buf,'npa',now+timedelta(days=46)))

    def test_coverage_history_has_no_user_fields(self):
        from scripts import weekly
        today=datetime.now(timezone.utc).date()
        sizes={k:12 for k in weekly.FIELDS}
        old=weekly.add([],today,{**sizes,'raw':'test'})
        self.assertNotIn('raw',old[0])
        self.assertEqual(weekly.add(old,today+timedelta(days=6),sizes),old)
        self.assertEqual(len(weekly.add(old,today+timedelta(days=7),sizes)),2)
        self.assertRaises(ValueError,weekly.add,[],today,{**sizes,'ip':-5})
