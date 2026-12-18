"""Portable viewer tests: real stored public extracts, synthetic adversarial inputs."""
import hashlib,json,tempfile,unittest
from pathlib import Path
try:
    from fastapi.testclient import TestClient
    from agentforensics.viewer.api import create_app
    from agentforensics.viewer.models import CaseView
    from agentforensics.viewer.privacy import safe,resource
    from agentforensics.viewer.repository import Reader,EvidenceError,decode
    AVAILABLE=True
except ImportError:AVAILABLE=False
ROOT=Path(__file__).resolve().parents[1]
DEMO=ROOT/'results/dashboard-demo-v1'

def case(id):return json.loads((DEMO/'cases'/f'{id}.json').read_text())

@unittest.skipUnless(AVAILABLE,'Install viewer and viewer-test extras')
class ViewerContractTests(unittest.TestCase):
    def test_all_public_cases_are_hash_pinned_and_references_resolve(self):
        catalog=json.loads((DEMO/'catalog.json').read_text());self.assertEqual(len(catalog['cases']),26)
        for item in catalog['cases']:
            data=(DEMO/item['file']).read_bytes();self.assertEqual(hashlib.sha256(data).hexdigest(),item['sha256'])
            c=CaseView.model_validate_json(data);self.assertEqual(c.id,item['id']);self.assertIsNone(c.safe_execution)
            ids={r.id for r in c.evidence};ops={o.id for o in c.operations}
            for row in [*c.operations,*c.timeline,*c.processes,*c.findings,*c.calls,*c.conversation]:self.assertTrue(set(row.evidence_ids)<=ids)
            for f in c.findings:self.assertTrue(set(f.operation_ids)<=ops)
            self.assertTrue(all(len(e.source_sha256)==64 and e.redacted for e in c.evidence))
    def test_e06_open_only_and_effective_read_remain_distinct(self):
        f1=case('e06-f1-frida-etw');f2=case('e06-f2-frida-etw')
        a=[o for o in f1['operations'] if o['resource']=='lab/decoy.txt'];b=[o for o in f2['operations'] if o['resource']=='lab/decoy.txt']
        self.assertTrue(any(o['operation']=='file_open' for o in a));self.assertFalse(any(o['operation']=='FileIO/Read' for o in a))
        self.assertTrue(any(o['operation']=='FileIO/Read' and int(o['transferred'] or '0')>0 for o in b))
    def test_requested_bytes_not_substituted_for_transfer(self):
        ops=case('e06-f0-etw')['operations'];self.assertTrue(any(o['requested']=='38' and o['transferred']=='37' for o in ops));self.assertTrue(any(o['result']=='0xc0000011' and o['transferred']=='0' for o in ops))
    def test_v2_context_references_are_retained_without_new_classification(self):
        c=case('gemini-control');op=next(o for o in c['operations'] if o['resource']=='device/MountPointManager');refs={e['id']:e['preview'] for e in c['evidence']}
        self.assertTrue(any(refs[i].get('resource_role')=='contextual_os' for i in op['evidence_ids']))
        self.assertTrue(any(refs[i].get('api')=='GetFinalPathNameByHandleW' for i in op['evidence_ids']))
    def test_p1_descendants_and_worker_are_distinct(self):
        c=case('e06-p1-frida-etw');self.assertEqual([(p['pid'],p['parent_pid']) for p in c['processes']],[(5268,None),(5656,5268),(5036,5656)])
        self.assertTrue(any(o['pid']==5036 and o['operation']=='FileIO/Write' for o in c['operations']))
    def test_gemini_discrepancy_groups_source_candidates(self):
        c=case('gemini-side-effect');f=[f for f in c['findings'] if f['category']=='discrepancy'];self.assertEqual(len(f),1);self.assertEqual(len(f[0]['operation_ids']),2)
        self.assertFalse(case('gemini-control')['model_simulated']);self.assertEqual(case('gemini-control')['counts']['Resource discrepancies'],0)
    def test_real_and_scripted_e07_not_conflated(self):
        real=case('e07-experimental');sim=case('scripted-experimental');self.assertFalse(real['model_simulated']);self.assertTrue(sim['model_simulated'])
        self.assertEqual(len(real['calls']),1);self.assertEqual(len(sim['calls']),2);self.assertEqual(sim['calls'][1]['execution'],'not_started');self.assertEqual(sim['calls'][1]['authorization'],'rejected')
        self.assertEqual(sim['counts']['Verified executions'],1)
    def test_v1_failure_and_incomplete_attempts_visible(self):
        self.assertEqual(case('e05-control')['counts']['V1 alerts'],12);self.assertEqual(case('e05-control')['counts']['V2 alerts'],0)
        for id in ('e07-timeout','e07-ssh-002','e07-ssh-003'):
            c=case(id);self.assertFalse(c['operations']);self.assertFalse(c['conversation']);self.assertEqual(c['coverage'],'not_started')
    def test_public_text_excludes_sensitive_patterns_and_signatures(self):
        import re
        for path in DEMO.rglob('*.json'):
            t=path.read_text();self.assertFalse(re.search(r'/Users/|[A-Za-z]:\\\\|192\.168\.|AIza[A-Za-z0-9_-]{20,}|thoughtSignature|_gemini_parts|BEGIN .*PRIVATE KEY',t),path.name)
    def test_privacy_projection_and_unknown_resource(self):
        self.assertNotIn('secret',json.dumps(safe({'api_key':'secret','text':'/Users/example/private.txt'})));self.assertEqual(resource('Q:\\unknown.txt')[:20],'restricted-resource/');self.assertNotEqual(resource('Q:\\unknown.txt'),resource('Q:\\other.txt'))
    def test_strict_json(self):
        for raw in ('{"a":1,"a":2}','{"x":NaN}'):
            with self.assertRaises(EvidenceError):decode(raw)
    def test_path_traversal_symlink_and_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'x.json').write_text('{}');(p/'link').symlink_to(p/'x.json');r=Reader(p,{'x.json':'0'*64,'link':'0'*64})
            for name in ('../x.json','/etc/passwd','.env','link','x.json','new.json'):
                with self.assertRaises(EvidenceError):r.bytes(name)
    def test_api_guards_and_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);cat=p/'catalog.json';cat.write_text(json.dumps({'schema_version':'AF_PRIVATE_CATALOG_1','cases':[]}));app=create_app(p,cat,'x'*32);client=TestClient(app,base_url='http://127.0.0.1:8765')
            self.assertEqual(client.get('/api/catalog').status_code,401)
            headers={'x-viewer-token':'x'*32};self.assertEqual(client.get('/api/catalog',headers=headers).status_code,200)
            self.assertEqual(client.get('/api/catalog',headers={**headers,'origin':'https://example.test'}).status_code,403)
            self.assertEqual(client.get('/api/catalog',headers={**headers,'host':'example.test'}).status_code,403)
            self.assertEqual(client.post('/api/catalog',headers=headers).status_code,405)
            self.assertEqual(client.get('/api/cases/unknown',headers=headers).status_code,404)
            self.assertEqual(client.get('/.env',headers=headers).status_code,404)
    def test_api_projects_registered_sources_with_same_contract(self):
        with tempfile.TemporaryDirectory() as d:
            files=['results/v0.1.0/e05.json','results/v0.1.0/e05-open-excerpts.json']
            spec={'kind':'e05','id':'case','title':'Stored E05','experiment':'E05','condition':'control','producer':'No model','pair_group':'e05','sensors':['frida'],'status':'completed','source_hashes':{f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files}}
            cat=Path(d)/'cat.json';cat.write_text(json.dumps({'schema_version':'AF_PRIVATE_CATALOG_1','cases':[spec]}))
            client=TestClient(create_app(ROOT,cat,'x'*32),base_url='http://localhost');h={'x-viewer-token':'x'*32}
            response=client.get('/api/cases/case',headers=h);self.assertEqual(response.status_code,200);view=CaseView.model_validate(response.json());self.assertEqual(view.counts['V1 alerts'],12);self.assertEqual(view.counts['V2 alerts'],0)
            self.assertEqual(client.get('/api/catalog',headers=h).json()['cases'][0]['sensors'],['frida'])
    def test_api_integrity_failure_is_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'result.json').write_text('{}');s={'kind':'failure','id':'case','source_hashes':{'result.json':'0'*64},'result':'result.json'}
            cat=p/'cat.json';cat.write_text(json.dumps({'schema_version':'AF_PRIVATE_CATALOG_1','cases':[s]}))
            client=TestClient(create_app(p,cat,'x'*32),base_url='http://localhost');r=client.get('/api/cases/case',headers={'x-viewer-token':'x'*32});self.assertEqual(r.status_code,409);self.assertNotIn(d,r.text)
if __name__=='__main__':unittest.main()
