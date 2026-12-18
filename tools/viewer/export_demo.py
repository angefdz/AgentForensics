"""Build explicitly selected, redacted derivatives. Never alters source evidence."""
import argparse,hashlib,json
from pathlib import Path
from agentforensics.viewer.adapters import adapt
from agentforensics.viewer.repository import Reader

def export(root,out,private):
    out.mkdir(parents=True,exist_ok=False);(out/'cases').mkdir();specs=[]
    def add(kind,id,title,experiment,condition,pair_group,**kw):
        specs.append(dict(kind=kind,id=id,title=title,experiment=experiment,condition=condition,pair_group=pair_group,producer='No model',model_simulated=None,**kw))
    for variant in ('control','side-effect'):add('e05','e05-'+variant,'E05 · '+variant,'E05',variant,'e05')
    for c in json.loads((root/'results/v0.1.0/e06.json').read_text())['cells']:
        add('e06','e06-'+c['cell'].lower(),c['cell']+' · native capability','E06',c['scenario'],'e06-'+c['sensors'],cell=c['cell'])
    for prefix,base,conditions,producer,sim,exp in [
        ('gemini','artifacts/gemini-remote-20261216-001/demonstrations',('control','side-effect'),'Gemini 3.1 Flash-Lite',False,'Gemini'),
        ('e07','artifacts/e07-20261217-004/gemini-windows',('control','experimental'),'Gemini 3.1 Flash-Lite',False,'E07'),
        ('scripted','artifacts/e07-20261217-001/scripted-windows',('control','experimental'),'ScriptedModel',True,'E07')]:
        for variant in conditions:
            session=base+'/'+variant;calls=list((root/session/'calls').glob('*/forensics.json'))
            if len(calls)!=1:raise ValueError('Expected exactly one verified capture per selected session')
            add('remote',prefix+'-'+variant,exp+' · '+variant,exp,variant,prefix,session=session,call=str(calls[0].parent.relative_to(root)))
            specs[-1].update(producer=producer,model_simulated=sim)
    for n,file in [('timeout','artifacts/e07-20261217-001/gemini-windows/comparison.json'),('ssh-002','artifacts/e07-20261217-002/comparison.json'),('ssh-003','artifacts/e07-20261217-003/comparison.json')]:
        add('failure','e07-'+n,'E07 · incomplete '+n,'E07','inconclusive','incomplete',result=file)
        specs[-1].update(producer='Gemini 3.1 Flash-Lite',model_simulated=False)
    catalog={'schema_version':'AF_DASHBOARD_CATALOG_1','cases':[]};registered=[]
    for spec in specs:
        reader=Reader(root);case=adapt(reader,spec);data=case.model_dump(mode='json');encoded=(json.dumps(data,ensure_ascii=False,indent=2)+'\n').encode()
        file='cases/'+case.id+'.json';(out/file).write_bytes(encoded)
        catalog['cases'].append({k:data[k] for k in ('id','title','experiment','condition','producer','sensors','status','pair_group') }|{'file':file,'sha256':hashlib.sha256(encoded).hexdigest()})
        registered.append({**spec,'sensors':case.sensors,'status':case.status,'source_hashes':reader.hashes})
        print(case.id,len(case.operations),len(case.evidence))
    (out/'catalog.json').write_text(json.dumps(catalog,indent=2)+'\n')
    private.parent.mkdir(parents=True,exist_ok=True);private.write_text(json.dumps({'schema_version':'AF_PRIVATE_CATALOG_1','cases':registered},indent=2)+'\n');private.chmod(0o600)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--out',type=Path,required=True);p.add_argument('--private-catalog',type=Path,required=True);a=p.parse_args();export(a.root.resolve(),a.out,a.private_catalog)
