import {readFile,mkdir,copyFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
const root=new URL('../../results/dashboard-demo-v1/',import.meta.url),out=new URL('../public/data/',import.meta.url);
const catalog=JSON.parse(await readFile(new URL('catalog.json',root),'utf8'));
await mkdir(new URL('cases/',out),{recursive:true});
for(const c of catalog.cases){
 if(!/^cases\/[a-z0-9-]+\.json$/.test(c.file))throw Error('Invalid public path');
 const data=await readFile(new URL(c.file,root));
 if(createHash('sha256').update(data).digest('hex')!==c.sha256)throw Error('Public extract integrity mismatch');
 await copyFile(new URL(c.file,root),new URL(c.file,out));
}
await copyFile(new URL('catalog.json',root),new URL('catalog.json',out));

await copyFile(new URL('provenance.json',root),new URL('provenance.json',out));
