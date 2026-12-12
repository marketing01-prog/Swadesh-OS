#!/usr/bin/env python3
"""Build office reporting from exact verified v0.51 parent, changing one CPIO record."""
import gzip,importlib.util,json,re,stat,subprocess,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path(sys.argv[1]).resolve()
spec=importlib.util.spec_from_file_location('prior',ROOT/'development/v047-gui-control.py')
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
b=p.b;edit=p.edit;sha=p.sha;records=p.records
PARENT='b8bf01ca5f5b76ce4fc574f87662074316a35fa130234c9c3642639ad9bedb83'
IMAGE='995976cd15c096bacee6bf514b35073e525e5280e2e45bef4ba33ebd593a9e51'
SOURCES={'guest/office.py':'6398765e8a9a535cb4ba366010b335b0ee3775023534cb0af49e384e6abd11ec','guest/apps.py':'3a4c9cc9d31910886d35e44128ffd501985ff141c3056d8e6a2eef343c06de5d','sandbox/run.py':'8e5d96a498618f63eb1029335a44722701d099735d12b09b372e5091d3c90345','build/bootcheck.py':'1e476f4dc01d483e4780c8ad0878af74754e3d7a33a1dfb98d92a1106e289b1d','build/audit_evidence.py':'29de0846299efdbdb264a4a19345423c0b0a844d930c276f806d71887b7a1367','build/validate_exact.py':'002323549418fea8439316bacaa93909f6bc3de86c1c2a28bc628c9fc0469592','build/verify-guest.py':'d8b06e7377b1154f7db1d228e53d18a341372bb41618f8dd0de6a18322d7f568','build/verify-persistent-vm.py':'9857a5311266993a6f5b482d9046fc2d2b9a2e18d85cd3a5aeb884cac6568eb5'}
REPORT=[b'ROWS 2 COLUMNS 2',b'COLUMN 1 TOTAL 0.3 MIN 0.1 MAX 0.2',b'COLUMN 2 TOTAL 10.25 MIN -2.25 MAX 12.50']
def stage(cmd,*markers):return [(b'Swadesh> ',cmd.encode()+b'\n')]+[(x,None) for x in markers]
def acceptance(m):
    edit('build/bootcheck.py',PARENT,m['archive_sha256']);edit('build/bootcheck.py',IMAGE,m['image_sha256'])
    edit('build/validate_exact.py',"VALIDATION_REVISION='0.51.0-dev'","VALIDATION_REVISION='0.52.0-dev'")
    g='build/verify-guest.py'
    marker="               (b'Swadesh> ',b'files remove boot.csv\\n')"
    s=stage('office report boot.csv totals.txt',b'CSV REPORT SAVED totals.txt',b'Office operation PASS')+stage('office report boot.csv totals.txt',b'BLOCKED:',b'Office operation BLOCKED OR FAILED')+stage('files read totals.txt',*REPORT,b'Workspace operation PASS')
    edit(g,marker,'               '+',\n               '.join(map(repr,s))+',\n'+marker)
    marker="               (b'Swadesh> ',b'files drop-backup boot.swbackup\\n')"
    s=stage('files remove totals.txt',b'NOTE REMOVED totals.txt',b'Workspace operation PASS')+stage('files recover boot.swbackup totals.txt restored-report.txt',b'FILE RECOVERED restored-report.txt',b'Workspace operation PASS')+stage('files read restored-report.txt',*REPORT,b'Workspace operation PASS')
    edit(g,marker,'               '+',\n               '.join(map(repr,s))+',\n'+marker)
    a=ROOT/'build/audit_evidence.py';s,n=re.subn(r"'initrd':\s*\{'bytes':\s*\d+,\s*'sha256':\s*'[0-9a-f]{64}'\}","'initrd':"+repr(m['payloads']['initrd']),a.read_text());assert n==1
    s=s.replace("'0.51.0-dev')","'0.51.0-dev','0.52.0-dev')").replace("r['validation_revision']=='0.51.0-dev':","r['validation_revision'] in ('0.51.0-dev','0.52.0-dev'):")
    a.write_text(s)
def main():
    parent=ROOT/'candidate/SwadeshOS-v0.51.0-Development-UEFI-VM-Candidate.zip';target=ROOT/'candidate/SwadeshOS-v0.52.0-Development-UEFI-VM-Candidate.zip'
    if target.exists() or (b.ZIP_SHA,b.IMAGE_SHA)!=(PARENT,IMAGE):raise ValueError('fresh pinned parent required')
    for n,h in SOURCES.items():
        if b.digest(ROOT/n)!=h:raise ValueError('wrong source '+n)
    with tempfile.TemporaryDirectory() as d:
        w=Path(d);img=w/'image';b.extract_exact(parent,img);payload=w/'p';old=b.verify(img,payload_dir=payload);raw=gzip.decompress((payload/'initrd').read_bytes());entries=list(records(raw));by={x[0]:x for x in entries}
        def content(n):
            _,_,pos,_,f=by[n];return raw[pos:pos+f[6]]
        name='guest/office.py';key='swadesh/'+name;f=by[key][4]
        if f[1]!=stat.S_IFREG|0o444 or f[2:5]!=[0,0,1] or content(key)!=(ROOT/name).read_bytes():raise ValueError('wrong office record')
        subprocess.run([sys.executable,'-B',str(ROOT/'development/patch-office.py'),str(ROOT/name)],check=True)
        data=(ROOT/name).read_bytes();compile(data,name,'exec')
        if sha(data)!='5a57ecaac2e834f310df1ad21cf8c445fb8bb6d78c4dada1deb06db53f622f76':raise ValueError('unexpected patched office source')
        fixed=b''.join(raw[start:start+54]+f'{len(data):08x}'.encode()+raw[start+62:pos]+data+b'\0'*((-len(data))%4) if n==key else raw[start:end] for n,start,pos,end,f in entries)+raw[entries[-1][3]:]
        after=list(records(fixed))
        if [x[0] for x in entries]!=[x[0] for x in after]:raise ValueError('inventory changed')
        for u,v in zip(entries,after):
            if u[0]!=key and raw[u[1]:u[3]]!=fixed[v[1]:v[3]]:raise ValueError('unrelated record changed '+u[0])
            if u[0]==key and (u[4][:6]!=v[4][:6] or u[4][7:]!=v[4][7:] or fixed[v[2]:v[2]+v[4][6]]!=data):raise ValueError('record metadata changed')
        initrd=gzip.compress(fixed,compresslevel=9,mtime=0);image=p.build((payload/'loader').read_bytes(),(payload/'kernel').read_bytes(),initrd);(w/'new.img').write_bytes(image);verified=b.verify(w/'new.img',payload_dir=w/'new')
        if any(old['payloads'][n]!=verified['payloads'][n] for n in ('loader','kernel')) or (w/'new/initrd').read_bytes()!=initrd:raise ValueError('boot payload mismatch')
        with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            i=zipfile.ZipInfo(b.IMAGE_NAME,date_time=(1980,1,1,0,0,0));i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,image,compresslevel=9)
        (ROOT/'out/initramfs.cpio.gz').write_bytes(initrd);(ROOT/'out/fb-desktop').write_bytes(content('fb-desktop'));(ROOT/'out/fb-desktop').chmod(0o755)
        m={'development_release':'0.52.0','parent_archive_sha256':PARENT,'parent_image_sha256':IMAGE,'archive_sha256':b.digest(target),'image_sha256':sha(image),'payloads':verified['payloads'],'desktop_sha256':sha(content('fb-desktop')),'source_sha256':{name:sha(data)},'unchanged_archive_records':len(entries)-1,'result_profile':'bounded exact decimal CSV report; exclusive publication; existing backup recovery','runtime_verified':False}
        acceptance(m);(ROOT/'DEVELOPMENT-v0.52.0.json').write_text(json.dumps(m,indent=2)+'\n');print(json.dumps(m,indent=2))
if __name__=='__main__':main()
