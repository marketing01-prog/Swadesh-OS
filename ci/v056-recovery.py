#!/usr/bin/env python3
"""Exact-parent v0.55 hardware inventory development candidate."""
import gzip,importlib.util,json,re,stat,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path(sys.argv[1]).resolve()
spec=importlib.util.spec_from_file_location('prior',ROOT/'development/v047-gui-control.py')
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
b=p.b;edit=p.edit;sha=p.sha;records=p.records
PARENT='c8c235cd0051293d2cbcc02293f750fc00150b7bed9a66ef463e680ded970dce'
IMAGE='241b6ecae098a413f21a8562c2aec9b00632661cc18349459deb3657ccd1d8ae'
PARENT_APPS='7ebd3b8b0fe0d5b525405b4cf5081c34ccfb915e835212524f4a15c16795ac1f'

def patch_apps():
    path=ROOT/'guest/apps.py';source=path.read_text()
    if sha(source.encode())!=PARENT_APPS:raise ValueError('wrong parent apps source')
    inc=(ROOT/'development/recovery-diagnostics.inc').read_text()
    if not inc.strip():raise ValueError('empty recovery diagnostics source')
    marker='\ndef dispatch(command,'
    if source.count(marker)!=1:raise ValueError('dispatch anchor')
    source=source.replace(marker,'\n'+inc+'\n'+marker,1)
    marker="    if words==['alpha-check']:return alpha_readiness(key,state)"
    if source.count(marker)!=1:raise ValueError('alpha dispatch anchor')
    source=source.replace(marker,"    if words==['recovery-check']:return recovery_report(state)\n    if words==['hardware-report']:return hardware_report()\n"+marker,1)
    source=source.replace('commands: alpha-check,','commands: recovery-check, hardware-report, alpha-check,',1)
    compile(source,str(path),'exec');path.write_text(source);return source.encode()

def audit_update(m):
    path=ROOT/'build/audit_evidence.py';s=path.read_text()
    s,n=re.subn(r"'initrd':\s*\{'bytes':\s*\d+,\s*'sha256':\s*'[0-9a-f]{64}'\}","'initrd':"+repr(m['payloads']['initrd']),s)
    if n!=1:raise ValueError('audit payload anchor')
    s=s.replace("'0.54.0-dev')","'0.54.0-dev','0.55.0-dev','0.56.0-dev')").replace("r['validation_revision']=='0.54.0-dev':","r['validation_revision'] in ('0.54.0-dev','0.55.0-dev','0.56.0-dev'):")
    helper='''def audit_hardware_inventory(path):
    lines=path.read_text(errors='replace').splitlines()
    rows=[json.loads(line[len('HARDWARE RECORD '):]) for line in lines if line.startswith('HARDWARE RECORD ')]
    require(len(rows)==1,'missing or duplicate hardware inventory')
    r=rows[0]
    require(r['schema']==1 and r['architecture']=='x86_64' and type(r['logical_cpus']) is int and r['logical_cpus']>=1 and type(r['memory_total_kib']) is int and r['memory_total_kib']>0,'wrong hardware inventory identity')
    require(r['qualification']=='NOT_TESTED' and r['physical_install']=='NOT_APPROVED' and r['policy']=='READ_ONLY_VM_INVENTORY','hardware qualification policy changed')
    p=r['pci'];cats=p['categories']
    require(set(cats)=={'storage','network','graphics','multimedia','other'},'hardware category mismatch')
    for x in cats.values():require(type(x['detected']) is int and type(x['driver_bound']) is int and 0<=x['driver_bound']<=x['detected']<=64,'bad hardware category count')
    require(type(p['observed']) is int and type(p['unclassified']) is int and 0<=p['unclassified']<=p['observed']<=64 and sum(x['detected'] for x in cats.values())+p['unclassified']==p['observed'],'bad PCI totals')
    for x in (p,r['framebuffer'],r['block']):
        count=x.get('observed',x.get('count'))
        require(type(count) is int and 0<=count<=64 and x['scan'] in ('OBSERVED','UNAVAILABLE','TRUNCATED') and (x['scan']!='UNAVAILABLE' or count==0),'bad inventory scan state')
    require('HARDWARE SUMMARY INVENTORY ONLY' in lines,'hardware summary missing')

'''
    helper="def audit_recovery_diagnostics(path):\n    lines=path.read_text(errors='replace').splitlines()\n    rows=[json.loads(line[len('RECOVERY RECORD '):]) for line in lines if line.startswith('RECOVERY RECORD ')]\n    require(len(rows)==1,'missing or duplicate recovery diagnostic')\n    r=rows[0]\n    require(r.get('schema')==1 and r.get('status')=='CHECKS_OK','recovery checks did not pass')\n    mem=r.get('memory',{})\n    require(mem.get('status')=='PASS' and type(mem.get('total_kib')) is int and mem['total_kib']>0 and type(mem.get('available_kib')) is int and 0<=mem['available_kib']<=mem['total_kib'],'invalid memory report')\n    require(r.get('low_memory_mode') in ('NORMAL','SEQUENTIAL_ONLY'),'invalid low-memory mode')\n    require(r.get('parallel_policy')==('DENY' if r['low_memory_mode']=='SEQUENTIAL_ONLY' else 'ALLOW_IF_EXISTING_TASK_GUARDS_PASS'),'inconsistent parallel policy')\n    storage=r.get('storage',{})\n    require(storage.get('status')=='PASS' and type(storage.get('available_bytes')) is int and storage['available_bytes']>=storage.get('minimum_bytes',1),'storage recovery check failed')\n    store=r.get('package_store',{})\n    require(store.get('status')=='PASS' and store.get('integrity')=='ok' and type(store.get('package_count')) is int and store['package_count']>=0,'package store recovery check failed')\n    require(r.get('policy')=='READ_ONLY_DIAGNOSTICS' and r.get('automatic_repair') is False and r.get('physical_install')=='NOT_APPROVED','recovery safety policy changed')\n    require('RECOVERY SUMMARY CHECKS_OK '+r['low_memory_mode'] in lines,'recovery summary missing')\n\n"
    marker='def audit(root):'
    if s.count(marker)!=1:raise ValueError('audit anchor')
    s=s.replace(marker,helper+marker,1)
    marker="            if profile=='uefi-full' and r['validation_revision'] in ('0.54.0-dev','0.55.0-dev','0.56.0-dev'):audit_alpha_readiness(get(profile+'.serial.log'))"
    if s.count(marker)!=1:raise ValueError('alpha audit anchor')
    s=s.replace(marker,marker+"\n            if profile=='uefi-full' and r['validation_revision']=='0.56.0-dev':audit_recovery_diagnostics(get(profile+'.serial.log'))",1)
    compile(s,str(path),'exec');path.write_text(s)

def main():
    parent=ROOT/'candidate/SwadeshOS-v0.55.0-Development-UEFI-VM-Candidate.zip'
    target=ROOT/'candidate/SwadeshOS-v0.56.0-Development-UEFI-VM-Candidate.zip'
    if target.exists() or b.digest(parent)!=PARENT or b.IMAGE_SHA!=IMAGE:raise ValueError('fresh pinned v0.55 parent required')
    source_parent=(ROOT/'guest/apps.py').read_bytes()
    if sha(source_parent)!=PARENT_APPS:raise ValueError('unexpected v0.55 apps.py parent')
    with tempfile.TemporaryDirectory() as d:
        w=Path(d);img=w/'image';b.extract_exact(parent,img);payload=w/'parent';old=b.verify(img,payload_dir=payload)
        raw=gzip.decompress((payload/'initrd').read_bytes());entries=list(records(raw));by={x[0]:x for x in entries}
        def content(n):
            _,_,pos,_,fields=by[n];return raw[pos:pos+fields[6]]
        name='guest/apps.py';key='swadesh/'+name
        if key not in by:raise ValueError('apps.py initramfs record missing')
        _,start,pos,end,meta=by[key]
        if meta[1]!=stat.S_IFREG|0o444 or meta[2:5]!=[0,0,1] or raw[pos:pos+meta[6]]!=source_parent:raise ValueError('apps.py parent record mismatch')
        source=patch_apps();data=source;chunks=[]
        for n,st,dp,en,fields in entries:
            if n==key:
                header=raw[st:st+110];header=header[:54]+f'{len(data):08x}'.encode()+header[62:]
                chunks.append(header+raw[st+110:dp]+data+b'\0'*((-len(data))%4))
            else:chunks.append(raw[st:en])
        fixed=b''.join(chunks)+raw[entries[-1][3]:]
        after=list(records(fixed))
        if [x[0] for x in entries]!=[x[0] for x in after]:raise ValueError('initramfs inventory changed')
        for u,v in zip(entries,after):
            if u[0]!=key and raw[u[1]:u[3]]!=fixed[v[1]:v[3]]:raise ValueError('unrelated initramfs record changed: '+u[0])
            if u[0]==key and (u[4][:6]!=v[4][:6] or u[4][7:]!=v[4][7:] or fixed[v[2]:v[2]+v[4][6]]!=data):raise ValueError('apps.py record metadata changed')
        initrd=gzip.compress(fixed,compresslevel=9,mtime=0)
        image=p.build((payload/'loader').read_bytes(),(payload/'kernel').read_bytes(),initrd);(w/'new.img').write_bytes(image)
        verified=b.verify(w/'new.img',payload_dir=w/'new')
        if any(old['payloads'][n]!=verified['payloads'][n] for n in ('loader','kernel')) or (w/'new/initrd').read_bytes()!=initrd:raise ValueError('boot payload mismatch')
        with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            i=zipfile.ZipInfo(b.IMAGE_NAME,date_time=(1980,1,1,0,0,0));i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,image,compresslevel=9)
        (ROOT/'out/initramfs.cpio.gz').write_bytes(initrd)
        (ROOT/'out/fb-desktop').write_bytes(content('fb-desktop'));(ROOT/'out/fb-desktop').chmod(0o755)
        m={'development_release':'0.56.0','parent_archive_sha256':PARENT,'parent_image_sha256':IMAGE,'archive_sha256':b.digest(target),'image_sha256':sha(image),'payloads':verified['payloads'],'desktop_sha256':sha(content('fb-desktop')),'source_sha256':{'guest/apps.py':sha(data)},'unchanged_archive_records':len(entries)-1,'result_profile':'read-only recovery diagnostics; sequential-only low-memory policy; no automatic repair','runtime_verified':False}
        edit('build/bootcheck.py',PARENT,m['archive_sha256']);edit('build/bootcheck.py',IMAGE,m['image_sha256'])
        edit('build/validate_exact.py',"VALIDATION_REVISION='0.55.0-dev'","VALIDATION_REVISION='0.56.0-dev'")
        marker="                   (b'Swadesh> ',b'apps alpha-check\\n'),"
        edit('build/verify-guest.py',marker,"                   (b'Swadesh> ',b'apps hardware-report\\n'),\n                   (b'HARDWARE RECORD ',None),\n                   (b'HARDWARE SUMMARY INVENTORY ONLY',None),\n                   (b'Apps operation PASS',None),\n"+marker)
        stage_marker = "                   (b'HARDWARE SUMMARY INVENTORY ONLY',None),\n                   (b'Apps operation PASS',None),"
        stage_replacement = stage_marker + "\n                   (b'Swadesh> ',b'apps recovery-check\\n'),\n                   (b'RECOVERY RECORD ',None),\n                   (b'RECOVERY SUMMARY CHECKS_OK NORMAL',None),\n                   (b'Apps operation PASS',None),"
        edit('build/verify-guest.py',stage_marker,stage_replacement)
        audit_update(m)
        (ROOT/'DEVELOPMENT-v0.56.0.json').write_text(json.dumps(m,indent=2)+'\n')
        print(json.dumps(m,indent=2))
if __name__=='__main__':main()
