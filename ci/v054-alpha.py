#!/usr/bin/env python3
"""Build v0.54.0 from the exact verified v0.53.0 image; change one initramfs record."""
import gzip,hashlib,importlib.util,json,stat,sys,tempfile,zipfile,re
from pathlib import Path
ROOT=Path(sys.argv[1]).resolve()
spec=importlib.util.spec_from_file_location('prior',ROOT/'development/v047-gui-control.py')
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
b=p.b;edit=p.edit;sha=p.sha;records=p.records
PARENT='5cd8790782a843cbda83b9f68d383ac1cac6917b596b713b84a6fb0e2abb6836'
IMAGE='7ccd8f7e3ab16d101ce636524852d2c85074ca8cdee4792f6caa649d3dd37b6d'
PARENT_APPS='fbb649c4da356ee351fbf5d16faf97e0d4a39b4caa313b75ed451955b6808d70'
ALPHA_CODE="def alpha_memtotal_kib(path=Path('/proc/meminfo')):\n    for line in path.read_text(encoding='ascii').splitlines():\n        if line.startswith('MemTotal:'):\n            fields=line.split()\n            if len(fields)==3 and fields[1].isdigit() and fields[2]=='kB':\n                return int(fields[1])\n            break\n    raise ValueError('MemTotal unavailable or malformed')\n\n\ndef alpha_workspace_probe(directory):\n    import secrets,stat\n    flags=os.O_RDONLY|getattr(os,'O_DIRECTORY',0)|getattr(os,'O_CLOEXEC',0)\n    dfd=os.open(str(directory),flags)\n    name='.swadesh-alpha-'+secrets.token_hex(12)\n    fd=None\n    try:\n        oflags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_CLOEXEC',0)\n        fd=os.open(name,oflags,0o600,dir_fd=dfd)\n        payload=b'SWADESH-ALPHA-CHECK\\n'\n        if os.write(fd,payload)!=len(payload):raise OSError('short workspace probe write')\n        os.fsync(fd)\n        if not stat.S_ISREG(os.fstat(fd).st_mode):raise OSError('workspace probe is not a regular file')\n        os.close(fd);fd=None\n        os.unlink(name,dir_fd=dfd);name=None\n        os.fsync(dfd)\n        return True\n    finally:\n        if fd is not None:os.close(fd)\n        if name is not None:\n            try:os.unlink(name,dir_fd=dfd)\n            except FileNotFoundError:pass\n        os.close(dfd)\n\n\ndef alpha_readiness(key,state,machine=None,cpu_count=None,memtotal_kib=None,free_bytes=None,uefi_available=None,store_factory=None,write_probe=None):\n    \"\"\"Non-destructive x86-64 VM alpha preflight; never installs or changes packages.\"\"\"\n    import platform,sqlite3\n    machine=(platform.machine() if machine is None else machine).lower()\n    cpu_count=(os.cpu_count() or 0) if cpu_count is None else cpu_count\n    memtotal_kib=alpha_memtotal_kib() if memtotal_kib is None else memtotal_kib\n    state_dir=Path(state).parent\n    if free_bytes is None:\n        v=os.statvfs(state_dir);free_bytes=int(v.f_bavail)*int(v.f_frsize)\n    if uefi_available is None:uefi_available=Path('/sys/firmware/efi').is_dir()\n    factory=Store if store_factory is None else store_factory\n    probe=alpha_workspace_probe if write_probe is None else write_probe\n    checks={\n        'architecture':{'status':'PASS' if machine in ('x86_64','amd64') else 'BLOCKED','value':machine,'required':'x86_64'},\n        'cpu':{'status':'PASS' if type(cpu_count) is int and cpu_count>=1 else 'BLOCKED','logical_cpus':cpu_count,'minimum':1},\n        'memory':{'status':'PASS' if type(memtotal_kib) is int and memtotal_kib>=256*1024 else 'BLOCKED','total_kib':memtotal_kib,'minimum_kib':256*1024},\n        'state_storage':{'status':'PASS' if type(free_bytes) is int and free_bytes>=1024*1024 else 'BLOCKED','available_bytes':free_bytes,'minimum_bytes':1024*1024},\n        'uefi':{'status':'INFO','available':bool(uefi_available)},\n    }\n    try:\n        with factory(state,key,False) as store:\n            db=store.db;db.execute('PRAGMA query_only=ON');db.execute('BEGIN')\n            try:\n                integrity=db.execute('PRAGMA integrity_check').fetchone()[0]\n                packages=db.execute('SELECT COUNT(*) FROM packages').fetchone()[0]\n            finally:db.rollback()\n        if integrity!='ok' or type(packages) is not int or packages<0:raise ValueError('package store integrity failed')\n        checks['package_store']={'status':'PASS','integrity':integrity,'installed_packages':packages}\n    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error):\n        checks['package_store']={'status':'BLOCKED','integrity':'unavailable','installed_packages':None}\n    try:\n        if probe(state_dir) is not True:raise OSError('workspace probe rejected')\n        checks['workspace_write']={'status':'PASS','probe':'created-fsynced-removed'}\n    except (OSError,ValueError,TypeError):\n        checks['workspace_write']={'status':'BLOCKED','probe':'failed'}\n    blocked=[name for name,row in checks.items() if row['status']=='BLOCKED']\n    report={'status':'READY_FOR_VM_ALPHA' if not blocked else 'BLOCKED','checks':checks,'blocked_checks':blocked,'install_policy':'VM_ONLY','physical_install':'NOT_APPROVED'}\n    print('ALPHA CHECK '+json.dumps(report,sort_keys=True),flush=True)\n    print('ALPHA SUMMARY '+('PASS' if not blocked else 'BLOCKED')+f' {len(checks)-1} REQUIRED 1 INFO',flush=True)\n    return 0 if not blocked else 125\n"

def patch_apps():
    path=ROOT/'guest/apps.py';source=path.read_text()
    if sha(source.encode())!=PARENT_APPS:raise ValueError('unexpected v0.53 apps.py parent')
    anchor='\ndef dispatch(command, repo=REPO, key=KEY, state=STATE, runner=run_bytes, capture=run_capture, measured_capture=run_capture_measured, controlled_capture=run_capture_controlled, live_capture=run_capture_live, tree_capture=run_capture_tree):'
    if source.count(anchor)!=1:raise ValueError('apps dispatch anchor mismatch')
    source=source.replace(anchor,'\n'+ALPHA_CODE+anchor,1)
    old="    if words and words[0]=='health':return app_health(words[1:],key,state)"
    if source.count(old)!=1:raise ValueError('apps health dispatch mismatch')
    source=source.replace(old,"    if words==['alpha-check']:return alpha_readiness(key,state)\n"+old,1)
    oldhelp='commands: health ID [ID...]'
    if source.count(oldhelp)!=1:raise ValueError('apps usage anchor mismatch')
    source=source.replace(oldhelp,'commands: alpha-check, health ID [ID...]',1)
    compile(source,str(path),'exec');path.write_text(source)
    return source.encode()

def audit_update(m):
    path=ROOT/'build/audit_evidence.py';source=path.read_text()
    source,n=re.subn(r"'initrd':\s*\{'bytes':\s*\d+,\s*'sha256':\s*'[0-9a-f]{64}'\}","'initrd':"+repr(m['payloads']['initrd']),source)
    if n!=1:raise ValueError('audit initrd identity anchor mismatch')
    source=source.replace("'0.53.0-dev'","'0.53.0-dev','0.54.0-dev'")
    helper='''def audit_alpha_readiness(path):
    lines=path.read_text(errors='replace').splitlines()
    records=[json.loads(line[len('ALPHA CHECK '):]) for line in lines if line.startswith('ALPHA CHECK ')]
    require(len(records)==1,'alpha readiness report missing or duplicated')
    r=records[0];checks=r.get('checks',{})
    required=('architecture','cpu','memory','state_storage','package_store','workspace_write')
    require(r.get('status')=='READY_FOR_VM_ALPHA' and r.get('blocked_checks')==[],'alpha readiness blocked')
    require(all(checks.get(k,{}).get('status')=='PASS' for k in required),'alpha readiness check incomplete')
    require(checks['architecture'].get('value') in ('x86_64','amd64'),'wrong alpha architecture')
    require(checks['cpu'].get('logical_cpus',0)>=1 and checks['memory'].get('total_kib',0)>=262144,'alpha hardware preflight mismatch')
    require(checks['state_storage'].get('available_bytes',0)>=1048576 and checks['package_store'].get('integrity')=='ok','alpha storage check mismatch')
    require(checks.get('uefi',{}).get('status')=='INFO','UEFI must remain informational')
    require(r.get('install_policy')=='VM_ONLY' and r.get('physical_install')=='NOT_APPROVED','alpha physical install policy changed')
    require('ALPHA SUMMARY PASS 6 REQUIRED 1 INFO' in lines,'alpha summary missing')

'''
    marker='def audit(root):'
    if source.count(marker)!=1:raise ValueError('audit function anchor mismatch')
    source=source.replace(marker,helper+marker,1)
    marker="            markers(get(profile+'.serial.log'),g.console_stages(args))"
    if source.count(marker)!=1:raise ValueError('audit marker anchor mismatch')
    source=source.replace(marker,marker+"\n            if profile=='uefi-full' and r['validation_revision']=='0.54.0-dev':audit_alpha_readiness(get(profile+'.serial.log'))",1)
    path.write_text(source)

def main():
    parent=ROOT/'candidate/SwadeshOS-v0.53.0-Development-UEFI-VM-Candidate.zip'
    target=ROOT/'candidate/SwadeshOS-v0.54.0-Development-UEFI-VM-Candidate.zip'
    if target.exists() or b.digest(parent)!=PARENT or b.IMAGE_SHA!=IMAGE:raise ValueError('fresh pinned v0.53 parent required')
    source_parent=(ROOT/'guest/apps.py').read_bytes()
    if sha(source_parent)!=PARENT_APPS:raise ValueError('unexpected v0.53 apps.py parent')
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
        m={'development_release':'0.54.0','parent_archive_sha256':PARENT,'parent_image_sha256':IMAGE,'archive_sha256':b.digest(target),'image_sha256':sha(image),'payloads':verified['payloads'],'desktop_sha256':sha(content('fb-desktop')),'source_sha256':{'guest/apps.py':sha(data)},'unchanged_archive_records':len(entries)-1,'result_profile':'non-destructive x86-64 VM alpha preflight; query-only package-store integrity; fsync workspace probe; physical install disabled','runtime_verified':False}
        edit('build/bootcheck.py',PARENT,m['archive_sha256']);edit('build/bootcheck.py',IMAGE,m['image_sha256'])
        edit('build/validate_exact.py',"VALIDATION_REVISION='0.53.0-dev'","VALIDATION_REVISION='0.54.0-dev'")
        g='build/verify-guest.py';marker="                   (b'Swadesh> ',b'apps runtime-check org.swadesh.math\\n'),"
        stages="                   (b'Swadesh> ',b'apps alpha-check\\n'),\n                   (b'ALPHA CHECK ',None),\n                   (b'ALPHA SUMMARY PASS 6 REQUIRED 1 INFO',None),\n                   (b'Apps operation PASS',None),\n"+marker
        edit(g,marker,stages);audit_update(m)
        (ROOT/'DEVELOPMENT-v0.54.0.json').write_text(json.dumps(m,indent=2)+'\n')
        print(json.dumps(m,indent=2))
if __name__=='__main__':main()
