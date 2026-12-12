#!/usr/bin/env python3
"""Patch A: retain original signed payloads; correct initramfs root permissions.
Apply only to a pristine v0.35.5 kit. No host disk/device writes or key changes.
"""
import gzip, hashlib, json, re, stat, sys, tempfile, zipfile
from pathlib import Path

ROOT=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(ROOT/'build'),str(ROOT/'boot')]
import bootcheck as b
from make_uefi_image import build

ORIGINAL_ZIP='e9f6bfa66bd86b60dcaf5a2dc80c9050acb02676b96e80b03dad8edc57ce48ba'
ORIGINAL_IMAGE='88d0ce8ca5c7c6d4e108678ff185f3f38fff7e8de9a2ef7cdd67011a64abfe90'
ORIGINAL_INITRD='5867d64ce4fb747f635d1add3ed8a482f1c22b46b712406e716a42c7bbacf335'

def sha(data): return hashlib.sha256(data).hexdigest()

def replace_once(path,old,new):
    s=path.read_text()
    if s.count(old)!=1: raise ValueError('unexpected source: '+str(path))
    path.write_text(s.replace(old,new,1))

def fix_root(raw):
    if raw[:6]!=b'070701' or raw[110:112]!=b'.\0': raise ValueError('unexpected root record')
    fields=[int(raw[i:i+8],16) for i in range(6,110,8)]
    if fields[1]!=stat.S_IFDIR|0o700 or fields[2:4]!=[0,0] or fields[6]!=0 or fields[11]!=2: raise ValueError('unexpected root metadata')
    corrected=raw[:14]+b'000041ed'+raw[22:]
    if corrected[:14]!=raw[:14] or corrected[22:]!=raw[22:]: raise ValueError('unexpected changes')
    return corrected

def main():
    archive=ROOT/'candidate/SwadeshOS-v0.35.0-UEFI-VM-Candidate.zip'
    if b.digest(archive)!=ORIGINAL_ZIP or b.ZIP_SHA!=ORIGINAL_ZIP or b.IMAGE_SHA!=ORIGINAL_IMAGE: raise ValueError('original identity mismatch')
    new_archive=ROOT/'candidate/SwadeshOS-v0.35.0-Patch-A-UEFI-VM-Candidate.zip'
    if new_archive.exists(): raise ValueError('patch already exists')
    with tempfile.TemporaryDirectory() as d:
        work=Path(d);image=work/b.IMAGE_NAME;b.extract_exact(archive,image)
        payloads=work/'payloads';old=b.verify(image,payload_dir=payloads)
        if old['payloads']['initrd']['sha256']!=ORIGINAL_INITRD: raise ValueError('wrong initrd')
        if b.digest(ROOT/'out/initramfs.cpio.gz')!=ORIGINAL_INITRD: raise ValueError('source/boot initrd mismatch')
        raw=gzip.decompress((payloads/'initrd').read_bytes());corrected=fix_root(raw)
        if sha(raw)!='33e015103d233c25a0aae536c243e8f55130b697825ead75cf8247a3d41b44a9' or sha(corrected)!='6c1f2545855a263ac0f64fde34444a6d8f0f23524bf6c9aaf71cb609df7af3b6': raise ValueError('root-only change hash mismatch')
        initrd=gzip.compress(corrected,compresslevel=9,mtime=0)
        if gzip.decompress(initrd)!=corrected: raise ValueError('repack mismatch')
        img=build((payloads/'loader').read_bytes(),(payloads/'kernel').read_bytes(),initrd)
        new_image=work/'fixed.img';new_image.write_bytes(img)
        new=b.verify(new_image,payload_dir=work/'fixed-payloads')
        for name in ('loader','kernel'):
            if old['payloads'][name]!=new['payloads'][name]: raise ValueError('changed kernel/loader')
        if (work/'fixed-payloads/initrd').read_bytes()!=initrd: raise ValueError('wrong embedded initrd')
        with zipfile.ZipFile(new_archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            info=zipfile.ZipInfo(b.IMAGE_NAME,date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;z.writestr(info,img,compresslevel=9)
        manifest={'patch':'A','guest_protocol':'0.35.0','original_archive_sha256':ORIGINAL_ZIP,'original_image_sha256':ORIGINAL_IMAGE,'original_initrd_sha256':ORIGINAL_INITRD,'original_raw_sha256':sha(raw),'fixed_raw_sha256':sha(corrected),'root_mode_before':'0700','root_mode_after':'0755','archive_sha256':b.digest(new_archive),'image_sha256':sha(img),'image_bytes':len(img),'payloads':new['payloads'],'runtime_verified':False}
    (ROOT/'out/initramfs.cpio.gz').write_bytes(initrd)
    replace_once(ROOT/'build/bootcheck.py',ORIGINAL_ZIP,manifest['archive_sha256'])
    replace_once(ROOT/'build/bootcheck.py',ORIGINAL_IMAGE,manifest['image_sha256'])
    replace_once(ROOT/'build/audit_evidence.py',"'initrd':{'bytes':18497341,'sha256':'"+ORIGINAL_INITRD+"'}", "'initrd':"+repr(manifest['payloads']['initrd']))
    replace_once(ROOT/'build/build.sh','find "$root" -exec touch -h -d @0 {} +','chmod 0755 "$root" # archive root must be traversable by uid 65534\nfind "$root" -exec touch -h -d @0 {} +')
    replace_once(ROOT/'integration/preflight.py',"    mode, elf=entries['init'];", "    if arch=='x86_64' and entries.get('.',(0,b''))[0]!=stat.S_IFDIR|0o755: raise ValueError('initramfs root must be 0755')\n    mode, elf=entries['init'];")
    replace_once(ROOT/'integration/preflight.py',"        entries[name]=(mode,data[pos:pos+size]);", "        if arch=='x86_64' and name=='.' and fields[2:4]!=[0,0]: raise ValueError('initramfs root must be root-owned')\n        entries[name]=(mode,data[pos:pos+size]);")
    for filename, revision, alias in (('test_evidence_audit.py','v0351','a'),('test_runner_provenance.py','v0353','audit')):
        line=f"        self.report=json.loads((ROOT/'documentation/{revision}-exact-validation.json').read_text())"
        replace_once(ROOT/'tests'/filename,line,line+f"\n        self.report.update(archive_sha256={alias}.bootcheck.ZIP_SHA,image_sha256={alias}.bootcheck.IMAGE_SHA)\n        self.report['structure']['payloads']={alias}.PAYLOADS.copy()")
    replace_once(ROOT/'tests/test_integration.py','    def test_wrong_arch(self):', "    def test_private_archive_root_rejected(self):\n        raw=gzip.decompress((root/'out/initramfs.cpio.gz').read_bytes())\n        self.assertEqual(raw[14:22],b'000041ed')\n        with tempfile.TemporaryDirectory() as d:\n            p=Path(d)/'bad-root.gz';p.write_bytes(gzip.compress(raw[:14]+b'000041c0'+raw[22:]))\n            with self.assertRaisesRegex(ValueError,'root must be 0755'):inspect_initramfs(p,'x86_64')\n    def test_wrong_arch(self):")
    g=ROOT/'build/verify-graphics.py'
    replace_once(g,'                        def click(i):', '''                        report['mice_before']=q.call('query-mice')
                        tablets=[m for m in report['mice_before'] if m.get('absolute') is True]
                        if len(tablets)!=1:raise ValueError('expected one absolute QEMU tablet')
                        if not tablets[0].get('current'):
                            q.call('human-monitor-command',{'command-line':'mouse_set '+str(int(tablets[0]['index']))})
                        report['mice_after']=q.call('query-mice')
                        if not any(m.get('index')==tablets[0]['index'] and m.get('current') is True for m in report['mice_after']):raise ValueError('absolute tablet not active')
                        def click(i):''')
    replace_once(g,"                            for down in (True,False):q.call('input-send-event',{'events':[{'type':'btn','data':{'button':'left','down':down}}]})", "                            for down in (True,False):\n                                q.call('input-send-event',{'events':[{'type':'btn','data':{'button':'left','down':down}}]})\n                                time.sleep(.15)")
    replace_once(g,"    raise TimeoutError(f'graphical page {page+1} not visible')", "    if target.is_file():shutil.copyfile(target,out.with_name('failed-'+out.name))\n    raise TimeoutError(f'graphical page {page+1} not visible')")
    (ROOT/'PATCH-A-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(manifest,indent=2))

if __name__=='__main__':main()
