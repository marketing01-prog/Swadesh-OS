#!/usr/bin/env python3
"""Repair desktop pointer button selection on the verified Patch A image only."""
import gzip, hashlib, json, subprocess, sys, tempfile, zipfile, stat, re
from pathlib import Path
ROOT=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(ROOT/'build'),str(ROOT/'boot')]
import bootcheck as b
from make_uefi_image import build

def sha(x):return hashlib.sha256(x).hexdigest()
def edit(path,old,new):
    s=path.read_text()
    if s.count(old)!=1:raise ValueError('unexpected source: '+str(path))
    path.write_text(s.replace(old,new,1))

def records(raw):
    p=0; seen=set()
    while p+110<=len(raw):
        start=p
        if raw[p:p+6]!=b'070701':raise ValueError('invalid newc header')
        f=[int(raw[j:j+8],16) for j in range(p+6,p+110,8)];p+=110
        if f[11]<1 or p+f[11]>len(raw) or raw[p+f[11]-1]!=0:raise ValueError('invalid name')
        name=raw[p:p+f[11]-1].decode().removeprefix('./');p=(p+f[11]+3)&~3
        data=p;p=(p+f[6]+3)&~3
        if p>len(raw) or name in seen:raise ValueError('invalid entry')
        seen.add(name);yield name,start,data,p,f
        if name=='TRAILER!!!':
            if any(raw[p:]):raise ValueError('unexpected archive suffix')
            return
    raise ValueError('missing trailer')

def main():
    a=ROOT/'candidate/SwadeshOS-v0.35.0-Patch-A-UEFI-VM-Candidate.zip'
    target=ROOT/'candidate/SwadeshOS-v0.35.0-Patch-B-UEFI-VM-Candidate.zip'
    if target.exists():raise ValueError('Patch B already exists')
    if b.ZIP_SHA not in ('84f0c77936fce4a3b6c9fa67fd6731e0f5728a3fd84a2d7490c9323f736b3f0b','77c6929b9c459cc1ba68330a4f703595f0a3fb29d3c07e8846e7d425df5597c6'):raise ValueError('unknown Patch A archive')
    with tempfile.TemporaryDirectory() as d:
        w=Path(d);image=w/b.IMAGE_NAME;b.extract_exact(a,image);p=w/'payloads';old=b.verify(image,payload_dir=p)
        raw=gzip.decompress((p/'initrd').read_bytes())
        if sha(raw)!='6c1f2545855a263ac0f64fde34444a6d8f0f23524bf6c9aaf71cb609df7af3b6' or (ROOT/'out/initramfs.cpio.gz').read_bytes()!=(p/'initrd').read_bytes():raise ValueError('wrong Patch A payload')
        entries=list(records(raw));matches=[x for x in entries if x[0]=='fb-desktop']
        if len(matches)!=1:raise ValueError('missing desktop')
        _,start,data,end,f=matches[0];prior=raw[data:data+f[6]]
        if f[1]!=stat.S_IFREG|0o755 or f[2:4]!=[0,0] or f[4]!=1 or prior!=(ROOT/'out/fb-desktop').read_bytes():raise ValueError('unexpected desktop metadata')
        edit(ROOT/'desktop/pointer.h','int nav_hit(int width,int height,int x,int y);','int nav_hit(int width,int height,int x,int y);\n/* A direct touchscreen prefers contact; indirect/mouse tablets prefer left click. */\nint pointer_button(int has_left,int has_touch,int direct);')
        edit(ROOT/'desktop/pointer.c','static int clamp(','''int pointer_button(int has_left,int has_touch,int direct){
 if(direct&&has_touch)return BTN_TOUCH;
 if(has_left)return BTN_LEFT;
 return has_touch?BTN_TOUCH:0;
}
static int clamp(''')
        edit(ROOT/'desktop/fb_desktop.c','struct input_absinfo x,y;int b=bit(keys,BTN_TOUCH)?BTN_TOUCH:bit(keys,BTN_LEFT)?BTN_LEFT:0;', '''struct input_absinfo x,y;unsigned long props[WORDS(INPUT_PROP_MAX+1)]={0};
   int direct=ioctl(fd,EVIOCGPROP(sizeof props),props)>=0&&bit(props,INPUT_PROP_DIRECT);
   int b=pointer_button(bit(keys,BTN_LEFT),bit(keys,BTN_TOUCH),direct);''')
        edit(ROOT/'desktop/fb_desktop.c',',b,bit(held,b)))return fd;', ''',b,bit(held,b))){
    fprintf(stderr,"SWADESH POINTER absolute left=%d touch=%d direct=%d selected=%d\\n",bit(keys,BTN_LEFT),bit(keys,BTN_TOUCH),direct,b);
    return fd;
   }''')
        edit(ROOT/'tests/pointer-test.c','int main(void){','''int main(void){
 assert(pointer_button(1,1,0)==BTN_LEFT);assert(pointer_button(1,1,1)==BTN_TOUCH);
 assert(pointer_button(0,1,0)==BTN_TOUCH);assert(pointer_button(1,0,1)==BTN_LEFT);assert(!pointer_button(0,0,0));
 struct pointer_state tablet;assert(!pointer_init(&tablet,1280,800,1,0,32767,0,32767,0,0,pointer_button(1,1,0),0));
 event(&tablet,EV_ABS,ABS_X,2383,-1);event(&tablet,EV_ABS,ABS_Y,4798,-1);event(&tablet,EV_SYN,SYN_REPORT,0,-1);
 event(&tablet,EV_KEY,BTN_TOUCH,1,-1);assert(!event(&tablet,EV_SYN,SYN_REPORT,0,-1));
 event(&tablet,EV_KEY,BTN_LEFT,1,-1);assert(event(&tablet,EV_SYN,SYN_REPORT,0,1)==1);
 event(&tablet,EV_KEY,BTN_LEFT,0,-1);assert(!event(&tablet,EV_SYN,SYN_REPORT,0,-1));''')
        binary=w/'fb-desktop';subprocess.run(['cc','-std=c11','-O2','-static','-Wall','-Wextra','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=2',str(ROOT/'desktop/fb_desktop.c'),str(ROOT/'desktop/pointer.c'),'-o',str(binary)],check=True)
        newbin=binary.read_bytes();assert newbin!=prior
        prefix=raw[:start]+raw[start:start+54]+f'{len(newbin):08x}'.encode()+raw[start+62:data]
        corrected=prefix+newbin+b'\0'*((-len(newbin))%4)+raw[end:]
        after=list(records(corrected))
        if [r[0] for r in after]!=[r[0] for r in entries]:raise ValueError('archive entry inventory changed')
        for u,v in zip(entries,after):
            if u[0]!='fb-desktop' and raw[u[1]:u[3]]!=corrected[v[1]:v[3]]:raise ValueError('unexpected payload change: '+u[0])
        initrd=gzip.compress(corrected,compresslevel=9,mtime=0)
        img=build((p/'loader').read_bytes(),(p/'kernel').read_bytes(),initrd);new_image=w/'fixed.img';new_image.write_bytes(img);new=b.verify(new_image,payload_dir=w/'fixed')
        if any(old['payloads'][k]!=new['payloads'][k] for k in ('loader','kernel')) or (w/'fixed/initrd').read_bytes()!=initrd:raise ValueError('unexpected boot payload change')
        with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            i=zipfile.ZipInfo(b.IMAGE_NAME,date_time=(1980,1,1,0,0,0));i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,img,compresslevel=9)
        manifest={'patch':'B','parent_archive_sha256':b.ZIP_SHA,'parent_image_sha256':b.IMAGE_SHA,'archive_sha256':b.digest(target),'image_sha256':sha(img),'image_bytes':len(img),'payloads':new['payloads'],'old_desktop_sha256':sha(prior),'new_desktop_sha256':sha(newbin),'raw_sha256':sha(corrected),'unchanged_archive_records':len(entries)-1,'runtime_verified':False,'compiler':subprocess.check_output(['cc','--version'],text=True).splitlines()[0]}
        (ROOT/'out/fb-desktop').write_bytes(newbin);(ROOT/'out/fb-desktop').chmod(0o755)
        (ROOT/'out/initramfs.cpio.gz').write_bytes(initrd)
    edit(ROOT/'build/bootcheck.py',b.ZIP_SHA,manifest['archive_sha256']);edit(ROOT/'build/bootcheck.py',b.IMAGE_SHA,manifest['image_sha256'])
    audit=ROOT/'build/audit_evidence.py';s=audit.read_text();s,n=re.subn(r"'initrd':\{'bytes':\s*\d+,\s*'sha256':\s*'[0-9a-f]{64}'\}","'initrd':"+repr(manifest['payloads']['initrd']),s)
    if n!=1:raise ValueError('unexpected audit identity')
    audit.write_text(s)
    (ROOT/'PATCH-B-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n');print(json.dumps(manifest,indent=2))
if __name__=='__main__':main()
