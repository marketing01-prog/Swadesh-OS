# Bounded read-only hardware inventory. Detection never implies qualification.
def hardware_inventory(sysroot=Path('/sys'), procroot=Path('/proc'), machine=None, cpus=None):
    import platform,re,itertools
    def field(path,pattern):
        try:
            with path.open('rb') as f:raw=f.read(129)
            if len(raw)>128:return None
            value=raw.decode('ascii').strip()
            return value if re.fullmatch(pattern,value) else None
        except (OSError,UnicodeError):return None
    def inventory(path,limit=64):
        try:
            with os.scandir(path) as entries:
                names=[e.name for e in itertools.islice(entries,limit+1)]
            return sorted(names[:limit]),'TRUNCATED' if len(names)>limit else 'OBSERVED'
        except OSError:return [],'UNAVAILABLE'
    machine=platform.machine() if machine is None else machine
    cpus=os.cpu_count() if cpus is None else cpus
    try:memory=alpha_memtotal_kib(procroot/'meminfo')
    except (OSError,ValueError,UnicodeError):memory=None
    devices,scan=inventory(sysroot/'bus/pci/devices')
    categories={k:{'detected':0,'driver_bound':0} for k in ('storage','network','graphics','multimedia','other')}
    unknown=0
    for name in devices:
        if not re.fullmatch(r'[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]',name):
            unknown+=1;continue
        device=sysroot/'bus/pci/devices'/name
        cls=field(device/'class',r'0x[0-9a-fA-F]{6}')
        if cls is None:unknown+=1;continue
        category={'01':'storage','02':'network','03':'graphics','04':'multimedia'}.get(cls[2:4].lower(),'other')
        categories[category]['detected']+=1
        if (device/'driver').is_symlink() and (device/'driver').exists():
            categories[category]['driver_bound']+=1
    fb,fb_status=inventory(sysroot/'class/graphics')
    blocks,block_status=inventory(sysroot/'block')
    return {'schema':1,'architecture':machine if machine in ('x86_64','amd64','aarch64','armv7l','i686') else 'unknown',
            'logical_cpus':cpus if type(cpus) is int and 1<=cpus<=65536 else None,
            'memory_total_kib':memory if type(memory) is int and memory>0 else None,
            'pci':{'scan':scan,'observed':len(devices),'unclassified':unknown,'categories':categories},
            'framebuffer':{'scan':fb_status,'count':sum(bool(re.fullmatch(r'fb[0-9]+',n)) for n in fb)},
            'block':{'scan':block_status,'count':len(blocks)},
            'qualification':'NOT_TESTED','physical_install':'NOT_APPROVED','policy':'READ_ONLY_VM_INVENTORY'}

def hardware_report():
    print('HARDWARE RECORD '+json.dumps(hardware_inventory(),sort_keys=True),flush=True)
    print('HARDWARE SUMMARY INVENTORY ONLY',flush=True)
    return 0
