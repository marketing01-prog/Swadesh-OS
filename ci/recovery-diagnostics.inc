RECOVERY_LOW_MEMORY_KIB=320*1024
RECOVERY_LOW_STORAGE_BYTES=64*1024*1024

def recovery_read_meminfo(path=Path('/proc/meminfo')):
    wanted={'MemTotal','MemAvailable','SwapTotal','SwapFree'}
    values={}
    try:
        with path.open('rb') as f:raw=f.read(8193)
        if len(raw)>8192:raise ValueError('meminfo exceeds read limit')
        lines=raw.decode('ascii').splitlines()
    except (OSError,UnicodeError,ValueError):
        return {name:None for name in wanted}
    for line in lines:
        fields=line.split()
        if not fields or fields[0].rstrip(':') not in wanted:continue
        name=fields[0].rstrip(':')
        if name in values or len(fields)!=3 or not fields[1].isascii() or not fields[1].isdigit() or fields[2]!='kB':
            values[name]=None
        else:
            values[name]=int(fields[1])
    return {name:values.get(name) for name in wanted}


def recovery_store_check(state):
    import sqlite3,stat
    root=Path(state);db=root/'packages.sqlite3'
    try:
        rs=root.lstat()
        if not stat.S_ISDIR(rs.st_mode) or rs.st_uid!=os.getuid() or rs.st_mode&0o077:
            return {'status':'BLOCKED','integrity':None,'package_count':None}
        try:ds=db.lstat()
        except FileNotFoundError:
            return {'status':'MISSING','integrity':None,'package_count':None}
        if not stat.S_ISREG(ds.st_mode) or ds.st_uid!=os.getuid() or ds.st_mode&0o077 or ds.st_nlink!=1:
            return {'status':'BLOCKED','integrity':None,'package_count':None}
        for suffix in ('-journal','-wal','-shm'):
            side=Path(str(db)+suffix)
            try:ss=side.lstat()
            except FileNotFoundError:continue
            if not stat.S_ISREG(ss.st_mode) or ss.st_uid!=os.getuid() or ss.st_mode&0o077 or ss.st_nlink!=1:
                return {'status':'BLOCKED','integrity':None,'package_count':None}
        conn=sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True,timeout=3,isolation_level=None)
        try:
            conn.execute('PRAGMA trusted_schema=OFF')
            conn.execute('PRAGMA query_only=ON')
            conn.execute('BEGIN')
            integrity=conn.execute('PRAGMA integrity_check').fetchone()[0]
            count=conn.execute('SELECT COUNT(*) FROM packages').fetchone()[0]
            conn.rollback()
        finally:conn.close()
        if integrity!='ok' or type(count) is not int or count<0:
            return {'status':'BLOCKED','integrity':integrity if isinstance(integrity,str) else None,'package_count':None}
        return {'status':'PASS','integrity':'ok','package_count':count}
    except (OSError,ValueError,TypeError,sqlite3.Error):
        return {'status':'BLOCKED','integrity':None,'package_count':None}


def recovery_diagnostics(state=STATE,meminfo_path=Path('/proc/meminfo'),statvfs_fn=os.statvfs,store_checker=recovery_store_check):
    memory=recovery_read_meminfo(meminfo_path)
    total=memory['MemTotal'];available=memory['MemAvailable']
    swap_total=memory['SwapTotal'];swap_free=memory['SwapFree']
    memory_valid=(type(total) is int and total>0 and type(available) is int and 0<=available<=total and
                  type(swap_total) is int and type(swap_free) is int and 0<=swap_free<=swap_total)
    low_memory=(not memory_valid) or available<RECOVERY_LOW_MEMORY_KIB
    root=Path(state)
    try:
        v=statvfs_fn(root)
        free_bytes=int(v.f_bavail)*int(v.f_frsize)
        storage_status='PASS' if free_bytes>=RECOVERY_LOW_STORAGE_BYTES else 'LOW'
    except (OSError,ValueError,TypeError,AttributeError):
        free_bytes=None;storage_status='UNAVAILABLE'
    store=store_checker(root)
    recommendations=[]
    if low_memory:
        recommendations.extend(('CLOSE_UNUSED_APPS','USE_SEQUENTIAL_TASKS'))
    if storage_status!='PASS':
        recommendations.extend(('REVIEW_LARGE_FILES','BACKUP_BEFORE_REPAIR'))
    if store['status']!='PASS':
        recommendations.extend(('PRESERVE_STATE_DATA','RESTORE_ONLY_FROM_VERIFIED_BACKUP'))
    status='CHECKS_OK' if storage_status=='PASS' and store['status']=='PASS' else 'ATTENTION_REQUIRED'
    return {
        'schema':1,'status':status,
        'memory':{'total_kib':total,'available_kib':available,'swap_total_kib':swap_total,'swap_free_kib':swap_free,'status':'PASS' if memory_valid else 'UNKNOWN'},
        'low_memory_mode':'SEQUENTIAL_ONLY' if low_memory else 'NORMAL',
        'parallel_policy':'DENY' if low_memory else 'ALLOW_IF_EXISTING_TASK_GUARDS_PASS',
        'storage':{'available_bytes':free_bytes,'minimum_bytes':RECOVERY_LOW_STORAGE_BYTES,'status':storage_status},
        'package_store':store,'recommendations':recommendations,
        'policy':'READ_ONLY_DIAGNOSTICS','automatic_repair':False,'physical_install':'NOT_APPROVED'
    }


def recovery_report(state=STATE):
    report=recovery_diagnostics(state)
    print('RECOVERY RECORD '+json.dumps(report,sort_keys=True),flush=True)
    print('RECOVERY SUMMARY '+report['status']+' '+report['low_memory_mode'],flush=True)
    return 0 if report['status']=='CHECKS_OK' else 125
