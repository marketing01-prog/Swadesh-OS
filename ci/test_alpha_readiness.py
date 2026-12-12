import contextlib,io,sqlite3,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'packages'),str(ROOT/'guest')]
import apps

class Cursor:
    def __init__(self,row):self.row=row
    def fetchone(self):return self.row

class DB:
    def __init__(self,integrity='ok',packages=2):self.integrity=integrity;self.packages=packages;self.sql=[];self.rolled_back=False
    def execute(self,sql):
        self.sql.append(sql)
        if sql=='PRAGMA integrity_check':return Cursor((self.integrity,))
        if sql=='SELECT COUNT(*) FROM packages':return Cursor((self.packages,))
        return Cursor((None,))
    def rollback(self):self.rolled_back=True

class FakeStore:
    db=DB()
    def __init__(self,state,key,create):self.args=(state,key,create)
    def __enter__(self):return self
    def __exit__(self,*args):return False

class AlphaReadiness(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name)/'data'/'store';self.state.parent.mkdir()
        FakeStore.db=DB()
    def tearDown(self):self.tmp.cleanup()
    def run_check(self,**kwargs):
        out=io.StringIO()
        params=dict(machine='x86_64',cpu_count=1,memtotal_kib=512*1024,free_bytes=8*1024*1024,uefi_available=False,store_factory=FakeStore,write_probe=lambda _:True)
        params.update(kwargs)
        with contextlib.redirect_stdout(out):
            rc=apps.alpha_readiness('key',self.state,**params)
        lines=out.getvalue().splitlines();report=__import__('json').loads(lines[0][len('ALPHA CHECK '):])
        return rc,report,lines
    def test_success_is_vm_ready_not_physical_install(self):
        rc,r,lines=self.run_check()
        self.assertEqual(rc,0);self.assertEqual(r['status'],'READY_FOR_VM_ALPHA')
        self.assertEqual(r['install_policy'],'VM_ONLY');self.assertEqual(r['physical_install'],'NOT_APPROVED')
        self.assertEqual(lines[-1],'ALPHA SUMMARY PASS 6 REQUIRED 1 INFO')
    def test_database_is_query_only_and_rolled_back(self):
        self.run_check()
        self.assertIn('PRAGMA query_only=ON',FakeStore.db.sql)
        self.assertIn('PRAGMA integrity_check',FakeStore.db.sql)
        self.assertTrue(FakeStore.db.rolled_back)
    def test_unsupported_architecture_blocks(self):
        rc,r,_=self.run_check(machine='aarch64')
        self.assertEqual(rc,125);self.assertIn('architecture',r['blocked_checks'])
    def test_memory_below_minimum_blocks(self):
        rc,r,_=self.run_check(memtotal_kib=256*1024-1)
        self.assertEqual(rc,125);self.assertIn('memory',r['blocked_checks'])
    def test_cpu_and_storage_limits_block(self):
        rc,r,_=self.run_check(cpu_count=0,free_bytes=1024*1024-1)
        self.assertEqual(rc,125);self.assertEqual(set(r['blocked_checks']),{'cpu','state_storage'})
    def test_corrupt_store_blocks(self):
        FakeStore.db=DB(integrity='corrupt')
        rc,r,_=self.run_check()
        self.assertEqual(rc,125);self.assertIn('package_store',r['blocked_checks'])
    def test_workspace_probe_failure_blocks(self):
        rc,r,_=self.run_check(write_probe=lambda _:False)
        self.assertEqual(rc,125);self.assertIn('workspace_write',r['blocked_checks'])
    def test_missing_uefi_is_informational(self):
        rc,r,_=self.run_check(uefi_available=False)
        self.assertEqual(rc,0);self.assertEqual(r['checks']['uefi']['status'],'INFO')
    def test_real_workspace_probe_leaves_no_file(self):
        self.assertTrue(apps.alpha_workspace_probe(self.state.parent))
        self.assertEqual(list(self.state.parent.iterdir()),[])
    def test_memtotal_parser(self):
        p=self.state.parent/'meminfo';p.write_text('MemFree: 100 kB\nMemTotal: 524288 kB\n')
        self.assertEqual(apps.alpha_memtotal_kib(p),524288)
        p.write_text('MemTotal: unknown\n')
        with self.assertRaises(ValueError):apps.alpha_memtotal_kib(p)
    def test_dispatch_accepts_only_exact_command(self):
        with patch.object(apps,'alpha_readiness',return_value=0) as fn:
            self.assertEqual(apps.dispatch('alpha-check',key='k',state=self.state),0)
            fn.assert_called_once_with('k',self.state)
    def test_dispatch_rejects_arguments(self):
        with self.assertRaises(ValueError):apps.dispatch('alpha-check now',key='k',state=self.state)

if __name__=='__main__':unittest.main()
