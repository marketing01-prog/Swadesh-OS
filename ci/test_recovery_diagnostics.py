import contextlib,hashlib,io,json,os,sqlite3,sys,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'packages'),str(ROOT/'guest')]
import apps

class RecoveryDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.state=self.root/'store';self.state.mkdir(mode=0o700)
        self.mem=self.root/'meminfo';self.write_mem(524288,400000,0,0)
        self.make_db()
    def write_mem(self,total,available,swap_total=0,swap_free=0):
        self.mem.write_text(f'MemTotal: {total} kB\nMemAvailable: {available} kB\nSwapTotal: {swap_total} kB\nSwapFree: {swap_free} kB\n')
    def make_db(self,count=3):
        db=self.state/'packages.sqlite3'
        con=sqlite3.connect(db);con.execute('CREATE TABLE packages (id TEXT PRIMARY KEY)');con.executemany('INSERT INTO packages VALUES (?)',[(f'org.test.{i}',) for i in range(count)]);con.commit();con.close();db.chmod(0o600)
        return db
    def statvfs(self,free=128*1024*1024):
        return lambda _path:SimpleNamespace(f_bavail=free,f_frsize=1)
    def check(self,**kwargs):
        params={'state':self.state,'meminfo_path':self.mem,'statvfs_fn':self.statvfs(),'store_checker':apps.recovery_store_check}
        params.update(kwargs);return apps.recovery_diagnostics(**params)
    def test_normal_state_and_memory(self):
        r=self.check()
        self.assertEqual(r['status'],'CHECKS_OK');self.assertEqual(r['low_memory_mode'],'NORMAL')
        self.assertEqual(r['parallel_policy'],'ALLOW_IF_EXISTING_TASK_GUARDS_PASS')
        self.assertEqual(r['package_store'],{'status':'PASS','integrity':'ok','package_count':3})
    def test_low_memory_switches_to_sequential_policy(self):
        self.write_mem(524288,100000)
        r=self.check()
        self.assertEqual(r['low_memory_mode'],'SEQUENTIAL_ONLY');self.assertEqual(r['parallel_policy'],'DENY')
        self.assertIn('USE_SEQUENTIAL_TASKS',r['recommendations'])
        self.assertEqual(r['status'],'CHECKS_OK')
    def test_memory_threshold_boundary(self):
        self.write_mem(524288,apps.RECOVERY_LOW_MEMORY_KIB)
        self.assertEqual(self.check()['low_memory_mode'],'NORMAL')
        self.write_mem(524288,apps.RECOVERY_LOW_MEMORY_KIB-1)
        self.assertEqual(self.check()['low_memory_mode'],'SEQUENTIAL_ONLY')
    def test_low_storage_requires_attention(self):
        r=self.check(statvfs_fn=self.statvfs(8*1024*1024))
        self.assertEqual(r['status'],'ATTENTION_REQUIRED');self.assertEqual(r['storage']['status'],'LOW')
        self.assertIn('BACKUP_BEFORE_REPAIR',r['recommendations'])
    def test_unavailable_storage_requires_attention(self):
        def fail(_):raise OSError('unavailable')
        r=self.check(statvfs_fn=fail)
        self.assertEqual(r['storage']['status'],'UNAVAILABLE');self.assertEqual(r['status'],'ATTENTION_REQUIRED')
    def test_corrupt_database_is_not_repaired(self):
        db=self.state/'packages.sqlite3';db.write_bytes(b'not a sqlite database');db.chmod(0o600)
        before=db.read_bytes();r=self.check()
        self.assertEqual(r['package_store']['status'],'BLOCKED')
        self.assertEqual(db.read_bytes(),before)
        self.assertIn('PRESERVE_STATE_DATA',r['recommendations'])
    def test_missing_database_is_reported(self):
        (self.state/'packages.sqlite3').unlink()
        self.assertEqual(self.check()['package_store']['status'],'MISSING')
    def test_readonly_check_does_not_mutate_database_or_create_sidecars(self):
        db=self.state/'packages.sqlite3';before=hashlib.sha256(db.read_bytes()).hexdigest()
        r=apps.recovery_store_check(self.state)
        self.assertEqual(r['status'],'PASS');self.assertEqual(hashlib.sha256(db.read_bytes()).hexdigest(),before)
        self.assertFalse((self.state/'packages.sqlite3-wal').exists())
        self.assertFalse((self.state/'packages.sqlite3-shm').exists())
        self.assertFalse((self.state/'packages.sqlite3-journal').exists())
    def test_unsafe_database_permissions_block(self):
        db=self.state/'packages.sqlite3';db.chmod(0o644)
        self.assertEqual(apps.recovery_store_check(self.state)['status'],'BLOCKED')
    def test_missing_or_malformed_memory_defaults_to_sequential(self):
        self.mem.write_text('MemTotal: bad kB\nMemAvailable: 100 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n')
        r=self.check();self.assertEqual(r['memory']['status'],'UNKNOWN');self.assertEqual(r['low_memory_mode'],'SEQUENTIAL_ONLY')
        self.mem.unlink()
        self.assertEqual(self.check()['low_memory_mode'],'SEQUENTIAL_ONLY')
    def test_invalid_swap_relationship_is_unknown(self):
        self.write_mem(524288,400000,100,200)
        self.assertEqual(self.check()['memory']['status'],'UNKNOWN')
    def test_report_never_repairs_or_approves_physical_install(self):
        r=self.check()
        self.assertEqual(r['policy'],'READ_ONLY_DIAGNOSTICS');self.assertIs(r['automatic_repair'],False)
        self.assertEqual(r['physical_install'],'NOT_APPROVED')
    def test_exact_command_dispatch(self):
        with patch.object(apps,'recovery_report',return_value=0) as fn:
            self.assertEqual(apps.dispatch('recovery-check',state=self.state),0);fn.assert_called_once_with(self.state)
            with self.assertRaises(ValueError):apps.dispatch('recovery-check now',state=self.state)
    def test_report_output(self):
        with patch.object(apps,'recovery_diagnostics',return_value=self.check()):
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(apps.recovery_report(self.state),0)
        lines=out.getvalue().splitlines();self.assertTrue(lines[0].startswith('RECOVERY RECORD '))
        self.assertEqual(lines[1],'RECOVERY SUMMARY CHECKS_OK NORMAL')
        self.assertEqual(json.loads(lines[0][len('RECOVERY RECORD '):])['policy'],'READ_ONLY_DIAGNOSTICS')

if __name__=='__main__':unittest.main()
