import unittest,tempfile,sys,json,io,contextlib
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'guest'),str(ROOT/'packages')]
import apps
class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.s=self.root/'sys';self.p=self.root/'proc';self.p.mkdir()
        (self.p/'meminfo').write_text('MemTotal: 469388 kB\n')
        self.pci=self.s/'bus/pci/devices';self.pci.mkdir(parents=True)
    def device(self,name,cls,bound=False):
        d=self.pci/name;d.mkdir();(d/'class').write_text(cls)
        if bound:
            driver=self.root/'driver';driver.mkdir(exist_ok=True);(d/'driver').symlink_to(driver)
        return d
    def report(self):return apps.hardware_inventory(self.s,self.p,'x86_64',1)
    def test_counts_and_binding(self):
        self.device('0000:00:01.0','0x030000',True)
        self.device('0000:00:02.0','0x020000')
        self.device('0000:00:03.0','0x010601',True)
        r=self.report();self.assertEqual(r['pci']['observed'],3)
        self.assertEqual(r['pci']['categories']['graphics'],{'detected':1,'driver_bound':1})
        self.assertEqual(r['pci']['categories']['network'],{'detected':1,'driver_bound':0})
        self.assertEqual(r['pci']['categories']['storage']['driver_bound'],1)
    def test_invalid_class_and_name_are_unclassified(self):
        self.device('0000:00:01.0','bad');self.device('invalid','0x030000')
        self.assertEqual(self.report()['pci']['unclassified'],2)
    def test_missing_sources_not_reported_as_observed(self):
        self.pci.rmdir();(self.p/'meminfo').unlink()
        r=self.report();self.assertEqual(r['pci']['scan'],'UNAVAILABLE')
        self.assertIsNone(r['memory_total_kib']);self.assertEqual(r['block']['scan'],'UNAVAILABLE')
    def test_empty_distinct_from_unavailable(self):
        r=self.report();self.assertEqual(r['pci']['scan'],'OBSERVED');self.assertEqual(r['pci']['observed'],0)
    def test_bounded_scan(self):
        for n in range(65):self.device(f'0000:{n:02x}:01.0','0x020000')
        r=self.report();self.assertEqual(r['pci']['scan'],'TRUNCATED');self.assertEqual(r['pci']['observed'],64)
    def test_framebuffer_and_block_counts(self):
        for n in ['fb0','fbcon','fb1']:(self.s/'class/graphics'/n).mkdir(parents=True)
        (self.s/'block/vda').mkdir(parents=True)
        r=self.report();self.assertEqual(r['framebuffer']['count'],2);self.assertEqual(r['block']['count'],1)
    def test_read_only_and_no_identifiers(self):
        d=self.device('0000:00:01.0','0x040300');(d/'serial').write_text('secret-serial')
        before={p.relative_to(self.root):p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        r=self.report();self.assertEqual(r['qualification'],'NOT_TESTED');self.assertEqual(r['physical_install'],'NOT_APPROVED')
        self.assertNotIn('secret-serial',json.dumps(r));self.assertNotIn('0000:',json.dumps(r))
        self.assertEqual(before,{p.relative_to(self.root):p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
    def test_exact_dispatch(self):
        with patch.object(apps,'hardware_report',return_value=0) as f:
            self.assertEqual(apps.dispatch('hardware-report'),0);f.assert_called_once_with()
            with self.assertRaises(ValueError):apps.dispatch('hardware-report extra')
    def test_output(self):
        with patch.object(apps,'hardware_inventory',return_value=self.report()),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(apps.hardware_report(),0)
        lines=out.getvalue().splitlines();self.assertTrue(lines[0].startswith('HARDWARE RECORD '));self.assertEqual(lines[1],'HARDWARE SUMMARY INVENTORY ONLY')
if __name__=='__main__':unittest.main()
