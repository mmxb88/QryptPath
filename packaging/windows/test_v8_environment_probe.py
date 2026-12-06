import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import v8_environment_probe as p


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def simulate(self, osname, machine, bits, free):
        with patch.object(p.platform, 'system', return_value=osname), patch.object(p.platform, 'machine', return_value=machine), patch.object(p.struct, 'calcsize', return_value=bits//8), patch.object(p.shutil, 'disk_usage', return_value=type('Disk', (), {'free': free})()):
            return p.probe(self.root)

    def test_windows_candidate(self):
        r = self.simulate('Windows', 'AMD64', 64, p.MIN_FREE)
        self.assertTrue(r['windows_x64_candidate'])
        self.assertTrue(r['scratch_space_sufficient'])
        for key in ('installation_authorized', 'write_permissions_verified', 'native_qualification_verified'):
            self.assertIs(r[key], False)

    def test_linux(self):
        self.assertFalse(self.simulate('Linux', 'x86_64', 64, p.MIN_FREE)['windows_x64_candidate'])

    def test_arm(self):
        self.assertFalse(self.simulate('Windows', 'ARM64', 64, p.MIN_FREE)['windows_x64_candidate'])

    def test_32bit(self):
        self.assertFalse(self.simulate('Windows', 'AMD64', 32, p.MIN_FREE)['windows_x64_candidate'])

    def test_low_space(self):
        self.assertFalse(self.simulate('Windows', 'AMD64', 64, p.MIN_FREE-1)['scratch_space_sufficient'])

    def test_missing(self):
        with self.assertRaises(FileNotFoundError):
            p.probe(self.root/'missing')

    def test_file(self):
        file = self.root/'file'; file.write_text('keep')
        with self.assertRaises(ValueError):
            p.probe(file)
        self.assertEqual(file.read_text(), 'keep')

    def test_link_ancestor(self):
        target = self.root/'target'; target.mkdir(); (target/'child').mkdir()
        link = self.root/'link'; link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(ValueError):
            p.probe(link/'child')

    def test_real_read_only(self):
        self.assertEqual(list(self.root.iterdir()), [])
        r = p.probe(self.root)
        self.assertGreaterEqual(r['scratch_free_bytes'], 0)
        self.assertFalse(r['installation_authorized'])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_disk_error(self):
        with patch.object(p.shutil, 'disk_usage', side_effect=OSError('synthetic')):
            with self.assertRaises(OSError):
                p.probe(self.root)


if __name__ == '__main__':
    unittest.main()
