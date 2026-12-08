"""Linux SIGKILL qualification of real encrypted rotation, with disposable keys."""
import multiprocessing
import os
import signal
import stat
import unittest
from pathlib import Path
from unittest.mock import patch

from qryptpath.msp_backup_encrypted import EncryptedRegistry
from qryptpath.msp_backup_rekey import rotate_copy, discard_interrupted_rotation
import qryptpath.msp_backup_rekey as rekey
import sqlcipher_rekey_lab


class RekeyCrashTests(unittest.TestCase):
    def setUp(self):
        self.f = sqlcipher_rekey_lab.RekeyLab('test_exact_copy_and_key_separation')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.before = self.f.src.read_bytes()
        self.policy = self.f.f.store.read()

    def crash(self, phase):
        def die():
            os.kill(os.getpid(), signal.SIGKILL)

        def child():
            original_connect = rekey._connect
            original_link = os.link
            original_unlink = Path.unlink
            original_fsync = os.fsync

            def connect(*args, **kwargs):
                die()

            def link(*args, **kwargs):
                if phase == 'before_link':
                    die()
                original_link(*args, **kwargs)
                die()

            def unlink(path, *args, **kwargs):
                result = original_unlink(path, *args, **kwargs)
                if path.name == 'registry.db' and path.parent.name.startswith('.qryptpath-rekey-'):
                    die()
                return result

            def fsync(fd):
                result = original_fsync(fd)
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    die()
                return result

            hooks = {
                'during_build': ('qryptpath.msp_backup_rekey._connect', connect),
                'before_link': ('qryptpath.msp_backup_rekey.os.link', link),
                'after_link': ('qryptpath.msp_backup_rekey.os.link', link),
                'after_unlink': ('pathlib.Path.unlink', unlink),
                'after_dir_sync': ('qryptpath.msp_backup_rekey.os.fsync', fsync),
            }
            target, hook = hooks[phase]
            with patch(target, side_effect=hook, autospec=(phase == 'after_unlink')):
                self.f.rotate()
            raise AssertionError('crash checkpoint not reached')

        process = multiprocessing.get_context('fork').Process(target=child)
        process.start()
        try:
            process.join(30)
            self.assertFalse(process.is_alive(), 'rotation child timed out')
            self.assertEqual(process.exitcode, -signal.SIGKILL)
        finally:
            if process.is_alive():
                process.kill()
                process.join(5)
            process.close()
        self.assertEqual(self.f.src.read_bytes(), self.before)
        self.assertEqual(self.f.f.ext.read(), self.f.expected)
        self.assertEqual(self.f.f.store.read(), self.policy)

    def assert_unpublished_retry(self):
        self.assertFalse(self.f.dst.exists())
        self.assertTrue(self.f.rotate()['source_retained'])
        self.assertEqual(EncryptedRegistry(self.f.dst,self.f.f.ext,self.f.new).read(),self.policy)

    def test_kill_during_build(self):
        self.crash('during_build')
        self.assert_unpublished_retry()

    def test_kill_before_link(self):
        self.crash('before_link')
        self.assert_unpublished_retry()

    def test_kill_between_link_and_unlink(self):
        self.crash('after_link')
        self.assertEqual(self.f.dst.stat().st_nlink,2)
        with self.assertRaises(PermissionError):
            EncryptedRegistry(self.f.dst,self.f.f.ext,self.f.new)
        with self.assertRaises(FileExistsError):
            self.f.rotate()

    def assert_complete_candidate(self):
        self.assertEqual(self.f.dst.stat().st_nlink,1)
        self.assertEqual(EncryptedRegistry(self.f.dst,self.f.f.ext,self.f.new).read(),self.policy)
        with self.assertRaises(FileExistsError):
            self.f.rotate()

    def test_kill_after_unlink(self):
        self.crash('after_unlink')
        self.assert_complete_candidate()

    def test_kill_after_directory_sync(self):
        self.crash('after_dir_sync')
        self.assert_complete_candidate()


    def discard(self, stage, **kwargs):
        return discard_interrupted_rotation(self.f.src,self.f.dst,stage,self.f.f.ext,
                                            self.f.old,self.f.expected,**kwargs)

    def orphan(self):
        stages=list(self.f.dst.parent.glob('.qryptpath-rekey-*'))
        self.assertEqual(len(stages),1)
        return stages[0]

    def test_discard_unpublished_crash_and_retry(self):
        self.crash('before_link')
        stage=self.orphan()
        result=self.discard(stage,offline=True)
        self.assertTrue(result['discarded'])
        self.assertFalse(result['destination_alias_removed'])
        self.assertFalse(result['runtime_authorized'])
        self.assertFalse(stage.exists())
        self.assert_unpublished_retry()

    def test_discard_linked_crash_and_retry(self):
        self.crash('after_link')
        stage=self.orphan()
        result=self.discard(stage,offline=True)
        self.assertTrue(result['destination_alias_removed'])
        self.assertFalse(stage.exists())
        self.assert_unpublished_retry()

    def test_preserve_complete_candidate(self):
        self.crash('after_unlink')
        stage=self.orphan()
        before=self.f.dst.read_bytes()
        result=self.discard(stage,offline=True)
        self.assertFalse(result['destination_alias_removed'])
        self.assertEqual(self.f.dst.read_bytes(),before)
        self.assert_complete_candidate()

    def test_refuse_unknown_member_and_missing_confirmation(self):
        self.crash('during_build')
        stage=self.orphan()
        extra=stage/'unexpected'
        extra.write_bytes(b'preserve')
        with self.assertRaises(PermissionError):
            self.discard(stage)
        with self.assertRaises(PermissionError):
            self.discard(stage,offline=True)
        self.assertEqual(extra.read_bytes(),b'preserve')
        self.assertTrue((stage/'registry.db').exists())
        self.assertFalse(self.f.dst.exists())

    def test_refuse_symlink_member(self):
        self.crash('during_build')
        stage=self.orphan()
        member=stage/'registry.db'
        member.unlink()
        member.symlink_to(self.f.src)
        with self.assertRaises(PermissionError):
            self.discard(stage,offline=True)
        self.assertTrue(member.is_symlink())
        self.assertEqual(self.f.src.read_bytes(),self.before)

    def test_refuse_stale_reference(self):
        self.crash('before_link')
        stage=self.orphan()
        stale=(0,self.f.expected[1],False)
        with self.assertRaises(PermissionError):
            discard_interrupted_rotation(self.f.src,self.f.dst,stage,self.f.f.ext,
                                         self.f.old,stale,offline=True)
        self.assertTrue((stage/'registry.db').exists())
        self.assertFalse(self.f.dst.exists())

    def test_preserve_unrelated_destination(self):
        self.crash('before_link')
        stage=self.orphan()
        self.f.dst.write_bytes(b'other destination')
        with self.assertRaises(PermissionError):
            self.discard(stage,offline=True)
        self.assertEqual(self.f.dst.read_bytes(),b'other destination')
        self.assertTrue((stage/'registry.db').exists())
