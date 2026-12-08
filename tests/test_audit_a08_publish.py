"""Atomic local report publication and CLI regression tests."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qryptpath.msp_report_publish import publish_report
from qryptpath.msp_pilot import main
from qryptpath.msp_pdf import main as pdf_main

ROOT=Path(__file__).resolve().parents[1]


class PublishTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.dst=self.base/'report.json'

    def clean(self):
        self.assertFalse(list(self.base.glob('.qryptpath-report-*')))

    def test_exact_bytes_and_no_overwrite(self):
        publish_report(self.dst,b'complete')
        self.assertEqual(self.dst.read_bytes(),b'complete')
        with self.assertRaises(FileExistsError):
            publish_report(self.dst,b'other')
        self.assertEqual(self.dst.read_bytes(),b'complete')
        self.clean()

    def test_failure_before_publication(self):
        with patch('qryptpath.msp_report_publish.os.fsync',side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                publish_report(self.dst,b'complete')
        self.assertFalse(self.dst.exists())
        self.clean()

    def test_competing_destination_preserved(self):
        real_link=os.link
        def competing(src,dst):
            self.dst.write_bytes(b'other writer')
            real_link(src,dst)
        with patch('qryptpath.msp_report_publish.os.link',side_effect=competing):
            with self.assertRaises(FileExistsError):
                publish_report(self.dst,b'complete')
        self.assertEqual(self.dst.read_bytes(),b'other writer')
        self.clean()

    def test_unsupported_publication_no_fallback(self):
        with patch('qryptpath.msp_report_publish.os.link',side_effect=OSError('unsupported')):
            with self.assertRaises(OSError):
                publish_report(self.dst,b'complete')
        self.assertFalse(self.dst.exists())
        self.clean()

    def test_invalid_report_bytes(self):
        for data in (b'',bytearray(b'x'),'text'):
            with self.assertRaises(ValueError):
                publish_report(self.dst,data)
        self.assertFalse(self.dst.exists())

    def test_json_cli(self):
        args=[str(ROOT/'examples/synthetic.json'),'--input-format','json',
              '--horizon','60','180','--format','json','--output',str(self.dst)]
        self.assertEqual(main(args),0)
        import json
        report=json.loads(self.dst.read_bytes())
        self.assertFalse(report['evidence_verified'])
        self.assertFalse(report['migration_authorized'])
        self.clean()

    def test_pdf_cli_publication(self):
        # Unit-test the CLI's publication contract independently of the renderer.
        log=self.base/'lab.log'
        log.write_bytes(b'fixture')
        dst=self.base/'report.pdf'
        args=['--log',str(log),'--output',str(dst)]
        with patch('sys.argv',['msp_pdf',*args]),patch('qryptpath.msp_pdf.pdf_report',return_value=b'%PDF-test'):
            pdf_main()
            self.assertEqual(dst.read_bytes(),b'%PDF-test')
            with self.assertRaises(FileExistsError):
                pdf_main()
        self.clean()
