"""Standalone experimental preparation assistant, not a production installer."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

from v8_environment_probe import probe
from v8_install_preflight import preflight
from v8_pilot_assistant import main as gui

VERSION = '0.1.0-pilot-setup-alpha1'


def identity():
    return dict(product='QryptPath MSP Setup', version=VERSION,
                frozen=bool(getattr(sys, 'frozen', False)),
                author='Maher Daoud-Brikci', license='MIT',
                installation_authorized=False, redistribution_approved=False)


def native_self_test():
    if not getattr(sys, 'frozen', False) or sys.platform != 'win32':
        raise ValueError('native frozen qualification required')
    import unittest
    from test_v8_native_assistant import Tests
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.testsRun != 6 or result.skipped or not result.wasSuccessful():
        return 1
    print('FROZEN_SETUP_OK tests=6 native_tk=true installation_authorized=false', flush=True)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--version', action='store_true')
    modes.add_argument('--diagnose', action='store_true')
    modes.add_argument('--preflight', nargs=2, type=Path, metavar=('CLIENT_ZIP', 'SERVER_ZIP'))
    modes.add_argument('--lab-self-test', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.version:
            print(json.dumps(identity(), sort_keys=True))
        elif args.diagnose:
            print(json.dumps(probe(tempfile.gettempdir()), sort_keys=True))
        elif args.preflight:
            print(json.dumps(preflight(*args.preflight), sort_keys=True))
        elif args.lab_self_test:
            return native_self_test()
        else:
            gui()
    except Exception as exc:
        print('Setup refused: ' + type(exc).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
