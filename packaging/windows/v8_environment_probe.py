"""Read-only host and scratch-volume observations; never grant installation."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import struct

# Two 256 MiB extraction ceilings plus a 256 MiB working margin.
MIN_FREE = 768 * 1024 * 1024


def probe(directory):
    path = Path(os.path.abspath(directory))
    for part in (path, *path.parents):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('ordinary existing directory required; links and reparse points refused')
    system = platform.system()
    machine = platform.machine()
    bits = struct.calcsize('P') * 8
    free = shutil.disk_usage(path).free
    return {
        'schema': 'qryptpath-environment-probe-1',
        'system': system, 'machine_reported': machine, 'process_bits': bits,
        'windows_x64_candidate': system == 'Windows' and machine.casefold() in ('amd64', 'x86_64') and bits == 64,
        'scratch_free_bytes': free, 'scratch_min_bytes': MIN_FREE,
        'scratch_space_sufficient': free >= MIN_FREE,
        'write_permissions_verified': False, 'native_qualification_verified': False,
        'installation_authorized': False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='existing scratch volume directory')
    args = parser.parse_args()
    try:
        print(json.dumps(probe(args.directory), indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(2, 'Probe refused: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
