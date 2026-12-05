"""Alpha 16 Linux TPM discovery; never provisions or authorizes a TPM."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

DEVICE = Path('/dev/tpmrm0')
SYSDEV = Path('/sys/class/tpmrm/tpmrm0/dev')
TOOL = Path('/usr/bin/tpm2_getcap')


def node_matches():
    st = DEVICE.lstat()
    if not stat.S_ISCHR(st.st_mode):
        return False
    with SYSDEV.open('r', encoding='ascii') as f:
        expected = f.read(64).strip()
    return expected == f'{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}'


def family_is_tpm2(raw):
    if len(raw) > 65536:
        return False
    # Only accept one exact fixed-property block, not a vendor string.
    try:
        lines = raw.decode('ascii').splitlines()
    except UnicodeDecodeError:
        return False
    header = 'TPM2_PT_FAMILY_INDICATOR:'
    if lines.count(header) != 1:
        return False
    i = lines.index(header)
    return (i + 2 < len(lines)
            and re.fullmatch(r'\s+raw: 0x322[Ee]3000', lines[i+1]) is not None
            and re.fullmatch(r'\s+value: "2\.0"', lines[i+2]) is not None)


def assess(query=False):
    result = dict(status='not_assessed', device_match=False,
                  queried=False, hardware_verified=False,
                  provisioning_authorized=False, runtime_authorized=False)
    if sys.platform != 'linux':
        result['status'] = 'unsupported_platform'
        return result
    try:
        result['device_match'] = node_matches()
    except (OSError, ValueError):
        result['status'] = 'device_unavailable'
        return result
    if not result['device_match']:
        result['status'] = 'device_mismatch'
        return result
    result['status'] = 'device_present_unqueried'
    if not query:
        return result
    try:
        # Fixed command and device, no shell, discovery or TCTI fallback.
        result['queried'] = True
        reply = subprocess.run([str(TOOL), '-T', 'device:/dev/tpmrm0', 'properties-fixed'],
                               capture_output=True, timeout=5, check=False,
                               env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}, stdin=subprocess.DEVNULL)
        if reply.returncode != 0 or not family_is_tpm2(reply.stdout):
            result['status'] = 'capability_unverified'
        else:
            result['status'] = 'tpm2_reported_identity_unverified'
    except (OSError, ValueError, subprocess.TimeoutExpired):
        result['status'] = 'capability_unverified'
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--query', action='store_true', help='Explicit read-only GetCapability on /dev/tpmrm0')
    args = parser.parse_args()
    print(json.dumps(assess(args.query), sort_keys=True))
