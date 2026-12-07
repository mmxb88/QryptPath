# Alpha 5.4 local wheel-locked Windows build — 2026-12-07

PASS for source preview reconstruction, wheel acquisition, integrity refusal and local frozen build on hosted Windows x64.
- Builder: 55769331458c1770386841288623095eb42094e7
- Documentation: 421caef0b054ce09a79f84a319e5934f3592efa1
- Workflow: cb35b43ede102ab22951197f5f5988471deef6ee
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47764361096
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47764361096/job/146445971175
- Evidence artifact: https://github.com/mmxb88/QryptPath/actions/runs/47764361096/artifacts/16036615012 (14 days, 5447 uploaded bytes). All seven job steps succeeded.

Verified source ZIP SHA-256: 4ba33d5c021ae027fbc6b717a9c9af9fab7a381c4c9ee4af47e09006a036e1a1
Observed wheel-lock SHA-256: ca946bdcae05bca0b3fbc6959a93f0f86c63e9b2421819a50885e1c7353b7a6f
Observed build-receipt SHA-256: 749b1c28b7b9ed8e27270164ab4f253fc55a77fa190f0c05348a0a5fc22f6f69

Actual execution markers:
```
ALPHA54_WHEEL_LOCK sha256=ca946bdcae05bca0b3fbc6959a93f0f86c63e9b2421819a50885e1c7353b7a6f wheels=8
SQLCIPHER 4.21.0 community
ALPHA54_LOCAL_BUILD_OK files=72 receipt_sha256=749b1c28b7b9ed8e27270164ab4f253fc55a77fa190f0c05348a0a5fc22f6f69 service_installed=false
ALPHA54_NATIVE_BUILD_ACCEPTED wheel_count=8 wrong_lock_refused=true tampered_wheel_refused=true binaries_uploaded=false
```

The two intentional negative checks raised independent wheel-lock digest mismatch and wheel bytes mismatch respectively; both were required to fail. No unexpected job failure. Exact wheel digests observed:
- rotki-pysqlcipher3 2026.12.1: 159798fd6bd19267934c40d25e78ca2934c74ae19bbb1856a8455003e8b37345
- pyinstaller 6.22.3: 500bd58c7bf7e584a8435adccbd763a0b918d5c12b08d74ff50fd79b2915458b
- pyinstaller-hooks-contrib 2026.10: dfc3cde20a7ce6c92e803016e66eed4b7050467e2c5f886a3745d89b258c6d6d
- altgraph 0.17.5: f3a22400bce1b0c701683820ac4f3b159cd301acab067c51c653e06961600597
- packaging 26.4: 81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2
- pefile 2024.8.26: 76f8b485dcd3b1bb8166f1128d395fa3d87af26360c2358fb75b80019b957c6f
- pywin32-ctypes 0.2.3: 8a1513379d709975552d202d942d9837758905c8d01eb82b8bcc30918929e7b8
- setuptools 84.2.1: ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2

Limits: no OS-enforced network isolation, independent signature validation of every wheel, bit reproducibility of frozen executable, actual SCM execution of this new build, customer-data authorization, or full autonomous installation. The help command ran successfully, but previous Alpha5.2 SCM proof remains distinct. No binary or wheel uploaded. Evidence artifact has not been independently downloaded in this conversation. Wheel metadata and lock were produced on the same runner; retain the published digest separately for future rebuilds. Next gate: a bounded explicit synthetic installation entry point, independent package verification, provisioned dedicated identities and protected storage, no removal of hosted-only safeguards without equivalent safety controls.
