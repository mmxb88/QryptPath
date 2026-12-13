# Exact archive notices — private laboratory, not a distribution clearance

The CPython 3.14.11 source artifact, SHA-256 pinned in stage.py, contains the combined CPython LICENSE.txt including PSF copyright and a Tcl/Tk notice with its copyright/permission and disclaimer. The file is preserved byte-for-byte. The pinned DLLs observed in that archive are Tcl 9.0.5 (tcl90.dll, 7f5fabe2fb553723dc832e476569fd3ec2f70d37e9bb02bd2c7ea96fa2667cbd) and Tk 9.0.5 (tcl9tk90.dll, 3dcd81c732dea711e2bd3e529c5720840b0fefdadfa020387a47b0afb74df47a).

The copied Microsoft vcruntime140.dll and vcruntime140_1.dll report 14.51.36247.0. Their SHA-256 are d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7 and a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e. Origin is the pinned CPython artifact, not an installed developer's or system DLL. The exact CRT redistribution grant/terms and signing policy applicable to this installer have not been independently established. Do not redistribute this assembly on the strength of its origin alone.

The vendor and retained files are pinned by the existing R4 manifest. Notice inventory (SHA-256):
- cffi-2.1.1.dist-info/licenses/LICENSE: 5ba24ddc57067f9249add644c3afc41a5d6dc37e23433ef759d95df370b0af63.
- cryptography-51.0.1.dist-info/licenses/LICENSE: 3e0c7c091a948b82533ba98fd7cbb40432d6f1a9acbf85f5922d2f99a93ae6bb.
- cryptography-51.0.1.dist-info/licenses/LICENSE.APACHE: aac73b3148f6d1d7111dbca32099f68d26c644c6813ae1e4f05f6579aa2663fe.
- cryptography-51.0.1.dist-info/licenses/LICENSE.BSD: 602c4c7482de6479dd2e9793cda275e5e63d773dacd1eca689232ab7008fb4fb.
- pycparser-3.12.dist-info/licenses/LICENSE: 0a9e78156ae8b96caf1b4f11ac2df424b83de29736f9e757630548a6272fdf90.

Before release, review the actual frozen SBOM and bundled native dependencies (including those inside the crypto wheel), exact Tcl, Tk and CRT terms for the channel, and user-visible third-party notices; obtain artifact signing with the approved publisher and qualification on a clean Windows machine. The native launcher was not self-signed; no SmartScreen or Defender change was made.
