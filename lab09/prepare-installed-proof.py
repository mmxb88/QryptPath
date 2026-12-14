"""Bind the installed qualification to C, and keep the legacy rollback check unchanged."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
old=root/"distribution/qualify_c08_boundaries.ps1"
s=old.read_text(encoding="utf-8")
needle='Desktop-Data $checkPath\nWrite-Host "C08_BOUNDARY interrupted after publication: complete published slot, workspace reopened"'
if s.count(needle)!=1:
    raise SystemExit("Unexpected C08 installation boundary source")
s=s.replace(needle, 'Desktop-Data $checkPath\nDesktop-Data $env:Q09_PROBE_SCRIPT\nDesktop-Data $env:Q09_PACKAGE_PROOF\n'
                    'Write-Host "C09 installed wheel, application and fixtures verified after publication"\n'
                    'Write-Host "C08_BOUNDARY interrupted after publication: complete published slot, workspace reopened"')
old.write_text(s,encoding="utf-8",newline="\n")
