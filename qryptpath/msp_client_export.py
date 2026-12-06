"""Local confidential HTML export from a freshly authorized inventory response."""
import os,re
from pathlib import Path
from .core import integer
from .msp_dashboard import dashboard
from .msp_pilot import render_html

def export_inventory(report,tenant,revision,destination,language='fr'):
    dashboard(report,tenant)
    integer(revision,1,1000)
    if not re.fullmatch('[0-9a-f]{64}',report['source_sha256']):raise ValueError('invalid source digest')
    p=Path(destination)
    if not p.is_absolute() or p.suffix.lower()!='.html':raise ValueError('absolute HTML destination required')
    if language not in ('fr','en'):raise ValueError('invalid language')
    text=render_html(report,language)
    label='Révision d’inventaire' if language=='fr' else 'Inventory revision'
    text=text.replace('<footer>',f'<footer>{label}: {revision}<br>',1)
    data=text.encode('utf-8')
    if len(data)>8*1024*1024:raise ValueError('report size limit')
    # No overwrite, including existing symlinks. Output is intentionally plaintext.
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    return revision
