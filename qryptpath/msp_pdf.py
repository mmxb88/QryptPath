"""Generate a one-page fictional MSP report from the verified demo engine."""
import argparse
from io import BytesIO
from pathlib import Path
from .msp_demo import demo
from .msp_bilingual import report
from .msp_report_publish import publish_report


def pdf_report(log, budget=120, staff=1, language='fr'):
    if language not in ('fr', 'en'):
        raise ValueError('unsupported language')
    from reportlab.pdfgen import canvas
    from reportlab.lib.colors import HexColor
    from reportlab.lib.pagesizes import A4
    r = report(demo(log, budget, staff))
    fr = language == 'fr'
    def tr(a, b): return a if fr else b
    out = BytesIO(); c = canvas.Canvas(out, pagesize=A4, invariant=1)
    c.setTitle('QryptPath | MSP Lab'); c.setAuthor('Maher Daoud-Brikci')
    def text(x, y, value, size=10, bold=False, color='#203548'):
        c.setFillColor(HexColor(color)); c.setFont('Helvetica-Bold' if bold else 'Helvetica', size)
        c.drawString(x, y, str(value))
    def rect(x, y, w, h, color):
        c.setFillColor(HexColor(color)); c.rect(x, y, w, h, fill=1, stroke=0)
    def heading(y, a, b):
        text(40, y, tr(a,b), 13, True, '#007F78')
    rect(0, 722, 595, 120, '#142B3B')
    text(40, 800, 'QryptPath / MSP LAB', 12, True, '#91E4D6')
    text(40, 766, tr('Rapport de transition post-quantique','Post-quantum transition report'), 23, True, '#FFFFFF')
    text(40, 739, tr('DÉMONSTRATION FICTIVE - AUCUNE MIGRATION AUTORISÉE','FICTIONAL DEMO - NO MIGRATION AUTHORIZED'), 10, True, '#FFFFFF')
    objective = r['objective']; duration = objective[1] if objective else '-'; cost = objective[2] if objective else '-'
    vulnerable = sum(a['classification']=='quantum-vulnerable' for a in r['inventory'])
    for i,(label,value) in enumerate([(tr('Actifs fictifs','Fictional assets'),len(r['inventory'])),(tr('Vulnérables','Vulnerable'),vulnerable),(tr('Périodes','Periods'),duration),(tr('Coût fictif','Fictional cost'),cost)]):
        x=40+i*130; rect(x,650,125,55,'#EDF4F6'); text(x+9,688,label,10); text(x+9,660,value,23,True)
    text(40,630,tr('Budget fictif : ','Fictional budget: ')+str(budget)+tr(' unités | Techniciens : ',' units | Staff: ')+str(staff),11)
    heading(603,'01 / Inventaire et risques','01 / Inventory and risks')
    labels={'quantum-vulnerable':tr('Vulnérable','Vulnerable'),'symmetric-policy-review':tr('Politique à revoir','Policy review'),'unknown-review-required':tr('Inconnu : à examiner','Unknown: review')}
    rect(40,569,515,22,'#142B3B')
    for x,label in [(48,tr('Actif','Asset')),(185,tr('Algorithme','Algorithm')),(300,tr('Classification','Classification')),(485,tr('Criticité','Criticality'))]: text(x,576,label,10,True,'#FFFFFF')
    for i,a in enumerate(r['inventory']):
        y=548-i*22
        if i%2==0: rect(40,y-6,515,22,'#EDF4F6')
        for x,v in [(48,a['id']),(185,r['algorithms'][a['id']]),(300,labels[a['classification']]),(485,str(a['criticality'])+'/5')]: text(x,y,v)
    heading(425,'02 / Calendrier simulé','02 / Simulated schedule')
    text(40,405,tr('Statut du modèle : ','Model status: ')+r['status'],11,True)
    if r['schedule'] is not None:
        for i in range(9): text(160+i*43,382,i,9)
        for i,p in enumerate(r['schedule']):
            y=350-i*28; text(40,y+5,p['id']); rect(160,y,344,20,'#EDF4F6'); rect(160+43*p['start'],y,43*(p['finish']-p['start']),20,'#007F78')
            text(165+43*p['start'],y+5,str(p['start'])+'-'+str(p['finish']),9,True,'#FFFFFF')
    else: text(40,365,tr('Aucun calendrier admis.','No admitted schedule.'),12,True,'#A03D26')
    text(40,300,tr('Deux passerelles seulement. Périodes abstraites, coûts sans devise.','Two gateways only. Abstract periods, costs without currency.'),10)
    heading(273,'03 / Recommandations','03 / Recommendations')
    for i,(a,b) in enumerate([('Examiner les marges de confidentialité des passerelles.','Review gateway confidentiality margins.'),('Évaluer la PKI RSA et inventorier le VPN inconnu.','Assess RSA PKI and inventory the unknown VPN.'),('Vérifier les dépendances, la restauration et les preuves sur site.','Verify dependencies, restoration and evidence on site.')]): text(40,252-i*17,tr(a,b))
    heading(181,'04 / Preuves et limites','04 / Evidence and limitations')
    text(40,161,'NSS 3.110 / OpenSSL 3.5.5 | TLS 1.3 | X25519MLKEM768',10,True)
    text(40,145,tr('Authentification ECDSA-P256, boucle locale, preuve historique.','ECDSA-P256 authentication, loopback, historical evidence.'))
    text(40,129,'SHA-256: '+r['evidence']['log_sha256'],8)
    text(40,115,'Commit: '+r['evidence']['source_commit'],8)
    text(40,95,tr('Aucune preuve client, restauration ou production validée.','No customer, restoration or production evidence verified.'),10,True)
    rect(40,59,515,1,'#CCD9DF'); text(40,42,'QryptPath R5.4 | '+tr('Rapport fictif','Fictional report'),9); text(525,42,'1 / 1',9)
    text(40,28,'© 2026 Maher Daoud-Brikci | MIT',9)
    c.showPage(); c.save(); return out.getvalue()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--log',required=True,type=Path); p.add_argument('--output',required=True,type=Path)
    p.add_argument('--budget',type=int,default=120); p.add_argument('--staff',type=int,default=1)
    p.add_argument('--language',choices=['fr','en'],default='fr'); a=p.parse_args()
    with a.log.open('rb') as f: log=f.read(65537)
    publish_report(a.output,pdf_report(log,a.budget,a.staff,a.language))


if __name__=='__main__': main()
