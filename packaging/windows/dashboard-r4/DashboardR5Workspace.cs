using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

sealed partial class Dashboard {
    static readonly string[,] Nav = {
        {"Vue d’ensemble","Overview"},{"Inventaire cryptographique","Crypto inventory"},
        {"Certificats","Certificates"},{"SSH","SSH"},{"TLS","TLS"},{"OpenSSL","OpenSSL"},
        {"Schannel","Schannel"},{"Bibliothèques cryptographiques","Crypto libraries"},
        {"Migration post-quantique","Post-quantum migration"},{"Supervision MSP","MSP supervision"},
        {"Historique","History"},{"Rapports et exports","Reports and exports"},
        {"Paramètres","Settings"},{"Abonnement","Subscription"}
    };
    readonly Button[] selection=new Button[14];
    readonly TableLayoutPanel frame=new TableLayoutPanel(), body=new TableLayoutPanel();
    readonly FlowLayoutPanel menu=new FlowLayoutPanel(), toolbar=new FlowLayoutPanel(), exportBar=new FlowLayoutPanel();
    readonly Panel viewport=new Panel();
    readonly Label brand=new Label(), sectionTitle=new Label(), details=new Label(), filterLabel=new Label();
    readonly Button csv=new Button(), json=new Button(), html=new Button();
    int active, displayed=-1;
    void InitializeWorkspace(){
        Size=new Size(1200,835); MinimumSize=new Size(940,660);
        frame.Dock=DockStyle.Fill;frame.ColumnCount=2;
        frame.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,237));frame.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        menu.Dock=DockStyle.Fill;menu.FlowDirection=FlowDirection.TopDown;menu.WrapContents=false;menu.AutoScroll=true;menu.Padding=new Padding(11,14,9,9);
        brand.Text="QRYPTPATH";brand.Width=197;brand.Height=42;brand.Font=new Font("Segoe UI",16,FontStyle.Bold);menu.Controls.Add(brand);
        for(int i=0;i<selection.Length;i++){
            int page=i;
            var b=new Button {Width=200,Height=32,TextAlign=ContentAlignment.MiddleLeft,FlatStyle=FlatStyle.Flat,TabStop=true};
            b.FlatAppearance.BorderSize=0;b.Click+=(s,e)=>ShowSection(page);
            selection[i]=b;menu.Controls.Add(b);
        }
        viewport.Dock=DockStyle.Fill;viewport.Padding=new Padding(18,8,18,13);viewport.Controls.Add(body);
        body.Dock=DockStyle.Fill;body.ColumnCount=1;
        frame.Controls.Add(menu,0,0);frame.Controls.Add(viewport,1,0);Controls.Add(frame);
        sectionTitle.Dock=DockStyle.Fill;sectionTitle.AccessibleRole=AccessibleRole.StaticText;sectionTitle.Font=new Font("Segoe UI",25,FontStyle.Bold);
        details.Dock=DockStyle.Fill;details.AutoEllipsis=false;details.Padding=new Padding(12,9,12,9);
        notice.AutoEllipsis=false;
        toolbar.Dock=DockStyle.Fill;toolbar.WrapContents=false;
        foreach(var b in new[]{lang,mode,reload}){b.Width=121;b.Height=31;toolbar.Controls.Add(b);}
        filterLabel.AutoSize=true;filterLabel.Padding=new Padding(12,7,2,0);
        search.Width=168;toolbar.Controls.Add(filterLabel);toolbar.Controls.Add(search);
        exportBar.Dock=DockStyle.Fill;exportBar.WrapContents=false;
        foreach(var b in new[]{csv,json,html,cbomButton,pdfButton,planButton}){b.Width=118;b.Height=31;exportBar.Controls.Add(b);}
        csv.Click+=(s,e)=>Export("csv");json.Click+=(s,e)=>Export("json");html.Click+=(s,e)=>Export("html");
        cbomButton.Click+=async (s,e)=>await ExportCbom();pdfButton.Click+=(s,e)=>ExportPdf();planButton.Click+=async (s,e)=>await ExportPqPlan();
        InitializeSummary();
        InitializeMsp();
        InitializePq();
        InitializeSubscription();
        Place();
    }
    string Section(int i){return Nav[i,en?1:0];}
    void ShowSection(int i){
        if(i<0||i>=selection.Length)return;
        int old=active;active=i;UpdateWorkspace();ChangeMspSection(old,i);ChangePqSection(old,i);
    }
    void Place(){
        displayed=active;body.SuspendLayout();body.Controls.Clear();body.RowStyles.Clear();body.RowCount=0;
        AddRow(sectionTitle,60);AddRow(toolbar,42);AddRow(status,36);
        switch(active){
            case 0: AddRow(statBand,88);AddRow(scheduleBand,105);AddRow(trend,105);AddRow(details,0);AddRow(notice,48); break;
            case 1: AddRow(statBand,88);AddRow(sizes,0);AddRow(details,106); break;
            case 2: AddRow(details,0); break;
            case 8: AddRow(pqTools,38);AddRow(pqState,38);AddRow(pqPane,0);break;
            case 9: AddRow(mspTools,38);AddRow(mspHeader,57);AddRow(mspPlot,92);AddRow(mspAgents,120);AddRow(mspRows,0);AddRow(details,45);break;
            case 10: AddRow(trend,112);AddRow(events,0);AddRow(details,62);break;
            case 11: AddRow(exportBar,46);AddRow(details,0);break;
            case 12: AddRow(scheduleBand,120);AddRow(details,0);break;
            case 13: AddRow(subTools,42);AddRow(subView,0);break;
            default: AddRow(details,0);break;
        }
        body.ResumeLayout();
    }
    void AddRow(Control c,int pixels){
        int n=body.RowCount;body.RowCount=n+1;
        body.RowStyles.Add(new RowStyle(pixels>0?SizeType.Absolute:SizeType.Percent,pixels>0?pixels:100));
        c.Dock=DockStyle.Fill;body.Controls.Add(c,0,n);
    }
    void UpdateWorkspace(){
        if(displayed!=active)Place();
        frame.BackColor=viewport.BackColor=body.BackColor=toolbar.BackColor=exportBar.BackColor=bg;
        menu.BackColor=card; brand.ForeColor=accent;
        menu.AccessibleName=L("Navigation QryptPath","QryptPath navigation");
        for(int i=0;i<selection.Length;i++){
            var b=selection[i]; b.Text=Section(i);
            b.AccessibleName=Section(i);b.AccessibleRole=AccessibleRole.PushButton;
            b.AccessibleDescription=i==active?L("Section active","Current section"):L("Entrée pour ouvrir","Enter to open");
            b.BackColor=i==active?(dark?Color.FromArgb(39,62,72):Color.FromArgb(204,235,230)):card;
            b.ForeColor=i==active?accent:fg;
            b.FlatAppearance.MouseOverBackColor=dark?Color.FromArgb(39,62,72):Color.FromArgb(225,240,239);
        }
        sectionTitle.Text=Section(active);sectionTitle.ForeColor=fg;
        details.ForeColor=fg;details.BackColor=card;filterLabel.ForeColor=fg;
        filterLabel.Text=L("Filtrer","Filter");search.AccessibleName=L("Filtrer les algorithmes ou tailles","Filter algorithms or key sizes");
        search.Visible=filterLabel.Visible=active==1||active==8||active==9; search.MaxLength=100; sizes.AccessibleName=L("Groupes cryptographiques","Cryptographic groups");
        events.AccessibleName=L("Historique des collectes","Collection history"); status.AccessibleName=L("Disponibilité du registre","Ledger availability");
        csv.Text="CSV";json.Text="JSON";html.Text="HTML";
        foreach(var b in new[]{csv,json,html}){b.BackColor=card;b.ForeColor=fg;b.Enabled=data!=null&&!stale;}
        details.Text=DetailText();
        UpdateR8Exports();
        RenderSummary();
        if(active==9)RenderMsp();if(active==8)RenderPq();if(active==13)RenderSubscription();
    }
    string DetailText(){
        string unavailable=L("Non mesuré dans ce registre. Aucune valeur ni aucun résultat supposé.","Not measured in this ledger. No values or outcomes are assumed.");
        switch(active){
            case 0:return L("REGISTRE LOCAL  ·  LECTURE SEULE\r\n\r\nLe tableau couvre le dernier inventaire complet. Un relevé incomplet ne confirme aucun retrait.\r\nRaccourcis : Ctrl+F filtrer ; Ctrl+E rapports ; F5 actualiser ; Alt+Flèches changer de section.\r\n\r\nConsulter Certificats pour déterminer les vérifications utiles et Historique pour les changements observés.",
                "LOCAL LEDGER  ·  READ ONLY\r\n\r\nThis dashboard covers the latest complete inventory. An incomplete observation does not confirm any removal.\r\nShortcuts: Ctrl+F filter; Ctrl+E reports; F5 refresh; Alt+Arrows change section.\r\n\r\nSee Certificates for review guidance and History for observed changes.");
            case 1:return L("Les groupes combinent uniquement l’algorithme et la taille observés. Une valeur absente n’est pas égale à zéro.\r\nLe statut « À examiner » indique un algorithme classique, non une priorité métier. Filtres cumulables : RSA 2048, bits:2048, pq:oui ou pq:non. Échap efface le filtre.",
                "Groups combine observed algorithm and key size only. Missing is not zero.\r\n“Review required” identifies a classical algorithm, not a business priority. Combine filters: RSA 2048, bits:2048, pq:yes or pq:no. Escape clears the filter.");
            case 2:
                if(data==null)return L("Inventaire indisponible. Aucune conclusion.","Inventory unavailable. No conclusion.");
                var a=D(data["anomalies"]);
                return L("OBSERVÉ","OBSERVED")+": "+V(data,"unique")+L(" certificats ; "," certificates; ")+V(data,"expired")+L(" expirés ; "," expired; ")+V(data,"soon")+L(" expirent sous 30 jours."," expire within 30 days.")+"\r\n\r\n"+
                    L("SIGNAUX À EXAMINER","REVIEW SIGNALS")+": "+V(a,"legacy_signature")+L(" signatures historiques ; "," legacy signatures; ")+V(a,"rsa_lt_2048")+L(" RSA < 2 048 bits. Vérifier l’usage actuel, la confiance accordée et l’exposition avant de prioriser.",
                    " RSA < 2,048 bits. Verify current usage, trust and exposure before assigning priority.")+"\r\n\r\n"+
                    L("RISQUE POTENTIEL : une expiration peut gêner une validation active ; une taille faible peut réduire la marge de sécurité. La présence dans un magasin n’établit aucun usage actif.\r\n\r\nVULNÉRABILITÉ : cet inventaire ne teste pas l’exploitabilité.",
                    "POTENTIAL RISK: expiration may affect active validation; short keys can reduce the security margin. Presence in a store does not establish active use.\r\n\r\nVULNERABILITY: this inventory does not test exploitability.");
            case 3:case 4:case 5:case 6:case 7:return CryptoDetails(active,unavailable);
            case 8:return L("PLAN DE REVUE  ·  PAS DE SCORE\r\n\r\n1. Confirmer l’usage et la criticité des composants observés.\r\n2. Donner la priorité aux données confidentielles à longue durée de vie et aux dépendances difficiles à remplacer, lorsque ces usages sont confirmés.\r\n3. Relever les fournisseurs, chaînes de confiance, contraintes de compatibilité et procédures de retour arrière.\r\n4. Tester une migration contrôlée avant toute modification.\r\n\r\nCe registre ne mesure ni la criticité métier ni la compatibilité post-quantique effective.",
                "REVIEW PLAN  ·  NO SCORE\r\n\r\n1. Confirm usage and criticality of observed components.\r\n2. Prioritize long-lived confidential data and hard-to-replace dependencies where those uses are confirmed.\r\n3. Document vendors, trust chains, compatibility and rollback procedures.\r\n4. Test a controlled migration before changing anything.\r\n\r\nThis ledger does not measure business criticality or effective post-quantum compatibility.");
            case 9:return MspPlaceholder();
            case 10:return L("Dates affichées en UTC. « Non réobservé » ne signifie pas « supprimé ». Les collectes incomplètes figurent dans le tableau.","Dates use UTC. “Not reobserved” does not mean “deleted.” Incomplete collections are shown in the table.");
            case 11:return L("Exports locaux du résumé authentifié : JSON, CSV et rapport HTML. Aucune identité, empreinte individuelle ni clé. Sauvegarde explicite seulement ; pas d’export si la dernière lecture a échoué.\r\n\r\nCBOM CycloneDX : export local après confirmation. Le PDF résume le dernier inventaire et son historique.",
                "Local exports of the authenticated summary: JSON, CSV and HTML report. No identities, individual fingerprints or keys. Explicit save only; no export after an unsuccessful read.\r\n\r\nCycloneDX CBOM: local export after confirmation. PDF summarizes the latest inventory and its history.");
            case 12:return L("Préférences de la fenêtre : langue et thème dans la barre du haut. Lecture automatique toutes les 15 secondes. Le planificateur est consulté en lecture seule ; cet écran ne le modifie pas.",
                "Window preferences: language and theme in the upper bar. Automatic read every 15 seconds. Scheduler status is read-only; this screen does not change it.");
            default:return L("Mode hors ligne. L’offre Professional est à 29 CAD/mois et MSP à 99 CAD/mois. Aucun état d’abonnement individuel, achat ou paiement ici.",
                "Offline. Professional is CAD 29/month and MSP is CAD 99/month. No individual subscription status, checkout or payment here.");
        }
    }
    static string CsvCell(object value){
        string s=value==null?"":Convert.ToString(value,CultureInfo.InvariantCulture);
        if(s.Length>0&&"=+-@\t\r\n".IndexOf(s[0])>=0)s="'"+s;
        return "\""+s.Replace("\"","\"\"")+"\"";
    }
    static string H(object value){return WebUtility.HtmlEncode(Convert.ToString(value,CultureInfo.InvariantCulture));}
    static string Utc(string value){DateTimeOffset d;return DateTimeOffset.TryParse(value,CultureInfo.InvariantCulture,DateTimeStyles.None,out d)?d.ToUniversalTime().ToString("o",CultureInfo.InvariantCulture):null;}
    Dictionary<string,object> ReportData(){
        var copy=new Dictionary<string,object>();
        foreach(string k in new[]{"unique","expired","soon","latest_sequence","incomplete","pq_review"})copy[k]=data[k];
        copy["observed_utc"]=Utc(V(data,"last"));
        var rawAnomalies=D(data["anomalies"]);var anomalies=new Dictionary<string,object>();
        foreach(string k in new[]{"legacy_signature","rsa_lt_2048","atypical_serial_observed"})anomalies[k]=rawAnomalies[k];
        copy["anomalies"]=anomalies;
        var groups=new ArrayList();
        foreach(object item in A(data,"groups")){
            var r=D(item);groups.Add(new{algorithm=r["algorithm"],bits=r["bits"],count=r["count"],pq_review=r["pq_review"]});
        }
        copy["groups"]=groups;
        var history=new ArrayList();
        foreach(object item in A(data,"history")){
            var r=D(item);history.Add(new{sequence=r["sequence"],observed_utc=Utc(V(r,"observed_utc")),complete=r["complete"],added=r["added"],not_reobserved=r["not_reobserved"]});
        }
        copy["history"]=history;
        copy["methodology"]="Observations only: no demonstration of vulnerability, business priority or confirmed deletion.";
        return copy;
    }
    string Report(string kind){
        ValidateReportModel();
        var m=ReportData();
        if(kind=="json")return new JavaScriptSerializer().Serialize(m);
        var sb=new StringBuilder();
        if(kind=="csv"){
            sb.AppendLine("algorithm,key_bits,observations,pq_review");
            foreach(object row in A(data,"groups")){
                var r=D(row);sb.AppendLine(string.Join(",",new[]{CsvCell(r["algorithm"]),CsvCell(r["bits"]),CsvCell(r["count"]),CsvCell(r["pq_review"])}));
            }
            return sb.ToString();
        }
        sb.Append("<!doctype html><html lang=\""+(en?"en":"fr")+"\"><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>QryptPath</title><style>body{font:16px system-ui;margin:3rem auto;max-width:55rem;padding:1rem;color:#142a36}td,th{padding:.45rem;text-align:left}</style><main><h1>").Append(H(L("Résumé cryptographique","Cryptographic summary"))).Append("</h1><p>").Append(H(m["observed_utc"])).Append("</p><p>").Append(H(m["unique"])).Append(H(L(" certificats · "," certificates · "))).Append(H(m["expired"])).Append(H(L(" expirés"," expired"))).Append("</p><p>").Append(H(L("Observations uniquement. Aucune vulnérabilité démontrée.","Observations only. No vulnerability demonstrated."))).Append("</p><table><thead><tr><th>").Append(H(L("Algorithme","Algorithm"))).Append("</th><th>").Append(H(L("Taille","Key size"))).Append("</th><th>").Append(H(L("Nombre","Count"))).Append("</th></tr></thead><tbody>");
        foreach(object row in A(data,"groups")){var r=D(row);sb.Append("<tr><td>").Append(H(r["algorithm"])).Append("</td><td>").Append(H(r["bits"])).Append("</td><td>").Append(H(r["count"])).Append("</td></tr>");}
        sb.Append("</tbody></table><h2>").Append(H(L("Historique des observations","Observation history"))).Append("</h2><ul>");
        foreach(object row in A(data,"history")){var r=D(row);sb.Append("<li>").Append(H(r["sequence"])).Append(" · ").Append(H(Utc(V(r,"observed_utc")))).Append(" · ").Append(H((bool)r["complete"]?L("Complet","Complete"):L("Incomplet","Incomplete"))).Append("</li>");}
        return sb.Append("</ul></main></html>").ToString();
    }
    void Export(string kind){
        if(data==null||stale)return;
        using(var dlg=new SaveFileDialog{FileName="qryptpath-summary."+kind,DefaultExt=kind,AddExtension=true,Filter=kind.ToUpperInvariant()+" (*."+kind+")|*."+kind,OverwritePrompt=false}){
            if(dlg.ShowDialog(this)!=DialogResult.OK)return;
            try {
                SaveNewReport(dlg.FileName,Report(kind));
                details.Text=L("Export enregistré.","Export saved.")+"\r\n\r\n"+DetailText();
            }
            catch(IOException){details.Text=L("Impossible d’écrire un nouveau fichier. Rien n’a été écrasé.","Could not write a new file. Nothing was overwritten.")+"\r\n\r\n"+DetailText();}
            catch(InvalidDataException){details.Text=L("Les données ne permettent pas de produire un rapport cohérent.","A consistent report cannot be produced from these data.")+"\r\n\r\n"+DetailText();}
            catch(UnauthorizedAccessException){details.Text=L("Accès au dossier refusé.","Folder access denied.")+"\r\n\r\n"+DetailText();}
        }
    }
    bool ExerciseSections(){
        bool ok=true;
        for(int i=0;i<selection.Length;i++){
            ShowSection(i);ok&=sectionTitle.Text==Section(i)&&details.Text.Length>0;
        }
        if(data!=null&&!stale){
            var r=Report("json");ok&=r.Contains("observed_utc")&&!r.Contains("sha256")&&Report("csv").StartsWith("algorithm,")&&Report("html").Contains("default-src 'none'");
        }
        ShowSection(0);return ok;
    }
}
