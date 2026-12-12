using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

sealed partial class Dashboard {
    readonly FlowLayoutPanel pqTools=new FlowLayoutPanel();
    readonly SplitContainer pqPane=new SplitContainer();
    readonly ComboBox pqSource=new ComboBox(),pqUse=new ComboBox(),pqCritical=new ComboBox(),pqStage=new ComboBox();
    readonly TextBox pqDeadline=new TextBox();
    readonly Button pqProgram=new Button();
    readonly ComboBox pqPrivacy=new ComboBox();
    readonly ListView pqProgramRows=new ListView();
    bool pqProgramMode;
    const string PqExportEntropy="QryptPath R18 contextual export CurrentUser";
    const string PqEngine="qryptpath-pq-program-r18.1";
    long pqRevision;
    static readonly string[] PqReferences={"https://csrc.nist.gov/pubs/fips/203/final","https://csrc.nist.gov/pubs/fips/204/final","https://csrc.nist.gov/pubs/fips/205/final"};
    static readonly string[] PqStageIds={"to-assess","missing-information","analyzed","plan-required","qualification-required","in-progress","declared-complete"};
    static readonly string[] PqContextKeys={"use","critical","years","exposure","dependencies","regulation","availability","alternatives","interop","owner","stage","target"};
    readonly ListView pqAssets=new ListView();
    readonly TextBox pqDecision=new TextBox();
    readonly TableLayoutPanel pqContext=new TableLayoutPanel();
    readonly Label pqState=new Label();
    readonly Button pqLoad=new Button(),pqSave=new Button(),pqExport=new Button();
    readonly NumericUpDown pqYears=new NumericUpDown();
    readonly CheckBox pqExposure=new CheckBox();
    readonly TextBox[] pqNotes={new TextBox(),new TextBox(),new TextBox(),new TextBox(),new TextBox(),new TextBox()};
    readonly Label[] pqLabels={new Label(),new Label(),new Label(),new Label(),new Label(),new Label(),new Label(),new Label(),new Label()};
    readonly System.Windows.Forms.Timer pqTimer=new System.Windows.Forms.Timer();
    Dictionary<string,object> pqModel,pqRow;
    int pqGeneration,pqChoice;
    bool pqBusy,pqPending,pqSuppress,pqBadContext,pqUnavailable;
    static readonly string[] PqFields={"dependencies","regulation","availability","alternatives","interop","owner"};
    static readonly Regex PqId=new Regex("^[0-9a-f]{64}$",RegexOptions.CultureInvariant);
    void InitializePq(){
        pqTools.WrapContents=false;pqSource.Width=165;pqSource.DropDownStyle=ComboBoxStyle.DropDownList;
        pqTools.Controls.Add(pqSource);
        foreach(var b in new[]{pqLoad,pqSave,pqProgram,pqExport}){b.Width=112;b.Height=30;pqTools.Controls.Add(b);}
        pqPrivacy.Width=147;pqPrivacy.DropDownStyle=ComboBoxStyle.DropDownList;pqTools.Controls.Add(pqPrivacy);
        pqProgramRows.View=View.Details;pqProgramRows.Dock=DockStyle.Fill;pqProgramRows.FullRowSelect=true;
        pqProgram.Click+=(a,b)=>TogglePqProgram();
        pqProgramRows.SelectedIndexChanged+=(a,b)=>{if(pqProgramMode)ShowDecision();};
        pqPane.Dock=DockStyle.Fill;pqPane.Size=new Size(850,600);pqPane.SplitterDistance=360;pqPane.Panel1MinSize=280;pqPane.Panel2MinSize=300;
        pqAssets.View=View.Details;pqAssets.FullRowSelect=true;pqAssets.MultiSelect=false;pqAssets.Dock=DockStyle.Fill;pqPane.Panel1.Controls.Add(pqAssets);
        pqDecision.Multiline=true;pqDecision.ReadOnly=true;pqDecision.WordWrap=true;pqDecision.ScrollBars=ScrollBars.Vertical;
        pqDecision.Dock=DockStyle.Fill;
        pqContext.Dock=DockStyle.Bottom;pqContext.AutoScroll=true;pqContext.Height=290;pqContext.ColumnCount=2;
        pqContext.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,48));pqContext.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,52));
        pqPane.Panel2.Controls.Add(pqDecision);pqPane.Panel2.Controls.Add(pqContext);
        pqUse.DropDownStyle=pqCritical.DropDownStyle=ComboBoxStyle.DropDownList;pqYears.Maximum=100;pqYears.Minimum=0;
        for(int j=0;j<pqNotes.Length;j++)pqNotes[j].MaxLength=180;
        var values=new Control[]{pqUse,pqCritical,pqYears,pqNotes[0],pqNotes[1],pqNotes[2],pqNotes[3],pqNotes[4],pqNotes[5]};
        for(int i=0;i<values.Length;i++){
            pqContext.RowStyles.Add(new RowStyle(SizeType.Absolute,26));pqContext.Controls.Add(pqLabels[i],0,i);pqContext.Controls.Add(values[i],1,i);
            values[i].Dock=DockStyle.Fill;pqLabels[i].Dock=DockStyle.Fill;
        }
        pqStage.DropDownStyle=ComboBoxStyle.DropDownList;
        pqContext.Height=340;
        pqContext.Controls.Add(pqStage,0,values.Length);pqContext.Controls.Add(pqDeadline,1,values.Length);
        pqStage.Dock=DockStyle.Fill;pqDeadline.Dock=DockStyle.Fill;pqDeadline.MaxLength=10;
        pqContext.Controls.Add(pqExposure,0,values.Length+1);pqContext.SetColumnSpan(pqExposure,2);pqExposure.Dock=DockStyle.Fill;
        pqSource.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress&&active==8&&pqChoice!=pqSource.SelectedIndex){pqChoice=pqSource.SelectedIndex;RefreshPq();}};
        pqLoad.Click+=(a,b)=>RefreshPq();pqSave.Click+=(a,b)=>SavePq();pqExport.Click+=async(a,b)=>await ExportPq();
        pqAssets.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress)SelectPq();};
        foreach(var ed in pqNotes)ed.TextChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqUse.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqCritical.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqYears.ValueChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqStage.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqDeadline.TextChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqExposure.CheckedChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqTimer.Interval=15000;
        pqTimer.Tick+=(a,b)=>{if(active==8&&pqChoice==1&&!pqBusy)RefreshPq();};
        FormClosed+=(a,b)=>{pqTimer.Stop();pqGeneration++;pqModel=pqRow=null;};
    }
    void ChangePqSection(int prior,int next){
        if(prior==next)return;
        if(next==8){pqTimer.Start();RefreshPq();}
        else if(prior==8){pqTimer.Stop();pqGeneration++;pqPending=false;pqModel=pqRow=null;ResetPqEditor();}
    }
    void RefreshPq(){
        if(active!=8)return;
        int serial=++pqGeneration;pqModel=pqRow=null;pqUnavailable=false;ResetPqEditor();
        if(pqBusy){pqPending=true;RenderPq();return;}
        pqBusy=true;pqPending=false;bool local=pqChoice==0;RenderPq();
        Task.Run(()=>{
            Dictionary<string,object> next=null;try{next=ReadCryptoScope(local);}catch(Exception){}
            try{BeginInvoke((MethodInvoker)delegate{
                pqBusy=false;
                if(IsDisposed||active!=8)return;
                if(pqPending){RefreshPq();return;}
                if(serial!=pqGeneration)return;
                pqModel=next;pqUnavailable=next==null;PqList();RenderPq();
            });}catch(InvalidOperationException){}
        });
    }
    void PqList(){
        if(active!=8)return;
        pqSuppress=true;
        pqAssets.BeginUpdate();pqAssets.Clear();
        pqAssets.Columns.Add(L("Composant","Component"),105);pqAssets.Columns.Add(L("Clé","Key"),70);
        pqAssets.Columns.Add(L("Bits","Bits"),65);pqAssets.Columns.Add(L("Agents","Agents"),120);
        if(pqModel!=null)foreach(object o in A(pqModel,"certificates")){
            var r=D(o);var hosts=new List<string>();
            foreach(object a in A(r,"sightings"))hosts.Add(V(D(a),"agent"));
            string h=String.Join(", ",hosts);
            if(!(V(r,"alias")+" "+V(r,"algo")+" "+V(r,"bits")+" "+h).ToLowerInvariant().Contains(search.Text.Trim().ToLowerInvariant()))continue;
            var item=new ListViewItem(new[]{V(r,"alias"),V(r,"algo"),V(r,"bits"),h});item.Tag=r;pqAssets.Items.Add(item);
            if(Object.ReferenceEquals(r,pqRow))item.Selected=true;
        }
        pqAssets.EndUpdate();pqSuppress=false;
        if(pqProgramMode)RenderPqProgram();
        if(pqModel==null||pqAssets.SelectedItems.Count==0){pqRow=null;ResetPqEditor();}
        ShowDecision();
    }
    void RenderPq(){
        if(active!=8)return;
        pqSuppress=true;
        foreach(Control c in new Control[]{pqTools,pqPane,pqContext,pqSource,pqLoad,pqSave,pqExport,pqUse,pqCritical,pqYears,pqState,pqAssets,pqDecision,pqExposure,pqStage,pqDeadline,pqProgram,pqPrivacy,pqProgramRows}){
            c.BackColor=card;c.ForeColor=fg;
        }
        foreach(var ed in pqNotes){ed.BackColor=card;ed.ForeColor=fg;}
        pqSource.Items.Clear();pqSource.Items.AddRange(new[]{L("Registre local","Local ledger"),"MSP"});pqSource.SelectedIndex=pqChoice;
        ComboLabels(pqUse,new[]{L("Inconnu","Unknown"),L("Signature numérique","Digital signature"),
            L("Établissement de clés","Key establishment"),L("Chiffrement au repos","Encryption at rest")});
        ComboLabels(pqCritical,new[]{L("Inconnue","Unknown"),L("Normale","Standard"),L("Critique","Critical")});
        ComboLabels(pqStage,new[]{L("À analyser","To assess"),L("Informations manquantes","Missing information"),L("Analyse effectuée","Analyzed"),
            L("Migration à planifier","Plan required"),L("Qualification nécessaire","Qualification required"),L("Migration en cours","In progress"),
            L("Migration déclarée terminée","Declared complete")});
        pqStage.AccessibleName=L("État déclaré de migration","Declared migration status");
        pqDeadline.AccessibleName=L("Échéance administrateur AAAA-MM-JJ","Administrator target YYYY-MM-DD");
        var names=new[]{L("Usage déclaré","Declared use"),L("Criticité","Criticality"),
            L("Années confidentielles (0 : inconnu)","Years confidential (0: unknown)"),L("Applications dépendantes","Dependent applications"),
            L("Contraintes réglementaires","Regulatory constraints"),L("Disponibilité attendue","Availability"),
            L("Remplacements envisagés","Replacement options"),L("Interopérabilité","Interoperability"),L("Responsable","Owner")};
        for(int i=0;i<names.Length;i++){pqLabels[i].Text=names[i];pqLabels[i].ForeColor=fg;pqLabels[i].BackColor=card;}
        pqLoad.Text=L("Actualiser","Refresh");pqSave.Text=L("Enregistrer","Save context");pqExport.Text=L("Exporter plan","Export plan");
        pqProgram.Text=pqProgramMode?L("Composants","Components"):L("Programme","Program");
        ComboLabels(pqPrivacy,new[]{L("Agrégé","Aggregate"),L("Pseudonymisé","Pseudonymized"),L("Chiffré (DPAPI)","Encrypted (DPAPI)")});
        pqExposure.Text=L("Trafic chiffré exposé à la collecte (déclaré)","Encrypted traffic exposed to capture (declared)");
        pqLoad.Enabled=!pqBusy;pqSuppress=false;
        PqList();ShowDecision();
    }
    static void ComboLabels(ComboBox box,string[] choices){
        int i=Math.Max(0,box.SelectedIndex);box.Items.Clear();box.Items.AddRange(choices);box.SelectedIndex=i;
    }
    Dictionary<string,object> PqInputs(){
        var x=new Dictionary<string,object>{{"use",Math.Max(0,pqUse.SelectedIndex)},{"critical",Math.Max(0,pqCritical.SelectedIndex)},
            {"years",Decimal.ToInt32(pqYears.Value)},{"exposure",pqExposure.Checked}};
        for(int i=0;i<PqFields.Length;i++)x.Add(PqFields[i],pqNotes[i].Text.Trim());
        x.Add("stage",PqStageIds[Math.Max(0,pqStage.SelectedIndex)]);
        x.Add("target",pqDeadline.Text.Trim());
        return x;
    }
    void ResetPqEditor(){
        pqSuppress=true;
        if(pqUse.Items.Count>0)pqUse.SelectedIndex=0;if(pqCritical.Items.Count>0)pqCritical.SelectedIndex=0;
        pqYears.Value=0;pqExposure.Checked=false;foreach(var ed in pqNotes)ed.Clear();
        if(pqStage.Items.Count>0)pqStage.SelectedIndex=0;pqDeadline.Clear();pqRevision=0;
        pqSuppress=false;pqBadContext=false;
    }
    static string PqStorageRoot(){
        var root=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        return root+"-data";
    }
    byte[] PqEntropy(){return PqEntropyFor(pqRow,pqModel,pqChoice);}
    static byte[] PqEntropyFor(Dictionary<string,object> asset,Dictionary<string,object> model,int scope){
        string id=V(asset,"id"),org=V(model,"org");
        if(!PqId.IsMatch(id)||!Regex.IsMatch(org,"^[a-z0-9-]{1,32}$"))throw new InvalidDataException();
        using(var s=SHA256.Create())return s.ComputeHash(Encoding.UTF8.GetBytes("QryptPath PQ context v1:"+scope+":"+org+":"+id));
    }
    static void CheckNoRedirect(string p){
        if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new IOException("redirected workspace");
    }
    string PqRecord(bool create){
        string home=PqStorageRoot();CheckNoRedirect(home);
        string dir=Path.Combine(home,"pq-review-dpapi");
        if(create)Directory.CreateDirectory(dir);
        if(Directory.Exists(dir))CheckNoRedirect(dir);
        return Path.Combine(dir,BitConverter.ToString(PqEntropy()).Replace("-","").ToLowerInvariant()+".bin");
    }
    Dictionary<string,object> LoadPqContext(string path){
        CheckNoRedirect(path);
        var f=new FileInfo(path);if(f.Length>131072)throw new InvalidDataException();
        var raw=ProtectedData.Unprotect(File.ReadAllBytes(path),PqEntropy(),DataProtectionScope.CurrentUser);
        return new JavaScriptSerializer{MaxJsonLength=120000,RecursionLimit=14}.Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(raw));
    }
    void SelectPq(){
        ResetPqEditor();
        pqRow=pqAssets.SelectedItems.Count==1?D(pqAssets.SelectedItems[0].Tag):null;
        if(pqRow!=null&&pqModel!=null)try{
            string path=PqRecord(false);
            if(File.Exists(path)){
                var c=LoadPqContext(path);pqSuppress=true;
                pqUse.SelectedIndex=Convert.ToInt32(c["use"]);pqCritical.SelectedIndex=Convert.ToInt32(c["critical"]);
                pqYears.Value=Convert.ToInt32(c["years"]);pqExposure.Checked=(bool)c["exposure"];
                for(int i=0;i<PqFields.Length;i++)pqNotes[i].Text=V(c,PqFields[i]);
                pqRevision=c.ContainsKey("revision")?Convert.ToInt64(c["revision"]):0;
                pqStage.SelectedIndex=c.ContainsKey("stage")?Array.IndexOf(PqStageIds,V(c,"stage")):0;
                if(pqStage.SelectedIndex<0)throw new InvalidDataException("unknown workflow status");
                pqDeadline.Text=c.ContainsKey("target")?V(c,"target"):"";
            }
        }catch(Exception){pqBadContext=true;}finally{pqSuppress=false;}
        ShowDecision();
    }
    void SavePq(){
        if(pqRow==null||pqModel==null||pqBadContext||pqBusy)return;
        string temporary=null;FileStream decisionLease=null;
        try{
            string path=PqRecord(true);
            string lockPath=path+".lock";
            if(File.Exists(lockPath))CheckNoRedirect(lockPath);
            decisionLease=new FileStream(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
            var current=PqInputs();
            DateTime date;
            string target=V(current,"target");
            if(target!=""&&!DateTime.TryParseExact(target,"yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.None,out date)){
                pqState.Text=L("Échéance invalide : utiliser AAAA-MM-JJ.","Invalid target: use YYYY-MM-DD.");return;
            }
            var history=new ArrayList();long revision=0;
            if(File.Exists(path)){
                var older=LoadPqContext(path);
                if(older.ContainsKey("revision"))revision=Convert.ToInt64(older["revision"]);
                if(revision!=pqRevision)throw new IOException("context revision changed");
                if(older.ContainsKey("history"))history=(ArrayList)older["history"];
                if(history.Count>=48)throw new IOException("decision history capacity");
                older.Remove("history");history.Add(older);
            }else if(pqRevision!=0)throw new IOException("context file disappeared");
            long next=checked(revision+1);
            current.Add("revision",next);current.Add("history",history);
            current.Add("saved_utc",DateTime.UtcNow.ToString("o"));
            current.Add("author",System.Security.Principal.WindowsIdentity.GetCurrent().User.Value);
            byte[] raw=Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(current));
            var shield=ProtectedData.Protect(raw,PqEntropy(),DataProtectionScope.CurrentUser);
            temporary=Path.Combine(Path.GetDirectoryName(path),Guid.NewGuid().ToString("N")+".pending");
            using(var f=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None)){f.Write(shield,0,shield.Length);f.Flush(true);}
            if(File.Exists(path)){
                var newest=LoadPqContext(path);
                long seen=newest.ContainsKey("revision")?Convert.ToInt64(newest["revision"]):0;
                if(seen!=pqRevision)throw new IOException("concurrent context update");
                File.Replace(temporary,path,null);
            }
            else File.Move(temporary,path);
            temporary=null;pqRevision=next;pqState.Text=L("Contexte déclaré protégé sur ce poste.","Declared context protected on this workstation.");
        }catch(Exception){pqBadContext=true;ShowDecision();}
        finally{if(temporary!=null&&File.Exists(temporary))File.Delete(temporary);if(decisionLease!=null)decisionLease.Dispose();}
    }
    static int CasePq(string alg,int use,int years,bool exposure){
        if(alg!="RSA"&&alg!="ECC")return 0;
        if(use==1)return 1;
        if(use==2)return years>0&&exposure?3:2;
        return 0;
    }
    string DescribePq(){
        if(pqRow==null)return L("Sélectionnez un certificat pour distinguer constat et contexte déclaré.",
            "Select a certificate to distinguish observations and declared context.");
        var r=pqRow;
        var b=new StringBuilder();
        b.AppendLine(L("OBSERVATION AUTHENTIFIÉE","AUTHENTICATED OBSERVATION"));
        b.AppendLine(V(pqModel,"org")+" | "+V(r,"algo")+" | "+V(r,"bits")+" bits | "+L("Signature OID ","Signature OID ")+V(r,"signature"));
        foreach(object a in A(r,"sightings")){
            var q=D(a);b.AppendLine(V(q,"agent")+" / "+V(q,"source")+" / "+T(q,"observed")+" / "+V(q,"generation")+" / "+
                (V(q,"freshness")=="recent"?L("récente","recent"):L("historique","historical")));
        }
        if(Flag(r,"expired"))b.AppendLine(L("Certificat expiré à la date de lecture.","Certificate expired at read time."));
        if(Flag(r,"legacy"))b.AppendLine(L("Signature classée ancienne selon son OID.","Signature flagged legacy by OID."));
        int bits;
        if(V(r,"algo")=="RSA"&&Int32.TryParse(V(r,"bits"),out bits)&&bits<2048)
            b.AppendLine(L("Clé RSA de moins de 2 048 bits : vérifier le contexte et les politiques.","RSA under 2,048 bits: confirm usage and policy."));
        b.AppendLine(L("Aucune vulnérabilité démontrée ni négociation déduite.","No vulnerability demonstrated or negotiation inferred."));
        b.AppendLine();b.AppendLine(L("CONTEXTE DÉCLARÉ SUR CE POSTE","CONTEXT DECLARED ON THIS WORKSTATION"));
        int u=pqUse.SelectedIndex, caseId=CasePq(V(r,"algo"),u,Decimal.ToInt32(pqYears.Value),pqExposure.Checked);
        if(caseId==1)b.AppendLine(L("Signature : examiner séparément ML-DSA (FIPS 204) et SLH-DSA (FIPS 205), selon la compatibilité.",
            "Signature: evaluate ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) separately, subject to compatibility."));
        else if(caseId==2||caseId==3)b.AppendLine(L("Établissement de clés : évaluer ML-KEM (FIPS 203) selon le protocole et l'interopérabilité.",
            "Key establishment: evaluate ML-KEM (FIPS 203) against the protocol and interoperability requirements."));
        else b.AppendLine(L("Usage non établi ou hors de cette règle. Confirmer l'usage avant de recommander un remplacement.",
            "Use is unconfirmed or outside this rule. Confirm usage before recommending replacement."));
        if(caseId==3)b.AppendLine(L("Examen prioritaire du risque de collecte aujourd'hui et de déchiffrement futur : exposition et durée déclarées.",
            "Prioritize review of harvest-now/decrypt-later risk: exposure and retention were declared."));
        else b.AppendLine(L("Pas de conclusion sur la collecte aujourd'hui et le déchiffrement futur.","No harvest-now/decrypt-later conclusion."));
        var missing=new List<string>();
        if(u<=0)missing.Add(L("usage","use"));if(pqCritical.SelectedIndex<=0)missing.Add(L("criticité","criticality"));
        if(pqYears.Value==0)missing.Add(L("durée de confidentialité","confidentiality duration"));
        for(int i=0;i<PqFields.Length;i++)if(String.IsNullOrWhiteSpace(pqNotes[i].Text))missing.Add(pqLabels[i+3].Text);
        if(missing.Count>0)b.AppendLine(L("À compléter : ","Missing: ")+String.Join(", ",missing));
        b.AppendLine(L("Étape déclarée : ","Declared stage: ")+pqStage.Text+" "+pqDeadline.Text);
        b.AppendLine(L("Migration vérifiée : non établie sans preuve indépendante.","Verified migration: not established without suitable evidence."));
        b.AppendLine(L("Aucun remplacement ni migration automatique.","No automatic replacement or migration."));
        b.Append("NIST: https://csrc.nist.gov/pubs/fips/203/final | /204/final | /205/final");
        return b.ToString();
    }
    void ShowDecision(){
        bool usable=pqRow!=null&&pqModel!=null&&!pqBusy&&!pqBadContext;
        pqSave.Enabled=pqExport.Enabled=usable;
        pqContext.Enabled=usable;
        if(pqProgramMode){
            var chosen=pqProgramRows.SelectedItems.Count==1?pqProgramRows.SelectedItems[0]:null;
            if(pqModel==null)pqDecision.Text=L("Programme indisponible. Aucune donnée réaffichée.","Program unavailable. No cached data displayed.");
            else{
                string title=chosen==null?L("SUIVI DU PROGRAMME","PROGRAM TRACKING"):chosen.Text;
                string details=chosen==null?L("Sélectionne un périmètre pour lire ses compteurs.","Select a scope to see its counts."):
                    chosen.SubItems[1].Text+L(" composants  |  "," components  |  ")+chosen.SubItems[2].Text+
                    L(" incomplets  |  "," missing  |  ")+chosen.SubItems[3].Text+L(" à qualifier"," to qualify");
                pqDecision.Text=title+"\r\n\r\n"+details+"\r\n\r\n"+L(
                    "• Organisation : certificats uniques dans ce périmètre.\r\n• Machines : un certificat commun compte sur chaque machine qui l'a observé.\r\n• Applications : associations déclarées par l'administrateur, pas un graphe découvert.\r\n\r\nDéclaré terminé ne veut pas dire vérifié. Une preuve technique adaptée doit être examinée séparément.",
                    "• Organization: unique certificates within this scope.\r\n• Machines: a shared certificate counts on each machine that observed it.\r\n• Applications: administrator-declared links, not a discovered graph.\r\n\r\nDeclared complete does not mean verified. Appropriate technical evidence must be reviewed separately.");
            }
        }else pqDecision.Text=pqBadContext?L("Contexte chiffré indisponible ; aucun écrasement.","Encrypted context unavailable; nothing overwritten."):DescribePq();
        pqState.Text=pqBusy?L("Lecture authentifiée…","Reading authenticated data…"):pqUnavailable?
            L("Source indisponible. Les données de cette vue ont été effacées.","Source unavailable. This view was cleared."):
            pqModel==null?L("Aucune source chargée.","No source loaded."):A(pqModel,"certificates").Count+L(" certificats chargés. Contexte déclaré séparé."," certificates loaded. Declared context is separate.");
    }
    void TogglePqProgram(){
        pqProgramMode=!pqProgramMode;
        pqPane.Panel1.Controls.Clear();
        pqPane.Panel1.Controls.Add(pqProgramMode?pqProgramRows:pqAssets);
        pqContext.Visible=!pqProgramMode;
        if(pqProgramMode){pqRow=null;ResetPqEditor();}
        RenderPq();
    }
    sealed class ProgramBucket {
        public string Type,Name;
        public int Total,Missing,Qualification,Declared;
    }
    List<ProgramBucket> ProgramOf(Dictionary<string,object> model){
        var result=new SortedDictionary<string,ProgramBucket>(StringComparer.OrdinalIgnoreCase);
        var distinct=new HashSet<string>(StringComparer.Ordinal);
        foreach(object obj in A(model,"certificates")){
            var asset=D(obj);if(!distinct.Add(V(asset,"id")))throw new InvalidDataException();
            var member=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            member.Add("O:"+V(model,"org"));
            foreach(object seen in A(asset,"sightings"))member.Add("M:"+V(D(seen),"agent"));
            Dictionary<string,object> c=null;
            try{
                byte[] seed=PqEntropyFor(asset,model,pqChoice);
                string path=Path.Combine(PqStorageRoot(),"pq-review-dpapi",BitConverter.ToString(seed).Replace("-","").ToLowerInvariant()+".bin");
                if(File.Exists(path)){
                    CheckNoRedirect(Path.GetDirectoryName(path));CheckNoRedirect(path);
                    if(new FileInfo(path).Length>131072)throw new InvalidDataException();
                    var bytes=ProtectedData.Unprotect(File.ReadAllBytes(path),seed,DataProtectionScope.CurrentUser);
                    c=new JavaScriptSerializer{MaxJsonLength=120000,RecursionLimit=14}.Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(bytes));
                }
            }catch(Exception){}
            string stage=c!=null&&c.ContainsKey("stage")?V(c,"stage"):"missing-information";
            if(c!=null&&c.ContainsKey("dependencies"))
                foreach(string app in V(c,"dependencies").Split(new[]{','},StringSplitOptions.RemoveEmptyEntries)){
                    string label=app.Trim();if(label.Length>0&&label.Length<=80&&member.Count<12)member.Add("A:"+label);
                }
            foreach(string k in member){
                ProgramBucket b;
                if(!result.TryGetValue(k,out b))result[k]=b=new ProgramBucket{Type=k.Substring(0,1),Name=k.Substring(2)};
                b.Total++;
                if(stage=="missing-information"||stage=="to-assess"||c==null||!c.ContainsKey("use")||Convert.ToInt32(c["use"])==0)b.Missing++;
                if(stage=="qualification-required")b.Qualification++;
                if(stage=="declared-complete")b.Declared++;
            }
        }
        return new List<ProgramBucket>(result.Values);
    }
    void RenderPqProgram(){
        pqProgramRows.BeginUpdate();pqProgramRows.Clear();
        string[] labels={L("Périmètre","Scope"),L("Total","Total"),L("Incomplets","Missing"),L("Qualifier","Qualify"),L("Déclarés","Declared")};
        int[] widths={143,44,67,57,64};
        for(int i=0;i<labels.Length;i++)pqProgramRows.Columns.Add(labels[i],widths[i]);
        if(pqModel!=null)foreach(var b in ProgramOf(pqModel)){
            var kind=b.Type=="O"?L("Org. ","Org. "):b.Type=="M"?L("Machine ","Machine "):L("App. déclarée ","Declared app ");
            pqProgramRows.Items.Add(new ListViewItem(new[]{kind+b.Name,b.Total.ToString(),b.Missing.ToString(),
                b.Qualification.ToString(),b.Declared.ToString()}));
        }
        pqProgramRows.EndUpdate();
    }
    sealed class PqBinding {
        public string Org,Authority,Component,Observation,Context,Analyzed;
        public long Revision;
        public int Source,Token;
        public Dictionary<string,object> Inputs;
        public Dictionary<string,object> ObservationFields;
        public string Review;
    }
    static string HashUtf8(string v){
        using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(v))).Replace("-","").ToLowerInvariant();
    }
    static string ContextHash(Dictionary<string,object> data){
        var subset=new SortedDictionary<string,object>(StringComparer.Ordinal);
        foreach(string k in PqContextKeys)subset.Add(k,data[k]);
        return HashUtf8(new JavaScriptSerializer().Serialize(subset));
    }
    static Dictionary<string,object> EvidenceOf(Dictionary<string,object> r){
        var all=new SortedDictionary<string,object>(StringComparer.Ordinal);
        var sightings=new List<SortedDictionary<string,object>>();
        foreach(object x in A(r,"sightings")){
            var d=D(x);var item=new SortedDictionary<string,object>(StringComparer.Ordinal);
            foreach(string k in new[]{"agent","source","generation","observed"})item[k]=d[k];
            sightings.Add(item);
        }
        var js=new JavaScriptSerializer();
        sightings.Sort((a,b)=>StringComparer.Ordinal.Compare(js.Serialize(a),js.Serialize(b)));
        foreach(string k in new[]{"id","algo","bits","signature","serial","expired","legacy"})all[k]=r[k];
        all["sightings"]=sightings;
        return new Dictionary<string,object>(all);
    }
    static string EvidenceHash(Dictionary<string,object> r){
        return HashUtf8(new JavaScriptSerializer().Serialize(new SortedDictionary<string,object>(EvidenceOf(r),StringComparer.Ordinal)));
    }
    PqBinding PreparePqBinding(){
        if(active!=8||pqModel==null||pqRow==null||pqBusy||pqBadContext||pqRevision<=0)
            throw new IOException("review context not saved");
        var draft=PqInputs();
        var saved=LoadPqContext(PqRecord(false));
        if(Convert.ToInt64(saved["revision"])!=pqRevision||ContextHash(saved)!=ContextHash(draft))
            throw new IOException("review context changed or not saved");
        return new PqBinding {Source=pqChoice,Token=pqGeneration,Org=V(pqModel,"org"),Authority=V(pqModel,"authority"),
            Component=V(pqRow,"id"),Observation=EvidenceHash(pqRow),Context=ContextHash(draft),
            Revision=pqRevision,Analyzed=DateTime.UtcNow.ToString("o"),Inputs=draft,
            ObservationFields=EvidenceOf(pqRow),Review=DescribePq()};
    }
    void CommitPqBinding(PqBinding b,Dictionary<string,object> refreshed,string output,int privacy,DateTime snapshotUtc,FileStream lease,Action testBeforeMove){
        if(lease==null||!lease.CanWrite||privacy<0||privacy>2||snapshotUtc.Kind!=DateTimeKind.Utc||pqRow==null||pqModel==null||
            !String.Equals(Path.GetFullPath(lease.Name),Path.GetFullPath(PqRecord(false)+".lock"),StringComparison.OrdinalIgnoreCase))
            throw new IOException("bound export lease required");
        if(IsDisposed||active!=8||pqGeneration!=b.Token||pqChoice!=b.Source||pqModel==null||pqRow==null||
            V(pqModel,"org")!=b.Org||V(pqModel,"authority")!=b.Authority||
            V(pqRow,"id")!=b.Component||EvidenceHash(pqRow)!=b.Observation||
            pqRevision!=b.Revision||ContextHash(PqInputs())!=b.Context)throw new IOException("view changed");
        if(refreshed==null||V(refreshed,"org")!=b.Org||V(refreshed,"authority")!=b.Authority)
            throw new IOException("authorization or organization changed");
        bool exact=false;
        foreach(object o in A(refreshed,"certificates")){
            var row=D(o);
            if(V(row,"id")==b.Component){
                if(exact||EvidenceHash(row)!=b.Observation)throw new IOException("observation changed");
                exact=true;
            }
        }
        if(!exact)throw new IOException("observation no longer visible");
        var saved=LoadPqContext(PqRecord(false));
        if(Convert.ToInt64(saved["revision"])!=b.Revision||ContextHash(saved)!=b.Context)
            throw new IOException("context changed");
        string form=privacy==0?"aggregate":privacy==1?"pseudonymized":"encrypted-current-user-dpapi";
        var safeSightings=new ArrayList();
        foreach(var site in (List<SortedDictionary<string,object>>)b.ObservationFields["sightings"]){
            var reduced=new SortedDictionary<string,object>(site,StringComparer.Ordinal);
            if(privacy==0)reduced.Remove("agent");
            safeSightings.Add(reduced);
        }
        var obj=new Dictionary<string,object>{{"schema","qryptpath-pq-review-r18"},{"format",form},
           {"authority",b.Authority},{"scope",b.Source==0?"local":"msp"},{"authorized_snapshot_utc",snapshotUtc.ToString("o")},
           {"analyzed_utc",b.Analyzed},{"engine",PqEngine},{"administrator_revision",b.Revision},
           {"generation_sightings",safeSightings},{"references",PqReferences},{"workflow_verified",false}};
        if(privacy>=1){
            obj["organization"]=b.Org;obj["component_id"]=b.Component;obj["observation_sha256"]=b.Observation;
            obj["algorithm"]=b.ObservationFields["algo"];obj["key_bits"]=b.ObservationFields["bits"];
        }
        if(privacy==2){
            obj["administrator"]=b.Inputs;obj["administrator_sha256"]=b.Context;obj["review"]=b.Review;
        }
        byte[] data=new UTF8Encoding(false,true).GetBytes(new JavaScriptSerializer().Serialize(obj));
        if(privacy==2)data=ProtectedData.Protect(data,Encoding.UTF8.GetBytes(PqExportEntropy),DataProtectionScope.CurrentUser);
        if(data.Length>262144)throw new IOException("plan too large");
        PqAtomicPublish(output,data,testBeforeMove);
    }
    FileStream PqExportLease(){
        string path=PqRecord(false)+".lock";
        if(File.Exists(path))CheckNoRedirect(path);
        return new FileStream(path,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
    }
    static void PqAtomicPublish(string path,byte[] data,Action testBeforeMove){
        path=Path.GetFullPath(path);
        string tmp=Path.Combine(Path.GetDirectoryName(path),".qrypt-pq-"+Guid.NewGuid().ToString("N")+".pending");
        bool owned=false;
        try{
            using(var s=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                owned=true;s.Write(data,0,data.Length);s.Flush(true);
            }
            if(testBeforeMove!=null)testBeforeMove();
            File.Move(tmp,path);owned=false;
        }finally{if(owned)try{File.Delete(tmp);}catch(IOException){}catch(UnauthorizedAccessException){}}
    }
    async Task ExportPq(){
        int current=pqGeneration,privacy=pqPrivacy.SelectedIndex;
        PqBinding b;
        try{b=PreparePqBinding();}
        catch(Exception){pqState.Text=L("Enregistre d'abord le contexte actuel.","Save the current context first.");return;}
        string notice=privacy==2?L("Ce rapport chiffré inclut le contexte métier. Seul ton compte Windows pourra le relire.",
            "This encrypted report includes business context. Only your Windows account can read it."):
            L("Ce rapport sera en clair. Il n'inclut ni les notes métier ni le responsable. Ne le partage que si son périmètre le permet.",
              "This report will be plaintext. It omits business notes and owner. Share only within its approved scope.");
        if(MessageBox.Show(this,notice,L("Confirmer l'export","Confirm export"),MessageBoxButtons.OKCancel,
                           MessageBoxIcon.Information,MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
        string path=ChooseR8File("pq-component-plan",privacy==2?"dpapi":"json");
        if(path==null||pqGeneration!=b.Token||pqChoice!=b.Source)return;
        try{
            using(var lease=PqExportLease()){
                var refreshed=await Task.Run(()=>ReadCryptoScope(b.Source==0));
                DateTime snapshot=DateTime.UtcNow;
                CommitPqBinding(b,refreshed,path,privacy,snapshot,lease,null);
            }
            pqState.Text=L("Plan enregistré. L'heure correspond à la dernière lecture authentifiée.",
                         "Plan saved. Timestamp identifies the final authenticated read.");
        }catch(Exception){
            if(!IsDisposed&&current==pqGeneration){
                pqModel=pqRow=null;pqUnavailable=true;ResetPqEditor();RenderPq();
                pqState.Text=L("Export annulé. La source, le contexte ou les observations doivent être revérifiés.",
                              "Export cancelled. Recheck authorization, context and observations.");
            }
        }
    }
}