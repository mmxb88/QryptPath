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
    readonly ComboBox pqSource=new ComboBox(),pqUse=new ComboBox(),pqCritical=new ComboBox();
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
        foreach(var b in new[]{pqLoad,pqSave,pqExport}){b.Width=139;b.Height=30;pqTools.Controls.Add(b);}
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
        pqContext.Controls.Add(pqExposure,0,values.Length);pqContext.SetColumnSpan(pqExposure,2);pqExposure.Dock=DockStyle.Fill;
        pqSource.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress&&active==8&&pqChoice!=pqSource.SelectedIndex){pqChoice=pqSource.SelectedIndex;RefreshPq();}};
        pqLoad.Click+=(a,b)=>RefreshPq();pqSave.Click+=(a,b)=>SavePq();pqExport.Click+=async(a,b)=>await ExportPq();
        pqAssets.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress)SelectPq();};
        foreach(var ed in pqNotes)ed.TextChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqUse.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqCritical.SelectedIndexChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
        pqYears.ValueChanged+=(a,b)=>{if(!pqSuppress)ShowDecision();};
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
        if(pqModel==null||pqAssets.SelectedItems.Count==0){pqRow=null;ResetPqEditor();}
        ShowDecision();
    }
    void RenderPq(){
        if(active!=8)return;
        pqSuppress=true;
        foreach(Control c in new Control[]{pqTools,pqPane,pqContext,pqSource,pqLoad,pqSave,pqExport,pqUse,pqCritical,pqYears,pqState,pqAssets,pqDecision,pqExposure}){
            c.BackColor=card;c.ForeColor=fg;
        }
        foreach(var ed in pqNotes){ed.BackColor=card;ed.ForeColor=fg;}
        pqSource.Items.Clear();pqSource.Items.AddRange(new[]{L("Registre local","Local ledger"),"MSP"});pqSource.SelectedIndex=pqChoice;
        ComboLabels(pqUse,new[]{L("Inconnu","Unknown"),L("Signature numérique","Digital signature"),
            L("Établissement de clés","Key establishment"),L("Chiffrement au repos","Encryption at rest")});
        ComboLabels(pqCritical,new[]{L("Inconnue","Unknown"),L("Normale","Standard"),L("Critique","Critical")});
        var names=new[]{L("Usage déclaré","Declared use"),L("Criticité","Criticality"),
            L("Années confidentielles (0 : inconnu)","Years confidential (0: unknown)"),L("Applications dépendantes","Dependent applications"),
            L("Contraintes réglementaires","Regulatory constraints"),L("Disponibilité attendue","Availability"),
            L("Remplacements envisagés","Replacement options"),L("Interopérabilité","Interoperability"),L("Responsable","Owner")};
        for(int i=0;i<names.Length;i++){pqLabels[i].Text=names[i];pqLabels[i].ForeColor=fg;pqLabels[i].BackColor=card;}
        pqLoad.Text=L("Actualiser","Refresh");pqSave.Text=L("Enregistrer contexte","Save context");pqExport.Text=L("Plan par composant","Component plan");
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
        return x;
    }
    void ResetPqEditor(){
        pqSuppress=true;
        if(pqUse.Items.Count>0)pqUse.SelectedIndex=0;if(pqCritical.Items.Count>0)pqCritical.SelectedIndex=0;
        pqYears.Value=0;pqExposure.Checked=false;foreach(var ed in pqNotes)ed.Clear();
        pqSuppress=false;pqBadContext=false;
    }
    static string PqStorageRoot(){
        var root=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        return root+"-data";
    }
    byte[] PqEntropy(){
        string id=V(pqRow,"id"),org=V(pqModel,"org");
        if(!PqId.IsMatch(id)||!Regex.IsMatch(org,"^[a-z0-9-]{1,32}$"))throw new InvalidDataException();
        using(var s=SHA256.Create())return s.ComputeHash(Encoding.UTF8.GetBytes("QryptPath PQ context v1:"+pqChoice+":"+org+":"+id));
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
        var f=new FileInfo(path);if(f.Length>8192)throw new InvalidDataException();
        var raw=ProtectedData.Unprotect(File.ReadAllBytes(path),PqEntropy(),DataProtectionScope.CurrentUser);
        return new JavaScriptSerializer{MaxJsonLength=4096,RecursionLimit=8}.Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(raw));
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
            }
        }catch(Exception){pqBadContext=true;}finally{pqSuppress=false;}
        ShowDecision();
    }
    void SavePq(){
        if(pqRow==null||pqModel==null||pqBadContext||pqBusy)return;
        string temporary=null;
        try{
            string path=PqRecord(true);
            byte[] raw=Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(PqInputs()));
            var shield=ProtectedData.Protect(raw,PqEntropy(),DataProtectionScope.CurrentUser);
            temporary=Path.Combine(Path.GetDirectoryName(path),Guid.NewGuid().ToString("N")+".pending");
            using(var f=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None)){f.Write(shield,0,shield.Length);f.Flush(true);}
            if(File.Exists(path)){LoadPqContext(path);File.Replace(temporary,path,null);}
            else File.Move(temporary,path);
            temporary=null;pqState.Text=L("Contexte déclaré protégé sur ce poste.","Declared context protected on this workstation.");
        }catch(Exception){pqBadContext=true;ShowDecision();}
        finally{if(temporary!=null&&File.Exists(temporary))File.Delete(temporary);}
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
        b.AppendLine(L("Aucun remplacement ni migration automatique.","No automatic replacement or migration."));
        b.Append("NIST: https://csrc.nist.gov/pubs/fips/203/final | /204/final | /205/final");
        return b.ToString();
    }
    void ShowDecision(){
        bool usable=pqRow!=null&&pqModel!=null&&!pqBusy&&!pqBadContext;
        pqSave.Enabled=pqExport.Enabled=usable;
        pqContext.Enabled=usable;
        pqDecision.Text=pqBadContext?L("Contexte chiffré indisponible ; aucun écrasement.","Encrypted context unavailable; nothing overwritten."):DescribePq();
        pqState.Text=pqBusy?L("Lecture authentifiée…","Reading authenticated data…"):pqUnavailable?
            L("Source indisponible. Les données de cette vue ont été effacées.","Source unavailable. This view was cleared."):
            pqModel==null?L("Aucune source chargée.","No source loaded."):A(pqModel,"certificates").Count+L(" certificats chargés. Contexte déclaré séparé."," certificates loaded. Declared context is separate.");
    }
    async Task ExportPq(){
        if(pqModel==null||pqRow==null||pqBusy||pqBadContext)return;
        int token=pqGeneration;var selected=pqRow;
        string path=ChooseR8File("pq-component-plan","json");if(path==null||token!=pqGeneration)return;
        try{
            var ctx=PqInputs();string description=DescribePq();bool local=pqChoice==0;
            var now=await Task.Run(()=>ReadCryptoScope(local));
            if(IsDisposed||active!=8||token!=pqGeneration||!Object.ReferenceEquals(pqRow,selected))return;
            bool current=false;
            foreach(object o in A(now,"certificates"))if(V(D(o),"id")==V(selected,"id"))current=true;
            if(!current||V(now,"org")!=V(pqModel,"org"))throw new InvalidDataException();
            var data=new {schema="qryptpath-pq-review-r16",organization=V(now,"org"),component_alias=V(selected,"alias"),administrator=ctx,review=description};
            SaveNewReport(path,new JavaScriptSerializer().Serialize(data));
        }catch(Exception){if(!IsDisposed&&token==pqGeneration){pqModel=pqRow=null;pqUnavailable=true;RenderPq();}}
    }
}