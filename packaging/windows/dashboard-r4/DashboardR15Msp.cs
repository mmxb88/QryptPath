using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

sealed partial class Dashboard {
    const string MspHelperPin="__QRYPT_MSP_HELPER_SHA__";
    readonly FlowLayoutPanel mspTools=new FlowLayoutPanel();
    readonly ComboBox mspAgent=new ComboBox();
    readonly Button mspSync=new Button(),mspCbom=new Button(),mspPdf=new Button();
    readonly Label mspHeader=new Label();
    readonly Panel mspPlot=new Panel();
    readonly ListView mspRows=new ListView(),mspAgents=new ListView();
    readonly System.Windows.Forms.Timer mspTimer=new System.Windows.Forms.Timer();
    Dictionary<string,object> mspModel;
    bool mspBusy,mspUnavailable,mspFiltering,mspRendering;
    int mspToken;
    void InitializeMsp(){
        foreach(var l in new[]{mspRows,mspAgents}){
            l.View=View.Details;l.FullRowSelect=true;l.GridLines=false;
        }
        mspTools.WrapContents=false;
        mspAgent.DropDownStyle=ComboBoxStyle.DropDownList;mspAgent.Width=190;
        mspTools.Controls.Add(mspAgent);
        foreach(var b in new[]{mspSync,mspCbom,mspPdf}){b.Width=125;b.Height=30;mspTools.Controls.Add(b);}
        mspAgent.SelectedIndexChanged+=(a,b)=>{if(!mspFiltering)RenderMsp();};
        mspSync.Click+=(a,b)=>RefreshMsp();
        mspCbom.Click+=async(a,b)=>await SaveMsp(false);
        mspPdf.Click+=async(a,b)=>await SaveMsp(true);
        mspPlot.Paint+=(a,b)=>DrawMspBars(b.Graphics);
        mspHeader.Font=new Font("Segoe UI",11f,FontStyle.Bold);
        mspTimer.Interval=15000;
        mspTimer.Tick+=(a,b)=>{if(active==9)RefreshMsp();};
        FormClosed+=(a,b)=>{mspTimer.Stop();mspToken++;mspModel=null;};
    }
    static string Digest(Stream f){
        using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(f)).Replace("-","").ToLowerInvariant();
    }
    static Dictionary<string,object> ReadMsp(){return ReadCryptoScope(false);}
    static Dictionary<string,object> ReadCryptoScope(bool local){
        string root=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        string path=Path.Combine(root,"runtime","python.exe");
        string helper=Path.Combine(root,"app","qryptpath","msp_reader_r15.py");
        using(var binary=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
        using(var script=new FileStream(helper,FileMode.Open,FileAccess.Read,FileShare.Read)){
            if(Digest(binary)!=Pin||Digest(script)!=MspHelperPin)throw new InvalidDataException();
            var info=new ProcessStartInfo(path,local?"-I -B -m qryptpath.msp_reader_r15 --read-local-pq":"-I -B -m qryptpath.msp_reader_r15 --read-enrolled-msp"){
                WorkingDirectory=root,UseShellExecute=false,CreateNoWindow=true,
                RedirectStandardOutput=true,RedirectStandardError=true,
                StandardOutputEncoding=new UTF8Encoding(false,true)};
            using(var child=Process.Start(info)){
                try{
                    var p=ReadBounded(child.StandardOutput,768*1024);
                    var e=ReadBounded(child.StandardError,4096);
                    if(!child.WaitForExit(5500)||!Task.WaitAll(new Task[]{p,e},1000)||child.ExitCode!=0)
                        throw new IOException("MSP access unavailable");
                    var d=new JavaScriptSerializer{MaxJsonLength=768*1024,RecursionLimit=40}
                        .Deserialize<Dictionary<string,object>>(p.Result);
                    if(local){if(V(d,"schema")!="qryptpath-pq-local-r16")throw new InvalidDataException();return d;}
                    if(V(d,"schema")!="qryptpath-msp-reader-r15"||A(d,"machines").Count>256||
                       !Object.Equals(Maybe(D(d["cbom"]),"bomFormat"),"CycloneDX"))throw new InvalidDataException();
                    return d;
                }finally{if(!child.HasExited)child.Kill();}
            }
        }
    }
    void RefreshMsp(){
        if(active!=9||mspBusy)return;
        mspBusy=true;mspModel=null;mspUnavailable=false;
        int k=++mspToken;RenderMsp();
        Task.Run(()=>{
            Dictionary<string,object> next=null;
            try{next=ReadMsp();}catch(Exception){}
            try{
                BeginInvoke((MethodInvoker)delegate{
                    mspBusy=false;
                    if(IsDisposed||active!=9||k!=mspToken)return;
                    mspModel=next;mspUnavailable=next==null;RenderMsp();
                });
            }catch(InvalidOperationException){}
        });
    }
    void ChangeMspSection(int old,int next){
        if(old==next)return;
        if(next==9){mspTimer.Start();RefreshMsp();}
        else if(old==9){mspTimer.Stop();mspToken++;mspModel=null;mspUnavailable=false;RenderMsp();}
    }
    string MspPlaceholder(){
        return L("Inventaire des certificats. Récemment observé ne signifie pas connecté. Une anomalie n'est pas une vulnérabilité démontrée.",
                 "Certificate inventory. Recently observed does not mean connected. An anomaly is not a demonstrated vulnerability.");
    }
    static bool Flag(Dictionary<string,object> row,string k){return Object.Equals(Maybe(row,k),true);}
    IEnumerable<Dictionary<string,object>> MspFiltered(Dictionary<string,object> m){
        int idx=mspAgent.SelectedIndex;string selected=idx>0?Convert.ToString(mspAgent.Items[idx]):null;
        foreach(object o in A(m,"certificates")){
            var r=D(o);
            var t=(V(r,"algo")+" "+V(r,"bits")+" "+V(r,"alias")+" "+V(r,"serial")).ToLowerInvariant();
            if(!t.Contains(search.Text.Trim().ToLowerInvariant()))continue;
            if(selected!=null){
                bool found=false;
                foreach(object q in A(r,"sightings"))if(V(D(q),"agent")==selected)found=true;
                if(!found)continue;
            }
            yield return r;
        }
    }
    void RenderMsp(){
        if(mspRendering)return; mspRendering=true;
        try{RenderMspCore();}finally{mspRendering=false;}
    }
    void RenderMspCore(){
        foreach(Control c in new Control[]{mspTools,mspAgent,mspSync,mspCbom,mspPdf,mspHeader,mspRows,mspAgents,mspPlot}){
            c.BackColor=card;c.ForeColor=fg;
        }
        mspSync.Text=L("Actualiser MSP","Refresh MSP");mspCbom.Text="CBOM 1.6";mspPdf.Text="PDF MSP";
        mspAgent.AccessibleName=L("Filtrer par agent","Filter by agent");
        mspRows.AccessibleName=L("Certificats consolidés","Consolidated certificates");
        mspAgents.AccessibleName=L("Agents de l'organisation","Organization agents");
        string selected=mspAgent.SelectedIndex>0?Convert.ToString(mspAgent.SelectedItem):null;
        mspFiltering=true;mspAgent.Items.Clear();mspAgent.Items.Add(L("Tous les agents","All agents"));
        mspRows.BeginUpdate();mspRows.Clear();mspAgents.BeginUpdate();mspAgents.Clear();
        foreach(var col in new[]{L("Agent","Agent"),L("Autorisation","Authorization"),L("Dernier contact UTC","Last contact UTC"),L("Dernier complet UTC","Last complete UTC"),L("Tentative","Attempt"),L("Observations","Observations")})
            mspAgents.Columns.Add(col, col.Contains("UTC")?180:115);
        foreach(var col in new[]{L("Composant","Component"),L("Algorithme","Algorithm"),L("Bits","Bits"),L("Agents","Agents"),L("Fraîcheur","Freshness"),L("Anomalies","Anomalies")})
            mspRows.Columns.Add(col,col==L("Anomalies","Anomalies")?260:115);
        mspCbom.Enabled=mspPdf.Enabled=mspModel!=null&&!mspBusy;
        mspSync.Enabled=!mspBusy;
        if(mspModel==null){
            mspHeader.Text=mspBusy?L("Vérification de l'accès MSP…","Verifying MSP access…"):
              mspUnavailable?L("Accès MSP indisponible. La vue a été vidée.","MSP access unavailable. The view was cleared."):
              L("Aucun inventaire MSP affiché.","No MSP inventory displayed.");
        }else{
            int permitted=0,observations=0,expired=0,legacy=0,shared=0;
            foreach(object o in A(mspModel,"machines")){
                var a=D(o);string agent=V(a,"id");mspAgent.Items.Add(agent);
                bool allow=Flag(a,"enrolled"); if(allow)permitted++;
                string attempt=V(a,"latest_status");
                if(attempt=="complete")attempt=L("Complet","Complete");
                else if(attempt=="partial")attempt=L("Partiel","Partial");
                else if(attempt=="failed")attempt=L("Échec","Failed");
                mspAgents.Items.Add(new ListViewItem(new[]{agent,allow?L("Autorisé","Authorized"):
                    L("Révoqué","Revoked"),T(a,"last_contact"),T(a,"last_complete"),attempt,V(a,"observations")}));
            }
            foreach(object o in A(mspModel,"certificates")){
                var row=D(o);int count=A(row,"sightings").Count;
                observations+=count;if(count>1)shared++;
                if(Flag(row,"expired"))expired++;if(Flag(row,"legacy"))legacy++;
            }
            mspHeader.Text=V(mspModel,"org")+" | "+A(mspModel,"machines").Count+L(" agents, "," agents, ")+permitted+
                L(" autorisés"," authorized")+"  |  "+observations+L(" observations"," observations")+"  |  "+
                A(mspModel,"certificates").Count+L(" distincts, "," distinct, ")+shared+L(" communs"," shared")+
                "\r\n"+expired+L(" expirés, "," expired, ")+legacy+L(" signatures anciennes"," legacy signatures");
        }
        mspAgent.SelectedIndex=Math.Max(0,mspAgent.Items.IndexOf(selected??""));mspFiltering=false;
        if(mspModel!=null)foreach(var row in MspFiltered(mspModel)){
            var flags=new List<string>();var linked=new List<string>();bool historical=false,recent=false;
            if(Flag(row,"expired"))flags.Add(L("Expiré","Expired"));
            if(Flag(row,"legacy"))flags.Add(L("Signature ancienne","Legacy signature"));
            string serial=V(row,"serial");
            if(serial=="zero"||serial=="negative")flags.Add(L("Série atypique","Atypical serial"));
            foreach(object o in A(row,"sightings")){var a=D(o);linked.Add(V(a,"agent"));historical|=V(a,"freshness")=="historical";recent|=V(a,"freshness")=="recent";}
            mspRows.Items.Add(new ListViewItem(new[]{V(row,"alias"),V(row,"algo"),V(row,"bits"),String.Join(", ",linked),
                historical?(recent?L("Mixte","Mixed"):L("Historique","Historical")):L("Récente","Recent"),String.Join(", ",flags)}));
        }
        mspRows.EndUpdate();mspAgents.EndUpdate();mspPlot.Invalidate();
    }
    void DrawMspBars(Graphics g){
        g.Clear(card);
        int rsa=0,ec=0,other=0;
        if(mspModel!=null)foreach(var r in MspFiltered(mspModel)){
            if(V(r,"algo")=="RSA")rsa++;else if(V(r,"algo")=="ECC")ec++;else other++;
        }
        int total=rsa+ec+other;
        using(var text=new SolidBrush(fg))using(var colors=new SolidBrush(accent)){
            g.DrawString(L("Algorithmes de clé • vue filtrée","Key algorithms • filtered view"),Font,text,8,4);
            if(total==0)return;
            int y=27;
            foreach(var p in new[]{new KeyValuePair<string,int>("RSA",rsa),new KeyValuePair<string,int>("ECC",ec),
                new KeyValuePair<string,int>(L("Autre","Other"),other)}){
                g.DrawString(p.Key+" "+p.Value,Font,text,8,y-2);
                g.FillRectangle(colors,110,y,Math.Max(0,mspPlot.Width-130)*p.Value/total,10);y+=18;
            }
        }
    }
    async Task SaveMsp(bool pdf){
        var current=mspModel;if(current==null||mspBusy)return;
        var path=ChooseR8File(pdf?"msp-summary":"msp-cbom",pdf?"pdf":"json");if(path==null||mspModel!=current)return;
        int k=++mspToken;mspBusy=true;mspModel=null;RenderMsp();
        try{
            var verified=await Task.Run(()=>ReadMsp());
            if(IsDisposed||active!=9||mspToken!=k)return;
            mspModel=verified;
            var cbom=new JavaScriptSerializer{MaxJsonLength=CbomLimit,RecursionLimit=40}.Serialize(verified["cbom"]);
            if(!pdf&&!ValidCbom(cbom))throw new InvalidDataException();
            var lines=pdf?MspPdf(verified):new UTF8Encoding(false,true).GetBytes(cbom);
            SaveNewReport(path,lines,CbomLimit);
        }catch(Exception){if(!IsDisposed&&k==mspToken){mspModel=null;mspUnavailable=true;}}
        finally{mspBusy=false;if(!IsDisposed&&k==mspToken)RenderMsp();}
    }
    byte[] MspPdf(Dictionary<string,object> m){
        var b=new StringBuilder();int y=790;
        AddPdfLine(b,"QryptPath | MSP",y,19);y-=35;
        AddPdfLine(b,V(m,"org")+" | "+A(m,"certificates").Count+L(" certificats distincts"," distinct certificates"),y,13);y-=25;
        AddPdfLine(b,L("Aucun usage opérationnel ni vulnérabilité démontrés.","No operational use or vulnerability demonstrated."),y,11);
        foreach(object o in A(m,"machines")){
            y-=20;if(y<60)break;
            var d=D(o);AddPdfLine(b,V(d,"id")+" | "+V(d,"observations")+L(" observations | "," observations | ")+T(d,"last_complete"),y,10);
        }
        byte[] page=Encoding.ASCII.GetBytes(b.ToString());
        using(var f=new MemoryStream()){
            PdfAscii(f,"%PDF-1.4\n");var offsets=new List<long>{0};
            string[] objs={"<< /Type /Catalog /Pages 2 0 R >>","<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"};
            for(int i=0;i<objs.Length;i++){offsets.Add(f.Position);PdfAscii(f,(i+1)+" 0 obj\n"+objs[i]+"\nendobj\n");}
            offsets.Add(f.Position);PdfAscii(f,"5 0 obj\n<< /Length "+page.Length+" >>\nstream\n");f.Write(page,0,page.Length);
            PdfAscii(f,"\nendstream\nendobj\n");long xref=f.Position;
            PdfAscii(f,"xref\n0 6\n0000000000 65535 f \n");
            for(int i=1;i<offsets.Count;i++)PdfAscii(f,offsets[i].ToString("0000000000",CultureInfo.InvariantCulture)+" 00000 n \n");
            PdfAscii(f,"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n"+xref+"\n%%EOF\n");
            return f.ToArray();
        }
    }
}