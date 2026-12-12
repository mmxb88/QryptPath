using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

sealed partial class Dashboard {
    const int CbomLimit=512*1024;
    readonly Button cbomButton=new Button(),pdfButton=new Button(),planButton=new Button();
    bool cbomInProgress,planInProgress;
    void UpdateR8Exports(){
        foreach(var b in new[]{cbomButton,pdfButton,planButton}){b.BackColor=card;b.ForeColor=fg;}
        cbomButton.Text="CBOM 1.6";pdfButton.Text="PDF";planButton.Text=L("Plan PQ","PQ plan");
        cbomButton.AccessibleName=L("Exporter CBOM CycloneDX 1.6","Export CycloneDX 1.6 CBOM");
        pdfButton.AccessibleName=L("Exporter le rapport PDF","Export PDF report");
        cbomButton.Enabled=data!=null&&!stale&&!cbomInProgress;pdfButton.Enabled=data!=null&&!stale;
        planButton.AccessibleName=L("Exporter le plan post-quantique","Export post-quantum review plan");
        planButton.Enabled=data!=null&&!stale&&!planInProgress;
    }
    static bool ValidCbom(string payload){
        if(String.IsNullOrEmpty(payload)||Encoding.UTF8.GetByteCount(payload)>CbomLimit)return false;
        try{
            var d=new JavaScriptSerializer{MaxJsonLength=CbomLimit,RecursionLimit=32}.Deserialize<Dictionary<string,object>>(payload);
            var components=Maybe(d,"components") as ArrayList;
            return Object.Equals(Maybe(d,"bomFormat"),"CycloneDX")&&Object.Equals(Maybe(d,"specVersion"),"1.6")&&
                components!=null&&components.Count>0&&components.Count<=16384&&CheckCbomNodes(d,new[]{0},true);
        }catch(ArgumentException){return false;}catch(InvalidOperationException){return false;}
    }
    static bool CheckCbomNodes(object o,int[] count,bool root=false){
        if(++count[0]>90000)return false;
        var map=o as Dictionary<string,object>;var seq=o as ArrayList;
        if(map!=null){
            foreach(var pair in map){
                string k=pair.Key.ToLowerInvariant();
                if(k=="subject"||k=="issuer"||k=="fingerprint"||k=="fingerprints"||k=="privatekey"||(k=="serialnumber"&&!root))return false;
                if(!CheckCbomNodes(pair.Value,count))return false;
            }
        }else if(seq!=null){foreach(object child in seq)if(!CheckCbomNodes(child,count))return false;}
        return true;
    }
    string ChooseR8File(string kind,string extension){
        using(var dlg=new SaveFileDialog{FileName="qryptpath-"+kind+"."+extension,DefaultExt=extension,
            AddExtension=true,Filter=extension.ToUpperInvariant()+" (*."+extension+")|*."+extension,OverwritePrompt=false})
            return dlg.ShowDialog(this)==DialogResult.OK?dlg.FileName:null;
    }
    void R8Message(string message){details.Text=message+"\r\n\r\n"+DetailText();}
    async Task ExportCbom(){
        if(data==null||stale||cbomInProgress)return;
        if(MessageBox.Show(this,L("Créer un CBOM d’infrastructure à partir du registre local authentifié ? Le fichier exclut les identités et empreintes des certificats. Il n’est envoyé nulle part.",
           "Create an infrastructure CBOM from the authenticated local ledger? The file excludes certificate identities and fingerprints. Nothing is sent."),
           L("Confirmer l’export local","Confirm local export"),MessageBoxButtons.OKCancel,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
        string outPath=ChooseR8File("cbom", "json");
        if(outPath==null||stale)return;
        cbomInProgress=true;UpdateR8Exports();
        try{
            string raw=await Task.Run(()=>RunLocalReader(true,CbomLimit,20000));
            if(IsDisposed)return;
            if(stale||!ValidCbom(raw))throw new InvalidDataException();
            SaveNewReport(outPath,new UTF8Encoding(false,true).GetBytes(raw),CbomLimit);
            R8Message(L("CBOM local enregistré.","Local CBOM saved."));
        }catch(Exception){
            if(!IsDisposed)R8Message(L("Export CBOM refusé ou indisponible. Aucun fichier existant n’a été modifié.","CBOM export refused or unavailable. No existing file changed."));
        }finally{cbomInProgress=false;if(!IsDisposed)UpdateR8Exports();}
    }
    void ExportPdf(){
        if(data==null||stale)return;
        string outPath=ChooseR8File("summary","pdf");
        if(outPath==null||stale)return;
        try{SaveNewReport(outPath,BuildPdf(),256*1024);R8Message(L("Rapport PDF local enregistré.","Local PDF report saved."));}
        catch(IOException){R8Message(L("Impossible d’écrire le PDF. Aucun fichier existant n’a été modifié.","Could not write the PDF. No existing file changed."));}
        catch(UnauthorizedAccessException){R8Message(L("Accès au dossier refusé.","Folder access denied."));}
        catch(InvalidDataException){R8Message(L("Rapport PDF indisponible pour ces données.","PDF report unavailable for these data."));}
    }
    async Task ExportPqPlan(){
        const int limit=4*1024*1024;
        if(data==null||stale||planInProgress)return;
        if(MessageBox.Show(this,L("Exporter un plan local à partir du registre authentifié ? Aucun changement système ne sera effectué.",
                                  "Export a local review plan from the authenticated ledger? No system changes will be made."),
            L("Confirmer la création du plan","Confirm plan export"),MessageBoxButtons.OKCancel,MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
        string outPath=ChooseR8File("migration-review","json");
        if(outPath==null||stale)return;
        planInProgress=true;UpdateR8Exports();
        try{
            string raw=await Task.Run(()=>RunLocalReader(false,limit,20000,true));
            if(IsDisposed)return;
            var model=new JavaScriptSerializer{MaxJsonLength=limit,RecursionLimit=32}.Deserialize<Dictionary<string,object>>(raw);
            var assets=Maybe(model,"assets") as ArrayList;
            if(stale||!Object.Equals(Maybe(model,"schema"),"qryptpath-pq-inventory-plan-r9")||
                !Object.Equals(Maybe(model,"replacements_require_review"),true)||assets==null||assets.Count==0)
                throw new InvalidDataException();
            SaveNewReport(outPath,new UTF8Encoding(false,true).GetBytes(raw),limit);
            R8Message(L("Plan local enregistré. Aucun changement système.","Local review plan saved. No system changes."));
        }catch(Exception){
            if(!IsDisposed)R8Message(L("Export du plan refusé ou indisponible.","Review plan export refused or unavailable."));
        }finally{planInProgress=false;if(!IsDisposed)UpdateR8Exports();}
    }
    static void PdfAscii(Stream dest,string s){var bytes=Encoding.ASCII.GetBytes(s);dest.Write(bytes,0,bytes.Length);}
    static void AddPdfLine(StringBuilder b,string text,int y,int size){
        if(text.Length>99)text=text.Substring(0,96)+"...";
        string hex=BitConverter.ToString(Encoding.GetEncoding(1252).GetBytes(text.Replace("—","-"))).Replace("-","");
        b.Append("BT /F1 ").Append(size).Append(" Tf 1 0 0 1 45 ").Append(y).Append(" Tm <").Append(hex).Append("> Tj ET\n");
    }
    byte[] BuildPdf(){
        ValidateReportModel();
        var b=new StringBuilder();int y=780;
        AddPdfLine(b,L("QryptPath | Résumé cryptographique","QryptPath | Cryptographic summary"),y,18);y-=26;
        AddPdfLine(b,L("Dernier registre authentifié : ","Latest authenticated ledger: ")+T(data,"last"),y,10);y-=19;
        AddPdfLine(b,L("Certificats observés : ","Observed certificates: ")+V(data,"unique")+L("  |  Expirés : ","  |  Expired: ")+V(data,"expired"),y,11);y-=19;
        AddPdfLine(b,L("Échéance à 30 jours : ","Expire in 30 days: ")+V(data,"soon")+L("  |  Revue PQ : ","  |  PQ review: ")+V(data,"pq_review"),y,11);y-=21;
        AddPdfLine(b,L("Observations uniquement ; aucune vulnérabilité démontrée.","Observations only; no vulnerability demonstrated."),y,10);y-=23;
        AddPdfLine(b,L("Groupes - algorithme, taille, observations","Groups - algorithm, key size, observations"),y,12);y-=18;
        var groups=A(data,"groups");
        for(int i=0;i<groups.Count&&i<12;i++){var r=D(groups[i]);AddPdfLine(b,V(r,"algorithm")+"   |   "+V(r,"bits")+"   |   "+V(r,"count"),y,10);y-=16;}
        if(groups.Count>12){AddPdfLine(b,L("Suite dans le rapport JSON.","More groups in the JSON report."),y,10);y-=16;}
        y-=13;
        AddPdfLine(b,L("Historique limité aux douze dernières observations","History limited to the last twelve observations"),y,12);y-=18;
        foreach(object item in A(data,"history")){var r=D(item);AddPdfLine(b,V(r,"sequence")+"   |   "+T(r,"observed_utc")+"   |   "+((bool)r["complete"]?L("Complet","Complete"):L("Incomplet","Incomplete")),y,10);y-=16;}
        AddPdfLine(b,L("Source : registre local en lecture seule ; aucune identité de certificat.","Source: read-only local ledger; no certificate identity."),40,9);
        string streamText=b.ToString();
        var objects=new[]{ "<< /Type /Catalog /Pages 2 0 R >>","<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
             "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
             "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
             "<< /Length "+streamText.Length.ToString(CultureInfo.InvariantCulture)+" >>\nstream\n"+streamText+"endstream"};
        using(var stream=new MemoryStream()){
            PdfAscii(stream,"%PDF-1.4\n");var offsets=new List<long>{0};
            for(int i=0;i<objects.Length;i++){offsets.Add(stream.Position);PdfAscii(stream,(i+1)+" 0 obj\n"+objects[i]+"\nendobj\n");}
            long xref=stream.Position;PdfAscii(stream,"xref\n0 "+offsets.Count+"\n0000000000 65535 f \n");
            for(int i=1;i<offsets.Count;i++)PdfAscii(stream,offsets[i].ToString("0000000000",CultureInfo.InvariantCulture)+" 00000 n \n");
            PdfAscii(stream,"trailer\n<< /Root 1 0 R /Size "+offsets.Count+" >>\nstartxref\n"+xref.ToString(CultureInfo.InvariantCulture)+"\n%%EOF\n");
            return stream.ToArray();
        }
    }
    object ExerciseR8(){
        const string cbom="{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"type\":\"library\",\"name\":\"example\"}]}";
        bool good=ValidCbom(cbom)&&!ValidCbom(cbom.Replace("1.6","1.5"))&&
            !ValidCbom(cbom.Replace("\"example\"","\"example\",\"fingerprint\":\"hidden\""));
        bool pdf=false,noOverwrite=false;
        if(data!=null&&!stale){
            string proof=Path.ChangeExtension(smoke,"report.pdf");var bytes=BuildPdf();var text=Encoding.ASCII.GetString(bytes);
            if(text.StartsWith("%PDF-1.4\n",StringComparison.Ordinal)&&text.EndsWith("%%EOF\n",StringComparison.Ordinal)){
                SaveNewReport(proof,bytes,256*1024);pdf=File.ReadAllBytes(proof).Length==bytes.Length;
                try{SaveNewReport(proof,new byte[]{0},256*1024);}catch(IOException){noOverwrite=File.ReadAllBytes(proof).Length==bytes.Length;}
            }
        }
        return new{cbom_shape=good,pdf_generated=pdf,pdf_no_overwrite=noOverwrite};
    }
}
