using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

sealed partial class Dashboard : Form {
    const string Pin="0b471133e110cfb53a061cad528ce8e517d7b9ac41a0a396c39ad795a487fc14";
    static Dictionary<string,object> Model(){
        string model=RunLocalReader(false,50000,14000);
        return new JavaScriptSerializer{MaxJsonLength=50000,RecursionLimit=24}.Deserialize<Dictionary<string,object>>(model);
    }
    static string RunLocalReader(bool cbom,int limit,int timeout,bool plan=false){
        string repo=Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location),"..","..",".."));
        string py=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),@"QryptPath-UB-Windows-Inventory-Py312\Scripts\python.exe");
        using(var f=new FileStream(py,FileMode.Open,FileAccess.Read,FileShare.Read))
        using(var s=SHA256.Create()){
            if(BitConverter.ToString(s.ComputeHash(f)).Replace("-","").ToLowerInvariant()!=Pin)throw new InvalidDataException();
            var p=new ProcessStartInfo(py,plan?"-I -B -m qryptpath.offline_pq_decisions_r9 --approved-local-plan":cbom?"-I -B -m qryptpath.offline_inventory_cbom_r8 --approved-local-export":"-E -s -B -m qryptpath.offline_inventory_dashboard_r4"){
                WorkingDirectory=repo,UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,
                StandardOutputEncoding=new System.Text.UTF8Encoding(false,true)};
            using(var child=Process.Start(p)){
                try {
                    var a=ReadBounded(child.StandardOutput,limit);
                    var b=ReadBounded(child.StandardError,16384);
                    if(!child.WaitForExit(timeout)||!Task.WaitAll(new Task[]{a,b},2000)||child.ExitCode!=0)throw new IOException();
                    return a.Result;
                } finally {if(!child.HasExited)child.Kill();}
            }
        }
    }
    static async Task<string> ReadBounded(StreamReader reader,int limit){
        var buffer=new char[4096];var text=new System.Text.StringBuilder();int n;
        while((n=await reader.ReadAsync(buffer,0,buffer.Length).ConfigureAwait(false))!=0){
            if(text.Length>limit-n)throw new InvalidDataException();
            text.Append(buffer,0,n);
        }
        return text.ToString();
    }
    static Dictionary<string,object> D(object v){return (Dictionary<string,object>)v;}
    static ArrayList A(Dictionary<string,object> d,string k){return (ArrayList)d[k];}
    static string V(Dictionary<string,object> d,string k){return d[k]==null?"—":Convert.ToString(d[k],CultureInfo.InvariantCulture);}
    static string T(Dictionary<string,object> d,string k){
        DateTimeOffset t;return DateTimeOffset.TryParse(V(d,k),CultureInfo.InvariantCulture,DateTimeStyles.None,out t)
          ?t.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'",CultureInfo.InvariantCulture):"—";
    }
    readonly Label title=new Label(), overview=new Label(), status=new Label(), notice=new Label();
    readonly ListView sizes=new ListView(),events=new ListView();
    readonly Panel trend=new Panel();
    readonly TextBox search=new TextBox();
    readonly Button lang=new Button(),mode=new Button(),reload=new Button();
    readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer();
    Dictionary<string,object> data;
    bool en,dark=true,busy,stale;
    readonly string smoke; readonly bool observe; int initial; DateTime deadline;
    Color fg,bg,card,accent;
    string L(string fr,string english){return en?english:fr;}
    Dashboard(string probe,bool watch=false) {
        smoke=probe;observe=watch;deadline=DateTime.UtcNow.AddMinutes(7);Text="QryptPath";Size=new Size(1090,810);MinimumSize=new Size(790,660);
        StartPosition=FormStartPosition.CenterScreen;Font=new Font("Segoe UI",10F);
        title.Font=new Font("Segoe UI",24F,FontStyle.Bold);
        overview.Font=new Font("Segoe UI",13F,FontStyle.Bold);
        foreach(var list in new[]{sizes,events}){list.View=View.Details;list.FullRowSelect=true;list.HeaderStyle=ColumnHeaderStyle.Nonclickable;}
        InitializeWorkspace();
        lang.Click+=(s,e)=>{en=!en;Render();};mode.Click+=(s,e)=>{dark=!dark;Render();};reload.Click+=(s,e)=>Read();
        search.TextChanged+=(s,e)=>{if(active==9)RenderMsp();else if(active==8)PqList();else Groups();};
        trend.Paint+=(s,e)=>Plot(e.Graphics);
        timer.Interval=15000;timer.Tick+=(s,e)=>Read();Shown+=(s,e)=>{timer.Start();Read();};
        FormClosed+=(s,e)=>timer.Stop();Render();
    }
    protected override bool ShowWithoutActivation{get{return smoke!=null;}}
    void Read(){
        if(busy)return;busy=true;
        Task.Factory.StartNew(()=>{
            Dictionary<string,object> next=null;try{next=Model();}catch(Exception){}
            if(IsDisposed)return;
            try{BeginInvoke((MethodInvoker)delegate{
                busy=false;stale=next==null;if(next!=null)data=next;
                Render();
                if(observe){
                    int gen=data==null?0:Convert.ToInt32(data["latest_sequence"]);
                    if(initial==0 && !stale && gen>0)initial=gen;
                    if((!stale && gen>initial)||DateTime.UtcNow>=deadline){
                        File.WriteAllText(smoke,new JavaScriptSerializer().Serialize(new{initial=initial,final=gen,advanced=!stale && gen>initial}));Close();
                    }
                } else if(smoke!=null){
                    int count=sizes.Items.Count;search.Text="RSA";int filtered=sizes.Items.Count;
                    search.Text="";en=true;dark=false;Render();
                    bool sections=ExerciseSections(); var r6=ExerciseR6();
                    File.WriteAllText(smoke,new JavaScriptSerializer().Serialize(new{loaded=!stale,groups=count,filter=filtered,history=events.Items.Count,english=lang.Text=="FR",light=!dark,sections=sections,r6=r6,scheduler=data!=null?V(D(data["scheduler"]),"state"):"Unavailable"}));
                    Close();
                }
            });}catch(InvalidOperationException){}
        });
    }
    void Render(){
        bg=dark?Color.FromArgb(12,20,29):Color.FromArgb(239,245,247);card=dark?Color.FromArgb(23,36,50):Color.White;
        fg=dark?Color.FromArgb(238,245,252):Color.FromArgb(20,42,54);
        accent=dark?Color.FromArgb(99,225,202):Color.FromArgb(10,112,96);BackColor=bg;
        foreach(Control c in new Control[]{title,overview,status,notice,sizes,events,trend,search,lang,mode,reload}){
            c.ForeColor=fg;c.BackColor=c is Label?bg:card;
        }
        title.Text=L("QryptPath  /  Inventaire cryptographique","QryptPath  /  Cryptographic inventory");
        lang.Text=en?"FR":"EN";mode.Text=dark?L("Mode clair","Light mode"):L("Mode sombre","Dark mode");reload.Text=L("Actualiser","Refresh");
        if(data!=null){
            var s=D(data["scheduler"]);var a=D(data["anomalies"]);string state=V(s,"state");
            if(!en){switch(state){case "Ready":state="Prêt";break;case "Running":state="En cours";break;case "Queued":state="En attente";break;case "Disabled":state="Désactivé";break;default:state="Indisponible";break;}}
            overview.Text=V(data,"unique")+L(" certificats   ·   "," certificates   ·   ")+V(data,"expired")+L(" expirés   ·   "," expired   ·   ")+V(data,"soon")+L(" sous 30 j   ·   "," within 30d   ·   ")+V(data,"pq_review")+L(" à examiner pour PQ"," to review for PQ");
            status.Text=stale?L("Lecture indisponible. Dernier résultat affiché ; état actuel non vérifié.","Read unavailable. Previous data shown; current state unverified."):
                  L("Gén. ","Gen. ")+V(data,"latest_sequence")+" · "+T(data,"last")+"   |   "+state+L("   ·   Prochaine : ","   ·   Next: ")+T(s,"next_utc");
            notice.Text=L("Signatures historiques : ","Legacy signatures: ")+V(a,"legacy_signature")+"   |   RSA < 2048 : "+V(a,"rsa_lt_2048")+L("   |   Séries atypiques : ","   |   Atypical serials: ")+V(a,"atypical_serial_observed")+
                L("\r\nExpiration ≠ vulnérabilité prouvée. Prioriser la migration post-quantique selon l’usage réel.","\r\nExpiration is not proof of vulnerability. Prioritize post-quantum migration by real usage.");
        }else status.Text=stale?L("Registre non lisible. Aucune donnée modifiée.","Unable to read inventory. No records changed."):L("Lecture du registre authentifié…","Reading authenticated inventory…");
        Groups();events.BeginUpdate();events.Clear();
        foreach(string col in new[]{L("Génération","Generation"),L("Date UTC","UTC time"),L("Résultat","Result"),L("Ajouts","Added"),L("Non revus","Not reobserved")})events.Columns.Add(col,col==L("Date UTC","UTC time")?235:130);
        if(data!=null){var rows=A(data,"history");for(int i=rows.Count-1;i>=0;i--){var r=D(rows[i]);events.Items.Add(new ListViewItem(new[]{V(r,"sequence"),T(r,"observed_utc"),(bool)r["complete"]?L("Complet","Complete"):L("Incomplet","Incomplete"),V(r,"added"),V(r,"not_reobserved")}));}}
        events.EndUpdate();trend.Invalidate();UpdateWorkspace();
    }
    void Groups(){
        sizes.BeginUpdate();sizes.Clear();
        sizes.Columns.Add(L("Algorithme","Algorithm"),185);sizes.Columns.Add(L("Taille (bits)","Key size (bits)"),125);sizes.Columns.Add(L("Observations","Observations"),130);sizes.Columns.Add(L("Migration PQ","PQ migration"),200);
        if(data!=null)foreach(var o in A(data,"groups")){var r=D(o);string a=V(r,"algorithm"), b=V(r,"bits");if(!MatchesGroup(search.Text,a,b,(bool)r["pq_review"]))continue;sizes.Items.Add(new ListViewItem(new[]{a,b,V(r,"count"),(bool)r["pq_review"]?L("À examiner","Review required"):"—"}));}
        sizes.EndUpdate();
    }
    void Plot(Graphics g){
        g.Clear(card);
        using(var pen=new Pen(accent))using(var text=new SolidBrush(fg))using(var plus=new SolidBrush(accent))using(var minus=new SolidBrush(Color.FromArgb(224,151,89))){
            g.DrawString(L("Tendance  ·  ajouts / non réobservés","Change history  ·  added / not reobserved"),Font,text,11,8);
            if(data==null)return;
            var h=A(data,"history");int max=1;
            foreach(var o in h){var r=D(o);max=Math.Max(max,Math.Max(Convert.ToInt32(r["added"]),Convert.ToInt32(r["not_reobserved"])));}
            int w=(trend.Width-30)/Math.Max(1,h.Count);if(w<=4)return;
            g.DrawLine(pen,14,78,trend.Width-14,78);
            for(int i=0;i<h.Count;i++){var r=D(h[i]);int x=14+w*i;if((bool)r["complete"]){
                float a=38f*Convert.ToInt32(r["added"])/max,b=38f*Convert.ToInt32(r["not_reobserved"])/max;
                if(a>0)g.FillRectangle(plus,x,78-a,Math.Max(2,w/6),a);if(b>0)g.FillRectangle(minus,x+w/4,78-b,Math.Max(2,w/6),b);
            }g.DrawString(V(r,"sequence"),Font,text,x,83);}
        }
    }
    [STAThread]static int Main(string[] args){
#if QRYPTPATH_INSTALLER_R7
        IDisposable updateLease;
        try {updateLease=UpdateAdmission.Lease(UpdateAdmission.ApplicationRoot(),false,false);}
        catch(System.IO.IOException){return 6;}
        catch(UnauthorizedAccessException){return 6;}
        using(updateLease){
            if(args.Length==1&&args[0]=="--lab-gate-probe")
                return 0; // Admission was checked above; probe does not start the window.
#endif
        if(args.Length!=0&&(args.Length!=2||(args[0]!="--smoke"&&args[0]!="--observe")||File.Exists(args[1])))return 3;
        bool fresh;using(var m=new Mutex(true,@"Local\QryptPath-Dashboard-R6",out fresh)){
            if(!fresh)return 5;
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new Dashboard(args.Length==2?args[1]:null,args.Length==2&&args[0]=="--observe"));return 0;
        }
#if QRYPTPATH_INSTALLER_R7
        }
#endif
    }
}
