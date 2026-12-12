using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Windows.Forms;

sealed partial class Dashboard {
    readonly TableLayoutPanel statBand=new TableLayoutPanel();
    readonly TableLayoutPanel scheduleBand=new TableLayoutPanel();
    readonly TableLayoutPanel[] statCards=new TableLayoutPanel[4];
    readonly Label[] values=new Label[4], labels=new Label[4];
    readonly Label scheduleTitle=new Label(), scheduleWhen=new Label(), scheduleProcess=new Label(), scheduleNote=new Label();
    sealed class ScheduleView {
        public bool Details;
        public string State, NextUtc, LastUtc, Error;
        public bool? Running;
        public int? Interval;
        public long? Exit;
        public double? Elapsed;
    }
    void InitializeSummary(){
        statBand.ColumnCount=4;statBand.ColumnStyles.Clear();
        statBand.BackColor=bg;
        for(int i=0;i<4;i++){
            statBand.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,25));
            var box=new TableLayoutPanel {Dock=DockStyle.Fill,Margin=new Padding(i==0?0:5,3,i==3?0:5,7),Padding=new Padding(9,5,9,4),RowCount=2,ColumnCount=1};
            box.RowStyles.Add(new RowStyle(SizeType.Absolute,27));
            box.RowStyles.Add(new RowStyle(SizeType.Percent,100));
            var caption=new Label{Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,AutoEllipsis=true,Margin=new Padding(0),Font=new Font("Segoe UI",9,FontStyle.Bold)};
            var value=new Label{Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,AutoEllipsis=true,Margin=new Padding(0),Font=new Font("Segoe UI",21,FontStyle.Bold)};
            values[i]=value;labels[i]=caption;statCards[i]=box;
            box.Controls.Add(caption,0,0);box.Controls.Add(value,0,1);statBand.Controls.Add(box,i,0);
        }
        scheduleBand.ColumnCount=1;scheduleBand.RowCount=4;scheduleBand.Padding=new Padding(10,4,10,4);scheduleBand.Margin=new Padding(0,0,0,7);
        scheduleBand.RowStyles.Add(new RowStyle(SizeType.Absolute,21));
        scheduleBand.RowStyles.Add(new RowStyle(SizeType.Absolute,23));
        scheduleBand.RowStyles.Add(new RowStyle(SizeType.Absolute,23));
        scheduleBand.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        scheduleTitle.Font=new Font("Segoe UI",10,FontStyle.Bold);
        int row=0;
        foreach(var label in new[]{scheduleTitle,scheduleWhen,scheduleProcess,scheduleNote}){
            label.Dock=DockStyle.Fill;label.AutoEllipsis=true;label.UseMnemonic=false;label.Margin=new Padding(0);
            scheduleBand.Controls.Add(label,0,row++);
        }
    }
    static object Maybe(Dictionary<string,object> model,string key){
        object value;return model!=null&&model.TryGetValue(key,out value)?value:null;
    }
    static int? SafeInt(object x,int low,int high){
        if(x is int){int n=(int)x;if(n>=low&&n<=high)return n;}
        if(x is long){long n=(long)x;if(n>=low&&n<=high)return (int)n;}
        return null;
    }
    static int? IntervalMinutes(object x){int? n=SafeInt(x,30,1440);return n==30||n==60||n==1440?n:null;}
    static long? ExitCode(object x){
        long n=x is int?(int)x:(x is long?(long)x:long.MinValue);
        if(n<int.MinValue||n>uint.MaxValue)return null;
        return n;
    }
    static double? Duration(object x){
        if(!(x is int)&&!(x is long)&&!(x is decimal)&&!(x is double))return null;
        double n=Convert.ToDouble(x,CultureInfo.InvariantCulture);
        return !Double.IsNaN(n)&&!Double.IsInfinity(n)&&n>=0&&n<=86400000?n:(double?)null;
    }
    static string DisplayUtc(object x){
        string s=x as string;if(String.IsNullOrEmpty(s)||s.Length>50)return null;
        // An unqualified timestamp would be interpreted as local time, so refuse it.
        if(!s.EndsWith("Z",StringComparison.OrdinalIgnoreCase)&&
            !(s.Length>=6&&s[s.Length-3]==':'&&(s[s.Length-6]=='+'||s[s.Length-6]=='-')))return null;
        DateTimeOffset d;
        return DateTimeOffset.TryParse(s,CultureInfo.InvariantCulture,DateTimeStyles.None,out d)
          ?d.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'",CultureInfo.InvariantCulture):null;
    }
    static string StateToken(object value){
        string s=value as string;if(s==null||s.Length>24)return null;
        switch(s.ToLowerInvariant()){
             case "ready":case "running":case "disabled":case "queued":case "unavailable":
             case "not_configured":case "ownership_mismatch":return s.ToLowerInvariant();
             default:return null;
        }
    }
    static string ErrorToken(object value){
        string s=value as string;if(String.IsNullOrEmpty(s)||s.Length>32)return null;
        switch(s.ToLowerInvariant()){
            case "collection_incomplete":case "collector_failed":case "receipt_invalid":case "status_unavailable":return s.ToLowerInvariant();
            default:return "other";
        }
    }
    static ScheduleView GetSchedule(Dictionary<string,object> model){
        var details=Maybe(model,"schedule_details") as Dictionary<string,object>;
        var legacy=Maybe(model,"scheduler") as Dictionary<string,object>;
        if(details==null)return new ScheduleView{State=StateToken(Maybe(legacy,"state")),NextUtc=DisplayUtc(Maybe(legacy,"next_utc"))};
        object running=Maybe(details,"running");
        // Do not fill holes in a newer record from a different scheduler.
        return new ScheduleView{Details=true,State=StateToken(Maybe(details,"state")),
            LastUtc=DisplayUtc(Maybe(details,"last_collection_utc")), NextUtc=DisplayUtc(Maybe(details,"next_utc")),
            Interval=IntervalMinutes(Maybe(details,"interval_minutes")),Exit=ExitCode(Maybe(details,"exit_code")),
            Elapsed=Duration(Maybe(details,"elapsed_ms")),Error=ErrorToken(Maybe(details,"error_category")),
            Running=running is bool?(bool?)running:null};
    }
    string SchedState(ScheduleView s){
        switch(s.State){
            case "ready":return L("Prêt","Ready"); case "running":return L("En cours","Running");
            case "disabled":return L("Désactivé","Disabled");case "queued":return L("En attente","Queued");
            case "not_configured":return L("Non configuré","Not configured");case "ownership_mismatch":return L("Propriétaire non concordant","Ownership mismatch");
            case "unavailable":return L("Indisponible","Unavailable");
            default:return L("Non renseigné","Not reported");
        }
    }
    string SchedError(string e){
        switch(e){
            case "collection_incomplete":return L("Collecte incomplète","Incomplete collection");
            case "collector_failed":return L("Échec du collecteur","Collector failed");
            case "receipt_invalid":return L("Reçu invalide","Invalid receipt");
            case "status_unavailable":return L("État indisponible","Status unavailable");
            case "other":return L("Non classée","Unclassified");
            default:return "—";
        }
    }
    static string Metric(object x){
        int? n=SafeInt(x,0,4096);
        return n.HasValue?n.Value.ToString(CultureInfo.InvariantCulture):"—";
    }
    void RenderSummary(){
        string[] names={L("Certificats observés","Observed certificates"),L("Expirés","Expired"),L("Échéance ≤ 30 jours","Expire in ≤ 30 days"),L("Revue post-quantique","Post-quantum review")};
        string[] keys={"unique","expired","soon","pq_review"};
        Color secondary=dark?Color.FromArgb(185,204,221):Color.FromArgb(64,85,98);
        statBand.BackColor=bg;scheduleBand.BackColor=card;
        for(int i=0;i<values.Length;i++){
            statCards[i].BackColor=card;labels[i].ForeColor=secondary;values[i].ForeColor=i==0?accent:fg;
            labels[i].Text=names[i];values[i].Text=Metric(Maybe(data,keys[i]));
            statCards[i].AccessibleName=names[i];values[i].AccessibleName=names[i]+": "+values[i].Text;
        }
        scheduleTitle.ForeColor=accent;scheduleWhen.ForeColor=scheduleProcess.ForeColor=scheduleNote.ForeColor=secondary;
        var s=GetSchedule(stale?null:data);
        if(data!=null&&!stale)status.Text=L("Registre authentifié  ·  Génération ","Authenticated ledger  ·  Generation ")+V(data,"latest_sequence")+"  ·  "+T(data,"last");
        scheduleTitle.Text=L("PLANIFICATEUR  ·  ","SCHEDULER  ·  ")+SchedState(s);
        scheduleWhen.Text=L("Dernière collecte : ","Last collection: ")+(s.LastUtc??"—")+L("   |   Prochaine : ","   |   Next: ")+(s.NextUtc??"—");
        scheduleProcess.Text=L("Cadence : ","Interval: ")+(s.Interval.HasValue?s.Interval.Value.ToString(CultureInfo.InvariantCulture)+" min":"—")+
            L("   |   Code : ","   |   Exit: ")+(s.Exit.HasValue?s.Exit.Value.ToString(CultureInfo.InvariantCulture):"—")+
            L("   |   Durée : ","   |   Duration: ")+(s.Elapsed.HasValue?s.Elapsed.Value.ToString("0.###",CultureInfo.InvariantCulture)+" ms":"—");
        scheduleNote.Text=s.Details
            ? L("Collecte en cours : ","Collection running: ")+(s.Running.HasValue?(s.Running.Value?L("Oui","Yes"):L("Non","No")):"—")+
              L("   |   Catégorie d’erreur : ","   |   Error category: ")+SchedError(s.Error)
            : L("Informations techniques détaillées non fournies.","Detailed technical information not provided.");
        scheduleBand.AccessibleName=L("Données du planificateur","Scheduler information");
    }
    static string PublicVersion(object value){
        string s=value as string;
        if(s==null||s.Length>100)return null;
        return Regex.IsMatch(s,@"\A(?:(?:OpenSSH|OpenSSL|LibreSSL|BoringSSL|Python|cryptography|SQLite)[_ A-Za-z-]{0,35})?[0-9][0-9A-Za-z._, +():-]{0,68}\z")?s:null;
    }
    static string CapabilityToken(object value){
        string s=value as string;
        return s!=null&&s.Length<=100&&Regex.IsMatch(s,@"\A[a-zA-Z0-9_.@+-]{1,100}\z")?s:null;
    }
    static List<string> CapabilityList(object x){
        var r=new List<string>();
        var seq=x as ArrayList;if(seq==null||seq.Count>4096)return r;
        foreach(object item in seq){
            var name=CapabilityToken(item)??CapabilityToken(Maybe(item as Dictionary<string,object>,"name"));
            if(name!=null&&r.Count<24&&!r.Contains(name))r.Add(name);
        }
        return r;
    }
    string Line(string label,string info){return label+": "+(info??"—");}
    string CapabilitySummary(object x){
        int? count=SafeInt(x,0,4096);
        if(count.HasValue)return count.Value.ToString(CultureInfo.InvariantCulture);
        var list=CapabilityList(x);
        if(list.Count==0){
            var seq=x as ArrayList;
            return seq!=null&&seq.Count==0?"0":null;
        }
        int limit=Math.Min(5,list.Count);
        return String.Join(", ",list.GetRange(0,limit).ToArray())+
            (list.Count>limit||((ArrayList)x).Count>list.Count?" …":"");
    }
    string CryptoDetails(int area,string unavailable){
        if(area==4){
            var actual=Maybe(stale?null:data,"tls_loopback_verified") as System.Collections.IList;
            string historical=null;
            if(actual==null||actual.Count==0){
                var memo=Maybe(stale?null:data,"last_tls_loopback") as Dictionary<string,object>;
                string stamp=Maybe(memo,"observed_utc") as string;
                DateTimeOffset readAt;
                if(Object.Equals(Maybe(memo,"not_reobserved"),true)&&stamp!=null&&
                   DateTimeOffset.TryParse(stamp,CultureInfo.InvariantCulture,DateTimeStyles.None,out readAt)){
                    actual=Maybe(memo,"observations") as System.Collections.IList;
                    historical=L("Dernier relev\u00e9 TLS en boucle locale, non remesur\u00e9 : ",
                                 "Previous loopback TLS observation, not measured again: ")+
                               readAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss",CultureInfo.InvariantCulture)+" UTC";
                }
            }
            if(actual!=null&&actual.Count>0&&actual.Count<=2){
                string result=(historical??L("N\u00e9gociations v\u00e9rifi\u00e9es, laboratoire en boucle locale :","Verified negotiations, loopback laboratory:"))+"\r\n";
                foreach(var o in actual){
                    var row=o as Dictionary<string,object>;
                    if(row==null)continue;
                    string protocol=Maybe(row,"protocol") as string, suite=Maybe(row,"cipher_suite") as string;
                    if((protocol=="TLSv1.2"||protocol=="TLSv1.3")&&suite!=null&&System.Text.RegularExpressions.Regex.IsMatch(suite,@"^[A-Za-z0-9_-]{1,80}$"))
                        result+="\r\n"+protocol+"  ·  "+suite+"  ·  "+L("Certificats dans la chaîne : ","Certificates in verified chain: ")+Convert.ToString(Maybe(row,"verified_chain_length"),CultureInfo.InvariantCulture);
                }
                return result+"\r\n\r\n"+L("Ne s'applique pas aux services distants ni aux configurations TLS du PC.","Does not apply to remote services or this PC's TLS configurations.");
            }
            return unavailable+"\r\n\r\n"+L("Une capacité locale n'est pas une négociation observée.","A local capability is not an observed negotiation.");
        }
        string key=area==3?"ssh":area==5?"openssl":area==6?"schannel":"libraries";
        var all=Maybe(stale?null:data,"crypto_observations") as Dictionary<string,object>;
        if(!Object.Equals(Maybe(all,"schema"),"qryptpath-local-crypto-observations-r7"))return unavailable;
        var part=Maybe(all,key) as Dictionary<string,object>;
        var state=Maybe(part,"state") as string;
        if(state==null||!(state=="ok"||state=="observed"||state=="partial"||state=="qualified"))return unavailable;
        string intro=(state=="partial"?L("OBSERVATION PARTIELLE","PARTIAL OBSERVATION"):L("OBSERVATION LOCALE","LOCAL OBSERVATION"))+"\r\n\r\n";
        switch(area){
            case 3:
                var fields=Maybe(part,"capabilities") as Dictionary<string,object>;
                return intro+Line(L("Version du client","Client version"),PublicVersion(Maybe(part,"version")))+"\r\n"+
                    Line(L("Échanges de clés","Key exchanges"),CapabilitySummary(Maybe(fields,"key_exchange")))+"\r\n"+
                    Line(L("Types de clé","Key types"),CapabilitySummary(Maybe(fields,"key_types")))+"\r\n"+
                    Line(L("Chiffrements","Ciphers"),CapabilitySummary(Maybe(fields,"ciphers")))+"\r\n"+
                    Line(L("Codes d’authentification","Authentication codes"),CapabilitySummary(Maybe(fields,"macs")))+"\r\n"+
                    Line(L("Signatures","Signatures"),CapabilitySummary(Maybe(fields,"signatures")))+"\r\n\r\n"+
                    L("Capacités du client, pas des algorithmes effectivement négociés. Aucune clé privée lue.",
                      "Client capabilities, not negotiated algorithms. No private keys read.");
            case 5:
                return intro+Line(L("TLS de Python","Python TLS"),PublicVersion(Maybe(part,"python_tls")))+"\r\n"+
                    Line(L("Moteur cryptographique","Crypto backend"),PublicVersion(Maybe(part,"crypto_backend")))+"\r\n\r\n"+
                    L("Versions d’exécution distinctes. Elles ne démontrent pas l’usage par un service ni ses négociations TLS.",
                      "Separate runtime versions. These cannot establish service usage or TLS negotiation.");
            case 6:
                return intro+Line(L("Suites déclarées","Reported cipher suites"),CapabilitySummary(Maybe(part,"cipher_suites")))+"\r\n\r\n"+
                    L("Configuration locale, pas la négociation effective d’une connexion.",
                      "Local configuration, not actual negotiation during a connection.");
            default:
                var packages=Maybe(part,"packages") as Dictionary<string,object>;
                var rows=new List<string>();
                foreach(string name in new[]{"cryptography","cffi","pycparser","sqlite3","python"}){
                    var v=PublicVersion(Maybe(packages,name));
                    if(v!=null)rows.Add(Line(name,v));
                }
                return intro+(rows.Count==0?unavailable:String.Join("\r\n",rows.ToArray()))+"\r\n\r\n"+
                    L("Bibliothèques observées dans le runtime de l’application, pas un inventaire de toutes les applications de la machine.",
                      "Libraries observed in the application runtime, not an inventory of every application on this machine.");
        }
    }
    object ExerciseR7(){
        var fallback=GetSchedule(new Dictionary<string,object>{{"scheduler",new Dictionary<string,object>{{"state","Ready"},{"next_utc","2026-12-12T02:15:00Z"}}}});
        var mock=new Dictionary<string,object>{{"state","Running"},{"last_collection_utc","2026-12-12T02:03:00-05:00"},{"next_utc","2026-12-12T07:15:00Z"},{"interval_minutes",30},{"exit_code",(long)0},{"elapsed_ms",2034.25},{"running",true},{"error_category","collection_incomplete"}};
        var exercise=new Dictionary<string,object>{{"schedule_details",mock}};
        var s=GetSchedule(exercise);
        bool detailed=s.Details&&s.Error=="collection_incomplete"&&s.State=="running"&&s.Running==true&&s.Interval==30&&s.Exit==0&&s.Elapsed==2034.25&&s.LastUtc=="2026-12-12 07:03:00 UTC";
        mock["last_collection_utc"]="2026-12-12 02:03:00";mock["error_category"]="raw diagnostic path";mock["interval_minutes"]="15";
        s=GetSchedule(exercise);
        bool strict=s.LastUtc==null&&s.Error=="other"&&s.Interval==null&&SchedError(s.Error)!="raw diagnostic path";
        bool realCards=data!=null&&values.Length==4&&values[0].Text==Metric(Maybe(data,"unique"))&&values[1].Text==Metric(Maybe(data,"expired"))&&values[0].Text!="—";
        var unscheduled=GetSchedule(new Dictionary<string,object>{{"schedule_details",new Dictionary<string,object>{{"state","not_configured"},{"last_collection_utc","2026-12-12T07:03:00Z"}}}});
        bool separate=unscheduled.State=="not_configured"&&unscheduled.LastUtc!=null&&unscheduled.NextUtc==null&&fallback.State=="ready"&&!fallback.Details&&fallback.NextUtc!=null&&fallback.Interval==null&&fallback.LastUtc==null;
        bool controlBitmap=false;
        if(smoke!=null&&body.Width>0&&body.Height>0){
            bool savedLanguage=en,savedTheme=dark;
            try{
                en=false;dark=true;Render();body.PerformLayout();
                using(var img=new Bitmap(body.Width,body.Height)){
                    body.DrawToBitmap(img,new Rectangle(0,0,img.Width,img.Height));
                    using(var file=new FileStream(Path.ChangeExtension(smoke,"overview.png"),FileMode.CreateNew,FileAccess.Write,FileShare.None))
                        img.Save(file,System.Drawing.Imaging.ImageFormat.Png);
                }
                controlBitmap=true;
            }finally{en=savedLanguage;dark=savedTheme;Render();}
        }
        bool cryptoStrict=PublicVersion("OpenSSH_for_Windows_9.5p1")!=null&&PublicVersion("OpenSSL 3.5.5 27 Jan 2026")!=null&&PublicVersion(@"C:\Users\private")==null&&CapabilityToken("sntrup761x25519-sha512@openssh.com")!=null&&CapabilityToken("token: secret")==null;
        var realData=data;bool sectionReadout;
        try{
            data=new Dictionary<string,object>{{"crypto_observations",new Dictionary<string,object>{
                {"schema","qryptpath-local-crypto-observations-r7"},
                {"ssh",new Dictionary<string,object>{
                    {"state","observed"},{"version","9.5p1"},{"capabilities",new Dictionary<string,object>{
                        {"key_exchange",new ArrayList{"example-kex","label: hidden"}},
                        {"signatures",new ArrayList{"example-signature"}}}}}},
                {"schannel",new Dictionary<string,object>{{"state","observed"},{"cipher_suites",new ArrayList{"example-suite"}}}},
                {"openssl",new Dictionary<string,object>{{"state","observed"},{"python_tls","3.5.10"},{"crypto_backend","4.1.1"}}},
                {"libraries",new Dictionary<string,object>{{"state","observed"},{"packages",new Dictionary<string,object>{{"cryptography","51.0.1"}}}}}
            }}};
            sectionReadout=CryptoDetails(3,"unmeasured").Contains("example-kex")&&CryptoDetails(3,"unmeasured").Contains("example-signature")&&
                !CryptoDetails(3,"unmeasured").Contains("hidden")&&CryptoDetails(4,"unmeasured").StartsWith("unmeasured")&&
                CryptoDetails(5,"unmeasured").Contains("3.5.10")&&CryptoDetails(6,"unmeasured").Contains("example-suite")&&
                CryptoDetails(7,"unmeasured").Contains("51.0.1");
        }finally{data=realData;}
        return new{crypto_sections=sectionReadout,real_cards=realCards,schedule_optional=separate,schedule_fixture=detailed,malformed_rejected=strict,control_bitmap=controlBitmap,crypto_shape=cryptoStrict};
    }
}
