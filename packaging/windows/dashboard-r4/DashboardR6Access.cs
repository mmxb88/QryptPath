using System;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

sealed partial class Dashboard {
    protected override bool ProcessCmdKey(ref Message message,Keys key){
        return WorkspaceShortcut(key)||base.ProcessCmdKey(ref message,key);
    }
    bool WorkspaceShortcut(Keys key){
        switch(key){
            case Keys.Control|Keys.F:
                ShowSection(1);search.Focus();search.SelectAll();return true;
            case Keys.Control|Keys.E:
                ShowSection(11);if(csv.Enabled)csv.Focus();else selection[11].Focus();return true;
            case Keys.F5:Read();return true;
            case Keys.Alt|Keys.Down:
                ShowSection((active+1)%selection.Length);selection[active].Focus();return true;
            case Keys.Alt|Keys.Up:
                ShowSection((active+selection.Length-1)%selection.Length);selection[active].Focus();return true;
            case Keys.Escape:
                if(search.Focused&&search.Text.Length>0){search.Clear();return true;}return false;
            default:return false;
        }
    }
    static bool MatchesGroup(string query,string algorithm,string keyBits,bool pq){
        foreach(string raw in query.Split((char[])null,StringSplitOptions.RemoveEmptyEntries)){
            string t=raw.ToLowerInvariant();
            if(t.StartsWith("bits:",StringComparison.Ordinal)){
                int bits;string value=t.Substring(5);
                if(!int.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out bits)||bits<=0||
                   keyBits!=bits.ToString(CultureInfo.InvariantCulture))return false;
            } else if(t.StartsWith("pq:",StringComparison.Ordinal)){
                string value=t.Substring(3);
                if(value=="oui"||value=="yes"){if(!pq)return false;}
                else if(value=="non"||value=="no"){if(pq)return false;}
                else return false;
            } else if((algorithm+" "+keyBits).IndexOf(t,StringComparison.OrdinalIgnoreCase)<0)return false;
        }
        return true;
    }
    static int Count(object value,int max){
        if(!(value is int)||(int)value<0||(int)value>max)throw new InvalidDataException("report count");
        return (int)value;
    }
    void ValidateReportModel(){
        if(data==null||stale)throw new InvalidDataException("report unavailable");
        int total=Count(data["unique"],4096);
        if(Count(data["expired"],total)+Count(data["soon"],total)>total||Count(data["pq_review"],total)>total||
           Count(data["incomplete"],256)>256||Utc(V(data,"last"))==null)throw new InvalidDataException("report totals");
        int seen=0,pqCount=0,previous=0;
        foreach(object item in A(data,"groups")){
            var r=D(item);string algebra=r["algorithm"] as string;
            if(algebra==null||!Regex.IsMatch(algebra,@"\A[A-Za-z0-9/_\-. ]{1,50}\z")||!(r["pq_review"] is bool))throw new InvalidDataException("report group");
            if(r["bits"]!=null && Count(r["bits"],65536)==0)throw new InvalidDataException("report key size");
            int n=Count(r["count"],total);
            if(n==0)throw new InvalidDataException("report empty group");
            seen=checked(seen+n);if((bool)r["pq_review"])pqCount=checked(pqCount+n);
        }
        if(seen!=total||pqCount!=(int)data["pq_review"])throw new InvalidDataException("report grouping mismatch");
        foreach(object item in A(data,"history")){
            var r=D(item);int n=Count(r["sequence"],int.MaxValue);
            if(n<=previous||Utc(V(r,"observed_utc"))==null||!(r["complete"] is bool))throw new InvalidDataException("report chronology");
            foreach(string key in new[]{"added","not_reobserved"}){
                if(r[key]!=null){Count(r[key],4096);if(!(bool)r["complete"])throw new InvalidDataException("partial comparison");}
            }
            previous=n;
        }
    }
    static void SaveNewReport(string dest,string payload){SaveNewReport(dest,new UTF8Encoding(false,true).GetBytes(payload),256*1024);}
    static void SaveNewReport(string dest,byte[] bytes,int limit){
        string path=Path.GetFullPath(dest),dir=Path.GetDirectoryName(path);
        string temp=Path.Combine(dir,".qryptpath-"+Guid.NewGuid().ToString("N")+".tmp");bool owned=false;
        try {
            if(bytes.Length>limit)throw new InvalidDataException("report too large");
            using(var stream=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                owned=true;stream.Write(bytes,0,bytes.Length);stream.Flush(true);
            }
            // Windows File.Move does not replace existing files, including competing writers.
            File.Move(temp,path);owned=false;
        } finally {
            if(owned){
                try{File.Delete(temp);}catch(IOException){}catch(UnauthorizedAccessException){}
            }
        }
    }
    object ExerciseR6(){
        bool keyboard=WorkspaceShortcut(Keys.Control|Keys.F)&&active==1&&search.Visible&&WorkspaceShortcut(Keys.Alt|Keys.Down)&&active==2
            &&WorkspaceShortcut(Keys.Alt|Keys.Up)&&active==1&&WorkspaceShortcut(Keys.Control|Keys.E)&&active==11;
        bool accessibility=selection[11].AccessibleName==Section(11)&&selection[11].AccessibleDescription.Length>0&&!String.IsNullOrEmpty(sizes.AccessibleName);
        bool filters=MatchesGroup("rsa bits:2048 pq:yes","RSA","2048",true)&&!MatchesGroup("rsa bits:1024","RSA","2048",true)
            &&MatchesGroup("PQ:NON","Other","—",false)&&!MatchesGroup("bits:invalide","RSA","2048",true)&&!MatchesGroup("pq:","RSA","2048",true);
        bool save=false,noOverwrite=false,escaping=(CsvCell("=1+1")=="\"'=1+1\""&&H("<script>")=="&lt;script&gt;");
        bool schema=false;
        var d=Path.Combine(Path.GetTempPath(),"qryptpath-r6-smoke-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);var p=Path.Combine(d,"local-test.json");
        try{
            const string synthetic="{\"synthetic\":true}";
            SaveNewReport(p,synthetic);
            save=File.ReadAllText(p,Encoding.UTF8)==synthetic;
            try{SaveNewReport(p,"not permitted");}catch(IOException){noOverwrite=File.ReadAllText(p,Encoding.UTF8)==synthetic&&Directory.GetFiles(d).Length==1;}
            if(data!=null&&!stale){var r=Report("json");schema=r.Contains("observed_utc")&&!r.Contains("sha256")&&Report("html").Contains("default-src 'none'");}
        } finally {
            if(File.Exists(p))File.Delete(p);
            Directory.Delete(d,false);
        }
        ShowSection(0);var r7=ExerciseR7();var r8=ExerciseR8();return new{r8=r8,r7=r7,keyboard=keyboard,accessibility=accessibility,filter_cases=filters,schema=schema,save=save,no_overwrite=noOverwrite,escaping=escaping};
    }
}
