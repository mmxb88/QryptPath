using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Automation;

static class NativeDialogLab {
    delegate bool EnumWindow(IntPtr hwnd,IntPtr param);
    [DllImport("user32.dll")]static extern bool EnumWindows(EnumWindow callback,IntPtr param);
    [DllImport("user32.dll")]static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint id);
    [DllImport("user32.dll")]static extern IntPtr GetWindow(IntPtr hwnd,uint relation);
    [DllImport("user32.dll")]static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]static extern int GetWindowText(IntPtr hwnd,StringBuilder text,int n);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]static extern int GetClassName(IntPtr hwnd,StringBuilder text,int n);
    [DllImport("user32.dll",SetLastError=true)]static extern bool PostMessage(IntPtr hwnd,uint message,IntPtr wparam,IntPtr lparam);
    static Condition Eq(AutomationProperty p,object v){return new PropertyCondition(p,v);}
    static string Label(string value){return (value??"").Replace('\u2019','\'').Replace('\u2018','\'').Trim();}
    static string Title(IntPtr hwnd){var b=new StringBuilder(200);GetWindowText(hwnd,b,b.Capacity);return Label(b.ToString());}
    static string WindowClass(IntPtr hwnd){var b=new StringBuilder(80);GetClassName(hwnd,b,b.Capacity);return b.ToString();}
    static bool Named(string name,params string[] accepted){foreach(string a in accepted)if(String.Equals(Label(name),Label(a),StringComparison.OrdinalIgnoreCase))return true;return false;}
    static void DebugWindows(int pid,IntPtr owner){
        EnumWindows(delegate(IntPtr h,IntPtr unused){
            uint id;GetWindowThreadProcessId(h,out id);
            if(id==(uint)pid&&IsWindowVisible(h))
                Console.Error.WriteLine("R9 scoped-window class="+WindowClass(h)+", owned="+Owns(h,owner)+", label="+Title(h));
            return true;
        },IntPtr.Zero);
    }
    static bool Owns(IntPtr window,IntPtr owner){
        if(owner==IntPtr.Zero)return true;
        IntPtr ancestor=GetWindow(window,4);
        for(int i=0;i<6&&ancestor!=IntPtr.Zero;i++,ancestor=GetWindow(ancestor,4))if(ancestor==owner)return true;
        return false;
    }
    static IntPtr FindWindow(int pid,IntPtr owner,params string[] labels){
        IntPtr found=IntPtr.Zero;
        EnumWindows(delegate(IntPtr h,IntPtr unused){
            uint id;GetWindowThreadProcessId(h,out id);
            if(id!=(uint)pid||!IsWindowVisible(h)||h==owner||!Owns(h,owner))return true;
            if(owner!=IntPtr.Zero&&WindowClass(h)!="#32770")return true;
            if(!Named(Title(h),labels))return true;
            found=h;return false;
        },IntPtr.Zero);
        return found;
    }
    static void Wait(Func<bool> test,string stage,int seconds=12){
        var timer=Stopwatch.StartNew();
        do{try{if(test())return;}catch(ElementNotAvailableException){}Thread.Sleep(125);}while(timer.Elapsed.TotalSeconds<seconds);
        throw new InvalidOperationException(stage);
    }
    static IntPtr Window(int pid,IntPtr owner,string stage,params string[] labels){
        IntPtr handle=IntPtr.Zero;
        try{Wait(()=>{handle=FindWindow(pid,owner,labels);return handle!=IntPtr.Zero;},stage);}catch(InvalidOperationException){DebugWindows(pid,owner);throw;}
        return handle;
    }
    static AutomationElement Child(IntPtr root,int pid,Predicate<AutomationElement> expected,string stage,ControlType kind=null){
        AutomationElement a=null;
        Wait(()=>{
            var w=AutomationElement.FromHandle(root);
            Condition c=kind==null?Eq(AutomationElement.ProcessIdProperty,pid):
                new AndCondition(Eq(AutomationElement.ProcessIdProperty,pid),Eq(AutomationElement.ControlTypeProperty,kind));
            foreach(AutomationElement e in w.FindAll(TreeScope.Descendants,c))
                if(e.Current.IsEnabled&&expected(e)){a=e;return true;}
            return false;
        },stage);
        return a;
    }
    static void Invoke(AutomationElement e,int pid){
        var c=e.Current;
        if(c.ProcessId!=pid||c.ControlType!=ControlType.Button||c.IsOffscreen)throw new InvalidOperationException("foreign/hidden button");
        var hwnd=new IntPtr(c.NativeWindowHandle);uint actual;
        if(hwnd!=IntPtr.Zero&&GetWindowThreadProcessId(hwnd,out actual)!=0&&actual==(uint)pid&&IsWindowVisible(hwnd)){
            string cls=WindowClass(hwnd);
            if(cls=="Button"||cls.StartsWith("WindowsForms10.BUTTON.",StringComparison.OrdinalIgnoreCase)){
                Console.WriteLine("R9 native targeted button "+c.Name);
                if(!PostMessage(hwnd,0x00f5,IntPtr.Zero,IntPtr.Zero))throw new InvalidOperationException("button message refused");
                return;
            }
        }
        object raw;
        if(!e.TryGetCurrentPattern(InvokePattern.Pattern,out raw))throw new InvalidOperationException("invoke pattern absent");
        Console.WriteLine("R9 UIA targeted button "+c.Name);
        ThreadPool.QueueUserWorkItem(delegate{try{((InvokePattern)raw).Invoke();}catch(Exception e2){Console.Error.WriteLine("R9 invoke exception "+e2.GetType().Name);}});
    }
    static AutomationElement Button(IntPtr window,int pid,string id,string stage,params string[] labels){
        return Child(window,pid,e=>(id!=null&&e.Current.AutomationId==id)||Named(e.Current.Name,labels),stage,ControlType.Button);
    }
    static IntPtr SaveWindow(int pid,IntPtr app){return Window(pid,app,"save dialog absent","Enregistrer sous","Save As","Save as");}
    static void Closed(int pid,IntPtr owner,string stage,params string[] titles){
        Wait(()=>FindWindow(pid,owner,titles)==IntPtr.Zero,stage);
    }
    static void ConfirmCbom(int pid,IntPtr app,bool grant){
        Invoke(Button(app,pid,null,"CBOM button absent","Exporter CBOM CycloneDX 1.6","Export CycloneDX 1.6 CBOM","CBOM 1.6"),pid);
        var consent=Window(pid,app,"consent dialog absent","Confirmer l'export local","Confirm local export");
        Invoke(grant?Button(consent,pid,"1","approve button absent","OK"):Button(consent,pid,"2","reject button absent","Annuler","Cancel"),pid);
        Closed(pid,app,"consent remained open","Confirmer l'export local","Confirm local export");
    }
    static void Save(int pid,IntPtr app,string path){
        var dlg=SaveWindow(pid,app);
        var edit=Child(dlg,pid,e=>(e.Current.AutomationId=="1001"||Named(e.Current.Name,"Nom du fichier :","Nom du fichier:","File name:","File name"))&&e.TryGetCurrentPattern(ValuePattern.Pattern,out _dummy),
            "filename input absent",ControlType.Edit);
        if(edit.Current.ProcessId!=pid)throw new InvalidOperationException("foreign edit");
        ((ValuePattern)edit.GetCurrentPattern(ValuePattern.Pattern)).SetValue(path);
        Invoke(Button(dlg,pid,"1","save button absent","Enregistrer","Save"),pid);
        Closed(pid,app,"save dialog remained open","Enregistrer sous","Save As");
    }
    static object _dummy;
    static void Pdf(int pid,IntPtr app){Invoke(Button(app,pid,null,"PDF button absent","Exporter le rapport PDF","Export PDF report","PDF"),pid);}
    static bool ReadyFile(string path){return File.Exists(path)&&new FileInfo(path).Length>100;}
    static string Read(string p){return File.ReadAllText(p,Encoding.UTF8);}
    static void CanceledPlan(int pid,IntPtr app,bool accept){
        Invoke(Button(app,pid,null,"PQ plan button absent","Plan PQ","PQ plan","Exporter le plan post-quantique","Export post-quantum review plan"),pid);
        var dlg=Window(pid,app,"plan consent absent","Confirmer la création du plan","Confirm plan export");
        Invoke(accept?Button(dlg,pid,"1","approve button absent","OK"):Button(dlg,pid,"2","reject button absent","Annuler","Cancel"),pid);
        Closed(pid,app,"plan consent remained open","Confirmer la création du plan","Confirm plan export");
    }
    static int PlanAndSummaries(int pid,IntPtr app,string folder){
        CanceledPlan(pid,app,false);
        if(FindWindow(pid,app,"Enregistrer sous","Save As")!=IntPtr.Zero||Directory.GetFileSystemEntries(folder).Length!=0)
            throw new InvalidOperationException("canceled plan published files");
        Console.WriteLine("R9 PLAN_CONSENT_CANCEL_PASS");
        CanceledPlan(pid,app,true);
        string plan=Path.Combine(folder,"plan-from-ui.json");
        Save(pid,app,plan);
        Wait(()=>ReadyFile(plan),"plan not published",25);
        if(!Read(plan).Contains("qryptpath-pq-inventory-plan-r9"))throw new InvalidOperationException("plan format");
        Console.WriteLine("R9 PLAN_NATIVE_SAVE_PASS");
        foreach(string kind in new[]{"CSV","JSON","HTML"}){
            string path=Path.Combine(folder,"summary-from-ui."+kind.ToLowerInvariant());
            Invoke(Button(app,pid,null,"summary button absent",kind),pid);
            Save(pid,app,path);Wait(()=>ReadyFile(path),"summary not published",12);
            string actual=Read(path);
            if((kind=="CSV"&&!actual.StartsWith("algorithm,key_bits,observations,pq_review",StringComparison.Ordinal))||
                (kind=="JSON"&&!actual.Contains("\"observed_utc\""))||
                (kind=="HTML"&&!actual.Contains("default-src 'none'")))throw new InvalidOperationException("summary format");
            Console.WriteLine("R9 "+kind+"_NATIVE_SAVE_PASS");
        }
        if(Directory.GetFileSystemEntries(folder).Length!=4)throw new InvalidOperationException("export residue");
        return 0;
    }
    [STAThread]static int Main(string[] args){
        if((args.Length!=2&&(args.Length!=3||args[2]!="--plan"))||!File.Exists(args[0])||!Directory.Exists(args[1])||Directory.GetFileSystemEntries(args[1]).Length!=0)return 3;
        string appPath=Path.GetFullPath(args[0]),folder=Path.GetFullPath(args[1]);
        string json=Path.Combine(folder,"saved-from-ui.cbom.json"),pdf=Path.Combine(folder,"saved-from-ui.pdf"),existing=Path.Combine(folder,"untouched.pdf");
        using(var p=Process.Start(new ProcessStartInfo(appPath){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(appPath)})){
            try{
                int id=p.Id; IntPtr app=Window(id,IntPtr.Zero,"dashboard window absent","QryptPath");
                if(!String.Equals(p.MainModule.FileName,appPath,StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("wrong process");
                Invoke(Button(app,id,null,"reports tab absent","Rapports et exports","Reports and exports"),id);
                if(args.Length==3)return PlanAndSummaries(id,app,folder);
                ConfirmCbom(id,app,false);
                if(FindWindow(id,app,"Enregistrer sous","Save As")!=IntPtr.Zero||Directory.GetFileSystemEntries(folder).Length!=0)
                    throw new InvalidOperationException("cancel consent published files");
                Console.WriteLine("R9 CONSENT_CANCEL_PASS");
                ConfirmCbom(id,app,true);Save(id,app,json);
                Wait(()=>ReadyFile(json),"CBOM not published",25);
                if(!Read(json).Contains("\"CycloneDX\""))throw new InvalidOperationException("CBOM format");
                Console.WriteLine("R9 CBOM_NATIVE_SAVE_PASS");
                Pdf(id,app);
                var cancel=SaveWindow(id,app);
                Invoke(Button(cancel,id,"2","save cancel absent","Annuler","Cancel"),id);
                Closed(id,app,"save cancel did not close","Enregistrer sous","Save As");
                if(Directory.GetFileSystemEntries(folder).Length!=1)throw new InvalidOperationException("save cancel published files");
                Console.WriteLine("R9 SAVE_CANCEL_PASS");
                Pdf(id,app);Save(id,app,pdf);
                Wait(()=>ReadyFile(pdf),"PDF not published",15);
                if(!Read(pdf).StartsWith("%PDF-",StringComparison.Ordinal))throw new InvalidOperationException("PDF format");
                Console.WriteLine("R9 PDF_NATIVE_SAVE_PASS");
                const string sentinel="R9 independent overwrite refusal test";
                File.WriteAllText(existing,sentinel,Encoding.ASCII);
                Pdf(id,app);Save(id,app,existing);
                // Lab-only observation; inspect actual retained content and temporary residue
                // after the named, PID-owned Save dialog returns. The visible error label is separate.
                Thread.Sleep(500);
                if(Read(existing)!=sentinel||Directory.GetFileSystemEntries(folder).Length!=3)
                    throw new InvalidOperationException("overwrite or residue");
                Console.WriteLine("R9 NO_OVERWRITE_CONTENT_PASS");
                Console.WriteLine("R9 OVERWRITE_STATUS_TEXT_NOT_QUALIFIED");
                return 0;
            }catch(Exception e){Console.Error.WriteLine("R9 UI failed: "+e.GetType().Name+" / "+e.Message);return 5;}
            finally{if(!p.HasExited){p.CloseMainWindow();if(!p.WaitForExit(2000))p.Kill();}}
        }
    }
}
