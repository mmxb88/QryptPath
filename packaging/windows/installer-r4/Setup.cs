using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using System.Collections.Generic;

sealed class Setup {
    static readonly string[] Allowed="runtime vendor app collector scheduler".Split(' ');
    const long Limit=128L*1024*1024;
    static string Hash(Stream s){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(s)).Replace("-","").ToLowerInvariant();}
    static string Root(bool lab){
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),lab?"QryptPath-Installer-R17-Lab":"QryptPath-Dashboard-R12");
    }
    static void RealFolder(string dir){
        if(Directory.Exists(dir)&&(File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)throw new IOException("Redirected location / Emplacement redirigé");
    }
    static string Marker(string dir){return Path.Combine(dir,".qryptpath-installer-r1");}
    static string Destination(string dir,string entry) {
        if(string.IsNullOrWhiteSpace(entry)||entry.Length>220||entry.IndexOf('\\')>=0||entry.Contains(":"))throw new IOException("Invalid path");
        var parts=entry.TrimEnd('/').Split('/');
        foreach(var part in parts)if(part=="."||part==".."||!Regex.IsMatch(part,@"^[A-Za-z0-9_. +@-]+$")||part.EndsWith(".")||part.EndsWith(" ")||
            Regex.IsMatch(part,@"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)",RegexOptions.IgnoreCase))throw new IOException("Invalid archive member");
        if(Array.IndexOf(Allowed,parts[0])<0&&(parts.Length!=1||new HashSet<string>{"QryptPath Dashboard.exe","QRYPTPATH-LICENSE.txt","SHA256SUMS","README.txt","SBOM.cdx.json"}.Contains(parts[0])==false))throw new IOException("Unexpected file");
        string p=Path.GetFullPath(Path.Combine(dir,entry.Replace('/',Path.DirectorySeparatorChar)));
        if(!p.StartsWith(dir+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new IOException("Invalid target");
        return p;
    }
    static void Install(string parent){
        RealFolder(parent); Directory.CreateDirectory(parent); RealFolder(parent);
        string dest=Path.Combine(parent,"app");
        if(Directory.Exists(dest)||File.Exists(dest))throw new IOException("Already installed / Déjà installé");
        string stage=Path.Combine(parent,"staging-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage); RealFolder(stage);
        using(var embedded=Assembly.GetExecutingAssembly().GetManifestResourceStream("R1.payload")){
            if(embedded==null||embedded.Length>Limit||Hash(embedded)!=Payload.Hash)throw new IOException("Invalid payload / Paquet invalide");
            embedded.Position=0;
            using(var z=new ZipArchive(embedded,ZipArchiveMode.Read,false)){
                if(z.Entries.Count<5||z.Entries.Count>3000)throw new IOException("Archive entry count");
                long sum=0;var paths=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach(var entry in z.Entries){
                    string p=Destination(stage,entry.FullName);
                    if(!paths.Add(p))throw new IOException("Duplicate archive member");
                    sum=checked(sum+entry.Length);if(sum>Limit)throw new IOException("Oversize archive");
                    if(entry.FullName.EndsWith("/")){Directory.CreateDirectory(p);continue;}
                    Directory.CreateDirectory(Path.GetDirectoryName(p));
                    using(var i=entry.Open())using(var o=new FileStream(p,FileMode.CreateNew,FileAccess.Write,FileShare.None)){i.CopyTo(o);o.Flush(true);}
                    if(new FileInfo(p).Length!=entry.Length)throw new IOException("Truncated payload");
                }
            }
        }
        if(!File.Exists(Path.Combine(stage,"runtime","python.exe"))||!File.Exists(Path.Combine(stage,"QryptPath Dashboard.exe")))throw new IOException("Missing components");
        File.WriteAllText(Marker(stage),Payload.Hash);
        Directory.Move(stage,dest);
    }
    static void Uninstall(string parent){
        RealFolder(parent);string dest=Path.Combine(parent,"app");RealFolder(dest);
        if(!File.Exists(Marker(dest))||File.ReadAllText(Marker(dest))!=Payload.Hash)throw new IOException("Unrecognized installation");
        foreach(var p in Process.GetProcessesByName("QryptPath Dashboard")){
            try{if(string.Equals(p.MainModule.FileName,Path.Combine(dest,"QryptPath Dashboard.exe"),StringComparison.OrdinalIgnoreCase))throw new IOException("Close the application first / Fermez l’application");}
            catch(System.ComponentModel.Win32Exception){}finally{p.Dispose();}
        }
        // Reversible retirement: preserve existing encrypted data and any local files.
        Directory.Move(dest,Path.Combine(parent,"retired-"+DateTime.UtcNow.ToString("yyyyMMddHHmmss")+"-"+Guid.NewGuid().ToString("N")));
    }
    static string[] Shortcuts(string parent,bool lab) {
        string desktop=lab?Path.Combine(parent,"links-desktop"):Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        string apps=lab?Path.Combine(parent,"links-start"):Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        if(string.IsNullOrWhiteSpace(desktop)||string.IsNullOrWhiteSpace(apps))throw new IOException("Missing shortcut folders");
        if(lab){Directory.CreateDirectory(desktop);Directory.CreateDirectory(apps);}
        return new[]{Path.Combine(desktop,"QryptPath Dashboard R12 (pilot).lnk"),Path.Combine(apps,"QryptPath Dashboard R12 (pilot).lnk")};
    }
    static void CreateLinks(string parent,bool lab){
        string target=Path.Combine(parent,"app","QryptPath Dashboard.exe");
        var links=Shortcuts(parent,lab);
        foreach(var link in links)if(File.Exists(link)||Directory.Exists(link))throw new IOException("Existing shortcut preserved");
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true));
        var done=new List<string>();
        try {
            foreach(var link in links){
                dynamic l=shell.CreateShortcut(link);
                l.TargetPath=target;l.Arguments="";l.WorkingDirectory=Path.GetDirectoryName(target);
                l.IconLocation=target+",0";l.Description="QryptPath R7 - local cryptographic inventory";
                l.Save();done.Add(link);
                dynamic read=shell.CreateShortcut(link);
                if(!String.Equals((string)read.TargetPath,target,StringComparison.OrdinalIgnoreCase)||((string)read.Arguments)!="")throw new IOException("Shortcut verification");
            }
        }catch{foreach(var link in done){try{RemoveOwnLink(shell,link,target);}catch{}}throw;}
    }
    static void RemoveOwnLink(dynamic shell,string link,string target){
        if(!File.Exists(link))return;
        dynamic l=shell.CreateShortcut(link);
        if(String.Equals((string)l.TargetPath,target,StringComparison.OrdinalIgnoreCase)&&((string)l.Arguments)=="")File.Delete(link);
    }
    static void RevokeLinks(string parent,bool lab){
        string target=Path.Combine(parent,"app","QryptPath Dashboard.exe");
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true));
        foreach(var link in Shortcuts(parent,lab))RemoveOwnLink(shell,link,target);
    }
    static void RepairLab(string parent){
        RealFolder(parent);
        string live=Path.Combine(parent,"app");
        RealFolder(live);
        if(!File.Exists(Marker(live))||File.ReadAllText(Marker(live))!=Payload.Hash)
            throw new IOException("Repair requires the same exact installed release");
        if(File.Exists(Path.Combine(parent,"scheduler-owner.json")))throw new IOException("Retire lab schedule before repair");
        if(Process.GetProcessesByName("QryptPath Dashboard").Length!=0)throw new IOException("Close dashboard before repair");
        string txn=Path.Combine(parent,"repair-"+Guid.NewGuid().ToString("N"));
        Install(txn);
        string prior=Path.Combine(txn,"previous");
        string staged=Path.Combine(txn,"app");
        if(Process.GetProcessesByName("QryptPath Dashboard").Length!=0)throw new IOException("Dashboard opened during staging");
        var pending=Path.Combine(parent,UpdateAdmission.Pending);
        using(var marker=new FileStream(pending,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
            var record=System.Text.Encoding.ASCII.GetBytes("repair:"+Payload.Hash);
            marker.Write(record,0,record.Length);marker.Flush(true);
        }
        Directory.Move(live,prior);
        try{Directory.Move(staged,live);}
        catch{
            if(!Directory.Exists(live))Directory.Move(prior,live);
            throw;
        }
        if(File.ReadAllText(Marker(live))!=Payload.Hash)throw new IOException("Repair readback failed");
        File.Delete(pending);
        // The previous tree remains under the transaction folder for recovery evidence.
    }
    static void FirstScan(string parent){
        string dest=Path.Combine(parent,"app"), py=Path.Combine(dest,"runtime","python.exe"); RealFolder(parent);RealFolder(dest);
        if(!File.Exists(Marker(dest))||File.ReadAllText(Marker(dest))!=Payload.Hash)throw new IOException("Unrecognized installation");
        var info=new ProcessStartInfo(py,"-I -B -m qryptpath.offline_inventory_portable_r1 --collect"){WorkingDirectory=dest,CreateNoWindow=true,UseShellExecute=false};
        using(var p=Process.Start(info)) {if(!p.WaitForExit(95000)){p.Kill();throw new IOException("Scan timeout");}if(p.ExitCode!=0)throw new IOException("Incomplete scan / Collecte incomplète");}
    }
    [STAThread]static int Main(string[] args) {
        bool interactive=args.Length==0||(args.Length==1&&args[0]=="--uninstall");
        bool lab=args.Length==1&&(args[0]=="--lab-install"||args[0]=="--lab-uninstall"||args[0]=="--lab-first-scan"||args[0]=="--lab-repair");
        if(!interactive&&!lab)return 2;
        bool remove=args.Length==1&&args[0].EndsWith("uninstall",StringComparison.Ordinal);
        if(interactive){
            var msg=remove?"Retirer l’application et conserver les données ? / Remove the app and keep the data?":"Installer QryptPath pour ce compte ? Paquet pilote non signé. / Install for this user? Unsigned pilot package.";
            if(MessageBox.Show(msg,"QryptPath Setup",MessageBoxButtons.YesNo,MessageBoxIcon.Information)!=DialogResult.Yes)return 3;
        }
        try {
            var root=Root(lab);
            bool scan=lab&&args[0]=="--lab-first-scan";
            bool repair=lab&&args[0]=="--lab-repair";
            bool install=!remove&&!repair&&!scan;
            if(install){
                var drive=new DriveInfo(Path.GetPathRoot(root));
                if(drive.AvailableFreeSpace<2*Limit)throw new IOException("Insufficient free space");
                RealFolder(root);Directory.CreateDirectory(root);
            }
            using(UpdateAdmission.Lease(root,!scan,install)){
                if(remove){Uninstall(root);RevokeLinks(root,lab);}
                else if(scan)FirstScan(root);
                else if(repair)RepairLab(root);
                else {Install(root);CreateLinks(root,lab);}
            }
            if(interactive&&install)FirstScan(root);
            if(interactive){
                string info=remove?"Application retirée, données conservées.":"Installation locale et premier inventaire terminés. Ouvrez QryptPath depuis le bureau ou le menu Démarrer.";
                MessageBox.Show(info,"QryptPath",MessageBoxButtons.OK,MessageBoxIcon.Information);
            }
            return 0;
        }catch(Exception ex){if(interactive)MessageBox.Show(ex.Message,"QryptPath",MessageBoxButtons.OK,MessageBoxIcon.Error);return 4;}
    }
}
