using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

static class DesktopSetup {
    const long Limit = 128L*1024*1024;
    static StringComparison CI=StringComparison.OrdinalIgnoreCase;
    static string Hash(Stream input) {
        using(var h=SHA256.Create()) return BitConverter.ToString(h.ComputeHash(input)).Replace("-","").ToLowerInvariant();
    }
    static string Scope(string path) {
        if (!Regex.IsMatch(path,@"^[A-Za-z]:\\") || path.IndexOfAny(new char[]{'"','<','>','|','*','?'})>=0)
            throw new IOException("Ordinary local path required");
        string p=Path.GetFullPath(path);
        string q=p;
        while(q!=null) {
            if(Directory.Exists(q) && (File.GetAttributes(q)&FileAttributes.ReparsePoint)!=0)
                throw new IOException("Redirected directory refused");
            q=Path.GetDirectoryName(q);
        }
        return p;
    }
    static string Entry(string root,string name) {
        if(!Regex.IsMatch(name,@"^[A-Za-z0-9_+./-]+$"))
            throw new IOException("Bad archive path");
        string[] parts=name.TrimEnd('/').Split('/');
        if(Array.IndexOf(new[]{"runtime","vendor","app","SHA256SUMS","READY"},parts[0])<0)
            throw new IOException("Unexpected archive namespace");
        foreach(string p in parts)
            if(p=="" || p=="." || p==".." || p.EndsWith(".")
              || Regex.IsMatch(p,@"^(AUX|CON|PRN|NUL|COM[0-9]|LPT[0-9])(?:\.|$)",RegexOptions.IgnoreCase))
                throw new IOException("Unsafe archive path component");
        string result=Path.GetFullPath(Path.Combine(root,name.Replace('/',Path.DirectorySeparatorChar)));
        if(!result.StartsWith(root+Path.DirectorySeparatorChar,CI))
            throw new IOException("Archive path outside bootstrap");
        return result;
    }
    static void Expand(string root) {
        using(Stream input=Assembly.GetExecutingAssembly().GetManifestResourceStream("QryptPath.Desktop"))
        {
            if(input==null || input.Length>Limit || Hash(input)!=Pins.Archive) throw new IOException("Setup payload mismatch");
            input.Position=0;
            using(var z=new ZipArchive(input,ZipArchiveMode.Read)) {
                if(z.Entries.Count<100 || z.Entries.Count>3000) throw new IOException("Archive item limit");
                long count=0;
                var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach(var item in z.Entries) {
                    string target=Entry(root,item.FullName);
                    count=checked(count+item.Length);
                    if(!seen.Add(target) || count>Limit) throw new IOException("Payload size or collision");
                    if(item.FullName.EndsWith("/")) {Directory.CreateDirectory(target);continue;}
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    using(var src=item.Open())
                    using(var dst=new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None)) src.CopyTo(dst);
                    if(new FileInfo(target).Length!=item.Length) throw new IOException("Payload truncated");
                }
            }
        }
        using(var manifest=File.OpenRead(Path.Combine(root,"SHA256SUMS")))
            if(Hash(manifest)!=Pins.Manifest) throw new IOException("Setup manifest mismatch");
    }
    static string Q(string s) {
        if(s.Contains("\"") || s.EndsWith("\\")) throw new IOException("Ambiguous process argument");
        return "\""+s+"\"";
    }
    static int Agent(string stage,string action,string lab,string data) {
        string runtime=Path.Combine(stage,"runtime");
        string args="-I -B "+Q(Path.Combine(stage,"app","desktop_installer.py"))+" "+action
          +" --lab "+Q(lab)+" --data "+Q(data);
        if(action=="install" || action=="upgrade")
            args+=" --payload "+Q(stage)+" --manifest-sha256 "+Pins.Manifest;
        var si=new ProcessStartInfo(Path.Combine(runtime,"python.exe"),args);
        si.UseShellExecute=false;
        si.WorkingDirectory=stage;
        si.EnvironmentVariables["TCL_LIBRARY"]=Path.Combine(runtime,"tcl","tcl8.6");
        si.EnvironmentVariables["TK_LIBRARY"]=Path.Combine(runtime,"tcl","tk8.6");
        using(var p=Process.Start(si)) {p.WaitForExit();return p.ExitCode;}
    }
    static void Cleanup(string parent,string stage) {
        if(!stage.StartsWith(parent+Path.DirectorySeparatorChar+"desktop-bootstrap-",CI) || Scope(stage)!=stage)
            throw new IOException("Bootstrap cleanup boundary");
        var pending=new Stack<string>();pending.Push(stage);
        while(pending.Count>0) foreach(string entry in Directory.EnumerateFileSystemEntries(pending.Pop())) {
            var a=File.GetAttributes(entry);
            if((a&FileAttributes.ReparsePoint)!=0) throw new IOException("Unexpected link in bootstrap");
            if((a&FileAttributes.Directory)!=0) pending.Push(entry);
        }
        Directory.Delete(stage,true);
    }
    static int Main(string[] a) {
        try {
            if(a.Length!=3 || Array.IndexOf(new[]{"install","upgrade","rollback","uninstall","inspect","launch","launch-check"},a[0])<0)
                throw new IOException("Usage: QryptPath-Desktop-Setup <action> <lab-root> <data-root>");
            string lab=Scope(a[1]),data=Scope(a[2]);
            string parent=Path.GetDirectoryName(lab);
            if(string.Equals(lab,data,CI) || !Directory.Exists(data) ||
              !Path.GetFileName(lab).StartsWith("QryptPath-DesktopSetup-Lab-",StringComparison.Ordinal) ||
              !string.Equals(parent,Path.GetDirectoryName(data),CI))
                throw new IOException("Explicit new lab scope and separate sibling data directory required");
            string stage=Path.Combine(parent,"desktop-bootstrap-"+Guid.NewGuid().ToString("N"));
            if(Directory.Exists(stage)||File.Exists(stage))throw new IOException("Bootstrap collision");
            Directory.CreateDirectory(stage);
            try {
                Expand(stage);
                if(a[0]=="install" && !Directory.Exists(lab)) {
                    int r=Agent(stage,"init",lab,data);if(r!=0)return r;
                }
                return Agent(stage,a[0],lab,data);
            } finally {Cleanup(parent,stage);}
        } catch(Exception e) {Console.Error.WriteLine("Private Setup refused: "+e.Message);return 2;}
    }
}
