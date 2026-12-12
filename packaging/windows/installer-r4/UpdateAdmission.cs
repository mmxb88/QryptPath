using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

internal static class UpdateAdmission {
    internal const string GateName=".qryptpath-update-r7.lock";
    internal const string IdName=".qryptpath-update-r12.id";
    internal const string Pending="transition.pending";
    internal const string Journal="transition.json";
    internal const string BackupPending="backup.pending";
    const uint Reparse=0x400, DirectoryBit=0x10;
    [StructLayout(LayoutKind.Sequential)] struct Meta {
        public uint attrs,createLow,createHigh,accessLow,accessHigh,writeLow,writeHigh,
                    volume,sizeHigh,sizeLow,links,indexHigh,indexLow;
    }
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Meta info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,uint cap,uint flags);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr sec,uint create,uint flags,IntPtr template);
    internal static bool Present(string path) {
        try {File.GetAttributes(path); return true;}
        catch(FileNotFoundException) {return false;}
        catch(DirectoryNotFoundException) {return false;}
    }
    internal static void RequirePlain(string path) {
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("Redirected update path");
    }
    static void PlainParents(string path) {
        for(var d=new DirectoryInfo(path); d!=null; d=d.Parent)RequirePlain(d.FullName);
    }
    internal static void RequireSettled(string root) {
        foreach(string f in new[]{Pending,Journal,BackupPending})
            if(Present(Path.Combine(root,f)))throw new IOException("Recovery required / Recuperation requise");
    }
    internal static string ApplicationRoot() {
        var app=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        PlainParents(app);
        if(Path.GetFileName(app)!="app")throw new IOException("Installed app location required");
        return Path.GetDirectoryName(app);
    }
    static FileStream Open(string path,bool writer,bool create) {
        if(Present(path))RequirePlain(path);
        var h=CreateFile(path,writer?0xC0000000:0x80000000,writer?0u:1u,IntPtr.Zero,create?1u:3u,0x00200000,IntPtr.Zero);
        if(h.IsInvalid){int err=Marshal.GetLastWin32Error();h.Dispose();throw new IOException("Native admission open",new Win32Exception(err));}
        try{return new FileStream(h,writer?FileAccess.ReadWrite:FileAccess.Read);}
        catch {h.Dispose();throw;}
    }
    static string Identify(FileStream file,string expected) {
        Meta m;
        if(!GetFileInformationByHandle(file.SafeFileHandle,out m)||m.links!=1||(m.attrs&(Reparse|DirectoryBit))!=0)
            throw new IOException("Admission file has links or invalid attributes");
        var actual=new StringBuilder(32768);
        var n=GetFinalPathNameByHandle(file.SafeFileHandle,actual,(uint)actual.Capacity,0);
        if(n==0||n>=actual.Capacity||!String.Equals(actual.ToString(),@"\\?\"+expected,StringComparison.OrdinalIgnoreCase))
            throw new IOException("Admission file resolves outside its expected path");
        return String.Format(CultureInfo.InvariantCulture,"{0:x8}:{1:x8}:{2:x8}",m.volume,m.indexHigh,m.indexLow);
    }
    sealed class Pair : IDisposable {
        readonly FileStream gate,record;
        internal Pair(FileStream gate,FileStream record){this.gate=gate;this.record=record;}
        public void Dispose(){try{record.Dispose();}finally{gate.Dispose();}}
    }
    internal static IDisposable Lease(string root,bool update,bool initial) {
        PlainParents(root);
        var gate=Path.Combine(root,GateName);
        var record=Path.Combine(root,IdName);
        bool make=!Present(gate)&&!Present(record)&&initial&&!Present(Path.Combine(root,"app"));
        FileStream held=null,id=null;
        try {
            held=Open(gate,update,make);
            if(held.Length!=0)throw new IOException("Unexpected update gate");
            string pin=Identify(held,gate);
            RequireSettled(root);
            if(make)using(var created=Open(record,true,true)){
                var bytes=Encoding.ASCII.GetBytes(pin);
                created.Write(bytes,0,bytes.Length);created.Flush(true);
            }
            id=Open(record,false,false);
            Identify(id,record);
            byte[] data=new byte[27];
            if(id.Length!=26||id.Read(data,0,data.Length)!=26||Encoding.ASCII.GetString(data,0,26)!=pin)
                throw new IOException("Admission file identity mismatch");
            return new Pair(held,id);
        }catch {if(id!=null)id.Dispose();if(held!=null)held.Dispose();throw;}
    }
}
