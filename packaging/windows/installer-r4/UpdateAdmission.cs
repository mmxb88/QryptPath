using System;
using System.IO;
using System.Reflection;

internal static class UpdateAdmission {
    internal const string GateName=".qryptpath-update-r7.lock";
    internal const string Pending="transition.pending";
    internal const string Journal="transition.json";
    internal const string BackupPending="backup.pending";
    internal static bool Present(string path) {
        try {File.GetAttributes(path); return true;}
        catch(FileNotFoundException) {return false;}
        catch(DirectoryNotFoundException) {return false;}
    }
    internal static void RequirePlain(string path) {
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)
            throw new IOException("Redirected update path");
    }
    internal static void RequireSettled(string root) {
        foreach(string f in new[]{Pending,Journal,BackupPending})
            if(Present(Path.Combine(root,f)))throw new IOException("Recovery required / Recuperation requise");
    }
    internal static string ApplicationRoot() {
        var app=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        RequirePlain(app);
        if(Path.GetFileName(app)!="app")throw new IOException("Installed app location required");
        return Path.GetDirectoryName(app);
    }
    internal static IDisposable Lease(string root, bool update, bool initial) {
        RequirePlain(root);
        var file=Path.Combine(root,GateName);
        if(Present(file))RequirePlain(file);
        else if(!initial)throw new IOException("Missing update gate");
        var lease=new FileStream(file,initial?FileMode.OpenOrCreate:FileMode.Open,
                                 update?FileAccess.ReadWrite:FileAccess.Read,update?FileShare.None:FileShare.Read);
        try {
            RequirePlain(file);
            if(lease.Length!=0)throw new IOException("Unexpected update gate");
            RequireSettled(root);
            return lease;
        } catch {lease.Dispose();throw;}
    }
}
