using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

internal static class ExactSetupStage {
    static string Hash(string file) {
        using (var stream=File.OpenRead(file))
        using (var sha=SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant();
    }
    [STAThread] static int Main(string[] args) {
        try {
            if(args.Length!=3||!Regex.IsMatch(args[1],@"^[0-9a-f]{64}$"))return 2;
            string lab=Path.GetFullPath(args[2]);
            string home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string up=Path.GetDirectoryName(lab);
            if(!String.Equals(Path.GetDirectoryName(up),home,StringComparison.OrdinalIgnoreCase)
                ||!Regex.IsMatch(Path.GetFileName(up),@"^QryptPath-R10-native-[a-z0-9]+$")
                ||!Regex.IsMatch(Path.GetFileName(lab),@"^(R8|R9|R10)$")
                ||!File.Exists(Path.Combine(up,".qryptpath-isolated"))
                ||File.ReadAllText(Path.Combine(up,".qryptpath-isolated"))!="no-shortcuts-no-scheduler"
                ||(File.GetAttributes(up)&FileAttributes.ReparsePoint)!=0||Directory.Exists(lab)||File.Exists(lab))return 3;
            if(Hash(args[0])!=args[1])return 5;
            var assembly=Assembly.LoadFile(Path.GetFullPath(args[0]));
            var setup=assembly.GetType("Setup",true);
            var install=setup.GetMethod("Install",BindingFlags.Static|BindingFlags.NonPublic,null,new[]{typeof(string)},null);
            if(install==null)return 6;
            // Execute the real embedded installer logic without its fixed-root
            // CLI, desktop shortcuts, uninstall registry or task operations.
            install.Invoke(null,new object[]{lab});
            return 0;
        }catch(Exception ex) {
            Console.Error.WriteLine(ex.GetType().Name);
            return 4;
        }
    }
}
