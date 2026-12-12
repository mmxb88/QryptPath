using System;
using System.IO;
using System.Reflection;
using System.Runtime.Serialization;
using System.Web.Script.Serialization;
static class Test {
  static void Need(bool yes) { if(!yes) throw new Exception("TLS history presentation mismatch"); }
  static int Main(string[] args){
    var t=Assembly.LoadFrom(args[0]).GetType("Dashboard",true);
    var flags=BindingFlags.Instance|BindingFlags.NonPublic;
    var form=FormatterServices.GetUninitializedObject(t);
    var fn=t.GetMethod("CryptoDetails",flags);
    var data=t.GetField("data",flags);
    var language=t.GetField("en",flags);
    var stale=t.GetField("stale",flags);
    var n=new JavaScriptSerializer();
    var output=new Func<string>(()=>(string)fn.Invoke(form,new object[]{4,"NO DATA"}));
    data.SetValue(form,n.DeserializeObject(File.ReadAllText(args[1])));
    Need(output().Contains("N\u00e9gociations v\u00e9rifi\u00e9es"));
    data.SetValue(form,n.DeserializeObject(File.ReadAllText(args[2])));
    string fr=output();
    Need(fr.Contains("non remesur\u00e9")&&fr.Contains("UTC")&&fr.Contains("TLSv1.3"));
    language.SetValue(form,true);
    string en=output();
    Need(en.Contains("not measured again")&&en.Contains("UTC")&&en.Contains("TLSv1.2"));
    stale.SetValue(form,true);
    Need(output().StartsWith("NO DATA")&&!output().Contains("TLSv1.2"));
    Console.WriteLine("current_fr=PASS historical_fr=PASS historical_en=PASS stale_hidden=PASS");
    return 0;
  }
}
