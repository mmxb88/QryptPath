using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

sealed partial class Dashboard {
    readonly FlowLayoutPanel subTools=new FlowLayoutPanel();
    readonly Button subLogin=new Button(),subRefresh=new Button(),subLogout=new Button();
    readonly Label subView=new Label();
    readonly System.Windows.Forms.Timer subClock=new System.Windows.Forms.Timer();
    string subBearer,subError="unconfigured";
    Uri subEndpoint;
    DateTimeOffset subSessionUntil,subViewUntil;
    Dictionary<string,object> subInfo;
    int subEpoch;
    bool subBusy;
    static readonly Regex SafeId=new Regex(@"\A[A-Za-z0-9_-]{1,128}\z");
    static readonly Regex OAuthCode=new Regex(@"\A[A-Za-z0-9._~-]{1,2048}\z");
    static readonly Regex OAuthBearer=new Regex(@"\A[A-Za-z0-9._~+/-]{1,8192}={0,2}\z");
    static string B64(byte[] b){return Convert.ToBase64String(b).TrimEnd('=').Replace('+','-').Replace('/','_');}
    static string RandomField(int n){var b=new byte[n];using(var rng=RandomNumberGenerator.Create())rng.GetBytes(b);return B64(b);}
    static string Challenge(string verifier){using(var sha=SHA256.Create())return B64(sha.ComputeHash(Encoding.ASCII.GetBytes(verifier)));}
    static string Query(Dictionary<string,string> fields){return string.Join("&",fields.Select(x=>Uri.EscapeDataString(x.Key)+"="+Uri.EscapeDataString(x.Value)));}
    static Uri SubHttps(string value){
        Uri u;
        if(!Uri.TryCreate(value,UriKind.Absolute,out u)||u.Scheme!="https"||u.UserInfo!=""||u.Query!=""||u.Fragment!=""||u.HostNameType==UriHostNameType.Unknown)
            throw new InvalidOperationException();
        return u;
    }
    static bool Same(string a,string b){
        if(a==null||b==null||a.Length!=b.Length)return false;int diff=0;
        for(int i=0;i<a.Length;i++)diff|=a[i]^b[i];
        return diff==0;
    }
    static bool CallbackValid(HttpListenerRequest req,string issuer,string state){
        var q=req.QueryString;string[] allowed={"iss","state","code","session_state"};
        return req.HttpMethod=="GET"&&req.Url.AbsolutePath=="/callback"&&q.AllKeys.All(k=>allowed.Contains(k)&&q.GetValues(k).Length==1)
            &&req.RawUrl.Length<=8192&&q["iss"]==issuer&&Same(q["state"],state)&&OAuthCode.IsMatch(q["code"]??"");
    }
    static Dictionary<string,object> SubJson(string text){
        return new JavaScriptSerializer{MaxJsonLength=32768,RecursionLimit=12}.Deserialize<Dictionary<string,object>>(text);
    }
    static object SubGet(Dictionary<string,object> d,string k){object v;return d.TryGetValue(k,out v)?v:null;}
    static Dictionary<string,object> ParseSubscription(string text){
        var d=SubJson(text);
        if((string)SubGet(d,"schema")!="qryptpath-subscription-r23"||!SafeId.IsMatch((string)SubGet(d,"subject")??"")||
            !SafeId.IsMatch((string)SubGet(d,"organization")??""))throw new InvalidOperationException();
        var offer=(string)SubGet(d,"offer");var state=(string)SubGet(d,"state");
        if(offer!=null&&offer!="professional"&&offer!="msp")throw new InvalidOperationException();
        if(!new[]{"active","canceled","refunded","past_due","incomplete_expired","trialing","unverified"}.Contains(state))throw new InvalidOperationException();
        if(!(SubGet(d,"cancel_at_period_end") is bool))throw new InvalidOperationException();
        var features=SubGet(d,"features") as IEnumerable;
        if(features==null||features is string)throw new InvalidOperationException();
        var fs=features.Cast<object>().Select(x=>(string)x).ToArray();
        if(fs.Length>2||fs.Distinct().Count()!=fs.Length||fs.Any(x=>x!="managed-reports"&&x!="fleet-supervision")||
            (fs.Length>0&&(offer==null||state!="active"))||(fs.Contains("fleet-supervision")&&offer!="msp"))throw new InvalidOperationException();
        foreach(var k in new[]{"checked_at","period_start","period_end"}){
            var v=SubGet(d,k);
            if(v!=null&&(!(v is int)&&!(v is long)||Convert.ToInt64(v)<0||Convert.ToInt64(v)>253402300799L))
                throw new InvalidOperationException();
        }
        d["features"]=fs;return d;
    }
    static HttpClient SubClient(){
        var h=new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false,UseCookies=false};
        return new HttpClient(h){Timeout=TimeSpan.FromSeconds(8),MaxResponseContentBufferSize=32768};
    }
    async Task<Dictionary<string,object>> FetchSubscription(Uri api,string bearer){
        using(var c=SubClient())using(var q=new HttpRequestMessage(HttpMethod.Get,api)){
            q.Headers.Authorization=new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer",bearer);
            using(var r=await c.SendAsync(q)){
                if(r.StatusCode==HttpStatusCode.Forbidden)throw new UnauthorizedAccessException();
                if(r.StatusCode!=HttpStatusCode.OK||r.Content.Headers.ContentType==null||r.Content.Headers.ContentType.MediaType!="application/json")throw new InvalidOperationException();
                return ParseSubscription(await r.Content.ReadAsStringAsync());
            }
        }
    }
    async Task LoginSubscription(){
        if(subBusy)return;
        int epoch=++subEpoch;
        subBearer=null;subInfo=null;subBusy=true;subError="connecting";RenderSubscription();
        try{
            string issuerText=Environment.GetEnvironmentVariable("QRYPTPATH_DESKTOP_ISSUER");
            string client=Environment.GetEnvironmentVariable("QRYPTPATH_DESKTOP_CLIENT");
            var issuer=SubHttps(issuerText);var api=SubHttps(Environment.GetEnvironmentVariable("QRYPTPATH_DESKTOP_SUBSCRIPTION"));
            if(!SafeId.IsMatch(client??"")||!Regex.IsMatch(issuer.AbsolutePath,@"\A/realms/[A-Za-z0-9_-]+\z")||
                issuer.AbsoluteUri!=issuerText||api.AbsolutePath!="/api/desktop/subscription")throw new InvalidOperationException();
            int port;
            if(!int.TryParse(Environment.GetEnvironmentVariable("QRYPTPATH_DESKTOP_CALLBACK_PORT"),out port)||port<1024||port>65535)
                throw new InvalidOperationException();
            string root="http://127.0.0.1:"+port.ToString(CultureInfo.InvariantCulture)+"/";
            string callback=root+"callback",state=RandomField(32),verifier=RandomField(48),code;
            string url=issuerText+"/protocol/openid-connect/auth?"+Query(new Dictionary<string,string>{
                {"client_id",client},{"response_type","code"},{"redirect_uri",callback},{"scope","openid qryptpath:services"},
                {"state",state},{"code_challenge",Challenge(verifier)},{"code_challenge_method","S256"}});
            using(var listener=new HttpListener()){
                listener.Prefixes.Add(root);listener.Start();
                System.Diagnostics.Process.Start(new ProcessStartInfo(url){UseShellExecute=true});
                var receive=listener.GetContextAsync();
                if(await Task.WhenAny(receive,Task.Delay(TimeSpan.FromSeconds(120)))!=receive)throw new TimeoutException();
                var ctx=await receive;bool admitted=epoch==subEpoch&&CallbackValid(ctx.Request,issuerText,state);
                code=admitted?ctx.Request.QueryString["code"]:null;
                ctx.Response.StatusCode=admitted?200:400;ctx.Response.Headers.Add("Cache-Control","no-store");
                ctx.Response.Headers.Add("Content-Security-Policy","default-src 'none'");
                ctx.Response.Headers.Add("Referrer-Policy","no-referrer");ctx.Response.ContentType="text/plain; charset=utf-8";
                var message=Encoding.UTF8.GetBytes(admitted?"QryptPath: return to the application.":"QryptPath: sign-in was not accepted.");
                ctx.Response.ContentLength64=message.Length;await ctx.Response.OutputStream.WriteAsync(message,0,message.Length);ctx.Response.Close();
            }
            if(code==null||epoch!=subEpoch)throw new UnauthorizedAccessException();
            using(var c=SubClient())using(var form=new FormUrlEncodedContent(new Dictionary<string,string>{
                {"grant_type","authorization_code"},{"client_id",client},{"redirect_uri",callback},{"code",code},{"code_verifier",verifier}}))
            using(var r=await c.PostAsync(issuerText+"/protocol/openid-connect/token",form)){
                if(!r.IsSuccessStatusCode||r.Content.Headers.ContentType==null||r.Content.Headers.ContentType.MediaType!="application/json")
                    throw new UnauthorizedAccessException();
                var d=SubJson(await r.Content.ReadAsStringAsync());var bearer=(string)SubGet(d,"access_token");
                if(!OAuthBearer.IsMatch(bearer??"")||!string.Equals((string)SubGet(d,"token_type"),"Bearer",StringComparison.OrdinalIgnoreCase)||
                   !(SubGet(d,"expires_in") is int))throw new UnauthorizedAccessException();
                int seconds=(int)d["expires_in"];if(seconds<1||seconds>3600||epoch!=subEpoch)throw new UnauthorizedAccessException();
                var until=DateTimeOffset.UtcNow.AddSeconds(seconds);
                var snap=await FetchSubscription(api,bearer);
                if(epoch!=subEpoch||DateTimeOffset.UtcNow>=until)throw new UnauthorizedAccessException();
                subEndpoint=api;subBearer=bearer;subSessionUntil=until;SetSubscription(snap);
            }
        } catch(UnauthorizedAccessException){if(epoch==subEpoch){subInfo=null;subBearer=null;subError="refused";}}
          catch(Exception){if(epoch==subEpoch){subInfo=null;subBearer=null;subError="unavailable";}}
        finally{if(epoch==subEpoch){subBusy=false;RenderSubscription();}}
    }
    void SetSubscription(Dictionary<string,object> snap){subInfo=snap;subViewUntil=DateTimeOffset.UtcNow.AddSeconds(20);subError=null;}
    async Task RefreshSubscription(){
        if(subBusy||subBearer==null||DateTimeOffset.UtcNow>=subSessionUntil)return;
        int epoch=subEpoch;subBusy=true;subInfo=null;subError="connecting";RenderSubscription();
        try {var data=await FetchSubscription(subEndpoint,subBearer);if(epoch==subEpoch&&DateTimeOffset.UtcNow<subSessionUntil)SetSubscription(data);}
        catch(UnauthorizedAccessException){if(epoch==subEpoch){subInfo=null;subBearer=null;subError="refused";}}
        catch(Exception){if(epoch==subEpoch){subInfo=null;subError="unavailable";}}
        finally{if(epoch==subEpoch){subBusy=false;RenderSubscription();}}
    }
    void ClearSubscription(){++subEpoch;subBearer=null;subInfo=null;subBusy=false;subError="unconfigured";RenderSubscription();}
    static string SubTime(object x){return x==null?"-":DateTimeOffset.FromUnixTimeSeconds(Convert.ToInt64(x)).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'",CultureInfo.InvariantCulture);}
    void InitializeSubscription(){
        subTools.Dock=DockStyle.Fill;subTools.WrapContents=false;
        foreach(var b in new[]{subLogin,subRefresh,subLogout}){b.Width=155;b.Height=31;subTools.Controls.Add(b);}
        subView.Padding=new Padding(15);subView.Font=new Font("Segoe UI",11F);
        subLogin.Click+=async(s,e)=>await LoginSubscription();subRefresh.Click+=async(s,e)=>await RefreshSubscription();subLogout.Click+=(s,e)=>ClearSubscription();
        subClock.Interval=1000;subClock.Tick+=(s,e)=>{
            if(subBearer!=null&&DateTimeOffset.UtcNow>=subSessionUntil)ClearSubscription();
            else if(subInfo!=null&&DateTimeOffset.UtcNow>=subViewUntil){subInfo=null;subError="stale";RenderSubscription();}
        };
        Shown+=(s,e)=>subClock.Start();FormClosed+=(s,e)=>{subClock.Stop();++subEpoch;subBearer=null;subInfo=null;};
    }
    string SubStatus(string raw){
        switch(raw){
            case "active":return L("Actif","Active");case "canceled":return L("Annulé","Cancelled");case "refunded":return L("Remboursé","Refunded");
            case "past_due":return L("Paiement en retard","Past due");case "incomplete_expired":return L("Expiré","Expired");
            case "trialing":return L("Essai","Trial");default:return L("Non vérifié","Unverified");
        }
    }
    void RenderSubscription(){
        if(active!=13)return;
        subLogin.Text=L("Se connecter","Sign in");subRefresh.Text=L("Vérifier à nouveau","Verify again");subLogout.Text=L("Déconnexion locale","Local sign-out");
        subLogin.Enabled=!subBusy;subRefresh.Enabled=!subBusy&&subBearer!=null;subLogout.Enabled=subBusy||subBearer!=null;
        foreach(var b in new[]{subLogin,subRefresh,subLogout}){b.BackColor=card;b.ForeColor=fg;}
        subView.BackColor=card;subView.ForeColor=fg;
        string local=L("Hors ligne : inventaire, historique et exports locaux restent disponibles.\r\nProfessional : 29 CAD/mois. MSP : 99 CAD/mois.",
                       "Offline: local inventory, history and exports remain available.\r\nProfessional: CAD 29/month. MSP: CAD 99/month.");
        if(subInfo==null||DateTimeOffset.UtcNow>=subViewUntil){
            string state=subError=="connecting"?L("Vérification en cours","Checking"):subError=="refused"?L("Accès refusé par le serveur","Access refused by server"):
                subError=="unavailable"?L("Vérification indisponible","Verification unavailable"):subError=="stale"?L("État à actualiser","Verify again"):
                L("Aucune session vérifiée","No verified session");
            subView.Text=state+"\r\n\r\n"+local;return;
        }
        var d=subInfo;string offer=(string)SubGet(d,"offer")??"-";
        subView.Text=L("Identité : ","Identity: ")+d["subject"]+"\r\n"+L("Organisation : ","Organization: ")+d["organization"]+"\r\n"+
          L("Offre : ","Offer: ")+offer+"  |  "+SubStatus((string)d["state"])+"\r\n"+
          L("Dernière vérification : ","Last verified: ")+SubTime(d["checked_at"])+"\r\n"+
          L("Période payée : ","Paid period: ")+SubTime(d["period_start"])+" → "+SubTime(d["period_end"])+"\r\n"+
          L("Annulation à échéance : ","Cancel at period end: ")+((bool)d["cancel_at_period_end"]?L("Oui","Yes"):L("Non","No"))+"\r\n"+
          L("Fonctions autorisées : ","Authorized services: ")+
          string.Join(", ",((string[])d["features"]).Select(x=>x=="fleet-supervision"?L("Flotte MSP","MSP fleet"):L("Rapports gérés","Managed reports")))+"\r\n\r\n"+local;
    }
}
