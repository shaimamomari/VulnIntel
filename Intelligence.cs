using System.Text.RegularExpressions;
using System.Text.Json;
record Identity(string Name,string Version,string? CpeKey,string? Lifecycle,string Source,bool Component=false);
static class Intelligence {
 public static Identity Identify(Item i){string n=i.Product.ToLowerInvariant(),v=i.Version; Identity Make(string name,string? key,string? life,string source,string? version=null,bool component=false)=>new(name,version??v,key,life,source,component);
 const string ms="https://learn.microsoft.com/en-us/lifecycle/", dot="https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core", oracle="https://www.oracle.com/security-alerts/";
 string Extract(string pattern,string input){var m=Regex.Match(input,pattern,RegexOptions.IgnoreCase);return m.Success?m.Groups[1].Value:"";}
 if(i.Category=="Patch")return Make(i.Product,null,null,ms);
 if(i.Category=="OS"&&n.Contains("windows server")){var year=Extract(@"windows server (\d{4})",n);return Make("Windows Server "+year,null,"windows-server",ms,year);}
 if(n==".net framework")return Make(i.Product,null,null,ms);
 if(n.Contains("targeting pack")||n.Contains("templates")||n.Contains("manifest")||n.Contains("apphost pack")||n.Contains("host fx resolver")||n.StartsWith("vs_")||n.StartsWith("icecap_")||n.Contains(".netcore.app.runtime.mono")||n.Contains(".netcore.app.runtime.aot")||n.Contains("mono targets")||n.Contains("monotargets")||n.Contains("monoaot")||n.Contains(".android.")||n.Contains(".ios.")||n.Contains(".maccatalyst."))return Make(i.Product,null,null,dot,component:true);
 if(n.Contains("maui")){var ver=Extract(@"^(\d+\.\d+\.\d+)",v);return Make(".NET MAUI",null,"dotnet-maui","https://dotnet.microsoft.com/en-us/platform/support/policy/maui",ver);}
 if(n=="microsoft.netcore.app"||n=="microsoft.aspnetcore.app"||n=="microsoft.windowsdesktop.app")return Make(n=="microsoft.aspnetcore.app"?"ASP.NET Core":".NET",n=="microsoft.aspnetcore.app"?"microsoft:asp.net_core":"microsoft:.net","dotnet",dot);
 if(n.Contains("asp.net core")||n.Contains(".net runtime -")||n.Contains("windows desktop runtime")||n.Contains(".net sdk ")||n.Contains(".net host -")||n.Contains(".net toolset")){var ver=Extract(@"(?:core|runtime|sdk|host|toolset)\s*-?\s*(\d+\.\d+\.\d+)",n);if(ver!=""){bool asp=n.Contains("asp.net core");return Make(asp?"ASP.NET Core":".NET",asp?"microsoft:asp.net_core":"microsoft:.net","dotnet",dot,ver);}}
 if(n.StartsWith("mysql server")||n.StartsWith("mysql community server"))return Make("MySQL Server","oracle:mysql","mysql",oracle);
 if(n.StartsWith("mysql workbench"))return Make("MySQL Workbench","oracle:mysql_workbench",null,oracle);
 if(n.StartsWith("mysql router"))return Make("MySQL Router","oracle:mysql_router",null,oracle);
 if(n.StartsWith("mysql shell"))return Make("MySQL Shell","oracle:mysql_shell",null,oracle);
 if(n.StartsWith("mysql documents"))return Make(i.Product,null,null,oracle,component:true);
 if(n=="git")return Make("Git","git-scm:git",null,"https://github.com/git/git/security/advisories");
 if(n.StartsWith("winrar"))return Make("WinRAR","rarlab:winrar",null,"https://www.rarlab.com/rarnew.htm",Regex.Replace(v,@"^(\d+\.\d+)\.0$","$1"));
 if(n=="vmware tools")return Make("VMware Tools","vmware:tools",null,"https://support.broadcom.com/web/ecx/security-advisory",Extract(@"^(\d+\.\d+\.\d+)",v));
 if(n=="google chrome")return Make("Chrome","google:chrome","chrome","https://chromereleases.googleblog.com/");
 if(n=="microsoft edge")return Make("Edge","microsoft:edge_chromium_based","edge","https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnotes-security");
 if(n.Contains("webview2"))return Make("Edge WebView2",null,null,ms);
 if(n.StartsWith("visual studio community 2022"))return Make("Visual Studio 2022","microsoft:visual_studio_2022",null,"https://learn.microsoft.com/en-us/visualstudio/releases/2022/release-history");
 if(n.Contains("office ltsc")||n.Contains("project professional 2021")||n.Contains("visio ltsc"))return Make(i.Product,null,null,ms);
 if(n.Contains("sql server 2019 localdb"))return Make("SQL Server 2019 LocalDB",null,"mssqlserver",ms,"2019");
 if(n=="sql server integration services 2016")return Make("SSIS 2016",null,"mssqlserver",ms,"2016");
 if(n=="tightvnc")return Make("TightVNC","tightvnc:tightvnc",null,"https://www.tightvnc.com/whatsnew.php",Extract(@"^(\d+\.\d+\.\d+)",v));
 if(n=="php"||n=="apache"||n=="nginx"||n=="node.js"||n=="openssl"){var ver=Extract(@"(\d+\.\d+\.\d+)",v);return Make(i.Product,n switch{"php"=>"php:php","apache"=>"apache:http_server","nginx"=>"f5:nginx","node.js"=>"nodejs:node.js",_=>"openssl:openssl"},n switch{"apache"=>"apache-http-server","node.js"=>"nodejs",_=>n},"https://endoflife.date/",ver);}
 return Make(i.Product,null,null,""); }
 public static string? Cpe(Identity id)=>id.CpeKey!=null&&Regex.IsMatch(id.Version,@"^\d+(\.\d+){1,3}$")?$"cpe:2.3:a:{id.CpeKey}:{id.Version}:*:*:*:*:*:*:*":null;
 public static string LocalSupport(Identity id){var n=id.Name.ToLowerInvariant();string? end=null;var major=id.Version.Split('.')[0];if(id.Lifecycle=="dotnet")end=major switch{"6"=>"2024-11-12","7"=>"2024-05-14","8"=>"2026-11-10","9"=>"2026-11-10","10"=>"2028-11-14",_=>null};if(id.Lifecycle=="dotnet-maui")end=major switch{"7"=>"2024-05-14","8"=>"2025-05-14",_=>null};if(n.Contains("ltsc")&&n.Contains("2021")||n.Contains("project professional 2021"))end="2026-10-13";if(n=="windows server 2022")end="2031-10-14";if(n=="sql server 2019 localdb")end="2030-01-08";if(n=="ssis 2016")end="2026-07-14";if(end!=null)return (DateTime.Today>DateTime.ParseExact(end,"yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture)?"انتهى الدعم الاعتيادي/الأمني للعائلة":"العائلة ضمن دورة الدعم؛ تحقق من تحديث الإصدار")+" | "+end+" (قاعدة محلية؛ تحقق من الاستثناءات)";return id.Component?"مكون تابع؛ لا يقيم مستقلاً":"حالة الدعم غير مثبتة";}
 public static async Task<string?> Lifecycle(HttpClient http,Identity id,Dictionary<string,string> cache){if(id.Lifecycle==null)return null;string key=id.Lifecycle;if(!cache.TryGetValue(key,out var raw)){raw=await http.GetStringAsync("https://endoflife.date/api/"+key+".json");cache[key]=raw;}using var d=JsonDocument.Parse(raw);var cycles=d.RootElement.EnumerateArray().Where(x=>{var c=x.GetProperty("cycle").ToString();return id.Version==c||id.Version.StartsWith(c+".",StringComparison.Ordinal);}).OrderByDescending(x=>x.GetProperty("cycle").ToString().Length);foreach(var x in cycles){var e=x.GetProperty("eol");string state=e.ValueKind==JsonValueKind.True?"منتهي الدعم":e.ValueKind==JsonValueKind.False?"لم يعلن انتهاء الدعم":DateTime.TryParse(e.ToString(),out var dt)?(DateTime.Today>dt?"منتهي الدعم":"العائلة ضمن دورة الدعم")+" | "+e.ToString():"غير محدد";return state+(x.TryGetProperty("latest",out var l)?" | أحدث إصدار بالسلسلة: "+l.ToString():"")+" (endoflife.date؛ مصدر مساعد)";}return null;}
}
