using Renci.SshNet;
using System.Text;
partial class MainForm {
 static string NormalizeFingerprint(string s)=>s.Trim().Replace("SHA256:","",StringComparison.OrdinalIgnoreCase).TrimEnd('=');
 async Task<string> ResolveFingerprint(string h,string u,string supplied){
 var saved=assets.FirstOrDefault(a=>a.Host.Equals(h,StringComparison.OrdinalIgnoreCase)&&a.Mode=="Linux SSH")?.Fingerprint;
 if(!string.IsNullOrWhiteSpace(saved))return NormalizeFingerprint(saved);
 if(!string.IsNullOrWhiteSpace(supplied))return NormalizeFingerprint(supplied);
 // Deliberately reject the discovery handshake before authentication.
 string? observed=null;
 await Task.Run(()=>{using var c=new SshClient(h,u,"unused-discovery-password");c.ConnectionInfo.Timeout=TimeSpan.FromSeconds(15);c.HostKeyReceived+=(_,e)=>{observed=e.FingerPrintSHA256;e.CanTrust=false;};try{c.Connect();}catch when(observed!=null){} });
 if(string.IsNullOrWhiteSpace(observed))throw new Exception("SSH host key discovery failed.");
 if(MessageBox.Show(this,$"Host: {h}\nSHA256:{NormalizeFingerprint(observed)}\nVerify against a trusted server console before approving. Trust this key?","First SSH connection",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes)throw new Exception("SSH trust not approved.");
 return NormalizeFingerprint(observed);
 }
 static string SeverityFill(string s,string fallback="FFFFFF")=>Rank(s) switch{5=>"FEE2E2",4=>"FFEDD5",3=>"FEF3C7",2=>"DBEAFE",_=>fallback};
 static string ColoredCells(string severity,params string[] values)=>"<tr style='background:#"+SeverityFill(severity,"FFFFFF")+"'>"+string.Concat(values.Select(v=>"<td>"+E(v)+"</td>"))+"</tr>";
 readonly FlowLayoutPanel dashboardCards=new(){Width=1050,Height=230,WrapContents=true};
 readonly DataGridView dashboardServers=new(){Width=1050,Height=220,ReadOnly=true,AllowUserToAddRows=false,AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill,BackgroundColor=Color.White};
 readonly DataGridView dashboardProducts=new(){Width=1050,Height=300,ReadOnly=true,AllowUserToAddRows=false,AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill,BackgroundColor=Color.White};
 void UpdateDashboard(List<Snapshot> latest){
 dashboardCards.SuspendLayout();foreach(Control c in dashboardCards.Controls.Cast<Control>().ToArray())c.Dispose();dashboardCards.Controls.Clear();
 void Tile(string label,int n,Color color){var panel=new Panel{Width=245,Height=100,BackColor=Color.FromArgb(239,245,250),Margin=new Padding(5)};panel.Controls.Add(new Label{Text=label,Location=new Point(12,10),AutoSize=true});panel.Controls.Add(new Label{Text=n.ToString("N0"),Location=new Point(12,35),AutoSize=true,Font=new Font("Segoe UI",25,FontStyle.Bold),ForeColor=color});dashboardCards.Controls.Add(panel);}
 var all=latest.SelectMany(s=>s.Findings.DistinctBy(f=>(f.Product,f.Version,f.CVE))).ToList();
 Tile("Scanned hosts",latest.Count,Color.Navy);Tile("Critical matches",all.Count(f=>Rank(f.Severity)==5),Color.DarkRed);Tile("High matches",all.Count(f=>Rank(f.Severity)==4),Color.DarkOrange);Tile("KEV matches",all.Count(f=>f.KEV=="Yes"),Color.DarkRed);Tile("Registered assets",assets.Count,Color.Navy);Tile("Saved scans",history.Count,Color.Navy);Tile("End of support rows",latest.Sum(s=>s.Rows.Count(r=>r.Support.Contains("منتهي الدعم")||r.Support.Contains("انتهى الدعم"))),Color.DarkRed);Tile("Not assessed / failed",latest.Sum(s=>s.Rows.Count(r=>r.Assessment.Contains("لم يفحص")||r.Assessment.Contains("فشل")||r.Assessment.Contains("لم يسمح"))),Color.DarkSlateGray);
 dashboardCards.ResumeLayout();
 dashboardServers.DataSource=latest.Select(s=>new{s.System,s.Host,LastScan=s.Date,Critical=s.Findings.Count(f=>Rank(f.Severity)==5),High=s.Findings.Count(f=>Rank(f.Severity)==4),KEV=s.Findings.Count(f=>f.KEV=="Yes")}).OrderByDescending(s=>s.Critical).ThenByDescending(s=>s.High).ToList();
 dashboardProducts.DataSource=all.GroupBy(f=>f.Product).Select(g=>new{Product=g.Key,Critical=g.Count(f=>Rank(f.Severity)==5),High=g.Count(f=>Rank(f.Severity)==4),KEV=g.Count(f=>f.KEV=="Yes")}).Where(g=>g.Critical+g.High+g.KEV>0).OrderByDescending(g=>g.Critical).ThenByDescending(g=>g.High).Take(20).ToList();
 }
 void RegenerateReports(){if(batch||!run.Enabled)return;var folder=historyGrid.CurrentRow?.Cells["Folder"].Value?.ToString();var s=history.FirstOrDefault(x=>x.Folder==folder);if(s==null)return;var target=Path.Combine(s.Folder,"Colored_Reports_"+DateTime.Now.ToString("yyyyMMdd_HHmmss_fff"));Directory.CreateDirectory(target);File.WriteAllText(Path.Combine(target,"Security_Assessment.html"),BuildReport(s.System,s.Host,s.Rows,s.Findings,s.Online).Replace(DateTime.Now.ToString("yyyy-MM-dd HH:mm"),s.Date.ToString("yyyy-MM-dd HH:mm")),new UTF8Encoding(true));Word(Path.Combine(target,"Security_Assessment.docx"),new[]{s});Open(target);}
}
