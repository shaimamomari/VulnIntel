using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
partial class MainForm {
 readonly ComboBox savedServers=new(){Width=430,DropDownStyle=ComboBoxStyle.DropDownList};
 readonly CheckBox rememberPassword=new(){Text="Remember password (encrypted)",AutoSize=true};
 readonly Button newServer=new(){Text="New server",AutoSize=true},saveServer=new(){Text="Save / Update server",AutoSize=true};
 bool loadingProfiles; bool profilesReady;
 string SecretPath(string h)=>Path.Combine(root,"Credentials",Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(h.Trim().ToUpperInvariant())))+".bin");
 static byte[] Entropy(string h,string u,string m)=>Encoding.UTF8.GetBytes(h.Trim().ToUpperInvariant()+"\n"+u+"\n"+m);
 void StorePassword(string h,string u,string m,string p){if(p.Length==0)return;try{var path=SecretPath(h);Directory.CreateDirectory(Path.GetDirectoryName(path)!);File.WriteAllBytes(path,ProtectedData.Protect(Encoding.UTF8.GetBytes(p),Entropy(h,u,m),DataProtectionScope.CurrentUser));}catch(Exception e){Log("Credential save failed: "+e.Message);}}
 string ReadSavedPassword(string h,string u,string m){try{var path=SecretPath(h);return File.Exists(path)?Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(path),Entropy(h,u,m),DataProtectionScope.CurrentUser)):"";}catch{Log("Saved credential unavailable; enter password again.");return "";}}
 void ForgetPassword(string h){try{File.Delete(SecretPath(h));}catch(Exception e){Log("Credential removal failed: "+e.Message);}}
 void LoadProfilePassword(Asset a){password.Text=ReadSavedPassword(a.Host,a.User,a.Mode);rememberPassword.Checked=password.Text.Length>0;}
 void InitializeSavedServers(FlowLayoutPanel bar){
 var panel=new FlowLayoutPanel{Width=1100,Height=40,WrapContents=false};panel.Controls.Add(new Label{Text="Saved Servers",AutoSize=true,Margin=new Padding(4,8,4,0)});panel.Controls.Add(savedServers);panel.Controls.Add(newServer);panel.Controls.Add(saveServer);panel.Controls.Add(rememberPassword);bar.Controls.Add(panel);bar.Controls.SetChildIndex(panel,0);bar.SetFlowBreak(panel,true);bar.Height=155;
 savedServers.SelectedIndexChanged+=(_,_)=>{if(loadingProfiles||!run.Enabled||batch)return;if(savedServers.SelectedItem is Asset a)LoadAsset(a);};savedServers.Format+=(_,e)=>{if(e.ListItem is Asset a)e.Value=a.Name+" — "+a.Host;};savedServers.FormattingEnabled=true;
 newServer.Click+=(_,_)=>{savedServers.SelectedIndex=-1;system.Clear();host.Clear();user.Clear();password.Clear();fingerprint.Clear();rememberPassword.Checked=false;online.Checked=false;system.Focus();};
 saveServer.Click+=(_,_)=>{try{SaveAsset();}catch(Exception e){MessageBox.Show(e.Message);}};
 host.TextChanged+=(_,_)=>{if(!loadingProfiles){password.Clear();fingerprint.Clear();rememberPassword.Checked=false;}};
 profilesReady=true;RefreshSavedServers();if(savedServers.Items.Count>0)savedServers.SelectedIndex=0;
 }
 void RefreshSavedServers(){if(!profilesReady)return;loadingProfiles=true;try{var h=host.Text.Trim();savedServers.Items.Clear();foreach(var a in assets.OrderBy(x=>x.Name))savedServers.Items.Add(a);savedServers.SelectedItem=assets.FirstOrDefault(a=>a.Host.Equals(h,StringComparison.OrdinalIgnoreCase));}finally{loadingProfiles=false;}}
 void SetProfileBusy(bool busy){foreach(Control c in new Control[]{savedServers,newServer,saveServer,rememberPassword,system,host,user,password,fingerprint,mode,online})c.Enabled=!busy;}
}
