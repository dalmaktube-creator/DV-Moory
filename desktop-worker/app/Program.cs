using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Net.NetworkInformation;

namespace MooryWorker;

internal static class Program {
    [STAThread] static void Main(string[] args) {
        ApplicationConfiguration.Initialize();
        if(args.Length==1&&args[0]=="--ci-selftest"&&Environment.GetEnvironmentVariable("MOORY_CI_SELFTEST")=="1"){Environment.ExitCode=SelfTest.Run();return;}
        if(args.Length==1&&args[0]=="--ci-indicator-selftest"&&Environment.GetEnvironmentVariable("MOORY_CI_SELFTEST")=="1"){try{using var w=new WorkerForm();w.CiValidateIndicator();Environment.ExitCode=0;}catch{Environment.ExitCode=1;}return;}
        if(args.Length==1&&args[0]=="--ci-capture"&&Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")=="1"){SelfTest.Capture(new WorkerForm(),"worker.png");var connected=new WorkerForm();connected.CiPreviewConnected();SelfTest.Capture(connected,"worker-connected.png");System.Threading.Thread.Sleep(6000);return;}
        if(args.Length==2&&args[0]=="--update"){Environment.ExitCode=Setup.Update(args[1]);return;}
        string exe = Environment.ProcessPath ?? "";
        if (Path.GetFileName(exe).Equals("MooryLabWorker.exe",StringComparison.OrdinalIgnoreCase))
            RunSingleWorker(args.Contains("--autostart"));
        else Application.Run(new InstallForm());
    }
    static void RunSingleWorker(bool autostart=false){
        using var gate=new System.Threading.Mutex(true,@"Local\MooryLabWorker-Window",out bool first);
        if(!first){MessageBox.Show("پنجرهٔ ورکر از قبل باز است.");return;}
        try{Application.Run(new WorkerForm(autostart));}finally{gate.ReleaseMutex();}
    }
}
internal static class Theme {
    public static readonly Color Bg=Color.FromArgb(15,20,31), Surface=Color.FromArgb(23,31,45), Raised=Color.FromArgb(32,42,58),
        Border=Color.FromArgb(53,68,87), Text=Color.FromArgb(232,240,249), Dim=Color.FromArgb(166,181,198),
        Accent=Color.FromArgb(80,220,196), Blue=Color.FromArgb(112,179,255), Gold=Color.FromArgb(255,199,109), Red=Color.FromArgb(255,129,138);
    public static readonly Font Body=new("Segoe UI",10f), Small=new("Segoe UI",9f), Title=new("Segoe UI",18f,FontStyle.Bold), Bold=new("Segoe UI",10f,FontStyle.Bold);
    public static Button Button(string text, Color color) => new() {Text=text, AutoSize=true, Padding=new Padding(14,7,14,7), BackColor=color, ForeColor=Bg, FlatStyle=FlatStyle.Flat, Font=Bold, Cursor=Cursors.Hand, Margin=new Padding(6)};
    public static Label Label(string text, Font? font=null, Color? color=null) => new() {Text=text, AutoSize=true, Font=font??Body, ForeColor=color??Text, BackColor=Color.Transparent, Margin=new Padding(4)};
    public static TextBox Field(bool secret=false) => new() {BorderStyle=BorderStyle.FixedSingle, BackColor=Raised, ForeColor=Text, Font=Body, Width=430, UseSystemPasswordChar=secret, Margin=new Padding(5)};
    public static Panel Panel(int pad=16) => new() {BackColor=Surface, Padding=new Padding(pad), Margin=new Padding(7)};
    public static void Apply(Form f) { f.BackColor=Bg; f.ForeColor=Text; f.Font=Body; f.StartPosition=FormStartPosition.CenterScreen; f.RightToLeft=RightToLeft.Yes; f.RightToLeftLayout=true; try{f.Icon=Icon.ExtractAssociatedIcon(Environment.ProcessPath!);}catch{} }
}
internal sealed class InstallForm:Form {
    readonly TextBox folder=Theme.Field(); readonly Label message=Theme.Label("برای نصب روی ماشین مجازی اختصاصی، مسیر را انتخاب کنید.",null,Theme.Dim);
    readonly CheckBox confirm=new(){Text="تأیید می‌کنم این دستگاه یک VM اختصاصی است.",AutoSize=true,ForeColor=Theme.Text};
    bool installed;
    readonly Button install=Theme.Button("نصب برنامه",Theme.Accent); readonly Button browse=Theme.Button("انتخاب پوشه",Theme.Blue);
    public InstallForm(){
        Text="نصب Moory Desktop Worker"; Theme.Apply(this); ClientSize=new Size(730,420); MinimumSize=new Size(700,420);
        folder.Text=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs","MooryLabWorker");
        var flow=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,WrapContents=false,Padding=new Padding(28),AutoScroll=true}; Controls.Add(flow);
        flow.Controls.Add(Theme.Label("Moory Desktop Worker",Theme.Title)); flow.Controls.Add(Theme.Label("نصب مستقل • ویندوز داخل ماشین مجازی",Theme.Body,Theme.Accent));
        message.MaximumSize=new Size(620,0);flow.Controls.Add(message); flow.Controls.Add(Theme.Label("مسیر نصب",Theme.Bold));
        var pathRow=new FlowLayoutPanel{AutoSize=true,FlowDirection=FlowDirection.LeftToRight,WrapContents=false};pathRow.Controls.Add(folder);pathRow.Controls.Add(browse);flow.Controls.Add(pathRow);
        flow.Controls.Add(confirm);flow.Controls.Add(Theme.Label("فایل‌های کاری و تنظیمات شخصی حذف یا جایگزین نمی‌شوند.",Theme.Small,Theme.Dim));flow.Controls.Add(install);
        browse.Click+=(_,_)=>{using var d=new FolderBrowserDialog{Description="پوشه‌ای خالی برای نصب انتخاب کنید",UseDescriptionForTitle=true}; if(d.ShowDialog()==DialogResult.OK) folder.Text=d.SelectedPath;};
        install.Click+=async (_,_)=>{if(installed) Close();else await Install();};
    }
    async Task Install(){
        if(!confirm.Checked){MessageBox.Show("ابتدا اختصاصی بودن ماشین مجازی را تأیید کنید.");return;}
        string dest;
        try {dest=Path.GetFullPath(folder.Text.Trim()); if(dest==Path.GetPathRoot(dest))throw new Exception();}
        catch {MessageBox.Show("مسیر نصب معتبر نیست.");return;}
        try {if(Directory.Exists(dest) && Directory.EnumerateFileSystemEntries(dest).Any()){MessageBox.Show("برای جلوگیری از جایگزینی فایل‌ها، پوشهٔ خالی انتخاب کنید.");return;}} catch(Exception){MessageBox.Show("دسترسی به پوشهٔ نصب ممکن نیست.");return;}
        install.Enabled=false;browse.Enabled=false;message.Text="در حال نصب؛ لطفاً صبر کنید…";
        try {var shortcut=await Task.Run(()=>Setup.Install(dest));message.Text=shortcut?"نصب شد. میان‌بر روی دسکتاپ ساخته شد.":"نصب شد؛ ساخت میان‌بر دسکتاپ ناموفق بود.";install.Text="بستن";install.Enabled=true;installed=true;}
        catch(Exception e){message.Text="نصب کامل نشد: "+e.GetType().Name;install.Enabled=true;browse.Enabled=true;}
    }
}
internal static class SelfTest {
    public static void Capture(Form form,string name){try{string dir=Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE_DIR")??Path.GetTempPath();Directory.CreateDirectory(dir);using(form){form.Show();Application.DoEvents();using var image=new Bitmap(form.Width,form.Height);form.DrawToBitmap(image,new Rectangle(0,0,image.Width,image.Height));image.Save(Path.Combine(dir,name),System.Drawing.Imaging.ImageFormat.Png);form.Hide();}}catch{}}
    public static int Run(){
        if(Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")=="1")Capture(new InstallForm(),"setup.png");
        string root=Path.Combine(Path.GetTempPath(),"moory-selftest-"+Guid.NewGuid().ToString("N"));bool shortcut=false;
        try{
            shortcut=Setup.Install(root);
            var checkInfo=new ProcessStartInfo(Path.Combine(root,"MooryLabWorker.exe")){UseShellExecute=false};checkInfo.ArgumentList.Add("--ci-indicator-selftest");using(var check=Process.Start(checkInfo)??throw new InvalidOperationException()){if(!check.WaitForExit(30000)||check.ExitCode!=0)throw new InvalidOperationException("Indicator selftest failed");}
            foreach(string f in new[]{"MooryLabWorker.exe","runtime/python.exe","lab-worker/desktop_agent.py","lab-worker/signed_exec.py","lab-worker/controller-public.json","src/moory/lab_protocol.py"})
                if(!File.Exists(Path.Combine(root,f.Replace('/',Path.DirectorySeparatorChar))))throw new FileNotFoundException(f);
            var info=new ProcessStartInfo(Path.Combine(root,"runtime","python.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};info.ArgumentList.Add("-c");info.ArgumentList.Add("import ssl,sqlite3; print('RUNTIME_OK')");
            using var p=Process.Start(info)??throw new InvalidOperationException();string output=p.StandardOutput.ReadToEnd();string err=p.StandardError.ReadToEnd();if(!p.WaitForExit(30000)||p.ExitCode!=0||!output.Contains("RUNTIME_OK"))throw new InvalidOperationException("Bundled Python failed: "+err);
            var guiInfo=new ProcessStartInfo(Path.Combine(root,"MooryLabWorker.exe")){UseShellExecute=false};guiInfo.Environment.Remove("MOORY_CI_SELFTEST");if(Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")=="1")guiInfo.ArgumentList.Add("--ci-capture");using var gui=Process.Start(guiInfo)??throw new InvalidOperationException();
            if(gui.WaitForExit(4000))throw new InvalidOperationException("Worker window exited during startup");gui.Kill(true);gui.WaitForExit(10000);return 0;
        }catch{return 1;}
        finally{try{if(shortcut)File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"Moory Desktop Worker.lnk"));}catch{}try{if(Directory.Exists(root))Directory.Delete(root,true);}catch{}}
    }
}
internal static class Setup {
    public static int Update(string dest){
        try{
            dest=Path.GetFullPath(dest);string parent=Directory.GetParent(dest)?.FullName??throw new InvalidOperationException();
            string stage=Path.Combine(parent,".moory-update-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(stage);
            try{
                using Stream input=Assembly.GetExecutingAssembly().GetManifestResourceStream("Moory.Payload")??throw new InvalidOperationException();
                using var zip=new ZipArchive(input,ZipArchiveMode.Read);
                foreach(var entry in zip.Entries){
                    if(entry.FullName.EndsWith('/'))continue;
                    string output=Path.GetFullPath(Path.Combine(stage,entry.FullName.Replace('/',Path.DirectorySeparatorChar)));
                    if(!output.StartsWith(stage+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
                    Directory.CreateDirectory(Path.GetDirectoryName(output)!);using var read=entry.Open();using var write=new FileStream(output,FileMode.CreateNew);read.CopyTo(write);
                }
                File.Copy(Environment.ProcessPath!,Path.Combine(stage,"MooryLabWorker.exe"),false);
                string backup=dest+"-backup-"+DateTime.Now.ToString("yyyyMMddHHmmss");
                if(Directory.Exists(dest))Directory.Move(dest,backup);
                try{Directory.Move(stage,dest);}catch{if(Directory.Exists(backup)&&!Directory.Exists(dest))Directory.Move(backup,dest);throw;}
            }catch{if(Directory.Exists(stage))Directory.Delete(stage,true);throw;}
            return 0;
        }catch{return 1;}
    }
    public static bool Install(string dest){
        var parent=Directory.GetParent(dest)?.FullName??throw new InvalidOperationException();Directory.CreateDirectory(parent);
        string stage=Path.Combine(parent,".moory-install-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(stage);
        try{
            using Stream input=Assembly.GetExecutingAssembly().GetManifestResourceStream("Moory.Payload")??throw new InvalidOperationException();
            using var zip=new ZipArchive(input,ZipArchiveMode.Read);
            foreach(var entry in zip.Entries){
                if(entry.FullName.EndsWith('/'))continue;
                string output=Path.GetFullPath(Path.Combine(stage,entry.FullName.Replace('/',Path.DirectorySeparatorChar)));
                if(!output.StartsWith(stage+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
                Directory.CreateDirectory(Path.GetDirectoryName(output)!);using var read=entry.Open();using var write=new FileStream(output,FileMode.CreateNew);read.CopyTo(write);
            }
            File.Copy(Environment.ProcessPath!,Path.Combine(stage,"MooryLabWorker.exe"),false);
            if(Directory.Exists(dest)){if(Directory.EnumerateFileSystemEntries(dest).Any())throw new IOException();Directory.Delete(dest);}
            Directory.Move(stage,dest);
        }catch{if(Directory.Exists(stage))Directory.Delete(stage,true);throw;}
        try{
            string desktop=Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);Directory.CreateDirectory(desktop);
            string link=Path.Combine(desktop,"Moory Desktop Worker.lnk");
            if(File.Exists(link))return false; // never overwrite an existing shortcut
            var shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
            dynamic d=shell;dynamic shortcut=d.CreateShortcut(link);shortcut.TargetPath=Path.Combine(dest,"MooryLabWorker.exe");shortcut.WorkingDirectory=dest;shortcut.Description="Moory Desktop Worker";shortcut.IconLocation=Path.Combine(dest,"MooryLabWorker.exe");shortcut.Save();
            Marshal.FinalReleaseComObject(shortcut);Marshal.FinalReleaseComObject(shell);return true;
        }catch{return false;}
    }
}
internal sealed class WorkerForm:Form {
    readonly TextBox origin=Theme.Field(), key=Theme.Field(true), workspace=Theme.Field();
    readonly ComboBox adapter=new(){DropDownStyle=ComboBoxStyle.DropDownList,BackColor=Theme.Raised,ForeColor=Theme.Text,Font=Theme.Body,Dock=DockStyle.Fill,Margin=new Padding(5)};
    readonly System.Windows.Forms.Timer networkTimer=new(){Interval=3000}, connectionTimer=new(){Interval=2000};
    readonly System.Threading.SemaphoreSlim stdinGate=new(1,1);
    readonly CheckBox remember=new(){Text="یادآوری امن کلید در حساب ویندوز",ForeColor=Theme.Dim,AutoSize=true};
    readonly CheckBox allowTests=new(){Text="اجازهٔ اجرای تست پروژه (اختیاری)",ForeColor=Theme.Dim,AutoSize=true};
    readonly Label state=Theme.Label("متوقف",Theme.Bold,Theme.Gold), today=Theme.Label("0 بایت",Theme.Bold), session=Theme.Label("0 بایت",Theme.Bold);
    readonly Button start=Theme.Button("شروع ارتباط",Theme.Accent), stop=Theme.Button("توقف",Theme.Gold), choose=Theme.Button("انتخاب",Theme.Blue), security=Theme.Button("امنیت و دسترسی",Theme.Blue);
    readonly ListView log=new(){View=View.Details,FullRowSelect=true,HeaderStyle=ColumnHeaderStyle.Nonclickable,Dock=DockStyle.Fill,BorderStyle=BorderStyle.None,BackColor=Theme.Surface,ForeColor=Theme.Text,Font=new Font("Segoe UI",11f)};
    readonly TextBox currentJob=new(){ReadOnly=true,BorderStyle=BorderStyle.None,Font=new Font("Segoe UI",12f,FontStyle.Bold),ForeColor=Theme.Text,BackColor=Theme.Raised,Text="کاری در حال اجرا نیست",TextAlign=HorizontalAlignment.Center};
    readonly ListView history=new(){View=View.Details,FullRowSelect=true,HeaderStyle=ColumnHeaderStyle.Nonclickable,Dock=DockStyle.Fill,BorderStyle=BorderStyle.None,BackColor=Theme.Surface,ForeColor=Theme.Text,Font=Theme.Body};
    readonly string data=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MooryLabWorker");
    Process? agent; bool closing, allowSignedExec, contactFresh, mcpFresh; long lastContactTick, lastMcpTick; string recipient="";
    public WorkerForm(bool autostart=false){
        Text="Moory Desktop Worker";Theme.Apply(this);ClientSize=new Size(1110,860);MinimumSize=new Size(1000,780);
        foreach(var f in new[]{origin,key,workspace}){f.RightToLeft=RightToLeft.No;f.TextAlign=HorizontalAlignment.Left;}adapter.RightToLeft=RightToLeft.No;log.RightToLeft=RightToLeft.Yes;Directory.CreateDirectory(data); recipient=LoadIdentity(); EnsurePublicKey(); workspace.Text=Path.Combine(data,"Workspace");RefreshAdapters();
        var layout=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=5,Padding=new Padding(14),BackColor=Theme.Bg};
        layout.RowStyles.Add(new(SizeType.Absolute,74));layout.RowStyles.Add(new(SizeType.Absolute,164));layout.RowStyles.Add(new(SizeType.Absolute,52));layout.RowStyles.Add(new(SizeType.Absolute,36));layout.RowStyles.Add(new(SizeType.Percent,100));Controls.Add(layout);
        var head=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2};head.ColumnStyles.Add(new(SizeType.Percent,55));head.ColumnStyles.Add(new(SizeType.Percent,45));
        var titleBox=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,WrapContents=false};titleBox.Controls.Add(Theme.Label("Moory Desktop Worker",Theme.Title));titleBox.Controls.Add(Theme.Label("ماشین مجازی اختصاصی",Theme.Small,Theme.Dim));head.Controls.Add(titleBox,0,0);
        var statusBox=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,WrapContents=false};
        var workerRow=new FlowLayoutPanel{AutoSize=true,FlowDirection=FlowDirection.LeftToRight,WrapContents=false,Margin=new Padding(0)};workerRow.Controls.Add(connectionDot);workerRow.Controls.Add(connectionCard);workerRow.Controls.Add(mcpDot);workerRow.Controls.Add(mcpCard);statusBox.Controls.Add(workerRow);
        var trafficRow=new FlowLayoutPanel{AutoSize=true,FlowDirection=FlowDirection.LeftToRight,WrapContents=false,Margin=new Padding(0)};trafficRow.Controls.Add(Theme.Label("امروز",Theme.Small,Theme.Dim));trafficRow.Controls.Add(today);trafficRow.Controls.Add(Theme.Label("نشست",Theme.Small,Theme.Dim));trafficRow.Controls.Add(session);statusBox.Controls.Add(trafficRow);
        head.Controls.Add(statusBox,1,0);layout.Controls.Add(head,0,0);
        var box=Theme.Panel(10);box.Dock=DockStyle.Fill;var form=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=4,RowCount=3};
        form.ColumnStyles.Add(new(SizeType.Absolute,130));form.ColumnStyles.Add(new(SizeType.Percent,50));form.ColumnStyles.Add(new(SizeType.Absolute,130));form.ColumnStyles.Add(new(SizeType.Percent,50));
        form.RowStyles.Add(new(SizeType.Absolute,42));form.RowStyles.Add(new(SizeType.Absolute,42));form.RowStyles.Add(new(SizeType.Percent,100));
        AddField(form,"آدرس موری",origin,0);var keyLabel=Theme.Label("کلید Worker",Theme.Small,Theme.Dim);keyLabel.Anchor=AnchorStyles.Right;form.Controls.Add(keyLabel,2,0);origin.Dock=DockStyle.Fill;key.Dock=DockStyle.Fill;form.Controls.Add(key,3,0);
        AddField(form,"پوشهٔ کار",workspace,1);choose.Width=110;choose.Dock=DockStyle.None;choose.Anchor=AnchorStyles.Left;choose.Padding=new Padding(0);choose.Margin=new Padding(3);form.Controls.Add(choose,3,1);
        var adapterLabel=Theme.Label("آداپتور شبکه",Theme.Small,Theme.Dim);adapterLabel.Anchor=AnchorStyles.Right;form.Controls.Add(adapterLabel,0,2);form.Controls.Add(adapter,1,2);
        var options=new FlowLayoutPanel{Dock=DockStyle.Fill,WrapContents=false,FlowDirection=FlowDirection.RightToLeft};options.Controls.Add(remember);options.Controls.Add(allowTests);form.Controls.Add(options,2,2);form.SetColumnSpan(options,2);
        box.Controls.Add(form);layout.Controls.Add(box,0,1);
        var actionBar=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2};actionBar.ColumnStyles.Add(new(SizeType.Percent,42));actionBar.ColumnStyles.Add(new(SizeType.Percent,58));
        currentJob.Dock=DockStyle.Fill;actionBar.Controls.Add(currentJob,1,0);
        var actions=new FlowLayoutPanel{Dock=DockStyle.Fill,WrapContents=false,FlowDirection=FlowDirection.LeftToRight};actions.Controls.Add(security);actions.Controls.Add(stop);actions.Controls.Add(start);actionBar.Controls.Add(actions,0,0);layout.Controls.Add(actionBar,0,2);
        var tabs=new TabControl{Dock=DockStyle.Fill,Font=Theme.Body};var logTab=new TabPage("فعالیت و کارها") {BackColor=Theme.Surface};var histTab=new TabPage("ترافیک") {BackColor=Theme.Surface};
        log.HeaderStyle=ColumnHeaderStyle.None;log.Columns.Add("زمان",120);log.Columns.Add("وضعیت",110);log.Columns.Add("چه کاری انجام می‌شود؟",760);var logHead=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=3,BackColor=Theme.Raised};logHead.ColumnStyles.Add(new(SizeType.Absolute,120));logHead.ColumnStyles.Add(new(SizeType.Absolute,110));logHead.ColumnStyles.Add(new(SizeType.Percent,100));foreach(var h in new[]{"زمان","وضعیت","چه کاری انجام می‌شود؟"}){var hl=Theme.Label(h,Theme.Bold,Theme.Dim);hl.Dock=DockStyle.Fill;hl.TextAlign=ContentAlignment.MiddleRight;logHead.Controls.Add(hl);}history.Columns.Add("روز",220);history.Columns.Add("ارسال",200);history.Columns.Add("دریافت",200);logTab.Controls.Add(log);layout.Controls.Add(logHead,0,3);histTab.Controls.Add(history);tabs.TabPages.Add(histTab);tabs.TabPages.Add(logTab);tabs.SelectedTab=logTab;layout.Controls.Add(tabs,0,4);
        stop.Enabled=false;
        LoadConfig();Shown+=async (_,_)=>{await LoadHistory();if(autostart&&key.Text.Length==64)await StartWorker();};adapter.SelectedIndexChanged+=async (_,_)=>{if(agent==null)await LoadHistory();};networkTimer.Tick+=async (_,_)=>await SampleAdapter();connectionTimer.Tick+=(_,_)=>CheckContactFreshness();
        choose.Click+=(_,_)=>{using var d=new FolderBrowserDialog{Description="پوشهٔ کار ورکر در VM",UseDescriptionForTitle=true};if(d.ShowDialog()==DialogResult.OK)workspace.Text=d.SelectedPath;};
        start.Click+=async (_,_)=>await StartWorker();stop.Click+=async (_,_)=>await StopWorker();security.Click+=(_,_)=>ShowSecurity();
        FormClosing+=OnClosing;
    }
    readonly Label connectionCard=Theme.Label("VM: متوقف",Theme.Bold,Theme.Dim), connectionDot=Theme.Label("●",new Font("Segoe UI",12f,FontStyle.Bold),Theme.Dim);
    readonly Label mcpCard=Theme.Label("MCP: متوقف",Theme.Bold,Theme.Dim), mcpDot=Theme.Label("●",new Font("Segoe UI",12f,FontStyle.Bold),Theme.Dim);
    internal void CiPreviewConnected(){if(Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")!="1")return;using var a=JsonDocument.Parse("{\"kind\":\"contact\"}");ApplyEvent(a.RootElement);using var b=JsonDocument.Parse("{\"kind\":\"mcp_status\",\"value\":\"available\"}");ApplyEvent(b.RootElement);}
    internal void CiValidateIndicator(){
        if(Environment.GetEnvironmentVariable("MOORY_CI_SELFTEST")!="1")throw new InvalidOperationException();
        ContactSucceeded();if(connectionCard.Text!="VM: متصل"||connectionDot.ForeColor!=Theme.Accent)throw new InvalidOperationException("connected indicator");
        lastContactTick=Environment.TickCount64-21000;CheckContactFreshness();if(connectionCard.Text!="VM: نامشخص"||connectionDot.ForeColor!=Theme.Gold)throw new InvalidOperationException("stale indicator");
        using var err=JsonDocument.Parse("{\"kind\":\"status\",\"value\":\"retrying\"}");ApplyEvent(err.RootElement);if(connectionCard.Text!="VM: قطع"||connectionDot.ForeColor!=Theme.Red)throw new InvalidOperationException("failed indicator");
        using var ok=JsonDocument.Parse("{\"kind\":\"mcp_status\",\"value\":\"available\"}");ApplyEvent(ok.RootElement);if(mcpCard.Text!="MCP: در دسترس"||mcpDot.ForeColor!=Theme.Accent)throw new InvalidOperationException("MCP indicator");
        lastMcpTick=Environment.TickCount64-31000;CheckContactFreshness();if(mcpCard.Text!="MCP: نامشخص"||mcpDot.ForeColor!=Theme.Gold)throw new InvalidOperationException("MCP stale indicator");
    }
    void CheckContactFreshness(){
        if(contactFresh && Environment.TickCount64-lastContactTick>20000){contactFresh=false;SetStatus("نامشخص",Theme.Gold);}
        if(mcpFresh && Environment.TickCount64-lastMcpTick>30000){mcpFresh=false;SetMcpStatus("نامشخص",Theme.Gold);}
    }
    void ContactSucceeded(){lastContactTick=Environment.TickCount64;contactFresh=true;SetStatus("متصل",Theme.Accent);}
    void SetMcpStatus(string text,Color color){mcpCard.Text="MCP: "+text;mcpCard.ForeColor=color;mcpDot.ForeColor=color;}
    static void AddField(TableLayoutPanel t,string label,TextBox b,int row){var l=Theme.Label(label,Theme.Small,Theme.Dim);l.Anchor=AnchorStyles.Right;t.Controls.Add(l,0,row);b.Dock=DockStyle.Fill;t.Controls.Add(b,1,row);}
    sealed class AdapterChoice{public required NetworkInterface Interface; public override string ToString()=>Interface.Name+"  ("+Interface.NetworkInterfaceType+")";}
    string AdapterId=>(adapter.SelectedItem as AdapterChoice)?.Interface.Id??"";
    void RefreshAdapters(){
        try{var items=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up&&n.NetworkInterfaceType!=NetworkInterfaceType.Loopback).OrderBy(n=>n.NetworkInterfaceType==NetworkInterfaceType.Ethernet?0:1).ThenBy(n=>n.Name).ToArray();foreach(var n in items)adapter.Items.Add(new AdapterChoice{Interface=n});if(adapter.Items.Count>0)adapter.SelectedIndex=0;}catch{}
    }
    async Task SendControl(object value){var p=agent;if(p==null||p.HasExited)return;await stdinGate.WaitAsync();try{await p.StandardInput.WriteLineAsync(JsonSerializer.Serialize(value));await p.StandardInput.FlushAsync();}catch(IOException){}catch(InvalidOperationException){}finally{stdinGate.Release();}}
    async Task SampleAdapter(){try{if(adapter.SelectedItem is not AdapterChoice a)return;var stats=a.Interface.GetIPStatistics();await SendControl(new{command="adapter_sample",adapter=a.Interface.Id,sent=stats.BytesSent,received=stats.BytesReceived});}catch(NetworkInformationException){}}
    string LoadIdentity(){
        string path=Path.Combine(data,"instance-id.txt");
        if(File.Exists(path)){string value=File.ReadAllText(path).Trim();if(value.Length==32&&value.All(c=>char.IsAsciiHexDigit(c)))return value.ToLowerInvariant();throw new InvalidDataException("Invalid installation identity");}
        string id=Guid.NewGuid().ToString("N");using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))using(var w=new StreamWriter(f,Encoding.ASCII))w.Write(id);return id;
    }
    void EnsurePublicKey(){string dest=Path.Combine(data,"controller-public.json");if(!File.Exists(dest))File.Copy(Path.Combine(AppContext.BaseDirectory,"lab-worker","controller-public.json"),dest,false);}
    void ShowSecurity(){
        string publicPath=Path.Combine(data,"controller-public.json");
        string fingerprint=File.Exists(publicPath)?Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(publicPath))).Substring(0,24):"ناموجود";
        using var dialog=new Form{Text="امنیت و دسترسی",ClientSize=new Size(730,520),MinimumSize=new Size(730,520)};Theme.Apply(dialog);
        var flow=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,WrapContents=false,Padding=new Padding(24),AutoScroll=true};dialog.Controls.Add(flow);
        flow.Controls.Add(Theme.Label("دسترسی اجرایی کنترلگر",Theme.Title));
        var info=Theme.Label("فقط برای VM اختصاصی. با فعال‌سازی، کنترلگرِ دارای کلید خصوصی می‌تواند با سطح دسترسی همین حساب ویندوز برنامه اجرا کند و فایل‌ها و شبکهٔ VM را در اختیار بگیرد. محتوای فرمان و خروجی برای سرور موری قابل مشاهده است. این قابلیت جایگزین ایزولاسیون VM نیست.",Theme.Body,Theme.Text);info.MaximumSize=new Size(625,0);flow.Controls.Add(info);
        flow.Controls.Add(Theme.Label("شناسهٔ این نصب: "+recipient,Theme.Small,Theme.Dim));var finger=Theme.Label("اثر انگشت کلید کنترلگر: "+fingerprint,Theme.Small,Theme.Dim);flow.Controls.Add(finger);
        var changeKey=Theme.Button("تعویض کلید عمومی کنترلگر",Theme.Blue);flow.Controls.Add(changeKey);
        changeKey.Click+=(_,_)=>{using var picker=new OpenFileDialog{Filter="Public key JSON|*.json",Title="فقط کلید عمومی کنترلگر"};if(picker.ShowDialog(dialog)!=DialogResult.OK)return;try{
            byte[] bytes=File.ReadAllBytes(picker.FileName);if(bytes.Length>5000)throw new InvalidDataException();using var doc=JsonDocument.Parse(bytes);var root=doc.RootElement;
            string? n=root.GetProperty("n").GetString();if(root.EnumerateObject().Count()!=3||root.GetProperty("algorithm").GetString()!="RSA3072-PKCS1v15-SHA256"||root.GetProperty("e").GetInt32()!=65537||n?.Length!=768||!n.All(Uri.IsHexDigit))throw new InvalidDataException();
            string print=Convert.ToHexString(SHA256.HashData(bytes)).Substring(0,24);if(MessageBox.Show("کنترلگر دارای کلید خصوصی متناظر می‌تواند این VM را کنترل کند. اثر انگشت: "+print+"\nکلید را جایگزین می‌کنید؟","تأیید کلید عمومی",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes)return;
            File.WriteAllBytes(publicPath+".tmp",bytes);File.Move(publicPath+".tmp",publicPath,true);finger.Text="اثر انگشت کلید کنترلگر: "+print;
        }catch{MessageBox.Show("کلید عمومی معتبر نیست یا ذخیره نشد.");}};
        var allow=new CheckBox{Text="اجازهٔ اجرای فرمان‌های امضاشده در این VM",Checked=allowSignedExec,AutoSize=true,ForeColor=Theme.Text,Margin=new Padding(6,14,6,14)};flow.Controls.Add(allow);
        var ok=Theme.Button("ثبت انتخاب",Theme.Accent);var cancel=Theme.Button("انصراف",Theme.Blue);var buttons=new FlowLayoutPanel{AutoSize=true,WrapContents=false};buttons.Controls.Add(ok);buttons.Controls.Add(cancel);flow.Controls.Add(buttons);
        ok.Click+=(_,_)=>{if(allow.Checked&&!allowSignedExec&&MessageBox.Show("کنترلگر می‌تواند برنامه اجرا و فایل‌های VM را تغییر دهد. فقط در VM اختصاصی ادامه دهید.","تأیید دسترسی",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes)return;allowSignedExec=allow.Checked;dialog.DialogResult=DialogResult.OK;dialog.Close();};cancel.Click+=(_,_)=>dialog.Close();dialog.ShowDialog(this);
    }
    string ConfigPath=>Path.Combine(data,"settings.json");
    string KeyPath=>Path.Combine(data,"worker-key.dpapi");
    void LoadConfig(){try{if(File.Exists(ConfigPath)){using var j=JsonDocument.Parse(File.ReadAllText(ConfigPath));origin.Text=j.RootElement.GetProperty("origin").GetString()??"";workspace.Text=j.RootElement.GetProperty("workspace").GetString()??workspace.Text;if(j.RootElement.TryGetProperty("allowSignedExec",out var allow))allowSignedExec=allow.ValueKind==JsonValueKind.True;if(j.RootElement.TryGetProperty("adapterId",out var aid)){string? target=aid.GetString();for(int i=0;i<adapter.Items.Count;i++)if((adapter.Items[i] as AdapterChoice)?.Interface.Id==target){adapter.SelectedIndex=i;break;}}}}catch{}
        if(LoadSavedKey())remember.Checked=true;
    }
    bool LoadSavedKey(){try{if(!File.Exists(KeyPath))return false;byte[] protectedBytes=File.ReadAllBytes(KeyPath);byte[] clear=ProtectedData.Unprotect(protectedBytes,null,DataProtectionScope.CurrentUser);try{key.Text=Encoding.UTF8.GetString(clear);}finally{Array.Clear(clear);}return true;}catch{return false;}}
    void SaveConfig(){Directory.CreateDirectory(data);string temp=ConfigPath+".tmp";File.WriteAllText(temp,JsonSerializer.Serialize(new{origin=origin.Text.Trim(),workspace=workspace.Text.Trim(),allowSignedExec,adapterId=AdapterId}));File.Move(temp,ConfigPath,true);
        if(remember.Checked){byte[] clear=Encoding.UTF8.GetBytes(key.Text.Trim());try{byte[] encrypted=ProtectedData.Protect(clear,null,DataProtectionScope.CurrentUser);File.WriteAllBytes(KeyPath+".tmp",encrypted);File.Move(KeyPath+".tmp",KeyPath,true);}finally{Array.Clear(clear);}}
        else if(File.Exists(KeyPath)) File.Delete(KeyPath);
    }
    async Task LoadHistory(){
        string root=AppContext.BaseDirectory, py=Path.Combine(root,"runtime","python.exe"), script=Path.Combine(root,"lab-worker","desktop_agent.py");
        if(!File.Exists(py)||!File.Exists(script))return;
        try{
            var info=new ProcessStartInfo(py){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true,WorkingDirectory=root,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
            info.ArgumentList.Add("-u");info.ArgumentList.Add(script);info.ArgumentList.Add("--history");info.Environment.Remove("PYTHONPATH");info.Environment.Remove("PYTHONHOME");info.Environment["PYTHONNOUSERSITE"]="1";info.Environment["PYTHONUTF8"]="1";
            using var p=Process.Start(info);if(p==null)return;await p.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new{state=data,network_adapter=AdapterId}));p.StandardInput.Close();
            await Task.WhenAll(ReadOutput(p),ReadErrors(p),p.WaitForExitAsync());
        }catch(Exception){/* History is optional; connection can still start. */}
    }
    async Task StartWorker(){
        if(agent!=null)return;
        if(!Uri.TryCreate(origin.Text.Trim(),UriKind.Absolute,out var u)||u.Scheme!="https"||!string.IsNullOrEmpty(u.UserInfo)||u.AbsolutePath!="/"||!string.IsNullOrEmpty(u.Query)||!string.IsNullOrEmpty(u.Fragment)) {MessageBox.Show("آدرس باید فقط یک مبدأ HTTPS باشد.");return;}
        string hex=key.Text.Trim();if(hex.Length!=64||!hex.All(Uri.IsHexDigit)){MessageBox.Show("کلید Worker باید ۶۴ رقم هگزادسیمال باشد.");return;}
        string folder=workspace.Text.Trim();try{folder=Path.GetFullPath(folder);if(folder==Path.GetPathRoot(folder))throw new Exception();Directory.CreateDirectory(folder);}catch{MessageBox.Show("پوشهٔ کار معتبر نیست.");return;}
        string root=AppContext.BaseDirectory;string py=Path.Combine(root,"runtime","python.exe");string script=Path.Combine(root,"lab-worker","desktop_agent.py");
        if(!File.Exists(py)||!File.Exists(script)){MessageBox.Show("فایل‌های برنامه ناقص‌اند؛ نصب را بررسی کنید.");return;}
        try{
            SaveConfig();
            var info=new ProcessStartInfo(py){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true,WorkingDirectory=root,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
            info.ArgumentList.Add("-u");info.ArgumentList.Add(script);info.Environment.Remove("PYTHONPATH");info.Environment.Remove("PYTHONHOME");info.Environment["PYTHONNOUSERSITE"]="1";info.Environment["PYTHONUTF8"]="1";
            contactFresh=false;mcpFresh=false;SetStatus("در حال اتصال",Theme.Gold);SetMcpStatus("در حال بررسی",Theme.Gold);
            var p=new Process{StartInfo=info,EnableRaisingEvents=true};if(!p.Start())throw new InvalidOperationException();agent=p;
            string setup=JsonSerializer.Serialize(new{origin=u.GetLeftPart(UriPartial.Authority),key=hex,workspace=folder,state=data,allow_tests=allowTests.Checked,recipient,allow_signed_exec=allowSignedExec,network_adapter=AdapterId});
            await p.StandardInput.WriteLineAsync(setup);await p.StandardInput.FlushAsync();key.Clear();hex="";setup="";
            start.Enabled=false;stop.Enabled=true;origin.Enabled=workspace.Enabled=key.Enabled=remember.Enabled=allowTests.Enabled=choose.Enabled=security.Enabled=adapter.Enabled=false;networkTimer.Start();connectionTimer.Start();await SampleAdapter();
            _=ReadOutput(p);_=ReadErrors(p);_=ObserveExit(p);
        }catch(Exception e){if(agent is Process failed){try{failed.Kill(true);}catch{}failed.Dispose();}agent=null;SetStatus("خطا",Theme.Red);MessageBox.Show("شروع ورکر ناموفق بود: "+e.GetType().Name);}
    }
    async Task ReadOutput(Process p){try{while(await p.StandardOutput.ReadLineAsync() is string line){if(line.Length>250000)continue;try{using var doc=JsonDocument.Parse(line);ApplyEvent(doc.RootElement);}catch(JsonException){}}}catch(ObjectDisposedException){}catch(IOException){}}
    async Task ReadErrors(Process p){try{while(await p.StandardError.ReadLineAsync() is string _){} }catch(ObjectDisposedException){}catch(IOException){}}
    async Task ObserveExit(Process p){try{await p.WaitForExitAsync();}catch{} if(agent==p){agent=null;if(!closing){start.Enabled=true;stop.Enabled=false;origin.Enabled=workspace.Enabled=key.Enabled=remember.Enabled=allowTests.Enabled=choose.Enabled=security.Enabled=adapter.Enabled=true;networkTimer.Stop();connectionTimer.Stop();contactFresh=false;mcpFresh=false;SetStatus("متوقف",Theme.Dim);SetMcpStatus("متوقف",Theme.Dim);if(remember.Checked)LoadSavedKey();}}p.Dispose();}
    async Task StopWorker(){var p=agent;if(p==null)return;stop.Enabled=false;SetStatus("در حال توقف",Theme.Gold);try{networkTimer.Stop();await SampleAdapter();await SendControl(new{command="stop"});}catch{}}
    void ApplyEvent(JsonElement e){
        if(!e.TryGetProperty("kind",out var k))return;string kind=k.GetString()??"";
        if(kind=="contact")ContactSucceeded();
        else if(kind=="mcp_status") {lastMcpTick=Environment.TickCount64;mcpFresh=true;if(e.GetProperty("value").GetString()=="available")SetMcpStatus("در دسترس",Theme.Accent);else SetMcpStatus("در دسترس نیست",Theme.Red);}
        else if(kind=="status") {switch(e.GetProperty("value").GetString()){case "connecting":contactFresh=false;SetStatus("در حال اتصال",Theme.Gold);break;case "connected":CheckContactFreshness();break;case "retrying":contactFresh=false;SetStatus("قطع",Theme.Red);break;case "stopped":contactFresh=false;SetStatus("متوقف",Theme.Dim);break;}}
        else if(kind=="adapter_traffic"){long a=e.GetProperty("today_sent").GetInt64(),b=e.GetProperty("today_received").GetInt64();today.Text=SizeText(a+b)+"  ·  ↑ "+SizeText(a)+"  ↓ "+SizeText(b);a=e.GetProperty("session_sent").GetInt64();b=e.GetProperty("session_received").GetInt64();session.Text=SizeText(a+b)+"  ·  ↑ "+SizeText(a)+"  ↓ "+SizeText(b);}
        else if(kind=="adapter_error"){var item=new ListViewItem(DateTime.Now.ToString("HH:mm:ss"));item.SubItems.Add("خطا");item.SubItems.Add("ثبت ترافیک آداپتور متوقف شد؛ تنظیمات شبکه را بررسی کنید.");item.ForeColor=Theme.Red;log.Items.Add(item);item.EnsureVisible();}
        else if(kind=="process_output"){string text=(e.GetProperty("message").GetString()??"").Replace("\r"," ").Replace("\n","  ");var item=new ListViewItem(DateTime.Now.ToString("HH:mm:ss"));item.SubItems.Add("خروجی");item.SubItems.Add(text);item.ForeColor=Theme.Blue;log.Items.Add(item);if(log.Items.Count>1200)log.Items.RemoveAt(0);item.EnsureVisible();}
        else if(kind=="log"){string level=e.GetProperty("level").GetString()??"info";var item=new ListViewItem(e.GetProperty("at").GetString()??"");string msg=e.GetProperty("message").GetString()??"";item.SubItems.Add(level=="success"?"انجام شد":level=="error"?"خطا":"در حال انجام");item.SubItems.Add(msg);if(msg.StartsWith("شروع: ")){currentJob.Text="▶ "+msg.Substring(6);currentJob.ForeColor=Theme.Accent;}else if(msg.StartsWith("انجام شد: ")){currentJob.Text="✓ "+msg.Substring(10);currentJob.ForeColor=Theme.Accent;}else if(msg.StartsWith("ناموفق بود: ")){currentJob.Text="✕ "+msg.Substring(12);currentJob.ForeColor=Theme.Red;}item.ForeColor=level=="error"?Theme.Red:level=="success"?Theme.Accent:Theme.Text;log.Items.Add(item);if(log.Items.Count>1200)log.Items.RemoveAt(0);item.EnsureVisible();}
        else if(kind=="adapter_history"){history.BeginUpdate();history.Items.Clear();foreach(var row in e.GetProperty("rows").EnumerateArray()){var item=new ListViewItem(row.GetProperty("day").GetString()??"");item.SubItems.Add(SizeText(row.GetProperty("sent").GetInt64()));item.SubItems.Add(SizeText(row.GetProperty("received").GetInt64()));history.Items.Add(item);}history.EndUpdate();}
        else if(kind=="fatal"){SetStatus("خطا",Theme.Red);MessageBox.Show(e.GetProperty("message").GetString()??"خطای ورکر");}
    }
    static string SizeText(long n){double d=n;string[] u={"B","KiB","MiB","GiB","TiB"};int i=0;while(d>=1024&&i<u.Length-1){d/=1024;i++;}return d.ToString("0.##")+" "+u[i];}
    void SetStatus(string text,Color color){state.Text=text;state.ForeColor=color;connectionCard.Text="VM: "+text;connectionCard.ForeColor=color;connectionDot.ForeColor=color;}
    void OnClosing(object? sender,FormClosingEventArgs e){if(agent is not null){if(MessageBox.Show("با بستن پنجره، ورکر و کار فعال آن متوقف می‌شود. ادامه می‌دهید؟","توقف ورکر",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes){e.Cancel=true;return;}closing=true;try{agent.Kill(true);}catch{}}}
}
