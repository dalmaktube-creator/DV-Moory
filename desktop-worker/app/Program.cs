using System.ComponentModel;
using System.Globalization;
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
        if(args.Length==1&&args[0]=="--ci-indicator-selftest"&&Environment.GetEnvironmentVariable("MOORY_CI_SELFTEST")=="1"){try{using var w=new WorkerForm();w.CiValidateIndicator();Environment.ExitCode=0;}catch(Exception e){try{File.AppendAllText(Path.Combine(Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE_DIR")??Path.GetTempPath(),"selftest-error.txt"),e.ToString()+"\n");}catch{}Environment.ExitCode=1;}return;}
        if(args.Length==1&&args[0]=="--ci-capture"&&Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")=="1"){SelfTest.Capture(new WorkerForm(),"worker.png");var connected=new WorkerForm();connected.CiPreviewConnected();SelfTest.Capture(connected,"worker-connected.png");var small=new WorkerForm();small.CiPreviewConnected();small.ClientSize=new Size(920,540);small.ApplyResponsiveForCapture();SelfTest.Capture(small,"worker-small.png");System.Threading.Thread.Sleep(6000);return;}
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
    public static readonly Color Bg=Color.FromArgb(9,15,27), Surface=Color.FromArgb(15,24,40), Raised=Color.FromArgb(21,34,54),
        FieldBg=Color.FromArgb(17,28,45), Border=Color.FromArgb(36,55,80), Text=Color.FromArgb(233,241,250), Dim=Color.FromArgb(148,170,196),
        Accent=Color.FromArgb(45,212,191), Green=Color.FromArgb(34,197,94), GreenDark=Color.FromArgb(13,148,102),
        Blue=Color.FromArgb(59,130,246), BlueDark=Color.FromArgb(29,92,216), Gold=Color.FromArgb(245,158,11), GoldDark=Color.FromArgb(202,116,4),
        Red=Color.FromArgb(248,113,113);
    public static readonly Font Body=new("Segoe UI",10.5f), Small=new("Segoe UI",9.5f), Title=new("Segoe UI",20f,FontStyle.Bold),
        Bold=new("Segoe UI",10.5f,FontStyle.Bold), Big=new("Segoe UI",11.5f,FontStyle.Bold), LogFont=new("Segoe UI",12f);
    public static GradientButton Button(string text, Color color) => new() {Text=text, From=color, To=color, AutoSize=true, Padding=new Padding(18,8,18,8), Font=Bold, Margin=new Padding(6)};
    public static Label Label(string text, Font? font=null, Color? color=null) => new() {Text=text, AutoSize=true, Font=font??Body, ForeColor=color??Text, BackColor=Color.Transparent, Margin=new Padding(4)};
    public static TextBox Field(bool secret=false) => new() {BorderStyle=BorderStyle.None, BackColor=FieldBg, ForeColor=Text, Font=new Font("Segoe UI",11f), UseSystemPasswordChar=secret};
    public static RoundedPanel Panel(int pad=16) => new() {Fill=Surface, Stroke=Border, Padding=new Padding(pad), Margin=new Padding(6)};
    // Window frame stays LTR so the minimize/maximize/close buttons sit on the
    // right like the approved design; Persian content is laid out RTL manually.
    public static void Apply(Form f) { f.BackColor=Bg; f.ForeColor=Text; f.Font=Body; f.StartPosition=FormStartPosition.CenterScreen; f.RightToLeft=RightToLeft.No; f.RightToLeftLayout=false; try{f.Icon=Icon.ExtractAssociatedIcon(Environment.ProcessPath!);}catch{} }
    public static GraphicsPath Rounded(Rectangle r,int radius){
        var p=new GraphicsPath();int d=radius*2;
        p.AddArc(r.X,r.Y,d,d,180,90);p.AddArc(r.Right-d,r.Y,d,d,270,90);p.AddArc(r.Right-d,r.Bottom-d,d,d,0,90);p.AddArc(r.X,r.Bottom-d,d,d,90,90);p.CloseFigure();return p;
    }
}
internal class RoundedPanel:Panel {
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public Color Fill{get;set;}=Theme.Surface; [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public Color Stroke{get;set;}=Theme.Border; [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public int Radius{get;set;}=14;
    public RoundedPanel(){DoubleBuffered=true;BackColor=Color.Transparent;}
    protected override void OnPaint(PaintEventArgs e){
        e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
        var r=new Rectangle(0,0,Width-1,Height-1);using var path=Theme.Rounded(r,Radius);
        using var brush=new SolidBrush(Fill);e.Graphics.FillPath(brush,path);
        using var pen=new Pen(Stroke);e.Graphics.DrawPath(pen,path);
        base.OnPaint(e);
    }
}
internal class GradientButton:Button {
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public Color From{get;set;}=Theme.Green; [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public Color To{get;set;}=Theme.GreenDark;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public string Icon{get;set;}=""; [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public bool KeepColorWhenDisabled{get;set;} [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public int Radius{get;set;}=10; bool hover;
    public GradientButton(){FlatStyle=FlatStyle.Flat;FlatAppearance.BorderSize=0;ForeColor=Color.White;Cursor=Cursors.Hand;DoubleBuffered=true;BackColor=Theme.Bg;}
    protected override void OnMouseEnter(EventArgs e){hover=true;Invalidate();base.OnMouseEnter(e);}
    protected override void OnMouseLeave(EventArgs e){hover=false;Invalidate();base.OnMouseLeave(e);}
    protected override void OnEnabledChanged(EventArgs e){Invalidate();base.OnEnabledChanged(e);}
    protected override void OnPaint(PaintEventArgs e){
        var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
        var r=new Rectangle(0,0,Width-1,Height-1);using var path=Theme.Rounded(r,Radius);
        bool paintColor=Enabled||KeepColorWhenDisabled; Color a=paintColor?From:Color.FromArgb(51,65,85), b=paintColor?To:Color.FromArgb(38,50,68);
        if(hover&&Enabled){a=ControlPaint.Light(a,0.12f);b=ControlPaint.Light(b,0.12f);}
        using(var brush=new LinearGradientBrush(r,a,b,LinearGradientMode.Horizontal))g.FillPath(brush,path);
        var textColor=paintColor?Color.White:Theme.Dim;
        TextRenderer.DrawText(g,Text,Font,r,textColor,TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter|TextFormatFlags.RightToLeft);
        if(Icon.Length>0){var ir=new Rectangle(Width-52,0,40,Height);TextRenderer.DrawText(g,Icon,Font,ir,textColor,TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter);}
    }
}
internal class ToggleSwitch:Control {
    bool isChecked=true;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)] public bool Checked{get=>isChecked;set{if(isChecked!=value){isChecked=value;Invalidate();CheckedChanged?.Invoke(this,EventArgs.Empty);}}}
    public event EventHandler? CheckedChanged;
    public ToggleSwitch(){Size=new Size(54,30);Cursor=Cursors.Hand;DoubleBuffered=true;BackColor=Theme.Raised;}
    protected override void OnClick(EventArgs e){if(Enabled)Checked=!Checked;base.OnClick(e);}
    protected override void OnEnabledChanged(EventArgs e){Invalidate();base.OnEnabledChanged(e);}
    protected override void OnPaint(PaintEventArgs e){
        var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
        var track=new Rectangle(0,1,Width-1,Height-3);using var path=Theme.Rounded(track,(Height-3)/2);
        using(var brush=new SolidBrush(!Enabled?Color.FromArgb(51,65,85):Checked?Theme.Green:Color.FromArgb(71,85,105)))g.FillPath(brush,path);
        int d=Height-9;int x=Checked?Width-d-5:5;
        using var knob=new SolidBrush(Color.White);g.FillEllipse(knob,x,4,d,d);
    }
}
internal class StatusPill:RoundedPanel {
    public readonly Label Dot; public readonly Label Caption;
    public StatusPill(string text){
        Radius=16;Fill=Theme.Raised;Stroke=Theme.Border;Height=34;Margin=new Padding(5,0,5,0);
        Dot=new Label{Text="●",Font=new Font("Segoe UI",11f,FontStyle.Bold),ForeColor=Theme.Dim,BackColor=Color.Transparent,AutoSize=true,Location=new Point(12,6)};
        Caption=new Label{Text=text,Font=Theme.Bold,ForeColor=Theme.Dim,BackColor=Color.Transparent,AutoSize=true,Location=new Point(32,6)};
        Controls.Add(Dot);Controls.Add(Caption);
        Caption.TextChanged+=(_,_)=>Fit();Fit();
    }
    void Fit(){Width=Caption.Right+30;}
    public void Tint(Color color){
        Dot.ForeColor=color;Caption.ForeColor=color;
        Fill=color==Theme.Accent?Color.FromArgb(7,54,44):color==Theme.Red?Color.FromArgb(66,18,24):color==Theme.Gold?Color.FromArgb(66,45,8):Theme.Raised;
        Invalidate();
    }
}

// Owner desktop settings: same versioned file the Python worker reads
// (desktop-settings.json in the state folder). Presets are named bundles
// of the same fields; editing any field switches the preset to custom.
internal sealed class DesktopSettings {
    public string preset="balanced", screenshot_mode="fit";
    public bool freeze_enabled=true;
    public int screenshot_max_edge=1600, screenshot_quality=80, screenshot_max_kb=80,
        click_hold_ms=30, double_click_gap_ms=80, step_delay_ms=0, type_interval_ms=15,
        drag_ms_per_100px=0, drag_default_ms=300, chunk_size=32, chunk_pause_ms=25;
    public static DesktopSettings Preset(string name){
        var d=new DesktopSettings{preset=name};
        if(name=="fast"){d.screenshot_max_edge=1280;d.screenshot_quality=70;d.screenshot_max_kb=48;d.click_hold_ms=15;d.double_click_gap_ms=60;d.type_interval_ms=8;d.drag_ms_per_100px=40;d.drag_default_ms=150;d.chunk_size=64;d.chunk_pause_ms=0;}
        else if(name=="precise"){d.screenshot_max_edge=1920;d.screenshot_quality=88;d.screenshot_max_kb=120;d.click_hold_ms=50;d.double_click_gap_ms=100;d.step_delay_ms=20;d.type_interval_ms=25;d.drag_ms_per_100px=120;d.drag_default_ms=500;d.chunk_size=16;d.chunk_pause_ms=50;}
        else if(name!="balanced")d.preset="custom";
        return d.Clamp();
    }
    static int C(int v,int lo,int hi)=>Math.Max(lo,Math.Min(hi,v));
    public DesktopSettings Clamp(){
        screenshot_max_edge=C(screenshot_max_edge,320,2560);screenshot_quality=C(screenshot_quality,16,95);
        screenshot_max_kb=C(screenshot_max_kb,16,150);click_hold_ms=C(click_hold_ms,0,500);
        double_click_gap_ms=C(double_click_gap_ms,10,400);step_delay_ms=C(step_delay_ms,0,2000);
        type_interval_ms=C(type_interval_ms,0,200);drag_ms_per_100px=C(drag_ms_per_100px,0,2000);
        drag_default_ms=C(drag_default_ms,0,5000);chunk_size=C(chunk_size,0,256);chunk_pause_ms=C(chunk_pause_ms,0,2000);
        if(screenshot_mode!="fixed")screenshot_mode="fit";
        if(preset is not ("fast" or "balanced" or "precise" or "custom"))preset="custom";
        return this;
    }
    public string ToJson()=>JsonSerializer.Serialize(new{version=1,preset,screenshot_mode,screenshot_max_edge,screenshot_quality,screenshot_max_kb,click_hold_ms,double_click_gap_ms,step_delay_ms,type_interval_ms,drag_ms_per_100px,drag_default_ms,chunk_size,chunk_pause_ms,freeze_enabled});
    public static DesktopSettings FromJson(string json){
        var d=new DesktopSettings();
        try{using var doc=JsonDocument.Parse(json);var r=doc.RootElement;
            int Get(string n,int fallback)=>r.TryGetProperty(n,out var v)&&v.TryGetInt32(out var i)?i:fallback;
            string GetS(string n,string fallback)=>r.TryGetProperty(n,out var v)?v.GetString()??fallback:fallback;
            d.preset=GetS("preset",d.preset);d.screenshot_mode=GetS("screenshot_mode",d.screenshot_mode);
            d.screenshot_max_edge=Get("screenshot_max_edge",d.screenshot_max_edge);d.screenshot_quality=Get("screenshot_quality",d.screenshot_quality);
            d.screenshot_max_kb=Get("screenshot_max_kb",d.screenshot_max_kb);d.click_hold_ms=Get("click_hold_ms",d.click_hold_ms);
            d.double_click_gap_ms=Get("double_click_gap_ms",d.double_click_gap_ms);d.step_delay_ms=Get("step_delay_ms",d.step_delay_ms);
            d.type_interval_ms=Get("type_interval_ms",d.type_interval_ms);d.drag_ms_per_100px=Get("drag_ms_per_100px",d.drag_ms_per_100px);
            d.drag_default_ms=Get("drag_default_ms",d.drag_default_ms);d.chunk_size=Get("chunk_size",d.chunk_size);
            d.chunk_pause_ms=Get("chunk_pause_ms",d.chunk_pause_ms);
            if(r.TryGetProperty("freeze_enabled",out var fz)&&(fz.ValueKind==JsonValueKind.True||fz.ValueKind==JsonValueKind.False))d.freeze_enabled=fz.ValueKind==JsonValueKind.True;
        }catch{}
        return d.Clamp();
    }
}
internal sealed class InstallForm:Form {
    readonly TextBox folder=Theme.Field(); readonly Label message=Theme.Label("برای نصب روی ماشین مجازی اختصاصی، مسیر را انتخاب کنید.",null,Theme.Dim);
    readonly CheckBox confirm=new(){Text="تأیید می‌کنم این دستگاه یک VM اختصاصی است.",AutoSize=true,ForeColor=Theme.Text};
    bool installed;
    readonly Button install=Theme.Button("نصب برنامه",Theme.Green); readonly Button browse=Theme.Button("انتخاب پوشه",Theme.Blue);
    public InstallForm(){
        Text="نصب Moory Desktop Worker"; Theme.Apply(this); RightToLeft=RightToLeft.Yes; folder.Width=430; folder.BorderStyle=BorderStyle.FixedSingle; ClientSize=new Size(730,420); MinimumSize=new Size(700,420);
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
            foreach(string f in new[]{"MooryLabWorker.exe","runtime/python.exe","lab-worker/desktop_agent.py","lab-worker/signed_exec.py","lab-worker/desktop_input.py","lab-worker/desktop_fast.py","lab-worker/live_client.py","lab-worker/desktop_freeze.py","lab-worker/controller-public.json","src/moory/lab_protocol.py"})
                if(!File.Exists(Path.Combine(root,f.Replace('/',Path.DirectorySeparatorChar))))throw new FileNotFoundException(f);
            var info=new ProcessStartInfo(Path.Combine(root,"runtime","python.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};info.ArgumentList.Add("-c");info.ArgumentList.Add("import ssl,sqlite3; print('RUNTIME_OK')");
            using var p=Process.Start(info)??throw new InvalidOperationException();string output=p.StandardOutput.ReadToEnd();string err=p.StandardError.ReadToEnd();if(!p.WaitForExit(30000)||p.ExitCode!=0||!output.Contains("RUNTIME_OK"))throw new InvalidOperationException("Bundled Python failed: "+err);
            var guiInfo=new ProcessStartInfo(Path.Combine(root,"MooryLabWorker.exe")){UseShellExecute=false};guiInfo.Environment.Remove("MOORY_CI_SELFTEST");if(Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")=="1")guiInfo.ArgumentList.Add("--ci-capture");using var gui=Process.Start(guiInfo)??throw new InvalidOperationException();
            if(gui.WaitForExit(4000))throw new InvalidOperationException("Worker window exited during startup");gui.Kill(true);gui.WaitForExit(10000);return 0;
        }catch(Exception e){try{string dir=Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE_DIR")??Path.GetTempPath();Directory.CreateDirectory(dir);File.AppendAllText(Path.Combine(dir,"selftest-error.txt"),e.ToString()+"\n");}catch{}return 1;}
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
        }catch(Exception e){Console.Error.WriteLine(e);return 1;}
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
    readonly ComboBox adapter=new(){DropDownStyle=ComboBoxStyle.DropDownList,BackColor=Theme.FieldBg,ForeColor=Theme.Text,Font=new Font("Segoe UI",11f),Dock=DockStyle.Fill,FlatStyle=FlatStyle.Flat,DrawMode=DrawMode.OwnerDrawFixed,ItemHeight=30};
    readonly System.Windows.Forms.Timer networkTimer=new(){Interval=3000}, connectionTimer=new(){Interval=2000}, logTimer=new(){Interval=250};
    readonly System.Threading.SemaphoreSlim stdinGate=new(1,1);
    // Permissions default ON (owner decision); saved choices still win.
    readonly ToggleSwitch remember=new(){Checked=true}, allowTests=new(){Checked=true};
    readonly Label todayTotal=Theme.Label("—",Theme.Big), todayFlow=Theme.Label("↓ —    ↑ —",Theme.Big),
        sessionFlow=Theme.Label("↓ —    ↑ —",Theme.Big), updated=Theme.Label("آخرین به‌روزرسانی: —",Theme.Small,Theme.Dim);
    readonly GradientButton start=new(){Text="شروع ارتباط",Icon="▶",From=Theme.Green,To=Theme.GreenDark,Font=new Font("Segoe UI",13f,FontStyle.Bold)},
        stop=new(){Text="توقف",Icon="❚❚",From=Theme.Gold,To=Theme.GoldDark,Font=new Font("Segoe UI",13f,FontStyle.Bold)},
        choose=new(){Text="انتخاب",From=Theme.Blue,To=Theme.BlueDark,BackColor=Theme.Surface,Font=Theme.Bold},
        security=new(){Text="امنیت و دسترسی",Icon="⛨",From=Theme.Blue,To=Theme.BlueDark,KeepColorWhenDisabled=true,Font=new Font("Segoe UI",13f,FontStyle.Bold)};
    readonly ListView log=new(){View=View.Details,FullRowSelect=true,HeaderStyle=ColumnHeaderStyle.None,Dock=DockStyle.Fill,BorderStyle=BorderStyle.None,BackColor=Theme.Surface,ForeColor=Theme.Text,Font=Theme.LogFont,OwnerDraw=true,RightToLeft=RightToLeft.No};
    readonly Label currentJob=new(){Text="کاری در حال اجرا نیست",Font=new Font("Segoe UI",12.5f,FontStyle.Bold),ForeColor=Theme.Accent,BackColor=Color.Transparent,TextAlign=ContentAlignment.MiddleCenter,Dock=DockStyle.Fill,AutoEllipsis=true,RightToLeft=RightToLeft.Yes};
    readonly ListView history=new(){View=View.Details,FullRowSelect=true,HeaderStyle=ColumnHeaderStyle.None,Dock=DockStyle.Fill,BorderStyle=BorderStyle.None,BackColor=Theme.Surface,ForeColor=Theme.Text,Font=Theme.LogFont,OwnerDraw=true,RightToLeft=RightToLeft.No};
    readonly StatusPill vmPill=new("VM: متوقف"), mcpPill=new("MCP: متوقف"), pingPill=new("پینگ: —");
    readonly GradientButton desktopSettingsButton=new(){Text="⚙ تنظیمات",From=Theme.Blue,To=Theme.BlueDark,Font=Theme.Bold,Height=34,Width=104,Margin=new Padding(5,0,5,0)};
    readonly GradientButton resumeFreeze=new(){Text="ادامه بده",From=Theme.Green,To=Theme.GreenDark,Font=Theme.Bold,Height=36,Width=110,Visible=false,Margin=new Padding(6,4,2,4)};
    bool frozen;
    string healthText="سلامت: هنوز داده‌ای نیست";
    readonly ToggleSwitch autoRestart=new(){Checked=true,Size=new Size(46,26),BackColor=Theme.Bg};
    bool vmHealthy,mcpHealthy,manualStop,restarting,autoRestartGaveUp; long unhealthySince; int restartAttempts; string restartKey="";
    internal static bool ShouldAutoRestart(bool enabled,bool started,bool healthy,long unhealthySince,long now,int attempts,bool manual,bool restarting,bool jobRunning)
        =>enabled&&started&&!healthy&&!manual&&!restarting&&!jobRunning&&attempts<10&&unhealthySince>0&&now-unhealthySince>=20000;
    Label connectionCard=>vmPill.Caption; Label connectionDot=>vmPill.Dot;
    Label mcpCard=>mcpPill.Caption; Label mcpDot=>mcpPill.Dot;
    readonly string data=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MooryLabWorker");
    // One row per job: the row is created when the job starts, its timer
    // ticks live beside the fixed Persian title, and the same row flips to
    // انجام شد / خطا with the timer frozen at the final duration.
    sealed class LogEntry{public string Time="";public string Status="";public string Title="";public long StartedTick;public long? FinalSeconds;public bool Live;public ListViewItem? Item;public int Count=1;
        public string Message=>(Count>1?Title+" ×"+Count:Title)+(FinalSeconds is long f?" ("+FormatDuration(f)+")":Status=="در حال انجام"&&StartedTick>0?" ("+FormatDuration((Environment.TickCount64-StartedTick)/1000)+")":"");}
    readonly List<LogEntry> entries=new();
    internal static string FormatDuration(long seconds){if(seconds<0)seconds=0;long m=seconds/60,sec=seconds%60;return m>0?m+"m "+sec+"s":sec+"s";}
    string logFilter="همه"; bool showHistory;
    Process? agent; bool closing, allowSignedExec=true, liveEnabled=true, contactFresh, mcpFresh; bool jobRunning=>entries.Any(e=>e.Live&&e.Status=="در حال انجام"); long lastContactTick, lastMcpTick; string recipient="";
    public WorkerForm(bool autostart=false){
        Text="Moory Desktop Worker";Theme.Apply(this);AutoScaleMode=AutoScaleMode.Dpi;
        var workArea=(Screen.PrimaryScreen?.WorkingArea)??new Rectangle(0,0,1366,720);
        double dpiScale=Math.Max(1.0,DeviceDpi/96.0);
        ClientSize=FitClientSize(workArea,dpiScale);
        MinimumSize=new Size(Math.Min(920,ClientSize.Width),Math.Min(540,ClientSize.Height));
        foreach(var f in new[]{origin,key,workspace}){f.RightToLeft=RightToLeft.No;f.TextAlign=HorizontalAlignment.Left;}adapter.RightToLeft=RightToLeft.No;
        Directory.CreateDirectory(data);recipient=LoadIdentity();EnsurePublicKey();workspace.Text=Path.Combine(data,"Workspace");RefreshAdapters();
        var layout=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=4,Padding=new Padding(16,10,16,14),BackColor=Theme.Bg};layoutGrid=layout;
        layout.RowStyles.Add(new(SizeType.Absolute,84));layout.RowStyles.Add(new(SizeType.Absolute,74));
        layout.RowStyles.Add(new(SizeType.Absolute,344));layout.RowStyles.Add(new(SizeType.Percent,100));Controls.Add(layout);
        layout.Controls.Add(BuildHeader(),0,0);
        layout.Controls.Add(BuildTraffic(),0,1);
        layout.Controls.Add(BuildMiddle(),0,2);
        layout.Controls.Add(BuildLogPanel(),0,3);
        stop.Enabled=false;
        ApplyResponsive();Resize+=(_,_)=>ApplyResponsive();
        LoadConfig();RefreshBanner();
        Shown+=(_,_)=>ClampToWorkingArea();
        Shown+=async (_,_)=>{await LoadHistory();if(autostart&&key.Text.Length==64)await StartWorker();};
        adapter.DrawItem+=(_,e)=>{e.DrawBackground();using var bg=new SolidBrush(Theme.FieldBg);e.Graphics.FillRectangle(bg,e.Bounds);if(e.Index>=0)TextRenderer.DrawText(e.Graphics,adapter.Items[e.Index]?.ToString()??"",adapter.Font,new Rectangle(e.Bounds.X+8,e.Bounds.Y,e.Bounds.Width-16,e.Bounds.Height),Theme.Text,TextFormatFlags.Left|TextFormatFlags.VerticalCenter);};
        adapter.SelectedIndexChanged+=async (_,_)=>{if(agent==null)await LoadHistory();};
        networkTimer.Tick+=async (_,_)=>await SampleAdapter();connectionTimer.Tick+=(_,_)=>CheckContactFreshness();logTimer.Tick+=(_,_)=>TickLogTimers();logTimer.Start();
        choose.Click+=(_,_)=>BrowseWorkspace();
        start.Click+=async (_,_)=>{manualStop=false;autoRestartGaveUp=false;restartAttempts=0;unhealthySince=0;await StartWorker();};
        stop.Click+=async (_,_)=>{manualStop=true;restartKey="";await StopWorker();};
        autoRestart.CheckedChanged+=(_,_)=>{unhealthySince=0;autoRestartGaveUp=false;restartAttempts=0;try{SaveConfig();}catch{}};
        security.Click+=(_,_)=>{ShowSecurity();RefreshBanner();};
        desktopSettingsButton.Click+=(_,_)=>ShowDesktopSettings();
        resumeFreeze.Click+=async (_,_)=>await SendControl(new{command="freeze_resume"});
        FormClosing+=OnClosing;
    }
    // Largest client size that still fits the screen working area at the
    // current DPI scale (1366x720 at 125% leaves about 1077x540 logical px).
    internal static Size FitClientSize(Rectangle workArea,double dpiScale){
        int w=Math.Min(1280,(int)(workArea.Width/dpiScale)-16);
        int h=Math.Min(900,(int)(workArea.Height/dpiScale)-36);
        return new Size(Math.Max(640,w),Math.Max(480,h));
    }
    // Compact rows on short/narrow screens so header pills, traffic,
    // settings and the log all stay visible without clipping.
    void ApplyResponsive(){
        if(layoutGrid==null||formGrid==null)return;
        // Three tiers by real client height; the log always keeps a usable
        // height and nothing overlaps at the locked minimum (920x540).
        int tier=ClientSize.Height>=760&&ClientSize.Width>=1150?0:ClientSize.Height>=620?1:2;
        if(tier==responsiveTier){FitColumns();return;}
        responsiveTier=tier;
        layoutGrid.Padding=tier==0?new Padding(16,10,16,14):tier==1?new Padding(12,8,12,10):new Padding(10,6,10,8);
        layoutGrid.RowStyles[0].Height=tier==0?84:tier==1?64:54;
        layoutGrid.RowStyles[1].Height=tier==0?74:tier==1?66:62;
        layoutGrid.RowStyles[2].Height=tier==0?344:tier==1?282:222;
        if(trafficRow!=null){float[] cols=tier==0?new float[]{23,22,23,15,17}:new float[]{26,21,22,14,17};for(int i=0;i<cols.Length;i++)trafficRow.ColumnStyles[i].Width=cols[i];}
        updated.Font=tier==2?new Font("Segoe UI",8f):tier==1?new Font("Segoe UI",8.5f):Theme.Small;
        float[] rows=tier==0?new float[]{50,48,48,48,44}:tier==1?new float[]{42,40,40,40,32}:new float[]{34,32,32,32,24};
        for(int i=0;i<rows.Length;i++)formGrid.RowStyles[i].Height=rows[i];
        if(trafficPanel!=null)trafficPanel.Padding=new Padding(tier==0?8:4);
        if(settingsPanel!=null)settingsPanel.Padding=new Padding(tier==0?14:tier==1?10:6);
        if(logPanel!=null)logPanel.Padding=new Padding(tier==0?10:6);
        if(logGrid!=null){logGrid.RowStyles[0].Height=tier==0?46:tier==1?42:42;logGrid.RowStyles[1].Height=tier==0?34:tier==1?28:24;}
        if(titleLabel!=null)titleLabel.Font=tier==0?Theme.Title:tier==1?new Font("Segoe UI",16.5f,FontStyle.Bold):new Font("Segoe UI",15f,FontStyle.Bold);
        if(subtitleLabel!=null)subtitleLabel.Visible=tier<2;
        if(settingsSubtitle!=null)settingsSubtitle.Visible=tier<2;
        if(titlesGrid!=null){titlesGrid.RowStyles[0].Height=tier==2?100:58;titlesGrid.RowStyles[1].Height=tier==2?0:42;}
        if(titleLabel!=null)titleLabel.TextAlign=tier==2?ContentAlignment.MiddleLeft:ContentAlignment.BottomLeft;
        if(headTextsGrid!=null){headTextsGrid.RowStyles[0].Height=tier==2?100:58;headTextsGrid.RowStyles[1].Height=tier==2?0:42;}
        if(trafficTitleLabel!=null){trafficTitleLabel.Font=tier==2?new Font("Segoe UI",11f,FontStyle.Bold):new Font("Segoe UI",13f,FontStyle.Bold);trafficTitleLabel.Margin=new Padding(2,tier==2?14:12,2,0);}
        if(trafficRow!=null)foreach(Control c in trafficRow.Controls)if(c is TableLayoutPanel box&&box.Controls.Count>0&&box.Controls[0] is Label cap)cap.Font=tier==2?new Font("Segoe UI",8.5f):Theme.Small;
        if(autoLabelField!=null)autoLabelField.Font=tier==2?new Font("Segoe UI",8.5f):Theme.Small;
        var trafficFont=tier==0?Theme.Big:tier==1?new Font("Segoe UI",10.5f,FontStyle.Bold):new Font("Segoe UI",9.5f,FontStyle.Bold);
        todayTotal.Font=todayFlow.Font=sessionFlow.Font=trafficFont;
        var actionFont=tier==2?new Font("Segoe UI",11f,FontStyle.Bold):new Font("Segoe UI",13f,FontStyle.Bold);
        start.Font=stop.Font=security.Font=actionFont;
        currentJob.Font=tier==2?new Font("Segoe UI",11f,FontStyle.Bold):new Font("Segoe UI",12.5f,FontStyle.Bold);
        log.Font=history.Font=tier==2?new Font("Segoe UI",11f):Theme.LogFont;
        choose.Height=tier==0?36:tier==1?30:26;
        pillsPanel?.PerformLayout();
        FitColumns();
    }
    // Never let the window extend past the working area of its screen
    // (1366x768 VM console at 125% DPI included).
    void ClampToWorkingArea(){
        var wa=Screen.FromControl(this).WorkingArea;
        if(Width>wa.Width||Height>wa.Height)Size=new Size(Math.Min(Width,wa.Width),Math.Min(Height,wa.Height));
        Location=new Point(Math.Max(wa.Left,Math.Min(Left,wa.Right-Width)),Math.Max(wa.Top,Math.Min(Top,wa.Bottom-Height)));
    }
    void BrowseWorkspace(){using var d=new FolderBrowserDialog{Description="پوشهٔ کار ورکر در VM",UseDescriptionForTitle=true};if(d.ShowDialog()==DialogResult.OK)workspace.Text=d.SelectedPath;}
    void RefreshBanner(){
        if(frozen)return;
        if(jobRunning||currentJob.Text.StartsWith("✕"))return;
        currentJob.Text=allowSignedExec?"✓ اجرای امضاشده فعال است":"کاری در حال اجرا نیست";
        currentJob.ForeColor=Theme.Accent;
    }
    static Label Rtl(string text,Font? font=null,Color? color=null,ContentAlignment align=ContentAlignment.MiddleRight)
        =>new(){Text=text,Font=font??Theme.Body,ForeColor=color??Theme.Text,BackColor=Color.Transparent,Dock=DockStyle.Fill,TextAlign=align,RightToLeft=RightToLeft.Yes,Margin=new Padding(0)};
    Control BuildHeader(){
        var head=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(2,0,2,0)};headPanel=head;head.RowStyles.Add(new(SizeType.Percent,100));
        head.ColumnStyles.Add(new(SizeType.Percent,100));head.ColumnStyles.Add(new(SizeType.AutoSize));
        var left=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1};left.RowStyles.Add(new(SizeType.Percent,100));
        left.ColumnStyles.Add(new(SizeType.Absolute,62));left.ColumnStyles.Add(new(SizeType.Percent,100));
        var logo=new RoundedPanel{Fill=Theme.GreenDark,Stroke=Theme.Green,Radius=14,Width=54,Height=54,Margin=new Padding(0,8,8,8),Dock=DockStyle.Fill};
        logo.Controls.Add(new Label{Text="M",Font=new Font("Segoe UI",23f,FontStyle.Bold|FontStyle.Italic),ForeColor=Color.White,BackColor=Color.Transparent,AutoSize=false,Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleCenter});
        left.Controls.Add(logo,0,0);
        var titles=titlesGrid=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=2};
        titles.RowStyles.Add(new(SizeType.Percent,58));titles.RowStyles.Add(new(SizeType.Percent,42));
        titleLabel=new Label{Text="Moory Desktop Worker",Font=Theme.Title,ForeColor=Theme.Text,BackColor=Color.Transparent,AutoSize=false,Dock=DockStyle.Fill,TextAlign=ContentAlignment.BottomLeft};titles.Controls.Add(titleLabel,0,0);
        subtitleLabel=new Label{Text="نسخهٔ دسکتاپ  •  مدیریت اتصال و اجرای کارها",Font=Theme.Small,ForeColor=Theme.Dim,BackColor=Color.Transparent,AutoSize=false,Dock=DockStyle.Fill,TextAlign=ContentAlignment.TopLeft};titles.Controls.Add(subtitleLabel,0,1);
        left.Controls.Add(titles,1,0);head.Controls.Add(left,0,0);
        // Connection status: right side, above today's traffic (owner correction).
        var pills=new FlowLayoutPanel{AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,FlowDirection=FlowDirection.LeftToRight,WrapContents=false,Anchor=AnchorStyles.Right|AnchorStyles.Top,Margin=new Padding(0,14,0,0)};
        var autoLabel=autoLabelField=new Label{Text="راه‌اندازی مجدد خودکار",Font=Theme.Small,ForeColor=Theme.Dim,BackColor=Color.Transparent,AutoSize=true,RightToLeft=RightToLeft.Yes,Margin=new Padding(2,6,6,0)};
        autoRestart.Margin=new Padding(0,4,10,0);
        new ToolTip().SetToolTip(autoRestart,"اگر ارتباط ۲۰ ثانیه قطع بماند، خودش توقف و دوباره شروع می‌کند");
        pills.Controls.Add(autoLabel);pills.Controls.Add(autoRestart);
        pills.Controls.Add(vmPill);pills.Controls.Add(mcpPill);pills.Controls.Add(pingPill);pills.Controls.Add(desktopSettingsButton);pillsPanel=pills;head.Controls.Add(pills,1,0);
        return head;
    }
    Control Cluster(string caption,Label value){
        var box=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=2,Margin=new Padding(10,2,10,2)};
        box.RowStyles.Add(new(SizeType.Percent,42));box.RowStyles.Add(new(SizeType.Percent,58));
        box.Controls.Add(Rtl(caption,Theme.Small,Theme.Dim,ContentAlignment.MiddleCenter),0,0);
        value.AutoSize=false;value.Dock=DockStyle.Fill;value.TextAlign=ContentAlignment.TopCenter;value.Margin=new Padding(0);box.Controls.Add(value,0,1);
        return box;
    }
    Control BuildTraffic(){
        var panel=Theme.Panel(8);panel.Dock=DockStyle.Fill;trafficPanel=panel;
        var row=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=5,RowCount=1};trafficRow=row;row.RowStyles.Add(new(SizeType.Percent,100));
        row.ColumnStyles.Add(new(SizeType.Percent,23));row.ColumnStyles.Add(new(SizeType.Percent,22));
        row.ColumnStyles.Add(new(SizeType.Percent,23));row.ColumnStyles.Add(new(SizeType.Percent,15));row.ColumnStyles.Add(new(SizeType.Percent,17));
        var upd=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.LeftToRight,WrapContents=false};
        var refresh=new GradientButton{Text="↻",From=Theme.Raised,To=Theme.Raised,BackColor=Theme.Surface,Font=Theme.Bold,Width=36,Height=34,Margin=new Padding(2,8,6,0)};
        refresh.Click+=async (_,_)=>{if(agent!=null)await SampleAdapter();else await LoadHistory();};
        updated.Margin=new Padding(0,14,0,0);upd.Controls.Add(updated);upd.Controls.Add(refresh);row.Controls.Add(upd,0,0);
        row.Controls.Add(Cluster("نشست",sessionFlow),1,0);
        row.Controls.Add(Cluster("امروز",todayFlow),2,0);
        row.Controls.Add(Cluster("مجموع امروز",todayTotal),3,0);
        var title=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.RightToLeft,WrapContents=false};
        title.Controls.Add(new Label{Text="▥",Font=new Font("Segoe UI",15f,FontStyle.Bold),ForeColor=Theme.Accent,BackColor=Color.Transparent,AutoSize=true,Margin=new Padding(6,12,2,0)});
        trafficTitleLabel=new Label{Text="ترافیک امروز",Font=new Font("Segoe UI",13f,FontStyle.Bold),ForeColor=Theme.Text,BackColor=Color.Transparent,AutoSize=true,Margin=new Padding(2,12,2,0),RightToLeft=RightToLeft.Yes};title.Controls.Add(trafficTitleLabel);
        row.Controls.Add(title,4,0);
        panel.Controls.Add(row);return panel;
    }
    Control FieldBox(string icon,TextBox box,Action? iconClick=null){
        var shell=new RoundedPanel{Fill=Theme.FieldBg,Stroke=Theme.Border,Radius=9,Dock=DockStyle.Fill,Margin=new Padding(4,3,4,3),Padding=new Padding(38,3,12,3)};
        box.Dock=DockStyle.Fill;shell.Controls.Add(box);
        var glyph=new Label{Text=icon,Font=new Font("Segoe UI",12f),ForeColor=Theme.Dim,BackColor=Color.Transparent,AutoSize=false,Width=30,Dock=DockStyle.Left,TextAlign=ContentAlignment.MiddleCenter,Cursor=iconClick==null?Cursors.Default:Cursors.Hand};
        if(iconClick!=null)glyph.Click+=(_,_)=>iconClick();
        shell.Controls.Add(glyph);
        return shell;
    }
    Control ToggleRow(ToggleSwitch toggle,string title,string subtitle){
        var row=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(8,2,8,2)};row.RowStyles.Add(new(SizeType.Percent,100));
        row.ColumnStyles.Add(new(SizeType.Percent,100));row.ColumnStyles.Add(new(SizeType.Absolute,64));
        var texts=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=2,Margin=new Padding(0)};
        texts.RowStyles.Add(new(SizeType.Percent,55));texts.RowStyles.Add(new(SizeType.Percent,45));
        texts.Controls.Add(Rtl(title,Theme.Bold,Theme.Text,ContentAlignment.BottomLeft),0,0);
        texts.Controls.Add(Rtl(subtitle,Theme.Small,Theme.Dim,ContentAlignment.TopLeft),0,1);
        row.Controls.Add(texts,0,0);
        toggle.Anchor=AnchorStyles.Right;toggle.Margin=new Padding(6,0,4,0);row.Controls.Add(toggle,1,0);
        return row;
    }
    Control BuildMiddle(){
        var middle=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1};middle.RowStyles.Add(new(SizeType.Percent,100));
        middle.ColumnStyles.Add(new(SizeType.Percent,29));middle.ColumnStyles.Add(new(SizeType.Percent,71));
        // Actions (left column, as in the design).
        var actions=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=4,Margin=new Padding(0,4,6,4)};
        for(int i=0;i<4;i++)actions.RowStyles.Add(new(SizeType.Percent,25));
        var banner=new RoundedPanel{Fill=Color.FromArgb(8,47,43),Stroke=Theme.GreenDark,Radius=11,Dock=DockStyle.Fill,Margin=new Padding(2,6,2,6),Padding=new Padding(10,4,10,4)};
        var bannerRow=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(0)};
        bannerRow.RowStyles.Add(new(SizeType.Percent,100));
        bannerRow.ColumnStyles.Add(new(SizeType.Percent,100));bannerRow.ColumnStyles.Add(new(SizeType.AutoSize));
        bannerRow.Controls.Add(currentJob,0,0);bannerRow.Controls.Add(resumeFreeze,1,0);
        banner.Controls.Add(bannerRow);actions.Controls.Add(banner,0,0);
        foreach(var (btn,row) in new[]{(start,1),(stop,2),(security,3)}){btn.Dock=DockStyle.Fill;btn.Margin=new Padding(2,6,2,6);actions.Controls.Add(btn,0,row);}
        middle.Controls.Add(actions,0,0);
        // Connection settings (right, wide).
        var panel=Theme.Panel(14);panel.Dock=DockStyle.Fill;settingsPanel=panel;
        var form=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=4,RowCount=6};formGrid=form;
        form.ColumnStyles.Add(new(SizeType.Percent,50));form.ColumnStyles.Add(new(SizeType.Absolute,118));
        form.ColumnStyles.Add(new(SizeType.Percent,50));form.ColumnStyles.Add(new(SizeType.Absolute,118));
        form.RowStyles.Add(new(SizeType.Absolute,50));form.RowStyles.Add(new(SizeType.Absolute,48));
        form.RowStyles.Add(new(SizeType.Absolute,48));form.RowStyles.Add(new(SizeType.Absolute,48));
        form.RowStyles.Add(new(SizeType.Absolute,44));form.RowStyles.Add(new(SizeType.Percent,100));
        var headTexts=headTextsGrid=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=2,Margin=new Padding(0)};
        headTexts.RowStyles.Add(new(SizeType.Percent,58));headTexts.RowStyles.Add(new(SizeType.Percent,42));
        headTexts.Controls.Add(Rtl("تنظیمات اتصال",new Font("Segoe UI",13.5f,FontStyle.Bold),Theme.Text,ContentAlignment.BottomLeft),0,0);
        settingsSubtitle=Rtl("پیکربندی سرور و فضای کاری",Theme.Small,Theme.Dim,ContentAlignment.TopLeft);headTexts.Controls.Add(settingsSubtitle,0,1);
        form.Controls.Add(headTexts,0,0);form.SetColumnSpan(headTexts,3);
        form.Controls.Add(new Label{Text="⚙",Font=new Font("Segoe UI",17f),ForeColor=Theme.Dim,BackColor=Color.Transparent,Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleRight},3,0);
        form.Controls.Add(FieldBox("◎",origin),0,1);form.SetColumnSpan(form.GetControlFromPosition(0,1)!,3);
        form.Controls.Add(Rtl("آدرس سرور",Theme.Body,Theme.Dim),3,1);
form.Controls.Add(FieldBox("▣",workspace,BrowseWorkspace),0,2);form.SetColumnSpan(form.GetControlFromPosition(0,2)!,3);
        form.Controls.Add(Rtl("پوشهٔ کار",Theme.Body,Theme.Dim),3,2);
form.Controls.Add(FieldBox("◉",key,()=>key.UseSystemPasswordChar=!key.UseSystemPasswordChar),0,3);
        form.Controls.Add(Rtl("کلید Worker",Theme.Body,Theme.Dim),1,3);
        var adapterShell=new RoundedPanel{Fill=Theme.FieldBg,Stroke=Theme.Border,Radius=9,Dock=DockStyle.Fill,Margin=new Padding(4,3,4,3),Padding=new Padding(8,3,8,3)};
        adapterShell.Controls.Add(adapter);form.Controls.Add(adapterShell,2,3);
        form.Controls.Add(Rtl("آداپتور شبکه",Theme.Body,Theme.Dim),3,3);
        choose.Width=110;choose.Height=36;choose.Anchor=AnchorStyles.Left;choose.Margin=new Padding(4,2,4,2);
        form.Controls.Add(choose,1,4);
        var strip=new RoundedPanel{Fill=Theme.Raised,Stroke=Theme.Border,Radius=11,Dock=DockStyle.Fill,Margin=new Padding(2,2,2,0)};
        var stripRow=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(0)};stripRow.RowStyles.Add(new(SizeType.Percent,100));
        stripRow.ColumnStyles.Add(new(SizeType.Percent,50));stripRow.ColumnStyles.Add(new(SizeType.Percent,50));
        stripRow.Controls.Add(ToggleRow(remember,"یادآوری امن کلید در حساب ویندوز","ذخیرهٔ امن با رمزنگاری ویندوز"),0,0);
        stripRow.Controls.Add(ToggleRow(allowTests,"اجازهٔ اجرای تست پروژه (اختیاری)","اجرای تست در محیط ایزوله"),1,0);
        strip.Controls.Add(stripRow);
        form.Controls.Add(strip,0,5);form.SetColumnSpan(strip,4);
        panel.Controls.Add(form);middle.Controls.Add(panel,1,0);
        return middle;
    }
    Control BuildLogPanel(){
        var panel=Theme.Panel(10);panel.Dock=DockStyle.Fill;logPanel=panel;
        var grid=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=1,RowCount=3};logGrid=grid;
        grid.RowStyles.Add(new(SizeType.Absolute,46));grid.RowStyles.Add(new(SizeType.Absolute,34));grid.RowStyles.Add(new(SizeType.Percent,100));
        var bar=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1};bar.RowStyles.Add(new(SizeType.Percent,100));
        bar.ColumnStyles.Add(new(SizeType.Percent,100));bar.ColumnStyles.Add(new(SizeType.AutoSize));
        var tools=new FlowLayoutPanel{AutoSize=true,FlowDirection=FlowDirection.LeftToRight,WrapContents=false,Margin=new Padding(0,4,0,0)};
        GradientButton Tool(string glyph,string tip){var b=new GradientButton{Text=glyph,From=Theme.Raised,To=Theme.Raised,BackColor=Theme.Surface,Font=Theme.Bold,Width=42,Height=36,Margin=new Padding(3,0,3,0)};new ToolTip().SetToolTip(b,tip);return b;}
        var clear=Tool("🗑","پاک‌کردن فعالیت‌ها");clear.Click+=(_,_)=>{entries.Clear();log.Items.Clear();};
        var export=Tool("↓","ذخیرهٔ فعالیت‌ها");export.Click+=(_,_)=>ExportLog();
        var filter=Tool("▼","پالایهٔ وضعیت");filter.Click+=(_,_)=>CycleFilter();
        tools.Controls.Add(clear);tools.Controls.Add(export);tools.Controls.Add(filter);
        tools.Controls.Add(new Label{Text="···",Font=Theme.Bold,ForeColor=Theme.Dim,BackColor=Color.Transparent,AutoSize=true,Margin=new Padding(8,8,0,0)});
        bar.Controls.Add(tools,0,0);
        var tabs=new FlowLayoutPanel{AutoSize=true,FlowDirection=FlowDirection.RightToLeft,WrapContents=false,Margin=new Padding(0,4,0,0)};
        var logTab=new GradientButton{Text="فعالیت و کارها",From=Theme.Raised,To=Theme.Raised,BackColor=Theme.Surface,Font=Theme.Bold,Width=150,Height=38,Radius=18,Margin=new Padding(3,0,3,0)};
        var histTab=new GradientButton{Text="ترافیک",From=Theme.Surface,To=Theme.Surface,BackColor=Theme.Surface,Font=Theme.Bold,Width=100,Height=38,Radius=18,Margin=new Padding(3,0,3,0)};
        void Select(bool hist){
            showHistory=hist;log.Visible=!hist;history.Visible=hist;
            logTab.From=logTab.To=hist?Theme.Surface:Theme.Raised;histTab.From=histTab.To=hist?Theme.Raised:Theme.Surface;
            logTab.Invalidate();histTab.Invalidate();UpdateLogHead();
        }
        logTab.Click+=(_,_)=>Select(false);histTab.Click+=(_,_)=>Select(true);
        tabs.Controls.Add(logTab);tabs.Controls.Add(histTab);bar.Controls.Add(tabs,1,0);
        grid.Controls.Add(bar,0,0);
        log.Columns.Add("زمان",216);log.Columns.Add("وضعیت",142);log.Columns.Add("چه کاری انجام می‌شود؟",700);
        history.Columns.Add("دریافت",240);history.Columns.Add("ارسال",240);history.Columns.Add("روز",300);
        var images=new ImageList{ImageSize=new Size(1,36)};log.SmallImageList=images;history.SmallImageList=images;
        log.DrawSubItem+=DrawLogCell;history.DrawSubItem+=DrawHistoryCell;
        log.Resize+=(_,_)=>FitColumns();history.Resize+=(_,_)=>FitColumns();
        grid.Controls.Add(BuildLogHead(),0,1);
        var host=new Panel{Dock=DockStyle.Fill,BackColor=Theme.Surface};
        host.Controls.Add(log);host.Controls.Add(history);history.Visible=false;
        grid.Controls.Add(host,0,2);
        panel.Controls.Add(grid);return panel;
    }
    TableLayoutPanel? logHead; TableLayoutPanel? layoutGrid; TableLayoutPanel? formGrid; TableLayoutPanel? logGrid; Panel? trafficPanel; Panel? settingsPanel; Panel? logPanel; FlowLayoutPanel? pillsPanel; TableLayoutPanel? headPanel; TableLayoutPanel? trafficRow; Label? titleLabel; Label? subtitleLabel; Label? settingsSubtitle; Label? autoLabelField; TableLayoutPanel? titlesGrid; TableLayoutPanel? headTextsGrid; Label? trafficTitleLabel; int responsiveTier=-1;
    Control BuildLogHead(){
        logHead=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=3,RowCount=1,BackColor=Color.Transparent,Margin=new Padding(0)};logHead.RowStyles.Add(new(SizeType.Percent,100));
        logHead.ColumnStyles.Add(new(SizeType.Absolute,216));logHead.ColumnStyles.Add(new(SizeType.Absolute,142));logHead.ColumnStyles.Add(new(SizeType.Percent,100));
        logHead.Controls.Add(new Label{Text="زمان",Font=Theme.Bold,ForeColor=Theme.Dim,BackColor=Color.Transparent,Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft},0,0);
        logHead.Controls.Add(new Label{Text="وضعیت",Font=Theme.Bold,ForeColor=Theme.Dim,BackColor=Color.Transparent,Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleCenter,RightToLeft=RightToLeft.Yes},1,0);
        logHead.Controls.Add(Rtl("چه کاری انجام می‌شود؟",Theme.Bold,Theme.Dim,ContentAlignment.MiddleLeft),2,0);
        return logHead;
    }
    void UpdateLogHead(){
        if(logHead==null)return;
        var texts=showHistory?new[]{"دریافت","ارسال","روز"}:new[]{"زمان","وضعیت","چه کاری انجام می‌شود؟"};
        for(int i=0;i<3;i++)if(logHead.GetControlFromPosition(i,0) is Label l)l.Text=texts[i];
        FitColumns();
    }
    void FitColumns(){
        if(log.Width>400)log.Columns[2].Width=Math.Max(220,log.Width-216-142-24);
        if(history.Width>400)history.Columns[2].Width=Math.Max(200,history.Width-240-240-24);
    }
    void DrawLogCell(object? sender,DrawListViewSubItemEventArgs e){
        var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
        using(var bg=new SolidBrush(e.ItemIndex%2==0?Theme.Surface:Color.FromArgb(18,29,47)))g.FillRectangle(bg,e.Bounds);
        string text=e.SubItem?.Text??"";
        if(e.ColumnIndex==1){
            var (fill,fore)=text=="انجام شد"?(Color.FromArgb(7,54,44),Color.FromArgb(74,222,128))
                :text=="خطا"?(Color.FromArgb(66,18,24),Theme.Red):(Color.FromArgb(23,42,84),Color.FromArgb(147,197,253));
            var pill=new Rectangle(e.Bounds.X+14,e.Bounds.Y+5,e.Bounds.Width-28,e.Bounds.Height-10);
            using var path=Theme.Rounded(pill,12);using var brush=new SolidBrush(fill);g.FillPath(brush,path);
            using var pen=new Pen(fore);g.DrawPath(pen,path);
            TextRenderer.DrawText(g,text,Theme.Bold,pill,fore,TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter|TextFormatFlags.RightToLeft);
        }else if(e.ColumnIndex==2){
            var r=new Rectangle(e.Bounds.X+8,e.Bounds.Y,e.Bounds.Width-24,e.Bounds.Height);
            TextRenderer.DrawText(g,text,Theme.LogFont,r,Theme.Text,TextFormatFlags.Right|TextFormatFlags.VerticalCenter|TextFormatFlags.RightToLeft|TextFormatFlags.EndEllipsis);
        }else{
            var r=new Rectangle(e.Bounds.X+14,e.Bounds.Y,e.Bounds.Width-20,e.Bounds.Height);
            TextRenderer.DrawText(g,text,Theme.LogFont,r,Theme.Dim,TextFormatFlags.Left|TextFormatFlags.VerticalCenter);
        }
    }
    void DrawHistoryCell(object? sender,DrawListViewSubItemEventArgs e){
        var g=e.Graphics;
        using(var bg=new SolidBrush(e.ItemIndex%2==0?Theme.Surface:Color.FromArgb(18,29,47)))g.FillRectangle(bg,e.Bounds);
        var r=new Rectangle(e.Bounds.X+10,e.Bounds.Y,e.Bounds.Width-26,e.Bounds.Height);
        TextRenderer.DrawText(g,e.SubItem?.Text??"",Theme.LogFont,r,e.ColumnIndex==2?Theme.Text:Theme.Dim,
            TextFormatFlags.Right|TextFormatFlags.VerticalCenter|TextFormatFlags.RightToLeft);
    }
    internal static string FormatLogTime(string time)
        =>DateTimeOffset.TryParse(time,out var parsed)?parsed.ToString("yyyy-MM-dd HH:mm:ss",CultureInfo.InvariantCulture):time.Replace("T"," ");
    ListViewItem MakeItem(LogEntry e){var item=new ListViewItem(e.Time);item.SubItems.Add(e.Status);item.SubItems.Add(e.Message);e.Item=item;return item;}
    void ShowEntry(LogEntry e){
        if(logFilter!="همه"&&e.Status!=logFilter)return;
        log.Items.Add(MakeItem(e));if(log.Items.Count>1200)log.Items.RemoveAt(0);e.Item?.EnsureVisible();
    }
    void AddLog(string time,string status,string message){
        if(status=="خروجی")return; // raw command output never fills the log
        if(message.Length>180)message=message.Substring(0,180)+"…";
        var e=new LogEntry{Time=FormatLogTime(time),Status=status,Title=message};
        entries.Add(e);if(entries.Count>1200)entries.RemoveAt(0);
        ShowEntry(e);
    }
    // Job rows: created once at start; finish updates the same row.
    void StartJobRow(string time,string title,bool live=true){
        if(title.Length>180)title=title.Substring(0,180)+"…";
        // Coalesce consecutive same-title jobs into one row with a ×N count:
        // repeated transfer/sync jobs must never spam the log with dozens
        // of identical rows.
        var last=entries.Count>0?entries[^1]:null;
        if(last!=null&&last.Title==title&&last.Status!="در حال انجام"){
            last.Count++;last.Time=FormatLogTime(time);last.Status="در حال انجام";last.Live=live;
            last.StartedTick=live?Environment.TickCount64:0;last.FinalSeconds=null;
            if(last.Item!=null&&log.Items.Contains(last.Item)){last.Item.SubItems[0].Text=last.Time;last.Item.SubItems[1].Text=last.Status;last.Item.SubItems[2].Text=last.Message;last.Item.EnsureVisible();}
            else ShowEntry(last);
            return;
        }
        var e=new LogEntry{Time=FormatLogTime(time),Status="در حال انجام",Title=title,Live=live,StartedTick=live?Environment.TickCount64:0};
        entries.Add(e);if(entries.Count>1200)entries.RemoveAt(0);
        ShowEntry(e);
    }
    bool FinishJobRow(string title,bool ok,long? reportedSeconds,string? status=null,bool live=true){
        var running=entries.Where(x=>x.Status=="در حال انجام"&&x.Live==live).ToList();
        var e=running.LastOrDefault(x=>x.Title==title)??(running.Count==1?running[0]:null);
        if(e==null){
            if(live)return false; // duplicate/resent finish: never close another job
            e=new LogEntry{Time=DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),Title=title};
            entries.Add(e);ShowEntry(e);
        }
        e.Status=status??(ok?"انجام شد":"خطا");
        e.FinalSeconds=reportedSeconds??(e.StartedTick>0?Math.Max(0,(Environment.TickCount64-e.StartedTick)/1000):null);
        if(e.Item!=null&&log.Items.Contains(e.Item)){e.Item.SubItems[1].Text=e.Status;e.Item.SubItems[2].Text=e.Message;e.Item.EnsureVisible();}
        else if(logFilter=="همه"||logFilter==e.Status)ShowEntry(e);
        return true;
    }
    void RefreshLogItems(){
        log.BeginUpdate();log.Items.Clear();
        foreach(var e in entries){e.Item=null;if(logFilter=="همه"||e.Status==logFilter)log.Items.Add(MakeItem(e));}
        log.EndUpdate();if(log.Items.Count>0)log.Items[^1].EnsureVisible();
    }
    // A start with no finish (worker killed for update, stop, crash) must
    // never keep the banner timer running: close it as unfinished.
    void CloseRunningRows(bool live){
        foreach(var e in entries.Where(x=>x.Live==live&&x.Status=="در حال انجام")){
            e.Status="ناتمام";e.FinalSeconds=null;
            if(e.Item!=null&&log.Items.Contains(e.Item)){e.Item.SubItems[1].Text=e.Status;e.Item.SubItems[2].Text=e.Message;}
        }
        if(!jobRunning&&currentJob.Text.StartsWith("▶"))RefreshBanner();
    }
    void TickLogTimers(){
        var running=entries.LastOrDefault(x=>x.Live&&x.Status=="در حال انجام"&&x.FinalSeconds==null&&x.StartedTick>0);
        if(frozen){currentJob.Text="⏸ متوقف شد، کنترل دست توست";currentJob.ForeColor=Theme.Red;}
        else if(running!=null)currentJob.Text="▶ "+running.Message;
        else if(currentJob.Text.StartsWith("▶"))RefreshBanner(); // self-heal a stale banner
        foreach(var e in entries)
            if(e.Live&&e.Status=="در حال انجام"&&e.FinalSeconds==null&&e.Item!=null&&log.Items.Contains(e.Item))
                e.Item.SubItems[2].Text=e.Message;
    }
    static (string Title,long? Seconds) SplitElapsed(string text){
        // Agent appends " (N ثانیه)" to the finished title; the row timer
        // shows the duration itself, so strip it from the fixed title.
        int i=text.LastIndexOf(" (",StringComparison.Ordinal);
        if(i>0&&text.EndsWith(" ثانیه)",StringComparison.Ordinal)
            &&long.TryParse(text.Substring(i+2,text.Length-i-2-" ثانیه)".Length),out long sec))
            return (text.Substring(0,i),sec);
        return (text,null);
    }
    void CycleFilter(){
        logFilter=logFilter switch{"همه"=>"خطا","خطا"=>"انجام شد",_=>"همه"};
        log.BeginUpdate();log.Items.Clear();
        foreach(var e in entries){e.Item=null;if(logFilter=="همه"||e.Status==logFilter)log.Items.Add(MakeItem(e));}
        log.EndUpdate();if(log.Items.Count>0)log.Items[^1].EnsureVisible();
    }
    void ExportLog(){
        using var d=new SaveFileDialog{Filter="Text|*.txt",FileName="moory-worker-log.txt",Title="ذخیرهٔ فعالیت‌ها"};
        if(d.ShowDialog(this)!=DialogResult.OK)return;
        try{File.WriteAllLines(d.FileName,entries.Select(e=>$"{e.Time} | {e.Status} | {e.Message}"),Encoding.UTF8);}catch{MessageBox.Show("ذخیرهٔ فعالیت‌ها ناموفق بود.");}
    }
    internal void ApplyResponsiveForCapture(){if(Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")=="1")ApplyResponsive();}
    internal void CiPreviewConnected(){if(Environment.GetEnvironmentVariable("MOORY_CI_CAPTURE")!="1")return;using var a=JsonDocument.Parse("{\"kind\":\"contact\"}");ApplyEvent(a.RootElement);using var b=JsonDocument.Parse("{\"kind\":\"mcp_status\",\"value\":\"available\"}");ApplyEvent(b.RootElement);
        using var t=JsonDocument.Parse("{\"kind\":\"adapter_traffic\",\"today_sent\":6039798,\"today_received\":811745689,\"session_sent\":73463,\"session_received\":266870}");ApplyEvent(t.RootElement);
        StartJobRow("2026-12-19 14:32:10","بررسی وضعیت و مشخصات ماشین مجازی");
        FinishJobRow("بررسی وضعیت و مشخصات ماشین مجازی",true,8);
        StartJobRow("2026-12-19 14:32:18","گرفتن اسکرین‌شات زنده از برنامه");
        AddLog("2026-12-19 14:31:52","خطا","اتصال یا کار ناموفق: تلاش مجدد (URLError)");
        AddLog("2026-12-19 14:31:12","در حال انجام","اتصال به درگاه برقرار شد");
        start.Enabled=false;stop.Enabled=true;origin.Text="https://lab.pooyangostaremari…";workspace.Text=@"C:\Users\LabUser\AppData\Local\MooryLabWorker\Workspace";key.Text=new string('•',24);
    }
    internal void CiValidateIndicator(){
        if(Environment.GetEnvironmentVariable("MOORY_CI_SELFTEST")!="1")throw new InvalidOperationException();
        ContactSucceeded();if(connectionCard.Text!="VM: متصل"||connectionDot.ForeColor!=Theme.Accent)throw new InvalidOperationException("connected indicator");
        lastContactTick=Environment.TickCount64-21000;CheckContactFreshness();if(connectionCard.Text!="VM: نامشخص"||connectionDot.ForeColor!=Theme.Gold)throw new InvalidOperationException("stale indicator");
        using var err=JsonDocument.Parse("{\"kind\":\"status\",\"value\":\"retrying\"}");ApplyEvent(err.RootElement);if(connectionCard.Text!="VM: قطع"||connectionDot.ForeColor!=Theme.Red)throw new InvalidOperationException("failed indicator");
        using var ok=JsonDocument.Parse("{\"kind\":\"mcp_status\",\"value\":\"available\"}");ApplyEvent(ok.RootElement);if(mcpCard.Text!="MCP: در دسترس"||mcpDot.ForeColor!=Theme.Accent)throw new InvalidOperationException("MCP indicator");
        using var ping=JsonDocument.Parse("{\"kind\":\"ping\",\"ping_ewma_ms\":42.4}");ApplyEvent(ping.RootElement);
        if(pingPill.Caption.Text!="پینگ: 42 ms")throw new InvalidOperationException("ping pill: "+pingPill.Caption.Text);
        var fast=DesktopSettings.Preset("fast");if(fast.chunk_size!=64||fast.screenshot_max_kb!=48)throw new InvalidOperationException("fast preset");
        var clamped=DesktopSettings.FromJson("{\"chunk_size\":999,\"screenshot_max_kb\":1,\"preset\":\"x\"}");
        if(clamped.chunk_size!=256||clamped.screenshot_max_kb!=16||clamped.preset!="custom")throw new InvalidOperationException("settings clamp");
        if(DesktopSettings.FromJson("{\"chunk_size\":0}").chunk_size!=0)throw new InvalidOperationException("chunk zero");
        if(DesktopSettings.FromJson("{\"chunk_size\":64}").chunk_size!=64)throw new InvalidOperationException("chunk 64");
        lastMcpTick=Environment.TickCount64-31000;CheckContactFreshness();if(mcpCard.Text!="MCP: نامشخص"||mcpDot.ForeColor!=Theme.Gold)throw new InvalidOperationException("MCP stale indicator");
        int before=entries.Count;
        using var raw=JsonDocument.Parse("{\"kind\":\"process_output\",\"message\":\"1234567890 repeated download progress\"}");ApplyEvent(raw.RootElement);
        if(entries.Count!=before)throw new InvalidOperationException("raw output must not enter log");
        using var jobStart=JsonDocument.Parse("{\"kind\":\"log\",\"at\":\"2026-12-19 17:45:00\",\"level\":\"info\",\"message\":\"شروع: دانلود نصب‌کننده جدید داخل ماشین\"}");ApplyEvent(jobStart.RootElement);
        lastContactTick=Environment.TickCount64-60000;CheckContactFreshness();
        if(connectionCard.Text!="VM: در حال انجام کار"||connectionDot.ForeColor!=Theme.Accent)throw new InvalidOperationException("running job indicator");
        using var jobDone=JsonDocument.Parse("{\"kind\":\"log\",\"at\":\"2026-12-19 17:46:00\",\"level\":\"success\",\"message\":\"انجام شد: دانلود نصب‌کننده جدید داخل ماشین (60 ثانیه)\"}");ApplyEvent(jobDone.RootElement);
        if(jobRunning)throw new InvalidOperationException("job must clear after finish");
        var jobRows=entries.Where(x=>x.Title=="دانلود نصب‌کننده جدید داخل ماشین").ToList();
        if(jobRows.Count!=1)throw new InvalidOperationException("one row per job, got "+jobRows.Count);
        if(jobRows[0].Status!="انجام شد"||jobRows[0].FinalSeconds!=60||jobRows[0].Message!="دانلود نصب‌کننده جدید داخل ماشین (1m 0s)")
            throw new InvalidOperationException("job row must flip to done with frozen timer: "+jobRows[0].Status+" / "+jobRows[0].Message);
        if(FormatDuration(5)!="5s"||FormatDuration(130)!="2m 10s")throw new InvalidOperationException("duration format");
        using var failStart=JsonDocument.Parse("{\"kind\":\"log\",\"at\":\"2026-12-19 17:47:00\",\"level\":\"info\",\"message\":\"شروع: کار ناموفق آزمایشی\"}");ApplyEvent(failStart.RootElement);
        using var failDone=JsonDocument.Parse("{\"kind\":\"log\",\"at\":\"2026-12-19 17:47:03\",\"level\":\"error\",\"message\":\"ناموفق بود: کار ناموفق آزمایشی (3 ثانیه)\"}");ApplyEvent(failDone.RootElement);
        var failRows=entries.Where(x=>x.Title=="کار ناموفق آزمایشی").ToList();
        if(failRows.Count!=1||failRows[0].Status!="خطا"||failRows[0].FinalSeconds!=3)throw new InvalidOperationException("failed job must stay one row with خطا");
        // Orphan start replayed from history (worker killed mid-job) must
        // not become a live job or restart the banner timer on reopen.
        using var histBegin=JsonDocument.Parse("{\"kind\":\"history_begin\"}");ApplyEvent(histBegin.RootElement);
        using var histStart=JsonDocument.Parse("{\"kind\":\"log\",\"history\":true,\"at\":\"2026-12-19 17:48:00\",\"level\":\"info\",\"message\":\"شروع: کار یتیم تاریخچه\"}");ApplyEvent(histStart.RootElement);
        if(jobRunning||currentJob.Text.StartsWith("▶"))throw new InvalidOperationException("history start must not be live");
        using var histEnd=JsonDocument.Parse("{\"kind\":\"history_end\"}");ApplyEvent(histEnd.RootElement);
        var orphan=entries.LastOrDefault(x=>x.Title=="کار یتیم تاریخچه");
        if(orphan==null||orphan.Status!="ناتمام"||orphan.FinalSeconds!=null)throw new InvalidOperationException("orphan history job must close as unfinished");
        // Live job interrupted by stop/exit: banner and timer must clear.
        using var liveStart=JsonDocument.Parse("{\"kind\":\"log\",\"at\":\"2026-12-19 17:49:00\",\"level\":\"info\",\"message\":\"شروع: کار زنده قطع‌شده\"}");ApplyEvent(liveStart.RootElement);
        if(!jobRunning||!currentJob.Text.StartsWith("▶"))throw new InvalidOperationException("live job must show in banner");
        CloseRunningRows(true);TickLogTimers();
        if(jobRunning||currentJob.Text.StartsWith("▶"))throw new InvalidOperationException("interrupted live job must clear banner");
        // Duplicate finish (result resend) must not close another job.
        using var dupDone=JsonDocument.Parse("{\"kind\":\"log\",\"at\":\"2026-12-19 17:49:05\",\"level\":\"success\",\"message\":\"انجام شد: کار زنده قطع‌شده (5 ثانیه)\"}");ApplyEvent(dupDone.RootElement);
        if(entries.Last(x=>x.Title=="کار زنده قطع‌شده").Status!="ناتمام")throw new InvalidOperationException("duplicate finish must be ignored");
        if(!remember.Checked||!allowTests.Checked||!allowSignedExec||!liveEnabled)throw new InvalidOperationException("permissions must default on");
        if(!autoRestart.Checked)throw new InvalidOperationException("auto-restart must default on");
        if(!new DesktopSettings().freeze_enabled)throw new InvalidOperationException("freeze must default on");
        using var freezeOn=JsonDocument.Parse("{\"kind\":\"freeze\",\"value\":true}");ApplyEvent(freezeOn.RootElement);
        if(!frozen||!currentJob.Text.Contains("کنترل دست توست"))throw new InvalidOperationException("freeze banner");
        using var freezeOff=JsonDocument.Parse("{\"kind\":\"freeze\",\"value\":false}");ApplyEvent(freezeOff.RootElement);
        if(frozen)throw new InvalidOperationException("freeze resume banner");
        if(!ShouldAutoRestart(true,true,false,1000,21000,0,false,false,false))throw new InvalidOperationException("auto-restart after 20s unhealthy");
        if(ShouldAutoRestart(true,true,false,1000,20999,0,false,false,false))throw new InvalidOperationException("no auto-restart before 20s");
        if(ShouldAutoRestart(true,true,true,1000,99000,0,false,false,false))throw new InvalidOperationException("no auto-restart while healthy");
        if(!ShouldAutoRestart(true,true,false,1000,99000,9,false,false,false))throw new InvalidOperationException("10th auto-restart attempt allowed");
        if(ShouldAutoRestart(true,true,false,1000,99000,10,false,false,false))throw new InvalidOperationException("auto-restart stops after 10 attempts");
        if(ShouldAutoRestart(true,true,false,1000,99000,0,true,false,false))throw new InvalidOperationException("manual stop blocks auto-restart");
        if(ShouldAutoRestart(false,true,false,1000,99000,0,false,false,false))throw new InvalidOperationException("switch off blocks auto-restart");
        if(ShouldAutoRestart(true,true,false,1000,99000,0,false,false,true))throw new InvalidOperationException("running job blocks auto-restart");
        var fitted=FitClientSize(new Rectangle(0,0,1366,720),1.25);
        if(fitted.Width>1093||fitted.Height>576)throw new InvalidOperationException("window must fit 1366x768 at 125% DPI");
        if(MinimumSize.Width>920||MinimumSize.Height>540)throw new InvalidOperationException("minimum size too large for VM screen");
        SetInputsEnabled(false);
        if(security.Enabled||!security.KeepColorWhenDisabled)throw new InvalidOperationException("security button must stay blue while running");
        SetInputsEnabled(true);
        AddLog("2026-12-19T08:04:12+03:30","انجام شد","زمان خوانا");
        if(entries[^1].Time!="2026-12-19 08:04:12")throw new InvalidOperationException("log time must be complete and readable");
    }
    void CheckContactFreshness(){
        // While a job runs the worker does not poll, so no fresh contact is
        // expected; that is "working", not an unknown/disconnected state.
        if(jobRunning)SetStatus("در حال انجام کار",Theme.Accent);
        else if(contactFresh && Environment.TickCount64-lastContactTick>20000){contactFresh=false;vmHealthy=false;SetStatus("نامشخص",Theme.Gold);}
        if(mcpFresh && Environment.TickCount64-lastMcpTick>30000){mcpFresh=false;mcpHealthy=false;SetMcpStatus("نامشخص",Theme.Gold);}
        EvaluateAutoRestart();
    }
    void ContactSucceeded(){lastContactTick=Environment.TickCount64;contactFresh=true;vmHealthy=true;SetStatus(jobRunning?"در حال انجام کار":"متصل",Theme.Accent);}
    void SetMcpStatus(string text,Color color){mcpCard.Text="MCP: "+text;mcpPill.Tint(color);headPanel?.PerformLayout();pillsPanel?.PerformLayout();}
    sealed class AdapterChoice{public required NetworkInterface Interface; public override string ToString(){int index=0;try{index=Interface.GetIPProperties().GetIPv4Properties()?.Index??0;}catch{}return index>0?Interface.Name+"  ("+index+")":Interface.Name;}}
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

    string DesktopSettingsPath=>Path.Combine(data,"desktop-settings.json");
    DesktopSettings LoadDesktopSettings()=>File.Exists(DesktopSettingsPath)?DesktopSettings.FromJson(File.ReadAllText(DesktopSettingsPath)):new DesktopSettings();
    static string HealthText(JsonElement e){
        string Num(string n,string unit)=>e.TryGetProperty(n,out var v)&&v.TryGetDouble(out var d)?d.ToString("0.#",CultureInfo.InvariantCulture)+unit:"—";
        return "سلامت — پینگ شبکه: "+Num("ping_ewma_ms"," ms")+" | اجرای کار: "+Num("exec_ms"," ms")+" | انکد اسکرین‌شات: "+Num("shot_encode_ms"," ms")+" | حجم: "+Num("shot_kb"," KB")+" | کیفیت: "+Num("shot_quality","")+" | ابعاد: "+Num("shot_width","")+"×"+Num("shot_height","");
    }
    void ShowDesktopSettings(){
        var current=LoadDesktopSettings();
        using var dialog=new Form{Text="تنظیمات دسکتاپ",ClientSize=new Size(760,720),MinimumSize=new Size(760,640)};Theme.Apply(dialog);dialog.RightToLeft=RightToLeft.Yes;
        var flow=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,WrapContents=false,Padding=new Padding(22),AutoScroll=true};dialog.Controls.Add(flow);
        flow.Controls.Add(Theme.Label("تنظیمات اسکرین‌شات و سرعت",Theme.Title));
        var health=Theme.Label(healthText,Theme.Small,Theme.Dim);health.MaximumSize=new Size(690,0);flow.Controls.Add(health);
        var presetBox=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList,Width=260,Font=Theme.Body,BackColor=Theme.FieldBg,ForeColor=Theme.Text};
        presetBox.Items.AddRange(new object[]{"سریع","متعادل","دقیق","سفارشی"});
        string[] presetNames={"fast","balanced","precise","custom"};
        presetBox.SelectedIndex=Math.Max(0,Array.IndexOf(presetNames,current.preset));
        var presetRow=new FlowLayoutPanel{AutoSize=true,WrapContents=false};presetRow.Controls.Add(Theme.Label("پریست"));presetRow.Controls.Add(presetBox);flow.Controls.Add(presetRow);
        var modeBox=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList,Width=320,Font=Theme.Body,BackColor=Theme.FieldBg,ForeColor=Theme.Text};
        modeBox.Items.AddRange(new object[]{"جا شدن در حجم (کیفیت تا سقف حجم کم می‌شود)","کیفیت ثابت (سقف حجم باز هم سخت است)"});
        modeBox.SelectedIndex=current.screenshot_mode=="fixed"?1:0;
        var modeRow=new FlowLayoutPanel{AutoSize=true,WrapContents=false};modeRow.Controls.Add(Theme.Label("حالت اسکرین‌شات"));modeRow.Controls.Add(modeBox);flow.Controls.Add(modeRow);
        var fields=new List<(string Label,NumericUpDown Box,Func<DesktopSettings,int> Get,Action<DesktopSettings,int> Set)>();
        bool loading=true;
        void AddField(string label,int lo,int hi,Func<DesktopSettings,int> get,Action<DesktopSettings,int> set){
            var box=new NumericUpDown{Minimum=lo,Maximum=hi,Width=130,Font=Theme.Body,BackColor=Theme.FieldBg,ForeColor=Theme.Text,Value=Math.Max(lo,Math.Min(hi,get(current)))};
            box.ValueChanged+=(_,_)=>{if(!loading)presetBox.SelectedIndex=3;};
            var row=new FlowLayoutPanel{AutoSize=true,WrapContents=false,Margin=new Padding(0,3,0,3)};
            var caption=Theme.Label(label);caption.AutoSize=false;caption.Width=470;caption.Height=28;row.Controls.Add(caption);row.Controls.Add(box);flow.Controls.Add(row);
            fields.Add((label,box,get,set));
        }
        AddField("بزرگ‌ترین ضلع اسکرین‌شات (پیکسل)",320,2560,d=>d.screenshot_max_edge,(d,v)=>d.screenshot_max_edge=v);
        AddField("کیفیت JPEG (درصد)",16,95,d=>d.screenshot_quality,(d,v)=>d.screenshot_quality=v);
        AddField("سقف سخت حجم اسکرین‌شات (KB)",16,150,d=>d.screenshot_max_kb,(d,v)=>d.screenshot_max_kb=v);
        AddField("مکث نگه‌داشتن کلیک (میلی‌ثانیه)",0,500,d=>d.click_hold_ms,(d,v)=>d.click_hold_ms=v);
        AddField("فاصلهٔ دو کلیک (میلی‌ثانیه)",10,400,d=>d.double_click_gap_ms,(d,v)=>d.double_click_gap_ms=v);
        AddField("مکث بین قدم‌ها (میلی‌ثانیه)",0,2000,d=>d.step_delay_ms,(d,v)=>d.step_delay_ms=v);
        AddField("مکث بین حرف‌های تایپ (میلی‌ثانیه)",0,200,d=>d.type_interval_ms,(d,v)=>d.type_interval_ms=v);
        AddField("سرعت کشیدن (میلی‌ثانیه به ازای هر ۱۰۰ پیکسل؛ ۰ = مدت ثابت)",0,2000,d=>d.drag_ms_per_100px,(d,v)=>d.drag_ms_per_100px=v);
        AddField("مدت پیش‌فرض کشیدن (میلی‌ثانیه)",0,5000,d=>d.drag_default_ms,(d,v)=>d.drag_default_ms=v);
        AddField("اندازهٔ دسته (قدم، ۰ تا ۲۵۶)",0,256,d=>d.chunk_size,(d,v)=>d.chunk_size=v);
        AddField("مکث بین دسته‌ها (میلی‌ثانیه)",0,2000,d=>d.chunk_pause_ms,(d,v)=>d.chunk_pause_ms=v);
        var freezeBox=new CheckBox{Text="توقف فوری با اولین کلیک یا کلید من هنگام کار (Freeze)",Checked=current.freeze_enabled,AutoSize=true,ForeColor=Theme.Text,Font=Theme.Body,Margin=new Padding(0,10,0,4)};
        freezeBox.CheckedChanged+=(_,_)=>{if(!loading)presetBox.SelectedIndex=3;};
        flow.Controls.Add(freezeBox);
        flow.Controls.Add(Theme.Label("با کلیک شما کار متوقف می‌شود و آن کلیک به برنامه‌ها نمی‌رسد؛ ادامه با دکمه «ادامه بده» یا Ctrl+Alt+F.",Theme.Small,Theme.Dim));
        DesktopSettings Collect(){
            var d=new DesktopSettings{preset=presetNames[Math.Max(0,presetBox.SelectedIndex)],screenshot_mode=modeBox.SelectedIndex==1?"fixed":"fit",freeze_enabled=freezeBox.Checked};
            foreach(var f in fields)f.Set(d,(int)f.Box.Value);
            return d.Clamp();
        }
        void Fill(DesktopSettings d){
            loading=true;current=d;
            presetBox.SelectedIndex=Math.Max(0,Array.IndexOf(presetNames,d.preset));
            modeBox.SelectedIndex=d.screenshot_mode=="fixed"?1:0;
            foreach(var f in fields)f.Box.Value=Math.Max(f.Box.Minimum,Math.Min(f.Box.Maximum,f.Get(d)));
            freezeBox.Checked=d.freeze_enabled;
            loading=false;
        }
        presetBox.SelectedIndexChanged+=(_,_)=>{if(!loading&&presetBox.SelectedIndex<3)Fill(DesktopSettings.Preset(presetNames[presetBox.SelectedIndex]));};
        modeBox.SelectedIndexChanged+=(_,_)=>{if(!loading)presetBox.SelectedIndex=3;};
        loading=false;
        var result=Theme.Label("",Theme.Body,Theme.Accent);result.MaximumSize=new Size(690,0);
        var buttons=new FlowLayoutPanel{AutoSize=true,WrapContents=false,Margin=new Padding(0,12,0,0)};
        var save=Theme.Button("ذخیره",Theme.Green);var reset=Theme.Button("بازنشانی به متعادل",Theme.Gold);
        var test=Theme.Button("تست زندهٔ حجم (بدون ذخیره)",Theme.Blue);var cancel=Theme.Button("انصراف",Theme.Blue);
        buttons.Controls.Add(save);buttons.Controls.Add(reset);buttons.Controls.Add(test);buttons.Controls.Add(cancel);
        flow.Controls.Add(buttons);flow.Controls.Add(result);
        reset.Click+=(_,_)=>Fill(DesktopSettings.Preset("balanced"));
        save.Click+=async (_,_)=>{
            try{Directory.CreateDirectory(data);string temp=DesktopSettingsPath+".tmp";File.WriteAllText(temp,Collect().ToJson());File.Move(temp,DesktopSettingsPath,true);
                await SendControl(new{command="reload_settings"});dialog.DialogResult=DialogResult.OK;dialog.Close();}
            catch{MessageBox.Show("ذخیرهٔ تنظیمات ناموفق بود.");}
        };
        test.Click+=async (_,_)=>{
            test.Enabled=false;result.Text="در حال تست…";
            try{result.Text=await TestScreenshotLive(Collect());}
            catch(Exception ex){result.Text="تست ناموفق: "+ex.GetType().Name;}
            finally{test.Enabled=true;}
        };
        cancel.Click+=(_,_)=>dialog.Close();
        dialog.ShowDialog(this);
    }
    // One-shot capture with candidate settings: metadata only comes back,
    // the JPEG itself is discarded in Python and never written to disk.
    async Task<string> TestScreenshotLive(DesktopSettings candidate){
        string root=AppContext.BaseDirectory,py=Path.Combine(root,"runtime","python.exe");
        if(!File.Exists(py))return "پایتون داخلی پیدا نشد.";
        var info=new ProcessStartInfo(py){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true,WorkingDirectory=root,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
        info.ArgumentList.Add("-u");info.ArgumentList.Add("-c");
        info.ArgumentList.Add("import sys,json;sys.path.insert(0,'lab-worker');import desktop_input,worker_settings;cfg=worker_settings.clamp(json.loads(sys.stdin.read()));shot=desktop_input.capture_screenshot(settings=cfg);shot.pop('data',None);print(json.dumps(shot))");
        info.Environment.Remove("PYTHONPATH");info.Environment.Remove("PYTHONHOME");info.Environment["PYTHONNOUSERSITE"]="1";info.Environment["PYTHONUTF8"]="1";
        using var p=Process.Start(info)??throw new InvalidOperationException();
        await p.StandardInput.WriteAsync(candidate.ToJson());p.StandardInput.Close();
        string output=await p.StandardOutput.ReadToEndAsync();await p.WaitForExitAsync();
        if(p.ExitCode!=0||output.Trim().Length==0)return "اسکرین‌شات تست گرفته نشد.";
        using var doc=JsonDocument.Parse(output.Trim().Split('\n').Last());var r=doc.RootElement;
        return "تست زنده: "+r.GetProperty("width").GetInt32()+"×"+r.GetProperty("height").GetInt32()
            +" | حجم "+r.GetProperty("kb").GetDouble().ToString("0.#",CultureInfo.InvariantCulture)+" KB از سقف "+candidate.screenshot_max_kb+" KB"
            +" | کیفیت "+r.GetProperty("quality").GetInt32()+" | انکد "+r.GetProperty("encode_ms").GetInt32()+" ms"
            +" | تلاش انکد "+r.GetProperty("encode_attempts").GetInt32();
    }
    void ShowSecurity(){
        string publicPath=Path.Combine(data,"controller-public.json");
        string fingerprint=File.Exists(publicPath)?Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(publicPath))).Substring(0,24):"ناموجود";
        using var dialog=new Form{Text="امنیت و دسترسی",ClientSize=new Size(730,520),MinimumSize=new Size(730,520)};Theme.Apply(dialog);dialog.RightToLeft=RightToLeft.Yes;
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
        var live=new CheckBox{Text="اتصال زنده سریع (خاموش = برگشت به روش صف و سرزدن)",Checked=liveEnabled,AutoSize=true,ForeColor=Theme.Text,Margin=new Padding(6,0,6,14)};flow.Controls.Add(live);
        var ok=Theme.Button("ثبت انتخاب",Theme.Green);var cancel=Theme.Button("انصراف",Theme.Blue);var buttons=new FlowLayoutPanel{AutoSize=true,WrapContents=false};buttons.Controls.Add(ok);buttons.Controls.Add(cancel);flow.Controls.Add(buttons);
        ok.Click+=(_,_)=>{if(allow.Checked&&!allowSignedExec&&MessageBox.Show("کنترلگر می‌تواند برنامه اجرا و فایل‌های VM را تغییر دهد. فقط در VM اختصاصی ادامه دهید.","تأیید دسترسی",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes)return;allowSignedExec=allow.Checked;liveEnabled=live.Checked;SaveConfig();dialog.DialogResult=DialogResult.OK;dialog.Close();};cancel.Click+=(_,_)=>dialog.Close();dialog.ShowDialog(this);
    }
    string ConfigPath=>Path.Combine(data,"settings.json");
    string KeyPath=>Path.Combine(data,"worker-key.dpapi");
    void LoadConfig(){try{if(File.Exists(ConfigPath)){using var j=JsonDocument.Parse(File.ReadAllText(ConfigPath));origin.Text=j.RootElement.GetProperty("origin").GetString()??"";workspace.Text=j.RootElement.GetProperty("workspace").GetString()??workspace.Text;if(j.RootElement.TryGetProperty("allowSignedExec",out var allow))allowSignedExec=allow.ValueKind==JsonValueKind.True;if(j.RootElement.TryGetProperty("liveEnabled",out var liveCfg))liveEnabled=liveCfg.ValueKind==JsonValueKind.True;if(j.RootElement.TryGetProperty("allowTests",out var tests))allowTests.Checked=tests.ValueKind==JsonValueKind.True;if(j.RootElement.TryGetProperty("remember",out var rem))remember.Checked=rem.ValueKind==JsonValueKind.True;if(j.RootElement.TryGetProperty("autoRestart",out var ar))autoRestart.Checked=ar.ValueKind==JsonValueKind.True;if(j.RootElement.TryGetProperty("adapterId",out var aid)){string? target=aid.GetString();for(int i=0;i<adapter.Items.Count;i++)if((adapter.Items[i] as AdapterChoice)?.Interface.Id==target){adapter.SelectedIndex=i;break;}}}}catch{}
        if(LoadSavedKey())remember.Checked=true;
    }
    bool LoadSavedKey(){try{if(!File.Exists(KeyPath))return false;byte[] protectedBytes=File.ReadAllBytes(KeyPath);byte[] clear=ProtectedData.Unprotect(protectedBytes,null,DataProtectionScope.CurrentUser);try{key.Text=Encoding.UTF8.GetString(clear);}finally{Array.Clear(clear);}return true;}catch{return false;}}
    void SaveConfig(){Directory.CreateDirectory(data);string temp=ConfigPath+".tmp";File.WriteAllText(temp,JsonSerializer.Serialize(new{origin=origin.Text.Trim(),workspace=workspace.Text.Trim(),allowSignedExec,liveEnabled,allowTests=allowTests.Checked,remember=remember.Checked,autoRestart=autoRestart.Checked,adapterId=AdapterId}));File.Move(temp,ConfigPath,true);
        if(remember.Checked&&key.Text.Trim().Length==64){byte[] clear=Encoding.UTF8.GetBytes(key.Text.Trim());try{byte[] encrypted=ProtectedData.Protect(clear,null,DataProtectionScope.CurrentUser);File.WriteAllBytes(KeyPath+".tmp",encrypted);File.Move(KeyPath+".tmp",KeyPath,true);}finally{Array.Clear(clear);}}
        else if(!remember.Checked&&File.Exists(KeyPath)) File.Delete(KeyPath);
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
    void SetInputsEnabled(bool on){origin.Enabled=workspace.Enabled=key.Enabled=remember.Enabled=allowTests.Enabled=choose.Enabled=security.Enabled=adapter.Enabled=on;}
    async Task StartWorker(){
        if(agent!=null)return;
        if(!Uri.TryCreate(origin.Text.Trim(),UriKind.Absolute,out var u)||u.Scheme!="https"||!string.IsNullOrEmpty(u.UserInfo)||u.AbsolutePath!="/"||!string.IsNullOrEmpty(u.Query)||!string.IsNullOrEmpty(u.Fragment)) {MessageBox.Show("آدرس باید فقط یک مبدأ HTTPS باشد.");return;}
        string hex=key.Text.Trim();if(hex.Length!=64||!hex.All(Uri.IsHexDigit))hex=restartKey;
        if(hex.Length!=64||!hex.All(Uri.IsHexDigit)){MessageBox.Show("کلید Worker باید ۶۴ رقم هگزادسیمال باشد.");return;}
        string folder=workspace.Text.Trim();try{folder=Path.GetFullPath(folder);if(folder==Path.GetPathRoot(folder))throw new Exception();Directory.CreateDirectory(folder);}catch{MessageBox.Show("پوشهٔ کار معتبر نیست.");return;}
        string root=AppContext.BaseDirectory;string py=Path.Combine(root,"runtime","python.exe");string script=Path.Combine(root,"lab-worker","desktop_agent.py");
        if(!File.Exists(py)||!File.Exists(script)){MessageBox.Show("فایل‌های برنامه ناقص‌اند؛ نصب را بررسی کنید.");return;}
        try{
            SaveConfig();
            var info=new ProcessStartInfo(py){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true,WorkingDirectory=root,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
            info.ArgumentList.Add("-u");info.ArgumentList.Add(script);info.Environment.Remove("PYTHONPATH");info.Environment.Remove("PYTHONHOME");info.Environment["PYTHONNOUSERSITE"]="1";info.Environment["PYTHONUTF8"]="1";
            contactFresh=false;mcpFresh=false;vmHealthy=false;mcpHealthy=false;unhealthySince=Environment.TickCount64;
            SetStatus("در حال اتصال",Theme.Gold);SetMcpStatus("در حال بررسی",Theme.Gold);
            var p=new Process{StartInfo=info,EnableRaisingEvents=true};if(!p.Start())throw new InvalidOperationException();agent=p;
            string setup=JsonSerializer.Serialize(new{origin=u.GetLeftPart(UriPartial.Authority),key=hex,workspace=folder,state=data,allow_tests=allowTests.Checked,recipient,allow_signed_exec=allowSignedExec,live_enabled=liveEnabled,network_adapter=AdapterId});
            await p.StandardInput.WriteLineAsync(setup);await p.StandardInput.FlushAsync();key.Clear();restartKey=hex;hex="";setup="";
            start.Enabled=false;stop.Enabled=true;SetInputsEnabled(false);networkTimer.Start();connectionTimer.Start();await SampleAdapter();
            _=ReadOutput(p);_=ReadErrors(p);_=ObserveExit(p);
        }catch(Exception e){if(agent is Process failed){try{failed.Kill(true);}catch{}failed.Dispose();}agent=null;SetStatus("خطا",Theme.Red);MessageBox.Show("شروع ورکر ناموفق بود: "+e.GetType().Name);}
    }
    async Task ReadOutput(Process p){try{while(await p.StandardOutput.ReadLineAsync() is string line){if(line.Length>250000)continue;try{using var doc=JsonDocument.Parse(line);ApplyEvent(doc.RootElement);}catch(JsonException){}}}catch(ObjectDisposedException){}catch(IOException){}}
    async Task ReadErrors(Process p){try{while(await p.StandardError.ReadLineAsync() is string _){} }catch(ObjectDisposedException){}catch(IOException){}}
    async Task ObserveExit(Process p){try{await p.WaitForExitAsync();}catch{} if(agent==p){agent=null;CloseRunningRows(true);if(!closing){start.Enabled=true;stop.Enabled=false;SetInputsEnabled(true);networkTimer.Stop();if(!restarting)connectionTimer.Stop();contactFresh=false;mcpFresh=false;vmHealthy=false;mcpHealthy=false;SetStatus("متوقف",Theme.Dim);SetMcpStatus("متوقف",Theme.Dim);if(remember.Checked)LoadSavedKey();
        // Unexpected exit while auto-restart is on: same guarded restart.
        if(autoRestart.Checked&&!manualStop&&!restarting&&restartAttempts<10&&restartKey.Length==64)_=RestartWorker();
        else if(autoRestart.Checked&&!manualStop&&!restarting&&restartAttempts>=10)_=GiveUpAutoRestart();}}p.Dispose();}
    void EvaluateAutoRestart(){
        bool healthy=vmHealthy&&mcpHealthy;
        if(healthy){unhealthySince=0;restartAttempts=0;autoRestartGaveUp=false;return;}
        if(agent==null||manualStop||restarting||jobRunning||!autoRestart.Checked)return;
        long now=Environment.TickCount64;
        if(unhealthySince==0){unhealthySince=now;return;}
        if(restartAttempts>=10){if(now-unhealthySince>=20000)_=GiveUpAutoRestart();return;}
        if(ShouldAutoRestart(autoRestart.Checked,true,false,unhealthySince,now,restartAttempts,manualStop,restarting,jobRunning))
            _=RestartWorker();
    }
    async Task GiveUpAutoRestart(){
        if(autoRestartGaveUp||closing)return;
        autoRestartGaveUp=true;manualStop=true;restartKey="";unhealthySince=0;
        AddLog(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),"خطا","بعد از ۱۰ بار تلاش راه‌اندازی مجدد متوقف شد");
        currentJob.Text="✕ بعد از ۱۰ بار تلاش راه‌اندازی مجدد متوقف شد";currentJob.ForeColor=Theme.Red;
        try{await StopWorker();}catch{}
    }
    async Task RestartWorker(){
        if(restarting||manualStop||closing||!autoRestart.Checked||restartAttempts>=10)return;
        restarting=true;restartAttempts++;unhealthySince=0;
        try{
            AddLog(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),"در حال انجام","ارتباط ۲۰ ثانیه قطع بود؛ راه‌اندازی مجدد خودکار");
            var p=agent;
            if(p!=null){await StopWorker();
                for(int i=0;i<50&&agent!=null;i++)await Task.Delay(200);
                if(agent!=null){try{agent.Kill(true);}catch{}for(int i=0;i<25&&agent!=null;i++)await Task.Delay(200);}
            }
            await Task.Delay(5000);
            if(!manualStop&&!closing&&autoRestart.Checked&&agent==null)await StartWorker();
        }catch{}finally{restarting=false;}
    }
    async Task StopWorker(){var p=agent;if(p==null)return;stop.Enabled=false;SetStatus("در حال توقف",Theme.Gold);try{networkTimer.Stop();await SampleAdapter();await SendControl(new{command="stop"});}catch{}}
    void ApplyEvent(JsonElement e){
        if(!e.TryGetProperty("kind",out var k))return;string kind=k.GetString()??"";
        if(kind=="contact")ContactSucceeded();
        else if(kind=="mcp_status") {lastMcpTick=Environment.TickCount64;mcpFresh=true;mcpHealthy=e.GetProperty("value").GetString()=="available";if(mcpHealthy)SetMcpStatus("در دسترس",Theme.Accent);else SetMcpStatus("در دسترس نیست",Theme.Red);}
        else if(kind=="status") {switch(e.GetProperty("value").GetString()){case "connecting":contactFresh=false;vmHealthy=false;SetStatus("در حال اتصال",Theme.Gold);break;case "connected":CheckContactFreshness();break;case "retrying":contactFresh=false;vmHealthy=false;SetStatus("قطع",Theme.Red);break;case "stopped":contactFresh=false;vmHealthy=false;SetStatus("متوقف",Theme.Dim);break;}}
        else if(kind=="adapter_traffic"){
            long sent=e.GetProperty("today_sent").GetInt64(),received=e.GetProperty("today_received").GetInt64();
            todayTotal.Text=SizeText(sent+received);todayFlow.Text="↓ "+SizeText(received)+"    ↑ "+SizeText(sent);
            sent=e.GetProperty("session_sent").GetInt64();received=e.GetProperty("session_received").GetInt64();
            sessionFlow.Text="↓ "+SizeText(received)+"    ↑ "+SizeText(sent);
            updated.Text="آخرین به‌روزرسانی: همین حالا";
        }
        else if(kind=="adapter_error"){AddLog(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),"خطا","ثبت ترافیک آداپتور متوقف شد؛ تنظیمات شبکه را بررسی کنید.");}
        else if(kind=="process_output"){} // ignore raw command output by design
        else if(kind=="history_begin"){entries.RemoveAll(x=>!(x.Live&&x.Status=="در حال انجام"));RefreshLogItems();}
        else if(kind=="history_end"){CloseRunningRows(false);}
        else if(kind=="log"){
            string level=e.GetProperty("level").GetString()??"info";string msg=e.GetProperty("message").GetString()??"";
            string at=e.GetProperty("at").GetString()??"";
            bool history=e.TryGetProperty("history",out var hv)&&hv.ValueKind==JsonValueKind.True;
            if(msg.StartsWith("شروع: ")){string title=msg.Substring(6);StartJobRow(at,title,live:!history);if(!history){currentJob.Text="▶ "+title;currentJob.ForeColor=Theme.Accent;SetStatus("در حال انجام کار",Theme.Accent);}}
            else if(msg.StartsWith("انجام شد: ")){var (title,sec)=SplitElapsed(msg.Substring(10));if(FinishJobRow(title,true,sec,live:!history)&&!history&&!jobRunning){currentJob.Text="✓ "+title;currentJob.ForeColor=Theme.Accent;}}
            else if(msg.StartsWith("ناموفق بود: ")){var (title,sec)=SplitElapsed(msg.Substring(12));if(FinishJobRow(title,false,sec,live:!history)&&!history&&!jobRunning){currentJob.Text="✕ "+title;currentJob.ForeColor=Theme.Red;}}
            else if(msg.StartsWith("لغو شد: ")){var (title,sec)=SplitElapsed(msg.Substring(8));if(FinishJobRow(title,false,sec,"لغو شد",live:!history)&&!history&&!jobRunning){currentJob.Text="✕ "+title;currentJob.ForeColor=Theme.Red;}}
            else AddLog(at,level=="success"?"انجام شد":level=="error"?"خطا":"در حال انجام",msg);
        }
        else if(kind=="adapter_history"){history.BeginUpdate();history.Items.Clear();foreach(var row in e.GetProperty("rows").EnumerateArray()){var item=new ListViewItem(SizeText(row.GetProperty("received").GetInt64()));item.SubItems.Add(SizeText(row.GetProperty("sent").GetInt64()));item.SubItems.Add(row.GetProperty("day").GetString()??"");history.Items.Add(item);}history.EndUpdate();}
        else if(kind=="ping"){double ms=e.TryGetProperty("ping_ewma_ms",out var pv)&&pv.TryGetDouble(out var pd)?pd:0;pingPill.Caption.Text="پینگ: "+ms.ToString("0",CultureInfo.InvariantCulture)+" ms";pingPill.Tint(Theme.Accent);headPanel?.PerformLayout();pillsPanel?.PerformLayout();}
        else if(kind=="health"){healthText=HealthText(e);}
        else if(kind=="freeze"){
            frozen=e.TryGetProperty("value",out var fv)&&fv.ValueKind==JsonValueKind.True;
            resumeFreeze.Visible=frozen;
            if(frozen){currentJob.Text="⏸ متوقف شد، کنترل دست توست";currentJob.ForeColor=Theme.Red;}
            else RefreshBanner();
        }
        else if(kind=="fatal"){SetStatus("خطا",Theme.Red);MessageBox.Show(e.GetProperty("message").GetString()??"خطای ورکر");}
    }
    static string SizeText(long n){double d=n;string[] u={"B","KiB","MiB","GiB","TiB"};int i=0;while(d>=1024&&i<u.Length-1){d/=1024;i++;}return i==0?d.ToString("0")+" "+u[i]:d.ToString("0.00")+" "+u[i];}
    void SetStatus(string text,Color color){connectionCard.Text="VM: "+text;vmPill.Tint(color);headPanel?.PerformLayout();pillsPanel?.PerformLayout();}
    void OnClosing(object? sender,FormClosingEventArgs e){if(agent is not null){if(MessageBox.Show("با بستن پنجره، ورکر و کار فعال آن متوقف می‌شود. ادامه می‌دهید؟","توقف ورکر",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes){e.Cancel=true;return;}closing=true;try{agent.Kill(true);}catch{}}}
}
