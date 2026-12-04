param(
    [int]$ProcessId,
    [int]$ClientX,
    [int]$ClientY,
    [string]$PathsJson = '[]',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
Add-Type -ReferencedAssemblies System.Windows.Forms,System.Drawing -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

public static class NativeFileDrop {
    [StructLayout(LayoutKind.Sequential)]
    public struct Point { public int X, Y; public Point(int x, int y) { X=x; Y=y; } }
    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    public struct MonitorInfo { public uint Size; public Rect Monitor, Work; public uint Flags; }
    [DllImport("user32.dll")] static extern bool GetCursorPos(out Point point);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern void mouse_event(uint flags, uint x, uint y, uint data, UIntPtr extra);
    [DllImport("user32.dll")] static extern bool ClientToScreen(IntPtr window, ref Point point);
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr window, out Rect rect);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll",EntryPoint="GetWindowLongW")] static extern int GetWindowLong(IntPtr window, int index);
    [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
    [DllImport("user32.dll",SetLastError=true)] static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(Point point);
    [DllImport("user32.dll")] static extern IntPtr MonitorFromPoint(Point point, uint flags);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);

    static uint Drag(string[] paths, Point target, bool selfTest, CancellationToken cancellation) {
        uint effect = 0;
        bool received = false;
        Control receiver = null;
        Exception inputFailure = null;
        Thread inputThread = null;
        var monitor = new MonitorInfo { Size = (uint)Marshal.SizeOf(typeof(MonitorInfo)) };
        if (!GetMonitorInfo(MonitorFromPoint(target,2),ref monitor)) throw new Exception("Cannot locate the test monitor.");
        using (var form = new Form()) {
            form.Text = "LovelyHashcat drop test";
            form.ShowInTaskbar = false;
            form.FormBorderStyle = FormBorderStyle.FixedToolWindow;
            form.TopMost = true;
            form.StartPosition = FormStartPosition.Manual;
            var source = new Label { Text="Test file", Dock=DockStyle.Left, Width=130, TextAlign=ContentAlignment.MiddleCenter, BackColor=Color.LightPink };
            form.Controls.Add(source);
            source.QueryContinueDrag += delegate(object sender, QueryContinueDragEventArgs args) { if(cancellation.IsCancellationRequested) args.Action=DragAction.Cancel; };
            if (selfTest) {
                var destination = new Label { Text="Drop target", Dock=DockStyle.Right, Width=130, AllowDrop=true, TextAlign=ContentAlignment.MiddleCenter, BackColor=Color.LightBlue };
                destination.DragEnter += delegate(object sender, DragEventArgs args) { args.Effect=args.Data.GetDataPresent(DataFormats.FileDrop)?DragDropEffects.Copy:DragDropEffects.None; };
                destination.DragOver += delegate(object sender, DragEventArgs args) { args.Effect=DragDropEffects.Copy; };
                destination.DragDrop += delegate(object sender, DragEventArgs args) {
                    var actual=(string[])args.Data.GetData(DataFormats.FileDrop);
                    received=actual.Length==paths.Length;
                    for(int index=0;received && index<paths.Length;index++) received=actual[index]==paths[index];
                };
                form.Controls.Add(destination);
                receiver=destination;
            }
            source.MouseDown += delegate(object sender, MouseEventArgs args) {
                if(args.Button!=MouseButtons.Left)return;
                effect=(uint)source.DoDragDrop(new DataObject(DataFormats.FileDrop,paths),DragDropEffects.Copy);
                form.Close();
            };
            form.Shown += delegate {
                int width=selfTest?360:170;
                int left=target.X<(monitor.Work.Left+monitor.Work.Right)/2?monitor.Work.Right-width-20:monitor.Work.Left+20;
                SetWindowPos(form.Handle,new IntPtr(-1),left,monitor.Work.Top+20,width,130,0x40);
                SetForegroundWindow(form.Handle);
                Rect sourceBounds;
                if(!GetWindowRect(source.Handle,out sourceBounds))throw new Exception("Cannot locate the drag source.");
                var start=new Point(sourceBounds.Left+30,sourceBounds.Top+30);
                if(selfTest) {
                    Rect targetBounds;
                    if(!GetWindowRect(receiver.Handle,out targetBounds))throw new Exception("Cannot locate the test receiver.");
                    target=new Point((targetBounds.Left+targetBounds.Right)/2,(targetBounds.Top+targetBounds.Bottom)/2);
                }
                inputThread=new Thread(delegate() {
                    var awareness=SetThreadDpiAwarenessContext(new IntPtr(-4));
                    try {
                        Thread.Sleep(250);
                        if(GetAncestor(WindowFromPoint(start),2)!=form.Handle) throw new Exception("Test source is covered.");
                        SetCursorPos(start.X,start.Y);
                        mouse_event(2,0,0,0,UIntPtr.Zero);
                        for(int step=1;step<=12 && !cancellation.IsCancellationRequested;step++) {
                            Thread.Sleep(50);
                            SetCursorPos(start.X+(target.X-start.X)*step/12,start.Y+(target.Y-start.Y)*step/12);
                        }
                        Thread.Sleep(100);
                    } catch(Exception error) { inputFailure=error; }
                    finally { mouse_event(4,0,0,0,UIntPtr.Zero); SetThreadDpiAwarenessContext(awareness); }
                });
                inputThread.IsBackground=true;
                inputThread.Start();
            };
            Application.Run(form);
            if(inputThread!=null)inputThread.Join();
        }
        if(inputFailure!=null)throw inputFailure;
        if(effect!=1 || (selfTest && !received))throw new Exception("Native OLE drop did not reach its receiver.");
        return effect;
    }

    public static string Run(int processId, int clientX, int clientY, string[] paths, bool selfTest) {
        if(paths.Length==0)throw new ArgumentException("A fixture path is required.");
        foreach(var path in paths)if(!System.IO.File.Exists(path)&&!System.IO.Directory.Exists(path))throw new ArgumentException("Missing test fixture.");
        var awareness=SetThreadDpiAwarenessContext(new IntPtr(-4));
        Point original;
        if(!GetCursorPos(out original))throw new Exception("Cannot read pointer position.");
        var foreground=GetForegroundWindow();
        IntPtr testWindow=IntPtr.Zero;
        bool originallyTopmost=false;
        uint effect=0;
        Exception failure=null;
        using(var cancellation=new CancellationTokenSource()) {
            var worker=new Thread(delegate() {
                SetThreadDpiAwarenessContext(new IntPtr(-4));
                try {
                    var target=original;
                    if(!selfTest) {
                        var process=Process.GetProcessById(processId);
                        var window=process.MainWindowHandle;
                        if(window==IntPtr.Zero||process.MainWindowTitle!="LovelyHashcat")throw new Exception("Expected the isolated LovelyHashcat test window.");
                        testWindow=window;
                        originallyTopmost=(GetWindowLong(window,-20)&8)!=0;
                        Rect bounds;
                        if(!GetClientRect(window,out bounds)||clientX<0||clientY<0||clientX>=bounds.Right||clientY>=bounds.Bottom)throw new Exception("Drop point is outside the client area.");
                        target=new Point(clientX,clientY);
                        if(!ClientToScreen(window,ref target))throw new Exception("ClientToScreen failed.");
                        bool positioned=SetWindowPos(window,new IntPtr(-1),0,0,0,0,0x43);
                        int positionError=Marshal.GetLastWin32Error();
                        SetForegroundWindow(window);
                        Thread.Sleep(100);
                        for(int attempt=0;attempt<12 && GetAncestor(WindowFromPoint(target),2)!=window;attempt++) {
                            positioned=SetWindowPos(window,new IntPtr(-1),0,0,0,0,0x43);
                            positionError=Marshal.GetLastWin32Error();
                            SetForegroundWindow(window);
                            Thread.Sleep(50);
                        }
                        if(GetAncestor(WindowFromPoint(target),2)!=window) {
                            Rect rectangle;GetWindowRect(window,out rectangle);
                            throw new Exception("Test target is covered: window="+window+" visible="+IsWindowVisible(window)+" iconic="+IsIconic(window)+" extendedStyle="+GetWindowLong(window,-20)+" positioned="+positioned+" error="+positionError+" rect="+rectangle.Left+","+rectangle.Top+","+rectangle.Right+","+rectangle.Bottom+" screenPoint="+target.X+","+target.Y+" actual="+WindowFromPoint(target)+" root="+GetAncestor(WindowFromPoint(target),2));
                        }
                    }
                    effect=Drag(paths,target,selfTest,cancellation.Token);
                } catch(Exception error) { failure=error; }
            });
            worker.SetApartmentState(ApartmentState.STA);
            worker.IsBackground=true;
            try {
                worker.Start();
                if(!worker.Join(5000)) {
                    cancellation.Cancel();
                    mouse_event(4,0,0,0,UIntPtr.Zero);
                    worker.Join(1000);
                    throw new TimeoutException("Native drag did not complete within five seconds.");
                }
                if(failure!=null)throw failure;
                return "{\"effect\":"+effect+",\"files\":"+paths.Length+",\"selfTest\":"+selfTest.ToString().ToLowerInvariant()+"}";
            } finally {
                mouse_event(4,0,0,0,UIntPtr.Zero);
                SetCursorPos(original.X,original.Y);
                if(testWindow!=IntPtr.Zero)SetWindowPos(testWindow,new IntPtr(originallyTopmost?-1:-2),0,0,0,0,0x13);
                SetForegroundWindow(foreground);
                SetThreadDpiAwarenessContext(awareness);
            }
        }
    }
}
'@

$paths = [string[]](ConvertFrom-Json -InputObject $PathsJson)
[NativeFileDrop]::Run($ProcessId, $ClientX, $ClientY, $paths, $SelfTest.IsPresent)
