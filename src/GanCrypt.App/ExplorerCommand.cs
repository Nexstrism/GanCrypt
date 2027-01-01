using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;

namespace GanCrypt;

// An out-of-process shell verb receives the whole selection, including paths with spaces.
internal sealed class ExplorerCommand(bool decrypt = false) : IClassFactory, IExecuteCommand, IObjectWithSelection
{
    public ExplorerCommand() : this(false) { }

    private readonly Guid id = new(decrypt ? "FED1C7AF-043E-40A6-BF9C-03E0C9CB850A"
        : "CA301B69-411D-4709-B870-1BBFFAC202E7");
    private IShellItemArray? items;
    private readonly Dispatcher dispatcher = Application.Current.Dispatcher;
    private readonly DispatcherTimer timeout = new() { Interval = TimeSpan.FromSeconds(30) };

    public void Register()
    {
        Marshal.ThrowExceptionForHR(CoRegisterClassObject(id, this, 4, 0, out uint cookie));
        Application.Current.Exit += (_, _) => CoRevokeClassObject(cookie);
        timeout.Tick += (_, _) => Application.Current.Shutdown();
        timeout.Start();
    }

    public void CreateInstance(IntPtr outer, in Guid iid, out IntPtr result)
    {
        if (outer != IntPtr.Zero)
            throw new COMException("Aggregation is unsupported.", unchecked((int)0x80040110));
        IntPtr unknown = Marshal.GetIUnknownForObject(this);
        try { Marshal.ThrowExceptionForHR(Marshal.QueryInterface(unknown, iid, out result)); }
        finally { Marshal.Release(unknown); }
    }

    public void LockServer(bool locked) { }
    public void SetSelection(IShellItemArray selection) => items = selection;
    public void GetSelection(in Guid iid, out IntPtr result) => throw new NotImplementedException();
    public void SetKeyState(uint value) { }
    public void SetParameters(string value) { }
    public void SetPosition(long point) { }
    public void SetShowWindow(int value) { }
    public void SetNoShowUI(bool value) { }
    public void SetDirectory(string value) { }

    public void Execute()
    {
        if (items == null)
            throw new InvalidOperationException("No selection.");
        items.GetCount(out uint count);
        var paths = new string[count];
        for (uint i = 0; i < count; i++)
        {
            items.GetItemAt(i, out var item);
            item.GetDisplayName(0x80058000, out paths[i]); // SIGDN_FILESYSPATH
        }
        items = null;
        // COM can call Execute on an MTA worker. Only the application's STA may create WPF controls.
        dispatcher.BeginInvoke(() =>
        {
            timeout.Stop();
            var window = new MainWindow();
            window.SelectFiles(paths, decrypt);
            window.ShowSelected();
        });
    }

    [DllImport("ole32.dll")]
    private static extern int CoRegisterClassObject(in Guid id, [MarshalAs(UnmanagedType.IUnknown)] object factory,
        uint context, uint flags, out uint cookie);

    [DllImport("ole32.dll")]
    private static extern int CoRevokeClassObject(uint cookie);
}

[ComImport, Guid("00000001-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IClassFactory
{
    void CreateInstance(IntPtr outer, in Guid iid, out IntPtr result);
    void LockServer([MarshalAs(UnmanagedType.Bool)] bool locked);
}

[ComImport, Guid("7F9185B0-CB92-43C5-80A9-92277A4F7B54"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IExecuteCommand
{
    void SetKeyState(uint value);
    void SetParameters([MarshalAs(UnmanagedType.LPWStr)] string value);
    void SetPosition(long point);
    void SetShowWindow(int value);
    void SetNoShowUI([MarshalAs(UnmanagedType.Bool)] bool value);
    void SetDirectory([MarshalAs(UnmanagedType.LPWStr)] string value);
    void Execute();
}

[ComImport, Guid("1C9CD5BB-98E9-4491-A60F-31AACC72B83C"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IObjectWithSelection
{
    void SetSelection(IShellItemArray selection);
    void GetSelection(in Guid iid, out IntPtr result);
}

[ComImport, Guid("B63EA76D-1F85-456F-A19C-48159EFA858B"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IShellItemArray
{
    void BindToHandler();
    void GetPropertyStore();
    void GetPropertyDescriptionList();
    void GetAttributes();
    void GetCount(out uint count);
    void GetItemAt(uint index, out IShellItem item);
}

[ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IShellItem
{
    void BindToHandler();
    void GetParent();
    void GetDisplayName(uint type, [MarshalAs(UnmanagedType.LPWStr)] out string name);
}
