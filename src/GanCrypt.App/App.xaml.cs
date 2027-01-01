using System.Windows;

namespace GanCrypt;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Contains("-Embedding", StringComparer.OrdinalIgnoreCase))
        {
            new ExplorerCommand(e.Args.Contains("/shell-decrypt")).Register();
            return;
        }
        var window = new MainWindow();
        if (e.Args is ["/encrypt" or "/decrypt", var path])
            window.SelectFile(path, e.Args[0] == "/decrypt");
        else if (e.Args is ["/encrypt" or "/decrypt", .. var paths] && paths.Length > 0)
            window.SelectFiles(paths, e.Args[0] == "/decrypt");
        else if (e.Args.Length != 0)
            MessageBox.Show("Choose one file in GanCrypt.", "GanCrypt");
        window.ShowSelected();
    }
}
