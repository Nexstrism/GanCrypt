using System.Windows;

namespace GanCrypt;

public partial class ArchivePreview : Window
{
    internal bool ExtractFolder { get; private set; }

    internal ArchivePreview(string name, ArchiveRestore archive)
    {
        InitializeComponent();
        Heading.Text = name;
        Summary.Text = $"{archive.Count:N0} entries · {archive.Bytes:N0} bytes"
            + (archive.Count > 200 ? " · Showing first 200" : "");
        Items.ItemsSource = archive.Preview;
    }

    private void Save(object sender, RoutedEventArgs e) => DialogResult = true;

    private void Extract(object sender, RoutedEventArgs e)
    {
        ExtractFolder = true;
        DialogResult = true;
    }
}
