using System.Windows;

namespace GanCrypt;

public partial class EncryptionSuccess : Window
{
    internal EncryptionSuccess(int count, string? output)
    {
        InitializeComponent();
        Heading.Text = count == 1 ? "Encryption complete" : $"{count} items encrypted";
        Details.Text = output == null ? "All encrypted files were saved successfully." : "Saved to " + output;
    }
}
