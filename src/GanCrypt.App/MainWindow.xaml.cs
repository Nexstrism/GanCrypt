using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using Microsoft.Win32;

namespace GanCrypt;

public partial class MainWindow : Window
{
    private string? source;
    private string[] paths = [];
    private string? keyFile;
    private int revision;
    private bool fromExplorer;
    private CancellationTokenSource? operation;

    public MainWindow()
    {
        InitializeComponent();
        MaxHeight = SystemParameters.WorkArea.Height;
        Aes.IsEnabled = AesGcm.IsSupported;
    }

    private void ModeChanged(object sender, RoutedEventArgs e)
    {
        if (Start == null)
            return;

        bool decrypt = Decrypt.IsChecked == true;
        Confirmation.Visibility = Strength.Visibility = Options.Visibility = AlgorithmOptions.Visibility = Folder.Visibility =
            decrypt ? Visibility.Collapsed : Visibility.Visible;
        Verify.Visibility = decrypt ? Visibility.Visible : Visibility.Collapsed;
        BatchOptions.Visibility = !decrypt && paths.Length > 1 ? Visibility.Visible : Visibility.Collapsed;
        Results.Visibility = Retry.Visibility = Visibility.Collapsed;
        Results.Items.Clear();
        failed.Clear();
        ClearKey(this, e);
        Start.Content = decrypt ? "Decrypt" : "Encrypt";
        if (!fromExplorer)
            Start.Content += " and save…";
        HidePasswords(this, EventArgs.Empty);
        Secret.Clear();
        Repeat.Clear();
        Status.ClearValue(System.Windows.Controls.TextBlock.ForegroundProperty);
        Status.Text = source == null ? "Choose a file to begin." : "Enter your password.";
        CheckAlgorithm(this, e);
    }

    private int selectionVersion;

    private async void CheckAlgorithm(object sender, RoutedEventArgs e)
    {
        int version = ++selectionVersion;
        if (Aes?.IsChecked != true || Decrypt.IsChecked == true || paths.Length == 0)
            return;
        string[] selection = paths;
        bool separate = Separate.IsChecked == true;
        try
        {
            await Task.Run(() => Archive.CheckAesSize(selection, separate, CancellationToken.None));
        }
        catch (AesSizeException ex)
        {
            if (version == selectionVersion && operation == null && Aes.IsChecked == true)
                SwitchToChaCha(ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (version == selectionVersion && operation == null)
                Status.Text = ex.Message;
        }
    }

    private void SwitchToChaCha(AesSizeException ex)
    {
        ChaCha.IsChecked = true;
        Status.Foreground = System.Windows.Media.Brushes.Firebrick;
        Status.Text = ex.Message;
        MessageBox.Show(this, ex.Message + "\n\nXChaCha20-Poly1305 is now selected.",
            "AES file size limit", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void Browse(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "All files|*.*", Multiselect = true };
        if (dialog.ShowDialog(this) == true)
            SelectInputs(dialog.FileNames, keepDecryptMode: Decrypt.IsChecked == true);
    }

    private void DropFile(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] { Length: > 0 } files)
            SelectInputs(files, keepDecryptMode: Decrypt.IsChecked == true);
    }

    internal void SelectFile(string path, bool? decrypt = null) => SelectFiles([path], decrypt);

    internal void SelectFiles(string[] selected, bool? decrypt = null) => SelectInputs(selected, decrypt, false);

    private void SelectInputs(string[] selected, bool? decrypt = null, bool keepDecryptMode = false)
    {
        if (selected.Length == 0 || selected.Any(p => !File.Exists(p) && !Directory.Exists(p)))
        {
            Status.Text = "Choose an accessible file.";
            return;
        }

        paths = selected.Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p))).ToArray();
        string path = paths[0];
        source = path;
        fromExplorer = decrypt.HasValue;
        FileName.Text = paths.Length == 1 ? Path.GetFileName(path) : $"{paths.Length} items";
        FileInfo.Text = Path.GetDirectoryName(path);
        FileName.ToolTip = path;
        Decrypt.IsChecked = !paths.Any(Directory.Exists) && (decrypt ?? (keepDecryptMode || paths.All(p =>
            p.EndsWith(".gancrypt", StringComparison.OrdinalIgnoreCase)
            || p.EndsWith(".pseal", StringComparison.OrdinalIgnoreCase))));
        Encrypt.IsChecked = Decrypt.IsChecked != true;
        ModeChanged(this, new RoutedEventArgs());
        if (paths.Length > 1 && Decrypt.IsChecked == true)
            Status.Text = "Each encrypted file will be checked separately.";
        if (IsLoaded)
            Secret.Focus();
        else
            Loaded += (_, _) => Secret.Focus();
    }

    private void BrowseFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog();
        if (dialog.ShowDialog(this) == true)
            SelectFile(dialog.FolderName);
    }

    private void BrowseKey(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Select a keyfile" };
        if (dialog.ShowDialog(this) == true)
        {
            keyFile = dialog.FileName;
            RemoveKey.Visibility = Visibility.Visible;
            KeyLabel.Text = Path.GetFileName(keyFile);
            KeyLabel.ToolTip = keyFile;
        }
    }

    private void ClearKey(object sender, RoutedEventArgs e)
    {
        keyFile = null;
        RemoveKey.Visibility = Visibility.Collapsed;
        KeyLabel.Text = "Optional";
        KeyLabel.ToolTip = null;
    }

    private bool scoring;
    private readonly List<string> failed = [];
    private static readonly string[] Ratings = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
    private static readonly System.Windows.Media.Brush[] Colors =
        new[] { "#D22F40", "#E05B2D", "#D09300", "#7CA229", "#16834D", "#DFE3ED" }
        .Select(c => (System.Windows.Media.Brush)new System.Windows.Media.BrushConverter().ConvertFrom(c)!).ToArray();

    private async void PasswordChanged(object sender, RoutedEventArgs e)
    {
        revision++;
        if (Meter == null)
            return;
        using (var current = Secret.SecurePassword)
        {
            if (Decrypt.IsChecked == true || current.Length == 0 || current.Length > 128)
            {
                PaintMeter(-1, current.Length > 128 ? "Not rated" : "Strength");
                return;
            }
        }
        if (scoring)
            return;

        scoring = true;
        try
        {
            int version;
            do
            {
                version = revision;
                string sample = Secret.Password;
                if (sample.Length is 0 or > 128 || Decrypt.IsChecked == true)
                    return;
                try
                {
                    int score = await Task.Run(() => Zxcvbn.Core.EvaluatePassword(sample).Score);
                    if (version == revision)
                        PaintMeter(score, Ratings[score]);
                }
                catch (Exception)
                {
                    if (version == revision)
                        PaintMeter(-1, "Not rated");
                }
            } while (version != revision);
        }
        finally
        {
            scoring = false;
        }
    }

    private void PaintMeter(int score, string label)
    {
        Rating.Text = label;
        for (int i = 0; i < Meter.Children.Count; i++)
            ((System.Windows.Controls.Border)Meter.Children[i]).Background = Colors[i <= score ? score : 5];
    }

    private void ToggleReveal(object sender, RoutedEventArgs e)
    {
        if (sender == SecretEye)
            Reveal(Secret, SecretVisible, SecretEye.IsChecked == true);
        else
            Reveal(Repeat, RepeatVisible, RepeatEye.IsChecked == true);
    }

    private static void Reveal(System.Windows.Controls.PasswordBox masked,
        System.Windows.Controls.TextBox visible, bool show)
    {
        if (show)
        {
            visible.Text = masked.Password;
            masked.Visibility = Visibility.Collapsed;
            visible.Visibility = Visibility.Visible;
            visible.Focus();
            visible.CaretIndex = visible.Text.Length;
        }
        else
        {
            visible.Visibility = Visibility.Collapsed;
            visible.Clear();
            masked.Visibility = Visibility.Visible;
            if (masked.IsEnabled)
                masked.Focus();
        }
    }

    private void VisibleChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        var visible = (System.Windows.Controls.TextBox)sender;
        if (visible.Visibility == Visibility.Visible)
            (sender == SecretVisible ? Secret : Repeat).Password = visible.Text;
    }

    private void ClearPasswords(object sender, RoutedEventArgs e)
    {
        HidePasswords(this, EventArgs.Empty);
        Secret.Clear();
        Repeat.Clear();
        Secret.Focus();
    }

    private void HidePasswords(object? sender, EventArgs e)
    {
        if (SecretEye.IsChecked == true)
        {
            SecretEye.IsChecked = false;
            Reveal(Secret, SecretVisible, false);
        }
        if (RepeatEye.IsChecked == true)
        {
            RepeatEye.IsChecked = false;
            Reveal(Repeat, RepeatVisible, false);
        }
    }

    internal void ShowSelected()
    {
        if (!fromExplorer)
        {
            Show();
            return;
        }

        // Raise the shell window once, then return to normal window stacking.
        Topmost = true;
        Show();
        Activate();
        Topmost = false;
        Secret.Focus();
    }

    internal static string GeneratePassword()
    {
        const string upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const string lower = "abcdefghijklmnopqrstuvwxyz";
        const string digits = "0123456789";
        const string symbols = "!@#$%^&*()-_=+[]{}:;,.?";
        string value;
        do
        {
            value = RandomNumberGenerator.GetString(upper + lower + digits + symbols, 20);
        } while (!value.Any(char.IsUpper) || !value.Any(char.IsLower)
            || !value.Any(char.IsDigit) || !value.Any(symbols.Contains));
        return value;
    }

    private void Generate(object sender, RoutedEventArgs e)
    {
        string password = GeneratePassword();
        if (MessageBox.Show(this, password + "\n\nSave this password securely before continuing. Use it?",
            "Generated password", MessageBoxButton.OKCancel, MessageBoxImage.Information) == MessageBoxResult.OK)
            Secret.Password = Repeat.Password = password;
    }

    private static byte[] Encode(SecureString password)
    {
        var chars = new char[password.Length];
        IntPtr buffer = Marshal.SecureStringToGlobalAllocUnicode(password);
        try
        {
            Marshal.Copy(buffer, chars, 0, chars.Length);
            return new UTF8Encoding(false, true).GetBytes(chars);
        }
        finally
        {
            Array.Clear(chars);
            Marshal.ZeroFreeGlobalAllocUnicode(buffer);
        }
    }

    private async void Run(object sender, RoutedEventArgs e)
    {
        if (operation != null)
            return;
        if (source == null)
        {
            Status.Text = "Choose a file first.";
            return;
        }

        bool decrypt = Decrypt.IsChecked == true;
        bool verify = sender == Verify;
        byte[] password = [];
        byte[] confirmation = [];
        string? encryptedOutput = null;
        bool batchComplete = false;
        try
        {
            using var secret = Secret.SecurePassword;
            if (secret.Length == 0)
            {
                Status.Text = "Enter your password.";
                Secret.Focus();
                return;
            }

            password = Encode(secret);
            if (!decrypt)
            {
                using var repeat = Repeat.SecurePassword;
                confirmation = Encode(repeat);
                if (!CryptographicOperations.FixedTimeEquals(password, confirmation))
                {
                    Status.Text = "Passwords differ. Check both fields.";
                    Repeat.Focus();
                    return;
                }
            }

            CryptographicOperations.ZeroMemory(confirmation);
            HidePasswords(this, EventArgs.Empty);
            operation = new CancellationTokenSource();
            Form.IsEnabled = false;
            Cancel.IsEnabled = true;
            Progress.Value = 0;
            Progress.IsIndeterminate = !decrypt && Archive.Required(paths);
            Progress.Visibility = Cancel.Visibility = Visibility.Visible;
            Status.ClearValue(System.Windows.Controls.TextBlock.ForegroundProperty);
            Status.Text = decrypt ? "Verifying password and file…" : "Preparing encryption…";
            IProgress<int> progress = new Progress<int>(value => Progress.Value = value);
            var token = operation.Token;
            string input = source;
            bool compress = Compress.IsChecked == true;
            bool recovery = Recovery.IsChecked == true;
            bool aes = !decrypt && Aes.IsChecked == true;
            if (aes && paths.Length > 1 && Separate.IsChecked == true)
                await Task.Run(() => Archive.CheckAesSize(paths, true, token));
            if (decrypt && paths.Any(Directory.Exists))
                throw new IOException("Select encrypted files, not a folder.");
            if (!decrypt && keyFile != null && paths.Any(p => p.Equals(keyFile, StringComparison.OrdinalIgnoreCase)
                || (Directory.Exists(p) && keyFile.StartsWith(p + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))))
                throw new IOException("Keep your keyfile outside the selected files and folders.");

            if (paths.Length > 1 && (decrypt || Separate.IsChecked == true))
            {
                batchComplete = await RunBatch(password, decrypt, verify, compress, recovery, aes, token);
                return;
            }

            (string Path, bool Replace) Choose(string name) =>
                Dispatcher.Invoke(() => ChooseDestination(input, name, decrypt, token));
            string output = await Task.Run(() => decrypt
                ? FileCipher.Read(input, password, keyFile, progress.Report, token, verify ? null : Choose,
                    (name, zip) => Restore(input, name, zip, token, progress.Report, Choose))
                : FileCipher.Encrypt(paths, password, keyFile, compress, recovery, progress.Report, token, Choose, aes));
            if (verify)
            {
                Status.Text = output;
                return;
            }
            HidePasswords(this, EventArgs.Empty);
            Secret.Clear();
            Repeat.Clear();
            Status.Text = "Saved " + output;
            if (!decrypt)
                encryptedOutput = output;
        }
        catch (OperationCanceledException)
        {
            Status.Text = "Cancelled. No file was saved.";
        }
        catch (EncoderFallbackException)
        {
            Status.Text = "The password contains invalid characters.";
        }
        catch (AesSizeException ex) when (!decrypt)
        {
            SwitchToChaCha(ex);
        }
        catch (UnrecognizedFileException ex)
        {
            Status.Foreground = System.Windows.Media.Brushes.Firebrick;
            Status.Text = ex.Message;
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException or CryptographicException
                                   or LibSodium.LibSodiumException)
        {
            Status.Foreground = System.Windows.Media.Brushes.Firebrick;
            Status.Text = decrypt ? "Incorrect password or damaged file. Check your password and try again."
                                  : "Encryption failed. Check available memory.";
        }
        catch (Exception ex)
        {
            Status.Text = "Could not finish. " + ex.Message;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(confirmation);
            operation?.Dispose();
            operation = null;
            Form.IsEnabled = true;
            if (verify)
                ClearPasswords(this, e);
            Progress.IsIndeterminate = false;
            if (source != null)
                Secret.Focus();
            Progress.Visibility = Cancel.Visibility = Visibility.Collapsed;
            if (!decrypt && (batchComplete || encryptedOutput != null))
                new EncryptionSuccess(paths.Length, encryptedOutput) { Owner = this }.ShowDialog();
        }
    }

    private string Restore(string input, string name, Stream zip, CancellationToken token,
        Action<int> report, Func<string, (string Path, bool Replace)> choose, Func<string>? batchFolder = null)
    {
        using var archive = new ArchiveRestore(zip, token);
        string? parent = Dispatcher.Invoke(() =>
        {
            token.ThrowIfCancellationRequested();
            var preview = new ArchivePreview(name, archive) { Owner = this };
            if (preview.ShowDialog() != true)
                throw new OperationCanceledException();
            if (!preview.ExtractFolder)
                return null;
            if (batchFolder != null)
                return batchFolder();
            var folder = Path.GetDirectoryName(input)!;
            if (fromExplorer)
                return folder;
            var picker = new OpenFolderDialog { InitialDirectory = folder, Title = "Choose where to extract" };
            if (picker.ShowDialog(this) != true)
                throw new OperationCanceledException();
            return picker.FolderName;
        });

        if (parent != null)
        {
            Dispatcher.Invoke(() => Status.Text = "Extracting and verifying files…");
            string folder = Path.GetFileNameWithoutExtension(name);
            return archive.Extract(parent, string.IsNullOrWhiteSpace(folder) ? "Extracted" : folder, token, report);
        }

        var (path, replace) = choose(name);
        using var output = new ProtectedOutput(path);
        zip.Position = 0;
        Archive.Copy(zip, output.Stream, token);
        token.ThrowIfCancellationRequested();
        output.Publish(path, replace);
        return path;
    }

    private async Task<bool> RunBatch(byte[] password, bool decrypt, bool verify, bool compress, bool recovery, bool aes,
        CancellationToken token)
    {
        string? folder = null;
        failed.Clear();
        Retry.Visibility = Visibility.Collapsed;
        Results.Items.Clear();
        Results.Visibility = Visibility.Visible;
        Progress.IsIndeterminate = false;
        var selected = paths;
        for (int i = 0; i < selected.Length; i++)
            Results.Items.Add(new { Name = Path.GetFileName(selected[i]), Detail = "Waiting" });

        int completed = 0;
        for (int i = 0; i < selected.Length; i++)
        {
            int row = i;
            string input = selected[row];
            string label = Path.GetFileName(input);
            void Update(string detail)
            {
                Results.Items[row] = new { Name = label, Detail = detail };
            }

            if (token.IsCancellationRequested)
            {
                Update("Cancelled");
                continue;
            }

            Results.ScrollIntoView(Results.Items[row]);
            Status.Text = $"Processing {row + 1} of {selected.Length}";
            Update("Starting…");
            var progress = new Progress<int>(value =>
            {
                Progress.Value = (row * 100.0 + value) / selected.Length;
                Update($"{value}%");
            });
            string DestinationFolder()
            {
                token.ThrowIfCancellationRequested();
                if (!fromExplorer && folder == null)
                {
                    var picker = new OpenFolderDialog
                    {
                        Title = "Choose output folder for this batch",
                        InitialDirectory = Path.GetDirectoryName(input)
                    };
                    if (picker.ShowDialog(this) != true)
                        throw new OperationCanceledException();
                    folder = picker.FolderName;
                }

                return folder ?? Path.GetDirectoryName(input)!;
            }

            (string Path, bool Replace) Choose(string name) => Dispatcher.Invoke(() =>
            {
                string directory = DestinationFolder();
                string path = Path.Combine(directory, name);
                string stem = Path.GetFileNameWithoutExtension(name);
                string extension = Path.GetExtension(name);
                for (int n = 2; File.Exists(path) || Directory.Exists(path)
                    || path.Equals(keyFile, StringComparison.OrdinalIgnoreCase)
                    || selected.Contains(path, StringComparer.OrdinalIgnoreCase); n++)
                    path = Path.Combine(directory, $"{stem} ({n}){extension}");
                return (path, false);
            });

            try
            {
                Action<int> report = ((IProgress<int>)progress).Report;
                string result = await Task.Run(() => decrypt
                    ? FileCipher.Read(input, password, keyFile, report, token, verify ? null : Choose,
                        (name, zip) => Restore(input, name, zip, token, report, Choose, DestinationFolder))
                    : FileCipher.Encrypt([input], password, keyFile, compress, recovery, report, token, Choose, aes));
                Update(verify ? result : "Saved " + result);
                completed++;
            }
            catch (OperationCanceledException)
            {
                operation!.Cancel();
                Update("Cancelled");
            }
            catch (Exception ex)
            {
                failed.Add(input);
                if (ex is AesSizeException size && !decrypt)
                {
                    SwitchToChaCha(size);
                    operation!.Cancel();
                }
                string message = ex is LibSodium.LibSodiumException or InvalidDataException or EndOfStreamException
                    ? "Check the password, keyfile or file integrity." : ex.Message;
                Update("Failed · " + message);
            }
        }
        if (!verify && failed.Count == 0 && !token.IsCancellationRequested)
        {
            HidePasswords(this, EventArgs.Empty);
            Secret.Clear();
            Repeat.Clear();
        }
        Retry.Visibility = failed.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        Status.Text = $"{completed} of {selected.Length} completed · {failed.Count} failed"
            + (token.IsCancellationRequested ? " · Cancelled" : "");
        return completed == selected.Length && !token.IsCancellationRequested;
    }

    private void RetryFailed(object sender, RoutedEventArgs e)
    {
        if (operation != null || failed.Count == 0)
            return;
        bool decrypt = Decrypt.IsChecked == true;
        bool explorer = fromExplorer;
        SelectFiles(failed.ToArray(), explorer ? decrypt : null);
        if (!explorer)
            Decrypt.IsChecked = decrypt;
        Separate.IsChecked = true;
    }

    private (string Path, bool Replace) ChooseDestination(string input, string name, bool decrypt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(name))
            name = "decrypted-file";

        string folder = Path.GetDirectoryName(input)!;
        string path = Path.Combine(folder, name);
        bool replace = false;
        if (!fromExplorer)
        {
            var save = new SaveFileDialog
            {
                InitialDirectory = folder,
                FileName = name,
                Filter = "All files|*.*",
                AddExtension = !decrypt,
                DefaultExt = decrypt ? "" : ".gancrypt",
                OverwritePrompt = false,
                Title = decrypt ? "Save decrypted file" : "Save encrypted file"
            };
            if (save.ShowDialog(this) != true)
                throw new OperationCanceledException();
            path = save.FileName;
            if (!decrypt && !path.EndsWith(".gancrypt", StringComparison.OrdinalIgnoreCase))
                throw new IOException("Use the .gancrypt extension for encrypted files.");
            name = Path.GetFileName(path);
            folder = Path.GetDirectoryName(path)!;
        }

        if (Path.GetFullPath(input).Equals(Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase)
            || path.Equals(keyFile, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Choose a different name from the source file.");

        if (File.Exists(path))
        {
            var choice = MessageBox.Show(this,
                $"A file named {name} already exists in this folder.\n\nYes: Replace it.\nNo: Keep both files.\nCancel: Save nothing.",
                "File already exists", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning,
                MessageBoxResult.Cancel);
            if (choice == MessageBoxResult.Cancel)
                throw new OperationCanceledException();
            replace = choice == MessageBoxResult.Yes;
            if (!replace)
            {
                string stem = Path.GetFileNameWithoutExtension(name);
                string extension = Path.GetExtension(name);
                for (int i = 2; File.Exists(path) || Directory.Exists(path); i++)
                    path = Path.Combine(folder, $"{stem} ({i}){extension}");
            }
        }

        Status.Text = decrypt ? "Decrypting…" : "Encrypting…";
        return (path, replace);
    }

    private void Stop(object sender, RoutedEventArgs e)
    {
        operation?.Cancel();
        Cancel.IsEnabled = false;
        Status.Text = "Cancelling…";
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (operation != null)
        {
            e.Cancel = true;
            Stop(this, new RoutedEventArgs());
        }
    }
}
