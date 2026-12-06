using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;

internal static class TopologyMailView
{
    internal static TabItem ServerTab(NetworkTopologyData topology, TopologyDevice device, Action? changed)
    {
        var settings = device.Cli.MailServer;
        var panel = Form();
        var domain = TextField(panel, "Mail domain", "MailDomain", settings.Domain, 253);
        var submission = new CheckBox { Content = "SMTP submission (TCP 587)", IsChecked = settings.SubmissionEnabled, Margin = new Thickness(0, 8, 0, 4) };
        var imap = new CheckBox { Content = "IMAP (TCP 143)", IsChecked = settings.ImapEnabled, Margin = new Thickness(0, 4, 0, 8) };
        var requireAuth = new CheckBox { Content = "Require SMTP authentication", IsChecked = settings.RequireSubmissionAuthentication,
            Margin = new Thickness(18, 0, 0, 4) };
        panel.Children.Add(submission);
        panel.Children.Add(requireAuth);
        panel.Children.Add(imap);
        var relay = new CheckBox { Content = "Enable inter-domain SMTP relay (TCP 25)", IsChecked = settings.RelayEnabled,
            Margin = new Thickness(0, 4, 0, 8) };
        panel.Children.Add(relay);
        var publishedOutgoing = TextField(panel, "Automatic setup SMTP server (optional)", "PublishedSmtpServer", settings.AutoconfigOutgoing, 253);
        var publishedIncoming = TextField(panel, "Automatic setup IMAP server (optional)", "PublishedImapServer", settings.AutoconfigIncoming, 253);
        panel.Children.Add(new TextBlock
        {
            Text = "Point autoconfig.<mail domain> to this server to publish settings. Blank fields use that hostname.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0)
        });
        var status = Status();
        Button(panel, "Apply services", () =>
        {
            var error = TopologyMailServer.Configure(device, domain.Text, submission.IsChecked == true, imap.IsChecked == true,
                requireAuth.IsChecked == true, relay.IsChecked == true, publishedOutgoing.Text, publishedIncoming.Text);
            Report(status, error, "Mail services saved.");
            if (error == null) changed?.Invoke();
        });
        panel.Children.Add(new Separator { Margin = new Thickness(0, 12, 0, 8) });
        var user = TextField(panel, "Local username", "MailAccount", "", 64);
        var password = PasswordField(panel, "Email password", "MailAccountPassword");
        var accounts = new ListBox { Name = "LocalMailAccounts", Height = 92, Margin = new Thickness(0, 4, 0, 0) };
        void RefreshAccounts(string? selected = null)
        {
            accounts.ItemsSource = settings.Accounts.Keys.OrderBy(name => name).ToArray();
            accounts.SelectedItem = selected;
        }

        var menu = new ContextMenu();
        var edit = new MenuItem { Header = "Edit" };
        var delete = new MenuItem { Header = "Delete" };
        menu.Items.Add(edit);
        menu.Items.Add(delete);
        accounts.ContextMenu = menu;
        accounts.PreviewMouseRightButtonDown += (_, args) =>
        {
            if (args.OriginalSource is DependencyObject source &&
                ItemsControl.ContainerFromElement(accounts, source) is ListBoxItem row)
                row.IsSelected = true;
            else
                accounts.SelectedItem = null;
        };
        accounts.ContextMenuOpening += (_, args) => args.Handled = accounts.SelectedItem is not string;
        edit.Click += (_, _) =>
        {
            if (accounts.SelectedItem is not string current || Window.GetWindow(panel) is not Window owner) return;
            string? updated = EditAccount(owner, device, current);
            if (updated == null) return;
            RefreshAccounts(updated);
            Report(status, null, "Mail account updated.");
            changed?.Invoke();
        };
        delete.Click += (_, _) =>
        {
            if (accounts.SelectedItem is not string current || Window.GetWindow(panel) is not Window owner ||
                !ConfirmRemoval(owner, "Delete mail account",
                    $"Delete the mail account \"{current}\" and its server mailbox?", "Delete account")) return;
            var error = TopologyMailServer.DeleteAccount(device, current);
            Report(status, error, "Mail account deleted.");
            if (error != null) return;
            RefreshAccounts();
            changed?.Invoke();
        };
        RefreshAccounts();
        Button(panel, "Save account", () =>
        {
            var error = TopologyMailServer.SaveAccount(device, user.Text, password.Password);
            Report(status, error, "Mail account saved.");
            if (error != null) return;
            password.Clear();
            RefreshAccounts();
            changed?.Invoke();
        });
        panel.Children.Add(new TextBlock { Text = "Local accounts", Margin = new Thickness(0, 8, 0, 0) });
        panel.Children.Add(accounts);
        panel.Children.Add(status);
        panel.Children.Add(new Separator { Margin = new Thickness(0, 12, 0, 8) });
        panel.Children.Add(new TextBlock { Text = "SMTP relay queue" });
        var queue = new ListBox { Name = "MailRelayQueue", MinHeight = 70, MaxHeight = 145, Margin = new Thickness(0, 4, 0, 0) };
        panel.Children.Add(queue);
        var queueStatus = Status("MailRelayStatus");
        void RefreshQueue()
        {
            Guid? selected = (queue.SelectedItem as RelayRow)?.Entry.Message.Id;
            var rows = settings.RelayQueue.Select(entry => new RelayRow(entry)).ToArray();
            queue.ItemsSource = rows;
            queue.SelectedItem = rows.FirstOrDefault(row => row.Entry.Message.Id == selected);
        }
        var queueActions = new WrapPanel();
        Button(queueActions, "Refresh queue", RefreshQueue);
        Button(queueActions, "Retry relay", () =>
        {
            TopologyMailServer.RetryQueued(topology, device);
            RefreshQueue();
            changed?.Invoke();
        });
        Button(queueActions, "Clear failed", () =>
        {
            int removed = TopologyMailServer.ClearFailed(device);
            RefreshQueue();
            Report(queueStatus, null, removed == 0 ? "No failed messages to clear." : $"Cleared {removed} failed message(s).");
            if (removed > 0) changed?.Invoke();
        });
        var discard = Button(queueActions, "Discard selected", () =>
        {
            if (queue.SelectedItem is not RelayRow row || Window.GetWindow(panel) is not Window owner) return;
            if (!ConfirmRemoval(owner, "Discard queued message",
                $"Discard the queued message to {row.Entry.Message.To}?", "Discard message")) return;
            bool removed = TopologyMailServer.DiscardRelay(device, row.Entry.Message.Id);
            RefreshQueue();
            Report(queueStatus, null, removed ? "Queued message discarded." : "This message has already left the queue.");
            if (removed) changed?.Invoke();
        });
        discard.IsEnabled = false;
        queue.SelectionChanged += (_, _) => discard.IsEnabled = queue.SelectedItem is RelayRow;
        panel.Children.Add(queueActions);
        panel.Children.Add(queueStatus);
        RefreshQueue();
        return new TabItem { Header = "Services", Content = Scroll(panel) };
    }

    private static string? EditAccount(Window owner, TopologyDevice server, string current)
    {
        var panel = Form();
        var username = TextField(panel, "Local username", "EditMailUsername", current, 64);
        var password = PasswordField(panel, "New password (leave blank to keep the current password)", "EditMailPassword");
        var status = Status();
        panel.Children.Add(status);
        var dialog = AccountDialog(owner, panel, "Edit mail account");
        AddAccountActions(panel, dialog, "Save changes", () =>
        {
            var error = TopologyMailServer.EditAccount(server, current, username.Text, password.Password);
            if (error == null) dialog.DialogResult = true;
            else Report(status, error, "");
        });
        dialog.Loaded += (_, _) => { username.Focus(); username.SelectAll(); };
        return dialog.ShowDialog() == true ? username.Text.Trim().ToLowerInvariant() : null;
    }

    private static bool ConfirmRemoval(Window owner, string title, string message, string action)
    {
        var panel = Form();
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });
        var dialog = AccountDialog(owner, panel, title);
        AddAccountActions(panel, dialog, action, () => dialog.DialogResult = true);
        return dialog.ShowDialog() == true;
    }

    private static Window AccountDialog(Window owner, FrameworkElement content, string title) =>
        new()
        {
            Title = title, Owner = owner, Content = content, Width = 460, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false
        };

    private static void AddAccountActions(Panel panel, Window dialog, string title, Action accept)
    {
        var actions = new StackPanel { Orientation = Orientation.Horizontal };
        Button(actions, title, accept);
        var cancel = new Button { Content = "Cancel", IsCancel = true, Margin = new Thickness(8, 8, 0, 0) };
        cancel.Click += (_, _) => dialog.DialogResult = false;
        actions.Children.Add(cancel);
        panel.Children.Add(actions);
    }

    internal static FrameworkElement ClientView(NetworkTopologyData topology, TopologyDevice client, Action? changed)
    {
        var content = new DockPanel();
        var status = Status();
        DockPanel.SetDock(status, Dock.Bottom);
        content.Children.Add(status);
        var tabs = new TabControl();
        content.Children.Add(tabs);

        var profile = client.Cli.MailClient;
        Action? refreshInbox = null;
        Action? refreshSent = null;
        var account = Form();
        var email = TextField(account, "Email address for automatic setup", "MailAddress", "", 318);
        var outgoing = TextField(account, "Outgoing server (SMTP hostname or IPv4 address)", "OutgoingMailServer", profile.OutgoingServer, 253);
        var incoming = TextField(account, "Incoming server (IMAP hostname or IPv4 address)", "IncomingMailServer", profile.IncomingServer, 253);
        var user = TextField(account, "Local username", "MailUsername", profile.Username, 64);
        var password = PasswordField(account, "Email password (leave blank to use the saved password)", "MailPassword");
        account.Children.Add(new TextBlock
        {
            Text = "For hostnames and automatic setup, configure the PC to use the lab DNS server. " +
                "For example, add A records for smtp.lab.example and imap.lab.example.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0)
        });

        string CurrentPassword() => password.Password.Length > 0 ? password.Password : ReadPassword(profile, client.Id);
        void ProfileChanged()
        {
            refreshInbox?.Invoke();
            refreshSent?.Invoke();
            changed?.Invoke();
        }

        bool ApplyProfile(string outgoingHost, string incomingHost, string username, string enteredPassword)
        {
            byte[]? protectedPassword;
            try
            {
                protectedPassword = enteredPassword.Length == 0 ? null : ProtectPassword(enteredPassword, client.Id);
            }
            catch (CryptographicException)
            {
                Report(status, "Windows could not protect the email password.", "");
                return false;
            }

            var error = TopologyMailServer.ConfigureClient(client, outgoingHost, incomingHost, username);
            if (error != null)
            {
                Report(status, error, "");
                return false;
            }

            if (protectedPassword != null) profile.ProtectedPassword = protectedPassword;
            password.Clear();
            ProfileChanged();
            return true;
        }

        string? RememberRetryPassword(string value)
        {
            password.Password = value;
            try
            {
                profile.ProtectedPassword = ProtectPassword(value, client.Id);
                password.Clear();
                return null;
            }
            catch (CryptographicException)
            {
                return "Windows could not save the updated email password.";
            }
        }

        Button(account, "Apply account", () =>
        {
            if (ApplyProfile(outgoing.Text, incoming.Text, user.Text, password.Password))
                Report(status, null, "Email account settings saved.");
        });
        Action<Guid>? showTestMessage = null;
        Button(account, "Auto setup and send test", () =>
        {
            string enteredPassword = password.Password;
            if (enteredPassword.Length == 0)
            {
                Report(status, "Enter the email password for automatic setup.", "");
                return;
            }

            var error = TopologyMailServer.DiscoverClient(topology, client, email.Text, enteredPassword, out var configuration);
            if (configuration == null)
            {
                Report(status, error, "");
                return;
            }
            if (!ApplyProfile(configuration.Outgoing, configuration.Incoming, configuration.Username, enteredPassword)) return;
            outgoing.Text = configuration.Outgoing;
            incoming.Text = configuration.Incoming;
            user.Text = configuration.Username;
            error = TopologyMailServer.TestClient(topology, client, enteredPassword, configuration.Email, out var messageId);
            ProfileChanged();
            if (messageId is Guid id) showTestMessage?.Invoke(id);
            Report(status, error, "Email account saved. The test message is in your inbox.");
        });
        tabs.Items.Add(new TabItem { Header = "Account", Content = Scroll(account) });

        var compose = Form();
        var to = TextField(compose, "To", "MailTo", "", 318);
        var subject = TextField(compose, "Subject", "MailSubject", "", TopologyMailServer.MaximumSubject);
        var message = TextField(compose, "Message", "MailBody", "", TopologyMailServer.MaximumBody);
        message.AcceptsReturn = true;
        message.TextWrapping = TextWrapping.Wrap;
        message.Height = 120;
        message.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        Button(compose, "Send", () =>
        {
            var result = TopologyMailServer.Send(topology, client, CurrentPassword(), to.Text, subject.Text, message.Text);
            string? saveError = null;
            if (result.AuthenticationFailed && Window.GetWindow(content) is Window owner &&
                RetryMailPassword(owner, "SMTP", profile.Username) is string retryPassword)
            {
                result = TopologyMailServer.Send(topology, client, retryPassword, to.Text, subject.Text, message.Text);
                if (result.Accepted) saveError = RememberRetryPassword(retryPassword);
            }
            Report(status, result.Accepted ? saveError : result.Status, result.Status);
            if (!result.Accepted) return;
            subject.Clear();
            message.Clear();
            refreshSent?.Invoke();
            changed?.Invoke();
        });
        var composeTab = new TabItem { Header = "Compose", Content = Scroll(compose) };
        tabs.Items.Add(composeTab);

        var inbox = Form();
        var mailbox = new TextBlock { Name = "MailInboxAccount", Margin = new Thickness(0, 0, 0, 4) };
        inbox.Children.Add(mailbox);
        var rows = new ListBox { Name = "MailInbox", Height = 115, Margin = new Thickness(0, 8, 0, 0) };
        var preview = new TextBox { Name = "MailPreview", IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
            Height = 120, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(0, 8, 0, 0) };
        refreshInbox = () =>
        {
            mailbox.Text = profile.Username.Length == 0
                ? "Apply an email account to receive mail."
                : $"Receiving as {profile.Username} via {profile.IncomingServer}";
            RefreshMessages(rows, profile.Downloaded, sent: false);
        };
        var inboxActions = new WrapPanel();
        inbox.Children.Add(inboxActions);
        void ReceiveMail(bool automatic)
        {
            string credential = automatic ? ReadPassword(profile, client.Id) : CurrentPassword();
            if (automatic && credential.Length == 0) return;
            var result = TopologyMailServer.Receive(topology, client, credential);
            string? saveError = null;
            if (!automatic && result.AuthenticationFailed && Window.GetWindow(content) is Window owner &&
                RetryMailPassword(owner, "IMAP", profile.Username) is string retryPassword)
            {
                result = TopologyMailServer.Receive(topology, client, retryPassword);
                if (result.Messages != null)
                {
                    saveError = RememberRetryPassword(retryPassword);
                    changed?.Invoke();
                }
            }
            if (result.InboxChanged) refreshInbox();
            if (result.SentChanged) refreshSent?.Invoke();
            if (result.InboxChanged || result.SentChanged) changed?.Invoke();
            if (!automatic) Report(status, result.Messages == null ? result.Status : saveError, result.Status);
        }
        Button(inboxActions, "Receive", () => ReceiveMail(automatic: false));
        void ComposeFromSelection(bool forward)
        {
            if (rows.SelectedItem is not MailRow row) return;
            var mail = row.Message;
            if (!forward && mail.IsDeliveryFailure) return;
            string prefix = forward ? "Fwd: " : "Re: ";
            string title = mail.Subject.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                ? mail.Subject : prefix + mail.Subject;
            to.Text = forward ? "" : mail.From;
            subject.Text = title[..Math.Min(title.Length, TopologyMailServer.MaximumSubject)];
            string quote = $"\n\n--- Original message ---\nFrom: {mail.From}\nTo: {mail.To}\nSubject: {mail.Subject}\n\n{mail.Body}";
            const int quoteLimit = TopologyMailServer.MaximumBody - 256;
            message.Text = quote.Length <= quoteLimit ? quote : quote[..quoteLimit] + "\n[Original message shortened]";
            tabs.SelectedItem = composeTab;
            if (forward) to.Focus();
            else
            {
                message.Focus();
                message.CaretIndex = 0;
            }
        }
        var reply = Button(inboxActions, "Reply", () => ComposeFromSelection(forward: false));
        var forward = Button(inboxActions, "Forward", () => ComposeFromSelection(forward: true));
        void UpdateInboxMessage(MailRow selected, bool? markRead)
        {
            var error = TopologyMailServer.UpdateInboxMessage(topology, client, CurrentPassword(), selected.Message.Id, markRead);
            if (error == null)
            {
                ReceiveMail(automatic: false);
                return;
            }
            Report(status, error, "");
        }

        var mark = Button(inboxActions, "Mark as read", () =>
        {
            if (rows.SelectedItem is MailRow row) UpdateInboxMessage(row, !row.Message.IsRead);
        });
        var delete = Button(inboxActions, "Delete", () =>
        {
            if (rows.SelectedItem is MailRow row && Window.GetWindow(content) is Window owner &&
                ConfirmRemoval(owner, "Delete email", "Delete this message from the server Inbox and all synced PCs?", "Delete email"))
                UpdateInboxMessage(row, null);
        });
        rows.SelectionChanged += (_, _) =>
        {
            var selected = rows.SelectedItem as MailRow;
            mark.IsEnabled = delete.IsEnabled = selected != null;
            mark.Content = selected?.Message.IsRead == true ? "Mark as unread" : "Mark as read";
            forward.IsEnabled = rows.SelectedItem is MailRow;
            reply.IsEnabled = rows.SelectedItem is MailRow { Message.IsDeliveryFailure: false };
            ShowMessage(rows, preview, sent: false);
        };
        reply.IsEnabled = forward.IsEnabled = mark.IsEnabled = delete.IsEnabled = false;
        refreshInbox();
        inbox.Children.Add(rows);
        inbox.Children.Add(preview);
        var inboxTab = new TabItem { Header = "Inbox", Content = Scroll(inbox) };
        tabs.Items.Add(inboxTab);
        showTestMessage = id =>
        {
            tabs.SelectedItem = inboxTab;
            rows.SelectedItem = rows.Items.OfType<MailRow>().FirstOrDefault(row => row.Message.Id == id);
        };

        var sent = Form();
        var sentRows = new ListBox { Name = "MailSent", Height = 115, Margin = new Thickness(0, 8, 0, 0) };
        var sentPreview = new TextBox { Name = "MailSentPreview", IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
            Height = 120, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(0, 8, 0, 0) };
        sentRows.SelectionChanged += (_, _) => ShowMessage(sentRows, sentPreview, sent: true);
        sent.Children.Add(sentRows);
        sent.Children.Add(sentPreview);
        refreshSent = () => RefreshMessages(sentRows, profile.Sent, sent: true);
        refreshSent();
        tabs.Items.Add(new TabItem { Header = "Sent", Content = Scroll(sent) });
        var refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        refreshTimer.Tick += (_, _) =>
        {
            if (content.IsVisible) ReceiveMail(automatic: true);
        };
        content.Loaded += (_, _) => refreshTimer.Start();
        content.Unloaded += (_, _) => refreshTimer.Stop();
        return content;
    }

    private static byte[] ProtectPassword(string password, string deviceId)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return ProtectedData.Protect(bytes, Encoding.UTF8.GetBytes(deviceId), DataProtectionScope.CurrentUser);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static string ReadPassword(TopologyMailClientSettings profile, string deviceId)
    {
        if (profile.ProtectedPassword is not { Length: > 0 } saved) return "";
        try
        {
            byte[] bytes = ProtectedData.Unprotect(saved, Encoding.UTF8.GetBytes(deviceId), DataProtectionScope.CurrentUser);
            try
            {
                return Encoding.UTF8.GetString(bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        catch (CryptographicException)
        {
            return "";
        }
    }

    private static string? RetryMailPassword(Window owner, string protocol, string username)
    {
        var panel = Form();
        var dialog = new Window
        {
            Title = $"{protocol} password", Owner = owner, Content = panel, Width = 360, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false
        };
        panel.Children.Add(new TextBlock { Text = $"{protocol} authentication failed.", TextWrapping = TextWrapping.Wrap });
        var input = PasswordField(panel, $"Password for {username}", protocol == "IMAP" ? "ImapRetryPassword" : "SmtpRetryPassword");
        AddAccountActions(panel, dialog, "Retry", () => dialog.DialogResult = true);
        dialog.Loaded += (_, _) => input.Focus();
        return dialog.ShowDialog() == true ? input.Password : null;
    }

    private static void RefreshMessages(ListBox list, IEnumerable<TopologyMailMessage> messages, bool sent)
    {
        Guid? selected = (list.SelectedItem as MailRow)?.Message.Id;
        var rows = messages.Reverse().Select(mail => new MailRow(mail, sent)).ToArray();
        list.ItemsSource = rows;
        list.SelectedItem = rows.FirstOrDefault(row => row.Message.Id == selected) ?? rows.FirstOrDefault();
    }

    private static void ShowMessage(ListBox list, TextBox preview, bool sent)
    {
        if (list.SelectedItem is not MailRow row)
        {
            preview.Clear();
            return;
        }

        var mail = row.Message;
        string timestamp = sent ? "Submitted" : "Received";
        preview.Text = $"From: {mail.From}\nTo: {mail.To}\nSubject: {SubjectLabel(mail)}\n{timestamp}: {mail.ReceivedAt.ToLocalTime():g}\n\n{mail.Body}";
    }

    private static string SubjectLabel(TopologyMailMessage message) =>
        string.IsNullOrWhiteSpace(message.Subject) ? "(No subject)" : message.Subject;

    private sealed record MailRow(TopologyMailMessage Message, bool Sent)
    {
        public override string ToString() => $"{(!Sent && !Message.IsRead ? "Unread · " : "")}{SubjectLabel(Message)}  ·  {(Sent ? Message.To : Message.From)}";
    }

    private sealed record RelayRow(TopologyMailRelay Entry)
    {
        public override string ToString() =>
            $"{(Entry.Failed ? "Failed" : "Pending")} · {Entry.Message.To} · {SubjectLabel(Entry.Message)} · {Entry.Status}";
    }

    private static StackPanel Form() => new() { Margin = new Thickness(14), MaxWidth = 600 };

    private static ScrollViewer Scroll(FrameworkElement content) =>
        new() { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

    private static TextBox TextField(Panel panel, string label, string name, string value, int maximum)
    {
        var box = new TextBox { Name = name, Text = value, MaxLength = maximum, MinHeight = 24 };
        panel.Children.Add(new Label { Content = label, Target = box, Padding = new Thickness(0, 6, 0, 3) });
        panel.Children.Add(box);
        return box;
    }

    private static PasswordBox PasswordField(Panel panel, string label, string name)
    {
        var box = new PasswordBox { Name = name, MaxLength = TopologyMailServer.MaximumPassword, MinHeight = 24 };
        panel.Children.Add(new Label { Content = label, Target = box, Padding = new Thickness(0, 6, 0, 3) });
        panel.Children.Add(box);
        return box;
    }

    private static Button Button(Panel panel, string title, Action action)
    {
        var button = new Button { Content = title, HorizontalAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(12, 4, 12, 4), Margin = new Thickness(0, 8, 0, 0) };
        button.Click += (_, _) => action();
        panel.Children.Add(button);
        return button;
    }

    private static TextBlock Status(string name = "MailStatus") => new() { Name = name, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 2) };

    private static void Report(TextBlock status, string? error, string success)
    {
        status.Text = error ?? success;
        status.Foreground = error == null ? Brushes.DarkGreen : Brushes.Firebrick;
    }
}
