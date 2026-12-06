using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace CertExamStudio_V2._0;

public sealed class TopologyMailSettings
{
    public string Domain { get; set; } = "";
    public bool SubmissionEnabled { get; set; }
    public bool RequireSubmissionAuthentication { get; set; } = true;
    private bool? _imapEnabled;
    private bool _legacyIncomingEnabled;
    public bool ImapEnabled { get => _imapEnabled ?? _legacyIncomingEnabled; set => _imapEnabled = value; }

    [JsonPropertyName("Pop3Enabled"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? LegacyPop3Enabled { get => null; set => _legacyIncomingEnabled = value == true; }
    public bool RelayEnabled { get; set; }
    public string AutoconfigOutgoing { get; set; } = "";
    public string AutoconfigIncoming { get; set; } = "";
    public List<TopologyMailRelay> RelayQueue { get; set; } = new();
    public Dictionary<string, TopologyMailAccount> Accounts { get; set; } = new();
}

public sealed record TopologyMailRelay(TopologyMailMessage Message)
{
    public string Status { get; set; } = "Waiting for relay.";
    public bool Failed { get; set; }
}

public sealed class TopologyMailAccount
{
    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public byte[] PasswordHash { get; set; } = Array.Empty<byte>();
    public List<TopologyMailMessage> Inbox { get; set; } = new();
    public List<TopologyMailMessage> Sent { get; set; } = new();
}

public sealed record TopologyMailMessage(string From, string To, string Subject, string Body, DateTimeOffset ReceivedAt)
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public bool IsDeliveryFailure { get; init; }
    public bool IsRead { get; init; }
}

public sealed class TopologyMailClientSettings
{
    public string OutgoingServer { get; set; } = "";
    public string IncomingServer { get; set; } = "";
    public string Username { get; set; } = "";
    public byte[]? ProtectedPassword { get; set; }
    public List<TopologyMailMessage> Downloaded { get; set; } = new();
    public Dictionary<string, List<TopologyMailMessage>> SentByAccount { get; set; } = new();

    private string SentAccountKey => $"{Username.ToLowerInvariant()}@{OutgoingServer.ToLowerInvariant()}";

    internal IReadOnlyList<TopologyMailMessage> Sent =>
        SentByAccount.TryGetValue(SentAccountKey, out var messages) ? messages : Array.Empty<TopologyMailMessage>();

    internal void RecordSent(TopologyMailMessage message)
    {
        string key = SentAccountKey;
        if (!SentByAccount.TryGetValue(key, out var messages))
            SentByAccount[key] = messages = new();
        messages.Add(message);
    }

    internal bool SyncSent(TopologyMailAccount mailbox, string address)
    {
        var cached = Sent;
        var serverIds = mailbox.Sent.Select(message => message.Id).ToHashSet();
        // Older projects stored accepted submissions on the sending PC alone.
        var legacy = cached.Where(message => message.From.Equals(address, StringComparison.OrdinalIgnoreCase) &&
            serverIds.Add(message.Id)).ToArray();
        if (legacy.Length > 0)
        {
            mailbox.Sent.AddRange(legacy);
            mailbox.Sent = mailbox.Sent.OrderBy(message => message.ReceivedAt).ThenBy(message => message.Id).ToList();
        }

        bool cacheChanged = !cached.Select(message => message.Id).SequenceEqual(mailbox.Sent.Select(message => message.Id));
        if (cacheChanged) SentByAccount[SentAccountKey] = new(mailbox.Sent);
        return cacheChanged || legacy.Length > 0;
    }
}

// Mail transactions use the simulated forwarding engine. No host listener or mail transport is opened.
internal static class TopologyMailServer
{
    internal const int RelayPort = 25;
    internal const int SubmissionPort = 587;
    internal const int ImapPort = 143;
    internal const int MaximumSubject = 120;
    internal const int MaximumBody = 4096;
    internal const int MaximumPassword = 128;
    private const int MaximumAccounts = 32;
    private const int MaximumInbox = 128;

    internal static bool Supported(TopologyDevice device) => device.Kind == "MailServer";
    internal static bool Client(TopologyDevice device) => device.Kind is "PC" or "Workstation" or "Laptop" or "ThinClient";

    internal static string? Configure(TopologyDevice server, string domain, bool submission, bool imap,
        bool requireSubmissionAuthentication = true, bool relay = false,
        string? autoconfigOutgoing = null, string? autoconfigIncoming = null)
    {
        if (!Supported(server)) return "Select a mail server.";
        if (!TopologyHostResolver.Name(domain.Trim(), out var name) || !name.Contains('.') || name.Contains('_'))
            return "Enter a mail domain such as lab.example.";
        var settings = server.Cli.MailServer;
        if (settings.Accounts.Count > 0 && settings.Domain != name)
            return "Set the mail domain before creating accounts.";
        autoconfigOutgoing = autoconfigOutgoing?.Trim() ?? settings.AutoconfigOutgoing;
        autoconfigIncoming = autoconfigIncoming?.Trim() ?? settings.AutoconfigIncoming;
        if ((autoconfigOutgoing.Length > 0 && !ServerAddress(autoconfigOutgoing)) ||
            (autoconfigIncoming.Length > 0 && !ServerAddress(autoconfigIncoming)))
            return "Enter a hostname or IPv4 address for each published mail server.";
        settings.AutoconfigOutgoing = autoconfigOutgoing;
        settings.AutoconfigIncoming = autoconfigIncoming;
        settings.Domain = name;
        settings.SubmissionEnabled = submission;
        settings.RequireSubmissionAuthentication = requireSubmissionAuthentication;
        settings.ImapEnabled = imap;
        settings.RelayEnabled = relay;
        return null;
    }

    internal static string? SaveAccount(TopologyDevice server, string username, string password)
    {
        if (!Supported(server)) return "Select a mail server.";
        var settings = server.Cli.MailServer;
        if (settings.Domain.Length == 0) return "Apply the mail domain first.";
        if (!Username(username, out var user)) return "Enter a local username of up to 64 characters.";
        if (password.Length is < 1 or > MaximumPassword) return $"Enter a email password of up to {MaximumPassword} characters.";
        if (!settings.Accounts.TryGetValue(user, out var account))
        {
            if (settings.Accounts.Count >= MaximumAccounts) return "Account limit reached.";
            account = new TopologyMailAccount();
        }
        SetPassword(account, password);
        settings.Accounts[user] = account;
        return null;
    }

    internal static string? EditAccount(TopologyDevice server, string currentUsername, string username, string newPassword)
    {
        if (!Supported(server)) return "Select a mail server.";
        var accounts = server.Cli.MailServer.Accounts;
        if (!Username(currentUsername, out var current) || !accounts.TryGetValue(current, out var account))
            return "The selected mail account no longer exists.";
        if (!Username(username, out var user)) return "Enter a local username of up to 64 characters.";
        if (newPassword.Length > MaximumPassword) return $"Enter a email password of up to {MaximumPassword} characters.";
        if (user != current && accounts.ContainsKey(user)) return "A mail account already uses that username.";

        if (newPassword.Length > 0) SetPassword(account, newPassword);
        if (user != current)
        {
            accounts.Add(user, account);
            accounts.Remove(current);
        }
        return null;
    }

    internal static string? DeleteAccount(TopologyDevice server, string username)
    {
        if (!Supported(server)) return "Select a mail server.";
        if (!Username(username, out var user) || !server.Cli.MailServer.Accounts.Remove(user))
            return "The selected mail account no longer exists.";
        return null;
    }

    private static void SetPassword(TopologyMailAccount account, string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Hash(password, salt);
        account.Salt = salt;
        account.PasswordHash = hash;
    }

    internal static string? ConfigureClient(TopologyDevice client, string outgoing, string incoming, string username)
    {
        if (!Client(client)) return "Select a PC email client.";
        outgoing = outgoing.Trim();
        incoming = incoming.Trim();
        if (!ServerAddress(outgoing) || !ServerAddress(incoming))
            return "Enter an IPv4 address or hostname for each server.";
        if (!Username(username, out var user)) return "Enter your local username.";
        var profile = client.Cli.MailClient;
        if (!profile.IncomingServer.Equals(incoming, StringComparison.OrdinalIgnoreCase) || profile.Username != user)
            profile.Downloaded.Clear();
        if (!profile.OutgoingServer.Equals(outgoing, StringComparison.OrdinalIgnoreCase) ||
            !profile.IncomingServer.Equals(incoming, StringComparison.OrdinalIgnoreCase) || profile.Username != user)
            profile.ProtectedPassword = null;
        profile.OutgoingServer = outgoing;
        profile.IncomingServer = incoming;
        profile.Username = user;
        return null;
    }

    internal sealed record Submission(string Status, bool Delivered = false, bool Queued = false, bool Returned = false,
        bool AuthenticationFailed = false, Guid? MessageId = null)
    {
        internal bool Accepted => Delivered || Queued || Returned;
    }

    private enum RelayOutcome { Pending, Delivered, Rejected, DomainNotFound }
    internal sealed record Retrieval(string Status, IReadOnlyList<TopologyMailMessage>? Messages = null,
        bool AuthenticationFailed = false, int DownloadedCount = 0, bool SentChanged = false, bool InboxChanged = false);

    internal static Submission Send(NetworkTopologyData topology, TopologyDevice client, string password,
        string destination, string subject, string body)
    {
        if (!Connect(topology, client, SubmissionPort, password, out var server, out var user, out var error, out bool rejected))
            return new(error, AuthenticationFailed: rejected);

        var settings = server.Cli.MailServer;
        if (!MailAddress(destination, out var recipient, out var domain))
            return new("SMTP 550 Invalid recipient address.");
        if (subject.Length > MaximumSubject || subject.Any(char.IsControl) || body.Length > MaximumBody)
            return new($"Use a single-line subject of up to {MaximumSubject} characters and a body of up to {MaximumBody} characters.");

        var message = new TopologyMailMessage($"{user}@{settings.Domain}", $"{recipient}@{domain}",
            subject, body, DateTimeOffset.UtcNow);
        var result = domain == settings.Domain
            ? Deliver(settings, recipient, message) : SubmitRelay(topology, server, message);
        if (result.Accepted)
        {
            settings.Accounts[user].Sent.Add(message);
            client.Cli.MailClient.RecordSent(message);
        }
        return result with { MessageId = result.Accepted ? message.Id : null };
    }

    private static Submission SubmitRelay(NetworkTopologyData topology, TopologyDevice server, TopologyMailMessage message)
    {
        var settings = server.Cli.MailServer;
        if (!settings.RelayEnabled) return new("SMTP 550 Recipient unavailable in the local mail domain.");
        if (settings.RelayQueue.Count >= MaximumInbox) return new("SMTP 452 Outbound queue is full.");

        var relay = new TopologyMailRelay(message);
        settings.RelayQueue.Add(relay);
        switch (TryRelay(topology, server, relay))
        {
            case RelayOutcome.Rejected:
                settings.RelayQueue.Remove(relay);
                return new(relay.Status);
            case RelayOutcome.DomainNotFound:
                return new("SMTP 250 Accepted. Check your Inbox for a delivery failure notice.", Returned: true);
            case RelayOutcome.Delivered:
                return new($"SMTP 250 Delivered to {message.To} via SMTP relay.", Delivered: true);
            default:
                return new($"SMTP 250 Queued for {message.To}. {relay.Status}", Queued: true);
        }
    }

    internal static int ClearFailed(TopologyDevice server) =>
        server.Cli.MailServer.RelayQueue.RemoveAll(entry => entry.Failed);

    internal static bool DiscardRelay(TopologyDevice server, Guid messageId) =>
        server.Cli.MailServer.RelayQueue.RemoveAll(entry => entry.Message.Id == messageId) > 0;

    internal static void RetryQueued(NetworkTopologyData topology, TopologyDevice server)
    {
        if (!Supported(server) || !TopologyDevicePower.Ready(server) || !server.Cli.MailServer.RelayEnabled) return;
        foreach (var entry in server.Cli.MailServer.RelayQueue.Where(entry => !entry.Failed).ToArray())
            TryRelay(topology, server, entry);
    }

    private static RelayOutcome TryRelay(NetworkTopologyData topology, TopologyDevice server, TopologyMailRelay entry)
    {
        if (!MailAddress(entry.Message.To, out var user, out var domain)) return RelayOutcome.Pending;
        if (!TopologyDnsServer.Query(topology, server, domain, server.Cli.HostDnsServer, false,
            out var record, out var dnsStatus, mx: true))
        {
            entry.Status = $"MX lookup for {domain}: {dnsStatus}.";
            if (dnsStatus != "NXDOMAIN") return RelayOutcome.Pending;
            entry.Failed = true;
            ReturnDomainFailure(server.Cli.MailServer, entry.Message, domain);
            return RelayOutcome.DomainNotFound;
        }

        string exchange = record[(record.IndexOf(' ') + 1)..];
        if (!TopologyDnsServer.Query(topology, server, exchange, server.Cli.HostDnsServer, false,
            out var address, out dnsStatus))
        {
            entry.Status = $"A lookup for {exchange}: {dnsStatus}.";
            return RelayOutcome.Pending;
        }

        if (!TopologyStaticRouting.ServiceFlow(server, topology, address, "tcp", 49155, RelayPort,
            device => Supported(device) && TopologyDevicePower.Ready(device) && device.Cli.MailServer.RelayEnabled,
            out var remote, "SMTP relay TCP 25 (simulated)") || remote == null)
        {
            entry.Status = $"SMTP relay to {exchange} ({address}):25 unavailable.";
            return RelayOutcome.Pending;
        }

        if (remote == server || remote.Cli.MailServer.Domain != domain)
        {
            entry.Status = $"SMTP 550 {exchange} does not host {domain}.";
            entry.Failed = true;
            return RelayOutcome.Rejected;
        }
        var result = Deliver(remote.Cli.MailServer, user, entry.Message);
        if (result.Delivered)
        {
            server.Cli.MailServer.RelayQueue.Remove(entry);
            return RelayOutcome.Delivered;
        }
        entry.Status = result.Status;
        entry.Failed = result.Status.StartsWith("SMTP 550", StringComparison.Ordinal);
        return entry.Failed ? RelayOutcome.Rejected : RelayOutcome.Pending;
    }

    private static void ReturnDomainFailure(TopologyMailSettings settings, TopologyMailMessage original, string domain)
    {
        if (!MailAddress(original.From, out var sender, out var senderDomain) || senderDomain != settings.Domain ||
            !settings.Accounts.TryGetValue(sender, out var mailbox)) return;

        // Keep bounded space for server notices even when the regular mailbox is full.
        if (mailbox.Inbox.Count(message => message.IsDeliveryFailure) >= MaximumInbox)
            mailbox.Inbox.RemoveAt(mailbox.Inbox.FindIndex(message => message.IsDeliveryFailure));
        string subject = string.IsNullOrWhiteSpace(original.Subject) ? "(No subject)" : original.Subject;
        string body = $"We couldn't deliver your message to {original.To} because the domain {domain} was not found. " +
            $"Check the recipient address and resend.\n\nOriginal subject: {subject}\n" +
            $"Status: 5.1.2 (bad destination system address)\nDNS: MX lookup for {domain} returned NXDOMAIN.";
        mailbox.Inbox.Add(new($"mailer-daemon@{settings.Domain}", original.From,
            "Delivery Status Notification (Failure)", body, DateTimeOffset.UtcNow) { IsDeliveryFailure = true });
    }

    private static Submission Deliver(TopologyMailSettings settings, string user, TopologyMailMessage message)
    {
        if (!settings.Accounts.TryGetValue(user, out var mailbox))
            return new("SMTP 550 Recipient unavailable in the local mail domain.");
        if (!mailbox.Inbox.Any(existing => existing.Id == message.Id))
        {
            if (mailbox.Inbox.Count(existing => !existing.IsDeliveryFailure) >= MaximumInbox)
                return new("SMTP 452 Recipient mailbox is full.");
            mailbox.Inbox.Add(message);
        }
        return new($"SMTP 250 Delivered to {message.To}.", true);
    }

    private static bool MailAddress(string address, out string user, out string domain)
    {
        user = domain = "";
        var parts = address.Trim().Split('@');
        return parts.Length == 2 && Username(parts[0], out user) &&
            TopologyHostResolver.Name(parts[1], out domain);
    }

    internal static Retrieval Receive(NetworkTopologyData topology, TopologyDevice client, string password)
    {
        if (!Connect(topology, client, ImapPort, password, out var server, out var user, out var error, out bool rejected))
            return new(error, AuthenticationFailed: rejected);
        var profile = client.Cli.MailClient;
        var settings = server.Cli.MailServer;
        var mailbox = settings.Accounts[user];
        var local = profile.Downloaded;
        var known = local.Select(message => message.Id).ToHashSet();
        int newCount = mailbox.Inbox.Count(message => !known.Contains(message.Id));
        bool inboxChanged = !local.SequenceEqual(mailbox.Inbox);
        if (inboxChanged)
        {
            local.Clear();
            local.AddRange(mailbox.Inbox);
        }
        bool sentChanged = profile.SyncSent(mailbox, $"{user}@{settings.Domain}");
        return new($"IMAP OK {newCount} new message(s), {local.Count} in Inbox.",
            local.AsEnumerable().Reverse().ToArray(), DownloadedCount: newCount, SentChanged: sentChanged, InboxChanged: inboxChanged);
    }

    internal static string? UpdateInboxMessage(NetworkTopologyData topology, TopologyDevice client, string password,
        Guid messageId, bool? markRead)
    {
        if (!Connect(topology, client, ImapPort, password, out var server, out var user, out var error, out _))
            return error;
        var inbox = server.Cli.MailServer.Accounts[user].Inbox;
        int index = inbox.FindIndex(message => message.Id == messageId);
        if (index < 0) return "This message is no longer in the server Inbox.";
        if (markRead.HasValue)
            inbox[index] = inbox[index] with { IsRead = markRead.Value };
        else
            inbox.RemoveAt(index);
        return null;
    }

    internal sealed record ClientConfiguration(string Outgoing, string Incoming, string Username, string Email);

    internal static string? DiscoverClient(NetworkTopologyData topology, TopologyDevice client, string email,
        string password, out ClientConfiguration? configuration)
    {
        configuration = null;
        if (!MailAddress(email, out var user, out var domain) || !domain.Contains('.'))
            return "Enter your full email address, such as alice@lab.example.";
        if (!Client(client) || !topology.Devices.Contains(client) || !TopologyDevicePower.Ready(client))
            return "Email client unavailable.";

        // A lab can publish autoconfig.<domain> for the mail server, or publish
        // conventional service records directly. MX describes relay, not client access.
        string discoveryHost = $"autoconfig.{domain}";
        string[] outgoingHosts = { $"smtp.{domain}", $"mail.{domain}", domain };
        string[] incomingHosts = { $"imap.{domain}", $"mail.{domain}", domain, $"pop3.{domain}", $"pop.{domain}" };
        if (TopologyHostResolver.TryResolve(client, discoveryHost, out var address, out _, topology) &&
            TopologyStaticRouting.ServiceFlow(client, topology, address, "tcp", 49154, 80,
                device => Supported(device) && TopologyDevicePower.Ready(device) && device.Cli.MailServer.Domain == domain,
                out var publisher, "Email autoconfiguration HTTP (simulated)") && publisher != null)
        {
            var published = publisher.Cli.MailServer;
            outgoingHosts = new[] { published.AutoconfigOutgoing.Length == 0 ? discoveryHost : published.AutoconfigOutgoing };
            incomingHosts = new[] { published.AutoconfigIncoming.Length == 0 ? discoveryHost : published.AutoconfigIncoming };
        }

        string? FindService(IEnumerable<string> hosts, int port, out string error)
        {
            error = "No matching mail service was found.";
            foreach (string host in hosts)
            {
                if (!FindServer(topology, client, host, port, out var server, out error)) continue;
                if (server.Cli.MailServer.Domain != domain)
                {
                    error = $"Mail service at {host} is configured for a different domain.";
                    continue;
                }
                if (!Authenticate(server, user, port, password, out error, out _)) return null;
                return host;
            }
            return null;
        }

        string? outgoing = FindService(outgoingHosts, SubmissionPort, out var outgoingError);
        if (outgoing == null) return $"SMTP setup failed. {outgoingError}";
        string? incoming = FindService(incomingHosts, ImapPort, out var incomingError);
        if (incoming == null) return $"IMAP setup failed. {incomingError}";
        configuration = new(outgoing, incoming, user, $"{user}@{domain}");
        return null;
    }

    internal static string? TestClient(NetworkTopologyData topology, TopologyDevice client, string password,
        string email, out Guid? receivedMessage)
    {
        receivedMessage = null;
        var sent = Send(topology, client, password, email, "Email setup test",
            "Your email client sent and received this test message.");
        if (!sent.Delivered) return sent.Status;
        var received = Receive(topology, client, password);
        if (received.Messages == null) return $"Test message sent. {received.Status}";
        if (!received.Messages.Any(message => message.Id == sent.MessageId))
            return "Test message sent, but it did not arrive in this inbox.";
        receivedMessage = sent.MessageId;
        return null;
    }

    private static bool Connect(NetworkTopologyData topology, TopologyDevice client, int port, string password,
        out TopologyDevice server, out string user, out string error, out bool authenticationFailed)
    {
        server = null!;
        authenticationFailed = false;
        user = "";
        string service = port == SubmissionPort ? "SMTP submission" : "IMAP";
        if (!Client(client) || !topology.Devices.Contains(client) || !TopologyDevicePower.Ready(client))
        {
            error = $"{service} client unavailable.";
            return false;
        }
        var profile = client.Cli.MailClient;
        string host = port == SubmissionPort ? profile.OutgoingServer : profile.IncomingServer;
        if (host.Length == 0 || !Username(profile.Username, out user))
        {
            error = "Apply the mail client settings first.";
            return false;
        }
        return FindServer(topology, client, host, port, out server, out error) &&
            Authenticate(server, user, port, password, out error, out authenticationFailed);
    }

    private static bool FindServer(NetworkTopologyData topology, TopologyDevice client, string host, int port,
        out TopologyDevice server, out string error)
    {
        server = null!;
        string service = port == SubmissionPort ? "SMTP submission" : "IMAP";
        if (!TopologyHostResolver.TryResolve(client, host, out var address, out var lookupError, topology))
        {
            error = $"{service} name resolution failed. {lookupError}";
            return false;
        }
        if (!TopologyStaticRouting.ServiceFlow(client, topology, address, "tcp", 49154, port,
            device => Supported(device) && TopologyDevicePower.Ready(device), out var target,
            $"{service} TCP {port} (simulated)") || target == null)
        {
            error = $"{service} connection to {address}:{port} failed. Check the route, return path, and ACL.";
            return false;
        }

        server = target;
        var settings = target.Cli.MailServer;
        if (!(port == SubmissionPort ? settings.SubmissionEnabled : settings.ImapEnabled))
        {
            error = $"{service} is disabled on {server.DisplayHostname}.";
            return false;
        }
        error = "";
        return true;
    }

    private static bool Authenticate(TopologyDevice server, string user, int port, string password,
        out string error, out bool authenticationFailed)
    {
        authenticationFailed = false;
        var settings = server.Cli.MailServer;
        if (port == SubmissionPort && !settings.RequireSubmissionAuthentication)
        {
            if (!settings.Accounts.ContainsKey(user))
            {
                error = "SMTP 550 Sender unavailable in the local mail domain.";
                return false;
            }
        }
        else if (password.Length is < 1 or > MaximumPassword || !settings.Accounts.TryGetValue(user, out var account) ||
            !CryptographicOperations.FixedTimeEquals(Hash(password, account.Salt), account.PasswordHash))
        {
            authenticationFailed = true;
            error = port == SubmissionPort ? "SMTP 535 Authentication failed." : "IMAP NO Authentication failed.";
            return false;
        }
        error = "";
        return true;
    }

    private static bool ServerAddress(string name) =>
        TopologyHostResolver.Address(name) || TopologyHostResolver.Name(name, out _);

    private static bool Username(string value, out string name)
    {
        name = value.Trim().ToLowerInvariant();
        return name.Length is > 0 and <= 64 && !name.StartsWith('.') && !name.EndsWith('.') &&
            !name.Contains("..", StringComparison.Ordinal) && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');
    }

    private static byte[] Hash(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
}
