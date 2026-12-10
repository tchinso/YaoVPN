using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using YaoVpn.App.Services;
using YaoVpn.Core;

namespace YaoVpn.Tests;

/// <summary>Optional live test: no system proxy, TUN, persistent subscription or raw provider logs.</summary>
internal static class GoogleDiagnostics
{
    internal static async Task RunAsync()
    {
        var url = Environment.GetEnvironmentVariable("YAOVPN_TEST_SUBSCRIPTION") ?? throw new IOException();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
            || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 || uri.IsLoopback || url.Length > 4096) throw new IOException();
        using var subscription = new HttpClient(EndpointResolver.CreateSubscriptionHandler()) { Timeout = TimeSpan.FromSeconds(25) };
        subscription.DefaultRequestHeaders.UserAgent.ParseAdd("sing-box/" + BinaryTrust.Version);
        using var response = await subscription.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > 2 * 1024 * 1024) throw new IOException();
        await using var input = await response.Content.ReadAsStreamAsync();
        using var data = new MemoryStream();
        var buffer = new byte[8192]; int count;
        while ((count = await input.ReadAsync(buffer)) > 0)
        {
            if (data.Length + count > 2 * 1024 * 1024) throw new IOException();
            data.Write(buffer, 0, count);
        }
        var json = new UTF8Encoding(false, true).GetString(data.ToArray());
        var result = SubscriptionParser.Parse(json);
        var entries = ServerCatalog.Create(result.Nodes);
        Console.WriteLine($"Sample subscription: accepted={result.Nodes.Count}, rejected={result.RejectedCount}");
        Console.WriteLine("Server groups: " + string.Join(", ", entries.Where(e => e.IsConnectable)
            .GroupBy(e => e.GroupLabel).Select(g => $"{g.Key}={g.Count()}")));
        Console.WriteLine("Information label shapes: " + string.Join(" | ", entries.Where(e => !e.IsConnectable)
            .Select(e => System.Text.RegularExpressions.Regex.Replace(e.DisplayName, "[0-9]", "0"))));

        var nodes = entries.Where(entry => entry.IsConnectable && entry.CountryCode == "JP")
            .GroupBy(entry => entry.Node.Protocol).SelectMany(group => group.Take(2)).ToArray();
        if (nodes.Length == 0) nodes = entries.Where(entry => entry.IsConnectable).Take(3).ToArray();
        foreach (var entry in nodes) await ProbeAsync(entry.Node);
        if (nodes.Length > 0) await ProbeAsync(nodes[0].Node, automaticMode: true);
    }

    private static async Task ProbeAsync(VpnNode node, bool automaticMode = false)
    {
        var directory = Path.Combine(PrivateStorage.Root, "google-test-" + Guid.NewGuid().ToString("N"));
        PrivateStorage.SecureDirectory(directory);
        var path = Path.Combine(directory, "config.json");
        Process? process = null;
        Task? drains = null;
        AutomaticRoutingSession? automatic = null;
        var stage = "endpoint";
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(55));
            node = await EndpointResolver.ResolvePublicAsync(node, timeout.Token);
            using var reservation = new TcpListener(IPAddress.Loopback, 0);
            reservation.Start();
            var port = ((IPEndPoint)reservation.LocalEndpoint).Port;
            reservation.Stop();
            // Keep the generated TUN DNS and routing policy, but replace the
            // privileged adapter with a loopback SOCKS listener for this probe.
            var policy = automaticMode ? RoutingPolicy.Automatic : RoutingPolicy.FullTunnel;
            automatic = AutomaticRoutingSession.Create(directory, policy, TimeSpan.FromSeconds(5));
            var config = JsonNode.Parse(ConfigBuilder.Build(node, true, port, policy))!;
            config["inbounds"]!.AsArray().RemoveAt(0);
            await File.WriteAllTextAsync(path, config.ToJsonString(), timeout.Token);
            using var core = BinaryTrust.OpenVerifiedCore();
            var start = CoreProcess.CreateStartInfo(path, directory);
            start.CreateNoWindow = true;
            process = Process.Start(start) ?? throw new IOException();
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var parser = new TrafficLogParser();
            drains = Task.WhenAll(DrainAsync(process.StandardOutput, ready, parser, automatic), DrainAsync(process.StandardError, ready, parser, automatic));
            stage = "startup";
            await Task.WhenAny(ready.Task, process.WaitForExitAsync()).WaitAsync(TimeSpan.FromSeconds(12), timeout.Token);
            if (!ready.Task.IsCompletedSuccessfully || process.HasExited) throw new IOException();
            automatic?.Start();

            stage = "vpn-dns";
            var ipv4 = await ResolveAsync(port, "www.google.com", 1, timeout.Token);
            Console.WriteLine($"{node.Protocol}: VPN DNS A={(ipv4 != null ? "ok" : "no answer")}");
            var ipv6 = await ResolveAsync(port, "www.google.com", 28, timeout.Token);
            Console.WriteLine($"{node.Protocol}: VPN DNS AAAA={(ipv6 != null ? "ok" : "no answer")}");
            stage = "google-domain";
            using (var handler = new HttpClientHandler { Proxy = new WebProxy($"socks5://127.0.0.1:{port}"), UseProxy = true, AllowAutoRedirect = false })
            using (var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) })
            using (var google = await http.GetAsync("https://www.google.com/search?q=network+test", HttpCompletionOption.ResponseHeadersRead, timeout.Token))
                Console.WriteLine($"{node.Protocol}: Google HTTPS using domain HTTP {(int)google.StatusCode}");

            if (ipv4 != null)
                await ProbeAddressAsync(port, node.Protocol, ipv4, timeout.Token);
            if (ipv6 != null)
                await ProbeAddressAsync(port, node.Protocol, ipv6, timeout.Token);
            if (automatic != null)
            {
                stage = "automatic-learning";
                await automatic.Completion.WaitAsync(timeout.Token);
                if (automatic.Failure.IsCompleted) throw new IOException();
                var rules = await File.ReadAllTextAsync(Path.Combine(directory, ConfigBuilder.AutomaticRuleFile), timeout.Token);
                using var document = System.Text.Json.JsonDocument.Parse(rules);
                var learned = document.RootElement.GetProperty("rules").EnumerateArray().Any(rule =>
                    rule.TryGetProperty("domain_suffix", out var domains) && domains.EnumerateArray().Any(domain => domain.GetString() == "www.google.com"));
                Console.WriteLine($"{node.Protocol}: automatic routing learned Google={(learned ? "yes" : "no")}");
            }
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or SocketException or IOException or FormatException)
        { Console.WriteLine($"{node.Protocol}: {stage} failed ({e.GetType().Name})"); }
        finally
        {
            if (process != null)
            {
                if (!process.HasExited) process.Kill(true);
                await process.WaitForExitAsync();
                if (drains != null) await drains;
                process.Dispose();
            }
            if (automatic != null) await automatic.DisposeAsync();
            File.Delete(path);
            File.Delete(Path.Combine(directory, ConfigBuilder.AutomaticRuleFile));
            Directory.Delete(directory, false);
        }
    }

    private static async Task ProbeAddressAsync(int port, string protocol, IPAddress address, CancellationToken token)
    {
        // TUN traffic arrives as an IP destination; preserve the HTTPS
        // hostname/SNI while sending the resolved address over SOCKS.
        try
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false, AllowAutoRedirect = false,
                ConnectCallback = async (_, cancellationToken) => await ConnectSocksAsync(port, address, 443, cancellationToken)
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
            using var google = await http.GetAsync("https://www.google.com/search?q=network+test", HttpCompletionOption.ResponseHeadersRead, token);
            Console.WriteLine($"{protocol}: Google HTTPS using TUN-like {address.AddressFamily} destination HTTP {(int)google.StatusCode}");
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or SocketException or IOException)
        { Console.WriteLine($"{protocol}: Google {address.AddressFamily} failed ({e.GetType().Name}{(e is HttpRequestException h ? ": " + h.HttpRequestError : "")})"); }
    }

    internal static async Task<IPAddress?> ResolveAsync(int port, string name, byte type, CancellationToken token)
    {
        using var stream = await ConnectSocksAsync(port, IPAddress.Parse("8.8.8.8"), 53, token);
        using var query = new MemoryStream();
        query.Write([0x51, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        foreach (var label in name.Split('.')) { query.WriteByte((byte)label.Length); query.Write(Encoding.ASCII.GetBytes(label)); }
        query.Write([0, 0, type, 0, 1]);
        var request = query.ToArray();
        await stream.WriteAsync(new byte[] { (byte)(request.Length >> 8), (byte)request.Length }, token);
        await stream.WriteAsync(request, token);
        var size = new byte[2]; await stream.ReadExactlyAsync(size, token);
        var answer = new byte[(size[0] << 8) | size[1]]; await stream.ReadExactlyAsync(answer, token);
        if (answer.Length < 12 || answer[0] != 0x51 || answer[1] != 0x37 || (answer[3] & 15) != 0) throw new IOException("DNS returned an invalid or unsuccessful response.");
        var offset = 12;
        SkipName(answer, ref offset); offset += 4;
        var count = (answer[6] << 8) | answer[7];
        for (var i = 0; i < count; i++)
        {
            SkipName(answer, ref offset);
            if (offset + 10 > answer.Length) throw new IOException();
            var answerType = (answer[offset] << 8) | answer[offset + 1];
            var length = (answer[offset + 8] << 8) | answer[offset + 9];
            offset += 10;
            if (offset + length > answer.Length) throw new IOException();
            if (answerType == type && length == (type == 1 ? 4 : 16)) return new IPAddress(answer.AsSpan(offset, length));
            offset += length;
        }
        return null;
    }

    private static void SkipName(byte[] packet, ref int offset)
    {
        while (offset < packet.Length)
        {
            var length = packet[offset++];
            if (length == 0) return;
            if ((length & 0xc0) == 0xc0) { offset++; return; }
            if (length > 63) break;
            offset += length;
        }
        throw new IOException();
    }

    private static async Task<Stream> ConnectSocksAsync(int port, IPAddress address, int destinationPort, CancellationToken token)
    {
        var socket = new TcpClient();
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, token);
            var stream = socket.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, token);
            var greeting = new byte[2]; await stream.ReadExactlyAsync(greeting, token);
            if (greeting[0] != 5 || greeting[1] != 0) throw new IOException();
            var bytes = address.GetAddressBytes();
            var request = new byte[4 + bytes.Length + 2];
            request[0] = 5; request[1] = 1; request[3] = bytes.Length == 4 ? (byte)1 : (byte)4;
            bytes.CopyTo(request, 4); request[^2] = (byte)(destinationPort >> 8); request[^1] = (byte)destinationPort;
            await stream.WriteAsync(request, token);
            var reply = new byte[4]; await stream.ReadExactlyAsync(reply, token);
            if (reply[0] != 5 || reply[1] != 0) throw new IOException();
            var rest = reply[3] switch { 1 => 6, 4 => 18, _ => throw new IOException() };
            await stream.ReadExactlyAsync(new byte[rest], token);
            return stream;
        }
        catch { socket.Dispose(); throw; }
    }

    private static async Task DrainAsync(StreamReader reader, TaskCompletionSource ready, TrafficLogParser parser, AutomaticRoutingSession? automatic)
    {
        var buffer = new char[1024]; var tail = ""; var line = new StringBuilder(2048); var overflow = false; int count;
        while ((count = await reader.ReadAsync(buffer)) > 0)
        {
            var text = tail + new string(buffer, 0, count);
            if (text.Contains("sing-box started", StringComparison.Ordinal)) ready.TrySetResult();
            tail = text.Length > 80 ? text[^80..] : text;
            if (automatic == null) continue;
            for (var i = 0; i < count; i++)
            {
                if (buffer[i] == '\n')
                {
                    if (!overflow)
                    {
                        TrafficRecord? record;
                        lock (parser) record = parser.Parse(line.ToString().TrimEnd('\r'));
                        if (record != null) automatic.Observe(record);
                    }
                    line.Clear(); overflow = false;
                }
                else if (!overflow)
                {
                    if (line.Length >= 2048) { line.Clear(); overflow = true; }
                    else line.Append(buffer[i]);
                }
            }
        }
    }
}
