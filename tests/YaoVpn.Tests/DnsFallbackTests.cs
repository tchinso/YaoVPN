using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using YaoVpn.App.Services;
using YaoVpn.Core;

namespace YaoVpn.Tests;

/// <summary>Exercise generated DNS rules against the real core without changing system DNS or routes.</summary>
internal static class DnsFallbackTests
{
    private static readonly string[] Names =
    ["site.example", "vpn.parent.example", "direct.parent.example", "other.parent.example", "warmup.example", "learned.example", "unseen.example", ConfigBuilder.VpnHealthHost];

    internal static async Task RunAsync()
    {
        await RunScenarioAsync(true, RoutingPolicy.FullTunnel, async (port, _, token) =>
        {
            await RequireAddressAsync(port, "site.example", 1, true, token);
            await RequireAddressAsync(port, "site.example", 28, false, token);
        });
        await RunScenarioAsync(true, new("vpn", ["vpn.parent.example"], ["parent.example"]), async (port, _, token) =>
        {
            await RequireAddressAsync(port, "vpn.parent.example", 28, false, token);
            await RequireAddressAsync(port, "other.parent.example", 28, true, token);
            await RequireAddressAsync(port, "site.example", 28, false, token);
        });
        await RunScenarioAsync(true, new("direct", ["parent.example"], ["direct.parent.example"]), async (port, _, token) =>
        {
            await RequireAddressAsync(port, "vpn.parent.example", 28, false, token);
            await RequireAddressAsync(port, "direct.parent.example", 28, true, token);
            await RequireAddressAsync(port, "site.example", 28, true, token);
            await RequireAddressAsync(port, ConfigBuilder.VpnHealthHost, 28, false, token);
        });
        await RunScenarioAsync(false, RoutingPolicy.FullTunnel, async (port, _, token) =>
            await RequireAddressAsync(port, "site.example", 28, true, token));
        await RunScenarioAsync(true, RoutingPolicy.Automatic, async (port, automatic, token) =>
        {
            automatic!.Observe(new(DateTimeOffset.UtcNow, "learned.example", 443, "TCP", "vpn"));
            await RequireAddressAsync(port, "warmup.example", 28, false, token);
            automatic.Start();
            await automatic.Completion.WaitAsync(token);
            if (automatic.Failure.IsCompleted) throw new Exception("Automatic DNS test rules failed to publish.");
            var direct = false;
            for (var i = 0; i < 40; i++)
            {
                if (await GoogleDiagnostics.ResolveAsync(port, "unseen.example", 28, token) != null) { direct = true; break; }
                await Task.Delay(100, token);
            }
            if (!direct) throw new Exception("Automatic DNS did not restore IPv6 for unlearned direct domains.");
            await RequireAddressAsync(port, "learned.example", 28, false, token);
            await RequireAddressAsync(port, "learned.example", 1, true, token);
        });
        Console.WriteLine("PASS: real-core TUN IPv4 fallback, direct/VPN exceptions, automatic learning transition and proxy-mode IPv6");
    }

    private static async Task RequireAddressAsync(int port, string name, byte type, bool expected, CancellationToken token)
    {
        var address = await GoogleDiagnostics.ResolveAsync(port, name, type, token);
        if ((address != null) != expected) throw new Exception($"Unexpected DNS answer for {name}, type {type}.");
    }

    private static async Task RunScenarioAsync(bool tun, RoutingPolicy policy, Func<int, AutomaticRoutingSession?, CancellationToken, Task> verify)
    {
        var directory = Path.Combine(PrivateStorage.Root, "dns-test-" + Guid.NewGuid().ToString("N"));
        PrivateStorage.SecureDirectory(directory);
        var path = Path.Combine(directory, "config.json");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        var port = ((IPEndPoint)reservation.LocalEndpoint).Port;
        reservation.Stop();
        Process? process = null;
        Task? drains = null;
        AutomaticRoutingSession? automatic = null;
        try
        {
            var node = SubscriptionParser.Parse("""[{"type":"anytls","server":"example.com","server_port":443,"password":"fixture","tls":{"enabled":true}}]""").Nodes.Single();
            automatic = AutomaticRoutingSession.Create(directory, policy, TimeSpan.FromMilliseconds(300));
            var config = JsonNode.Parse(ConfigBuilder.Build(node, tun, port, policy))!;
            if (tun) config["inbounds"]!.AsArray().RemoveAt(0);
            config["route"]!.AsObject().Remove("auto_detect_interface");
            config["outbounds"]![0] = new JsonObject { ["type"] = "direct", ["tag"] = "vpn" };
            JsonObject Hosts(string tag)
            {
                var records = new JsonObject();
                foreach (var name in Names) records[name] = new JsonArray("192.0.2.1", "2001:db8::1");
                return new JsonObject { ["type"] = "hosts", ["tag"] = tag, ["predefined"] = records };
            }
            config["dns"]!["servers"] = new JsonArray(Hosts("bootstrap"), Hosts("secure-dns"), new JsonObject { ["type"] = "local", ["tag"] = "local-system" });
            await File.WriteAllTextAsync(path, config.ToJsonString(), timeout.Token);
            using var core = BinaryTrust.OpenVerifiedCore();
            var start = CoreProcess.CreateStartInfo(path, directory);
            start.CreateNoWindow = true;
            process = Process.Start(start) ?? throw new IOException();
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task DrainAsync(StreamReader reader)
            {
                while (await reader.ReadLineAsync(timeout.Token) is { } line)
                    if (line.Contains("sing-box started", StringComparison.Ordinal)) ready.TrySetResult();
            }
            drains = Task.WhenAll(DrainAsync(process.StandardOutput), DrainAsync(process.StandardError));
            await Task.WhenAny(ready.Task, process.WaitForExitAsync()).WaitAsync(timeout.Token);
            if (!ready.Task.IsCompletedSuccessfully || process.HasExited) throw new Exception("DNS test core failed to start.");
            await verify(port, automatic, timeout.Token);
        }
        finally
        {
            if (automatic != null) await automatic.DisposeAsync();
            if (process != null)
            {
                if (!process.HasExited) process.Kill(true);
                await process.WaitForExitAsync();
                if (drains != null) { try { await drains; } catch (OperationCanceledException) { } }
                process.Dispose();
            }
            File.Delete(path);
            File.Delete(Path.Combine(directory, ConfigBuilder.AutomaticRuleFile));
            Directory.Delete(directory, false);
        }
    }
}
