using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace LanVaultDrop.Network;

/// <summary>
/// Resolves the most suitable local Wi-Fi / LAN IPv4 address for mobile devices on the same network.
/// </summary>
public static class LanAddressResolver
{
    private static readonly string[] VirtualAdapterHints =
    [
        "vethernet",
        "wsl",
        "hyper-v",
        "docker",
        "virtualbox",
        "vmware",
        "tailscale",
        "zerotier",
        "hamachi",
        "wireguard",
        "loopback",
        "bluetooth",
    ];

    /// <summary>
    /// Returns the preferred local LAN IPv4 address, or <c>127.0.0.1</c> when no LAN interface is available.
    /// </summary>
    public static string GetPreferredLanIPv4()
    {
        var candidates = new List<(IPAddress Address, int Score)>();

        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                IPInterfaceProperties props = nic.GetIPProperties();
                bool hasGateway = props.GatewayAddresses.Any(g =>
                    g.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.Any.Equals(g.Address));

                string nameAndDesc = $"{nic.Name} {nic.Description}".ToLowerInvariant();
                bool looksVirtual = VirtualAdapterHints.Any(h => nameAndDesc.Contains(h, StringComparison.Ordinal));

                foreach (UnicastIPAddressInformation unicast in props.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    if (IPAddress.IsLoopback(unicast.Address))
                    {
                        continue;
                    }

                    byte[] bytes = unicast.Address.GetAddressBytes();
                    // Skip APIPA link-local (169.254.x.x)
                    if (bytes[0] == 169 && bytes[1] == 254)
                    {
                        continue;
                    }

                    int score = 0;
                    if (IsPrivateRfc1918(bytes)) score += 40;
                    if (hasGateway) score += 30;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211) score += 20;
                    else if (nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet) score += 15;
                    if (looksVirtual) score -= 50;

                    // Slight preference for classic home/office 192.168.x.x subnets
                    if (bytes[0] == 192 && bytes[1] == 168) score += 5;

                    candidates.Add((unicast.Address, score));
                }
            }
        }
        catch
        {
            // Fall back cleanly if network enumeration is restricted
        }

        return candidates.Count == 0
            ? IPAddress.Loopback.ToString()
            : candidates.OrderByDescending(c => c.Score).First().Address.ToString();
    }

    private static bool IsPrivateRfc1918(byte[] ip) =>
        ip[0] == 10 ||
        (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
        (ip[0] == 192 && ip[1] == 168);
}
