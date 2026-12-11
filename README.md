# Network Simulator

Network Simulator is an independent Windows desktop application for building simulated networks, configuring devices through terminal consoles, and studying routing and switching. It supports importing compatible Cisco Packet Tracer `.pkt` files. Import support varies by device and feature. No labs, exam files, or packet captures are included.

## How it differs from Packet Tracer

Network Simulator focuses on troubleshooting routing changes and working with physical lab equipment from the same topology editor.

| Workflow | Network Simulator |
| --- | --- |
| Connect a simulated topology to physical Ethernet | The Cloud device offers preview modes for physical DHCP and Layer 2 bridging through a wired Windows adapter using Npcap. It also offers host-backed NAT. |
| Work with real equipment from the topology editor | **Connect Live SSH** opens a session to a reachable SSH device. The Ethernet bridge also includes preview options for selected routing exchanges, such as OSPF. |
| Analyze routing changes and collect console output | **Routing Analyzer** exposes routing and adjacency events in Simulation mode. **Start Logging All** saves separate logs for device consoles so their messages can be compared after a change. |
| Build and run from source | The standalone Windows application is available as GPL-licensed source and does not require a Cisco Networking Academy login. |

[Cisco's Packet Tracer 8.2 FAQ](https://prelogin-authoring.netacad.com/sites/default/files/cisco-packet-tracer-faq.pdf) documents support for common routing protocols, Multiuser, and external application integration. The comparison above focuses on Network Simulator's built-in workflows. It does not claim that every Packet Tracer version or extension lacks an equivalent.

### Routing features

| Feature | Network Simulator v0.1.0 | Cisco Packet Tracer documentation |
| --- | --- | --- |
| IS-IS | Simulated IS-IS neighbor formation, link-state database inspection, and learned routes. Use `show isis neighbors` and `show isis database` to inspect the control plane. [Implementation](TopologyIsisRouting.cs) | IS-IS is not listed in Cisco's protocol overview. |
| MPLS and LDP | The IOS router model supports `mpls ip` on eligible global IPv4 interfaces. Inspect modeled LDP neighbors and IPv4 loopback label entries with `show mpls ldp neighbor` and `show mpls forwarding-table`. This comparison covers label inspection only. [Implementation](TopologyMpls.cs) | MPLS and LDP are not listed in Cisco's protocol overview. |
| VRF-Lite | Use separate IPv4 routing tables and bind interfaces to VRFs. The IOS router model supports per-VRF static routes and OSPF and EIGRP routing. [Static routing](TopologyStaticRouting.cs), [OSPF](TopologyOspfVrf.cs), [EIGRP](TopologyEigrpVrf.cs) | VRF-Lite is not listed in Cisco's routing overview. Cisco does list OSPF and EIGRP. |

Cisco references for this comparison include the [Packet Tracer Help protocol overview](https://tutorials.ptnetacad.net/help/default/intro.htm), the [Packet Tracer 8.2 protocol table](https://prelogin-authoring.netacad.com/sites/default/files/cisco-packet-tracer-faq.pdf#page=5), and the [Packet Tracer 9.0 changes](https://tutorials.ptnetacad.net/help/default/whatsNew.htm). An omission from these references reflects the scope of the documentation. Command support can vary by Packet Tracer version and device.

## Windows downloads

| Download | When you need the .NET 10 Desktop Runtime |
| --- | --- |
| [Windows x64 installer (.exe)](https://github.com/dengelkes79/Network-Simulator/releases/download/v0.1.5/Network-Simulator-v0.1.5-win-x64-setup.exe) | The installed app includes its own runtime. If Setup cannot find the shared runtime, it preselects a task to download and install it from Microsoft. Clear that task for an offline installation. |
| [Portable Windows x64 ZIP](https://github.com/dengelkes79/Network-Simulator/releases/download/v0.1.5/Network-Simulator-v0.1.5-win-x64.zip) | Install the shared [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0) if it is missing. Then extract the ZIP and run `Network Simulator.exe`. |

See the [v0.1.5 release](https://github.com/dengelkes79/Network-Simulator/releases/tag/v0.1.5) for SHA-256 checksums and the matching source.

## Build and run

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) on Windows. From the repository root, run:

```powershell
dotnet build "Network Simulator.csproj" -c Release
dotnet run --project "Network Simulator.csproj" -c Release
```

Select **Insert Text** and click the canvas to add a note. Press **Enter** for a new line, click away or press **Ctrl+Enter** to save, or press **Escape** to cancel. Double-click an existing note to edit it in place.

Use the topology editor’s **File** menu to import a supported Packet Tracer file you have permission to use. The Cloud device requires Npcap for physical DHCP and Layer 2 bridging through a Windows adapter. Install Npcap separately from the [official Npcap download page](https://npcap.com/#download). The Windows installer offers to open that page when it detects Npcap is missing. Simulated labs and Packet Tracer file import work without Npcap.

## License and credits

The simulator is licensed under the GNU General Public License, version 3 or any later version. See [LICENSE](LICENSE) and the [third-party notices](ThirdPartyNotices/README.md). Releases that distribute binaries must provide the corresponding source for the same version.

The bundled topology and cable icons were generated for this project and use generic device artwork. Cisco and Packet Tracer are referenced to identify simulation and file compatibility. Cisco does not sponsor or endorse this project.
