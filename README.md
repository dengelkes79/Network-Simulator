# Network Simulator

Network Simulator is an independent Windows desktop application for building simulated networks, configuring devices through terminal consoles, and studying routing and switching. It supports importing compatible Cisco Packet Tracer `.pkt` files. Import support varies by device and feature. No labs, exam files, or packet captures are included.

## Build and run

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) on Windows. From the repository root, run:

```powershell
dotnet build "Network Simulator.csproj" -c Release
dotnet run --project "Network Simulator.csproj" -c Release
```

Use the topology editor’s **File** menu to import a supported Packet Tracer file you have permission to use. Npcap is an optional, separately installed dependency for physical Ethernet features. The simulated lab features do not require it.

## License and credits

The simulator is licensed under the GNU General Public License, version 3 or any later version. See [LICENSE](LICENSE) and the [third-party notices](ThirdPartyNotices/README.md). Releases that distribute binaries must provide the corresponding source for the same version.

The bundled topology and cable icons were generated for this project and use generic device artwork. Cisco and Packet Tracer are referenced to identify simulation and file compatibility. Cisco does not sponsor or endorse this project.
