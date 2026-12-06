# FxSsh source dependency

Vendored from the source revision associated with FxSsh NuGet 1.4.0:
https://github.com/Aimeast/FxSsh/tree/f2eed95156657eb8d9b2e71a8a7a9846e41602a3

The 95 upstream C# source files retain their upstream behavior except for the
optimistic key-exchange packet handling in `Session.cs`:

- Honor `first_kex_packet_follows` under RFC 4253 section 7.
- If either the client's first key-exchange algorithm or its first host-key
  algorithm differs from the negotiated choice, discard exactly the following
  packet before processing the actual exchange.
- Preserve the original KEXINIT transcript and all signature verification.

This corrects the reproduced Dropbear 2024.86/OpenWrt-style failure where a
curve25519 guess was interpreted as a finite-field DH value, causing a host-key
signature failure. Correct guesses and clients without optimistic packets keep
their existing behavior.

The small project file targets CertExam's .NET 10 runtime and builds the source
locally instead of consuming the unpatched NuGet assembly. Upstream signing keys
and generated build outputs are not included. Before a future dependency update,
check whether upstream has fixed this behavior and rerun `SshKexGuessCases.cs`
and the inbound SSH/Telnet regression suite.

License: MIT; see `LICENSE.txt` and `../../ThirdPartyNotices/FxSsh.txt`.
