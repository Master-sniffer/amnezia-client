# Checking app-based split tunneling on Windows x64

Use **App split tunneling → Via VPN** to send new connections from selected
executables through the VPN. **Directly** uses a separate list of apps that
should bypass the VPN. Keep the two lists separate when testing either mode.

## Before connecting

1. Install a Windows x64 package built with `AMNEZIA_WINDOWS_APP_INCLUDE=ON`.
   Record the revision and installer SHA-256. Check that the installed client
   and running AmneziaVPN service come from the same package.
2. With the VPN disconnected, select a compatible Awg, Awg2 or Xray profile.
   Site split tunneling and Strict Kill Switch conflict with Via VPN. Use a
   test profile that allows app-based split tunneling.
3. Enable app split tunneling, choose **Via VPN** and add the executable that
   opens the socket. Check its full path. A launcher and a network process
   may need separate entries. The Windows DNS Client can issue queries on
   behalf of several apps.
4. Connect and open new sockets. Disconnect before changing the selection.
   Measure existing sockets separately, including any that stay open after
   closing an application's window.

## Check both paths at the receiver

Put two copies of the same probe executable in different directories, keeping
the same filename. Include spaces and non-ASCII characters in the paths.
Use an independent receiver where direct and VPN traffic have distinct source
addresses. For each IP family, use the same destination address and port for
both apps. Give every request a unique ID and match it to a receiver record.

| Phase | App split setting | A | B |
|---|---|---|---|
| Disconnected | Off | Direct | Direct |
| Full tunnel | Off | VPN | VPN |
| Select A in the UI | Via VPN, A only | VPN | Direct |
| Replace A with B in the UI | Via VPN, B only | Direct | VPN |
| Disconnect | Selection retained | Direct | Direct |

For each profile and family, run three rounds in each of the first four
phases. In each round, run both apps concurrently over HTTPS/TCP and
HTTP/3/QUIC with fresh sockets. Check that QUIC did not fall back to TCP.
This gives 12 expected receipts per phase and 48 per profile and family.
Check the final disconnect separately. Treat missing receipts, duplicate IDs
or indistinguishable exits as incomplete evidence.

## Xray and IPv6 on Windows

The standard Xray full tunnel carries IPv4. During setup,
[`XrayProtocol::setupRouting`](../client/core/protocols/xrayProtocol.cpp)
requires `StopRoutingIpv6` to succeed.
[`RouterWin`](../service/server/router_win.cpp) adds active loopback routes
for `2000::/4`, `3000::/4` and `fc00::/7`. Disconnect requests their removal.
Check the effective route to the test destination before, during and after
the connection. More specific routes can take precedence.

For a public IPv6 test destination covered by those routes, expect no
full-tunnel receipt. A direct receipt during that phase needs investigation.
Keep the IPv6 calibration **INCOMPLETE** because the receiver has no
full-tunnel VPN source to compare against. Leave the loopback routes intact.

Via VPN uses a separate [Include path](../service/server/windowsappinclude.cpp).
Test both IPv6 selections and identify the VPN source independently at the
receiver. Report these observations separately from full-tunnel support.

## Observations for revision `5812455a`

The Windows 11 x64 test used an installed 5.1.1.11 build and its LocalSystem
service. The test installer SHA-256 was
`f3ec089ca52d61824817e924418ad9669a2926d322c36167fac0b4787d7c3344`.
This package had no publisher signature.

| Family | Profile | Disconnected | Full | Select A | Select B |
|---|---|---:|---:|---:|---:|
| IPv4 | Awg | 12/12 | 12/12 | 12/12 | 12/12 |
| IPv4 | Awg2 | 12/12 | 12/12 | 12/12 | 12/12 |
| IPv4 | Xray | 12/12 | 12/12 | 12/12 | 12/12 |
| IPv6 | Awg | 12/12 | 12/12 | 12/12 | 12/12 |
| IPv6 | Awg2 | 12/12 | 12/12 | 12/12 | 12/12 |
| IPv6 | Xray | 12/12 | 0/12 | 12/12 | 12/12 |

All 144 requests across the two selection phases matched. Full-tunnel Xray
calls `StopRoutingIpv6` in [XrayProtocol](../client/core/protocols/xrayProtocol.cpp).
The missing 12 receipts leave that calibration incomplete.

## Regression checks

- Restart the client and service separately. Verify saved paths and both
  lists. An unavailable service must leave the selection intact and report
  that Via VPN is unavailable.
- Interrupt the VPN transport, then test sleep and resume. Check for direct
  receipts from the selected app during recovery. Check the other app while
  the physical network is available. In this build, error 113 remained on
  screen after Xray traffic recovered from sleep.
- Restart the Include helper during a controlled test. New control connections
  kept working in the Awg2 test. Existing connections opened while the helper
  ran stopped working for both apps and needed new sockets.
- Repeat **Directly** with A and B on both ON and OFF packages. A separate
  comparison of an earlier ON package from this revision and its OFF build
  returned 24/24 expected Awg2 receipts from the control app and only 3/24
  direct receipts from the excluded app in each build. Exclude still needs
  investigation. Recheck Xray separately.
- Reconfigure ON → OFF → ON in one build directory. Compare staged,
  packaged and installed files. Check that OFF omits the Include helper
  and callout package, and that upgrades preserve unrelated files.
