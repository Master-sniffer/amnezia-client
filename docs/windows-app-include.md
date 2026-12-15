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

## Observations for revision `45d50821`

The Windows 11 x64 test used a Release build with MSVC 19.44 and Qt 6.10.1.
The unsigned 5.1.1.11 ON installer had SHA-256
`3615d27c58923daa7622d8025e34b70007ca2cba3df98d053d5fc98f651658a6`.
After a reboot all 287 installed files matched the manifest and the service
started under LocalSystem.

| Mode | Profile | Family | Disconnected | Full | Select A | Select B |
|---|---|---|---|---|---|---|
| Via VPN | Awg, Awg2 | IPv4, IPv6 | 12 | 12 | 12 | 12 |
| Via VPN | Xray | IPv4 | 12 | 12 | 12 | 12 |
| Via VPN | Xray | IPv6 | 12 | 0 | 12 | 12 |
| Directly | Awg, Awg2 | IPv4 | 12 | 12 | 9 | 9 |
| Directly | Awg, Awg2 | IPv6 | 12 | 12 | 6 | 6 |
| Directly | Xray | IPv4 | 12 | 12 | 9 | 9 |
| Directly | Xray | IPv6 | 12 | 0 | 0 | 0 |

Each count is per profile and family, out of 12 expected receipts. In Via VPN
all 144 selection requests matched the expected exit. The 12 missing full
Xray receipts keep the IPv6 calibration incomplete.

Directly remains incomplete. Across both selections for each profile,
the excluded app reached the direct IPv4 exit on all six HTTPS requests
over TCP and none of the six HTTP/3 requests. The control app used the VPN
on all 12 IPv4 requests. Record the local address at bind time. Test a
dual-stack UDP socket and an IPv4-only socket separately. Keep the original
HTTP/3 probe in the acceptance run.

### Earlier comparison

The installed 5.1.1.11 build at `5812455a` had the same Via VPN counts
in each phase, including the missing Xray full-tunnel IPv6 receipts. Its
unsigned installer had SHA-256
`f3ec089ca52d61824817e924418ad9669a2926d322c36167fac0b4787d7c3344`.

## Regression checks

- Restart the client and service separately. Verify saved paths and both
  lists. An unavailable service must leave the selection intact and report
  that Via VPN is unavailable.
- Interrupt the VPN transport, then test sleep and resume. Check for direct
  receipts from the selected app during recovery. Check the other app while
  the physical network is available. Revision `5812455a` left error 113
  visible after Xray recovered. On `45d50821` the warning stayed visible
  during certificate and DNS failures and cleared after recovery or a normal
  disconnect. Verify that a later unrelated error stays visible. On a
  locked desktop, check the warning text after unlocking. A Close button alone
  cannot identify the message.
- Restart the Include helper during a controlled test. New control connections
  kept working in the Awg2 test. Test existing TCP and QUIC connections
  independently. A change of tunnel can interrupt either application's
  existing connections.
- Repeat **Directly** with A and B on both ON and OFF packages. Keep B in
  the Via VPN list throughout. After disconnecting Xray, verify the
  exclusion rules disappear and both apps can reach the direct exit.
  Reconnect using Via VPN and repeat both selections. Compare the outcomes
  by executable path, transport, family and round.
- Reconfigure ON → OFF → ON in one build directory. Compare staged,
  packaged and installed files. Check that OFF omits the Include helper
  and callout package, and that upgrades preserve unrelated files. On
  `45d50821`, MSI preserved all three test files through both upgrades.
  Qt Installer Framework rejected same-version replacements with code
  1625. During the 5.1.1.10 to 5.1.1.11 upgrade, the old uninstaller
  deleted all three test files placed in the installation directory.
