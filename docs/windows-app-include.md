# Checking app-based split tunneling on Windows x64

Use **App split tunneling → Via VPN** to send new connections from selected
executables through the VPN. **Directly** uses a separate list of apps that
should bypass the VPN. Keep the two lists separate when testing either mode.

## Before connecting

**Back up unrelated files before upgrading IFW 5.1.1.10.** Its uninstaller
deleted all three unrelated files in the original test. The updated Windows
launcher checks the installation directory before starting the upgrade.
If it returns 1625, check the installed version and directory contents.
Keep the directory unchanged during the upgrade. The check cannot protect
files added after the installer starts or a standalone uninstall.
IFW also rejects same-version replacements. The MSI results cover upgrades
between MSI packages only.

1. For Via VPN, install a Windows x64 package built with
   `AMNEZIA_WINDOWS_APP_INCLUDE=ON`. Test Directly on ON and OFF packages.
   Record the revision and installer SHA-256. Check that the installed
   client and running AmneziaVPN service come from the same package.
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

## Driver signing and profile limits

[Upstream proposal #2598](https://github.com/amnezia-vpn/amnezia-client/pull/2598)
required a new Mullvad-derived kernel driver and interface. On June 25,
2026 a project collaborator [reported that the team could not sign the driver](https://github.com/amnezia-vpn/amnezia-client/pull/2598#issuecomment-4797103828).
That explains a blocker for that proposal. It does not establish the
team's position on other implementations.

This branch keeps the [Mullvad package](../recipes/win-split-tunnel/conanfile.py)
and [Wintun](../recipes/wintun/conanfile.py) from upstream. Via VPN uses a
separate signed [Proton WFP callout](../recipes/proton-wfp-callout/conandata.yml)
and user-mode filters. The build pins the vendor revision, file hashes,
INF line endings and notices. Compare these with the staged files and verify
the catalog against both SYS and INF with SignTool under kernel policy.
Test with normal Windows signature enforcement. Driver validation does
not sign the client or installer, grant release approval or guarantee
compatibility with a machine's application control policy.

| Boundary | Required behavior |
| --- | --- |
| Windows x64 ON | The service must confirm the capability. Reject a missing helper, mismatched driver or unavailable service. |
| OFF, including upgrades | No Include helper, callout bundle or Include pipe. A vendor driver already in the Windows driver store may remain. Check the inventory before and after. |
| [App selection](../ipc/windows_app_include_ipc.h) | Require 1–256 paths. Each must resolve to a local executable. Reject embedded NULs and paths of 32,768 UTF-16 code units or more. Check the network process separately from its launcher. |
| [Connection policy](../client/core/controllers/connectionController.cpp) | Reject Via VPN with site split tunneling or Strict Kill Switch. Keep Directly and Via VPN lists independent. Preserve legacy subscription rejections. |
| [Supported containers](../client/core/protocols/windowsAppIncludeProtocol.cpp) | Via VPN accepts Awg, Awg2 and compatible Xray profiles. Reject unsupported containers and configurations before opening a normal tunnel. |
| [AWG profile](../service/server/windowsappincludeprofile.cpp) | Retain the peer's AllowedIPs. Require IPv4 in the local and allowed prefixes. Enable tunnel IPv6 only if both supply it. Check MTU 576–1984 for IPv4 and 1280–1984 with IPv6. Reject unknown fields and oversized profiles. |
| [Xray profile](../client/core/protocols/windowsAppIncludeProtocol.cpp) | Check the single loopback SOCKS inbound, VLESS outbound, single peer and routing rules. Reject incompatible binds, proxy chains and external TLS files. |
| Live traffic | Test new connections on both families with a separate receiver. Account for existing sockets, DNS Client traffic, unavailable uplinks and peer changes separately. |

A synthetic import or profile conversion checks local behavior. Test actual
Free and Premium server responses only with authorized test accounts.

## Directly on current Windows x64 builds

With a nonempty Directly list, a Program Files installation uses the
Wintun relay for Awg, Awg2 and full-tunnel Xray when Strict Kill Switch
is off. This path is available in both ON and OFF builds. The relay
authorizes new eligible TCP and UDP flows by process and socket ownership.
The relay opens a separate socket on the physical uplink for each
authorized flow. Match each request to its receiver record and use the
relay's source port in the physical adapter capture.

Use destinations routed through the VPN for the control app. On Awg and
Awg2 with site split tunneling, check the site routes first. Expect direct
receipts from the excluded app for each family routed by the physical uplink.
With only link-local IPv6 on that uplink, confirm direct IPv4 and use a
profile with tunnel IPv6 for the control. The mux keeps unclassified
packets on the tunnel path and drops invalidated direct flows. After an
uplink failure it remembers a retired UDP socket until two minutes
pass without a retry. A retry needs a verified owner before it can resume.
Open fresh sockets after changing selections or reconnecting.

The legacy driver still handles Xray with site split tunneling and other
connections outside the Wintun relay conditions. Strict Kill Switch
revokes an active relay before the strict setting takes effect. If the
relay fails to start, the service signals a split-tunnel error. Check the
client log for Awg and Awg2. Xray may show a generic internal error. The older
driver results below are identified by their build revisions.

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

### Installed MSI at `0376e958`

After the ON → OFF → ON upgrade and reboot, one GUI and service session
covered Awg, Awg2 and Xray. With A selected, A reached the VPN exit
36/36 times and B went directly 36/36 times. Selecting B in the UI
swapped the exits for all 72 subsequent requests. Including calibrations,
the receiver confirmed 144/144 on IPv4 and 132/144 on IPv6. All 12
missing receipts were from the full Xray IPv6 calibration.

With B saved in Via VPN, Directly delivered 126/144 on IPv4 and 120/144
on IPv6. A clean OFF installation matched all 288 outcomes by app,
profile, phase, family, transport and round. The gaps were 18 IPv4
HTTP/3 requests on dual-stack sockets and 24 on the full Xray IPv6 path.

## Xray and IPv6 on Windows

The current full tunnel carries IPv4 and IPv6 through Wintun and
tun2socks to Xray. The [service](../service/server/xray.cpp) verifies
the physical uplink and installs a token-owned IPv6 loopback guard
before starting the Xray engine. The
guard covers `2000::/4`, `3000::/4` and `fc00::/7`. After Wintun
preparation the service installs more-specific tunnel routes within
those ranges. It caps the tunnel adapter MTU at 1420 and preserves
smaller values. On a wakeup or network change, the client submits the
previous owner token with the replacement request. The service checks
the owner before teardown and transfers a complete guard to the newer
token. The old tun2socks process stays alive until the service accepts
the replacement. For a connection
protected by Kill Switch, the service also installs temporary Windows
Filtering Platform (WFP) blocks before handing over the tunnel.
The primary and secondary resolver permits use the tunnel interface.
The service pins IPv4 resolvers with `/32` routes and unscoped IPv6
resolvers in the tunnel ranges with `/128` routes before configuring DNS.
This keeps a more specific LAN prefix from winning for those resolvers.
If Windows still selects another interface for a pinned resolver, the
service rolls back tunnel activation before applying DNS. Check this with
a competing host route of lower total metric. The service restores DNS
before removing the routes.
Check user-defined DNS exceptions separately. Refreshing the API address
allowlist under Strict Kill Switch must preserve the active tunnel rules.
Normal disconnect removes the tunnel routes before releasing the guard.
The service records each guard prefix and loopback LUID in a volatile
[registry key](../service/server/xraywindowsguard.h) after checking
that the route is absent and before creating it. On service restart it
initializes Strict Kill Switch first, then reconciles that boot's entries.
An existing conflicting route prevents installation. A changed route stays
in place. IP Helper provides no per-process ownership tag, so an identical
replacement between the checks and deletion cannot be distinguished.
Check the effective route at each transition, including any competing
more-specific route on the physical adapter. The Windows service initially
allows 60 seconds for Xray, Wintun and route setup. At that deadline it
allows 30 more seconds once if the same tunnel owner still has a running
tun2socks helper and a connected process control socket. Delay route setup
past 60 seconds with both present. Confirm both address families use the
tunnel when setup finishes within the extension.

In separate runs, interrupt startup after the engine starts, stop the
helper or disconnect its control socket. Check that the service removes
the temporary guard and routes at the original 60-second deadline. Repeat
the socket disconnect during the extension and check cleanup at 90 seconds.
At either deadline, verify that the service stops the disconnected helper
and its Wintun adapter goes down. A replacement process must stay alive.
With the socket still connected, stall startup through both deadlines.
Check that the service releases the routes at 90 seconds and that the
client can still close its helper. Incomplete cleanup retries every five
seconds without extensions.

On the initial full tunnel connection, check one automatic retry if the
helper exits with code 1 and reports an unavailable device before routing.
Also test a late readiness notification after the extended deadline. A new
attempt requires the last owner's token and successful cleanup. Each
attempt has its own 60-second timer and at most one 30-second extension.
Verify that cancellation, partial route configuration, a different owner
or a second failure prevents another retry.

For a [supported single outbound](../client/core/protocols/windowsXrayPeer.h),
the client picks a peer address with a route and pins the same address in
the runtime Xray configuration for a domain name. Check both A and AAAA
answers, including a source family specified by `sendThrough`. Verify the
TLS name and the physical adapter used by the service. Profiles with
custom DNS, routing or multiple outbounds retain their own configuration.

During a full-tunnel reconnect, check a dual-stack peer on an IPv4-only
uplink with AAAA first. When the old tunnel covers both answers, the
client must still pick A. Repeat after changing the physical adapter.
The service checks the underlying route and interface identity before
handing the tunnel to the new connection.

Run the full-tunnel IPv6 calibration with app split tunneling off on
both ON and OFF packages. For a supported profile and destination
covered by the tunnel, expect the VPN exit for both apps. Use an
independent receiver to verify the source. IPv6 payloads can use an
IPv4 Xray peer. An IPv6 peer requires a usable physical IPv6 uplink.
Legacy Xray site split tunneling retains IPv6 blocking. Via VPN uses
its separate [Include path](../service/server/windowsappinclude.cpp).
Record those results separately from full-tunnel support.

The default VLESS `xtls-rprx-vision` flow rejects UDP/443. Use TCP/TLS
for the baseline and run the HTTP/3 check only with a profile that
explicitly permits UDP/443, such as a compatible
`xtls-rprx-vision-udp443` profile. Report the flow with the result.
A UDP/443 timeout with the default Vision flow is a protocol-policy
result.

### Historical IPv4-only full Xray

The revisions in the older capture tables installed loopback routes
without more-specific Wintun IPv6 routes. A zero-receipt full Xray
IPv6 calibration on those builds left that comparison incomplete.
Keep those measurements with their recorded revisions.

### Check Xray route cleanup before reconnecting

On each OFF and restored ON installation, explicitly disconnect after
a full connection and after each **Directly** selection. Sample the
IPv6 route table until all three loopback routes are absent.
Use `XrayProtocol::stop()` as time zero. Record the last nonempty sample,
the first empty sample, any IPv6 cleanup warning and the service's
`Xray::stopXray()` entry. Check the routes again on the next connection.

| MSI build | Disconnects with a warning | First sample with all three routes absent | `Xray::stopXray()` |
|---|---|---|---|
| `8d952971` | 6/6 at 26–32 ms | 543–686 ms | 61–70 ms |
| `f52de481` | 0/6 | 168–186 ms | 193–218 ms |

These are observed times on one Windows x64 test system. Check the order
of events on each run. Keep the receiver checks for both address families.

## IFW routing results with the `7cd4641b` launcher

The [ON installer](#check-the-ifw-upgrade-from-51110) contains the
`349e079b` client and service. On a Windows 11 installation, the
same two processes handled both matrices. The results in every phase
matched the [MSI table](#msi-results-at-8bdf47c3).

| Mode | IPv4 with calibration | IPv6 with calibration | Both selection phases only |
|---|---|---|---|
| Via VPN | 144/144 | 132/144 | 144/144 |
| Directly | 126/144 | 120/144 | 114/144 |

With B saved in Via VPN, changing the Directly list left 18 dual-stack
HTTP/3 requests to IPv4 and 12 Xray control requests to IPv6 unanswered.
Compared with `5af8a4de`, 249 Directly outcomes stayed the same. The
39 additional replies included 36 from excluded apps over IPv6 and three
from the disconnected Awg2 IPv4 calibration. No previously successful
request failed. The exit, process result and error type matched the
`349e079b` OFF MSI on all 288 pairs. Socket visibility and DNS observations
differed between runs.

### Check who owns the direct connection

Keep each TCP or QUIC connection open for six requests. Match the source
port on the physical adapter to the Windows socket table, then verify the
executable path, process ID and creation time. Check the exit separately
at the receiver.

Across Awg, Awg2 and Xray, the receiver confirmed 432/432 requests on
72 connections. With the VPN disconnected, the apps owned all 24 outbound
sockets. With Via VPN enabled, the selected app used the VPN on 24
connections. The unselected app reached the direct exit on the other 24,
but Box owned every external socket (12 TCP and 12 UDP). A Box restart
can interrupt those connections. Test existing sockets and new connections
separately after a restart.

On the lab-signed IFW upgrade, we selected A in Via VPN with Awg2. Each
app held one TCP and one QUIC connection open per address family. The
probe rejected a second dial. Without a restart all eight connections
completed 28 requests each. A Box crash interrupted all four connections
from A and both TCP connections from B. Each QUIC connection from B
delivered another 21 requests after the crash.

In parallel, the receiver confirmed 106/120 new requests from A through
the VPN and 120/120 from B directly. None of the 14 missing requests
from A arrived directly. Without a crash it confirmed all 240.

### Distinguish application DNS from the Windows resolver

Give each lookup a unique name. Log queries at the resolver and capture
both exits. Group all queries for a name before assigning an exit. A
single Windows API call can produce multiple queries.

On the clean lab-signed IFW installation, we tested Awg2 with UDP echo,
DNS and DNS over HTTPS. For sockets opened by the app or its child,
all 144 requests in the two Via VPN selections followed the expected
path for the executable that opened the socket. With calibration, 264
of 288 succeeded. In full VPN mode, 24 plain DNS requests to a separate
resolver received no reply.

We also issued 96 Windows resolver calls. All 72 names from the
disconnected and selection phases appeared once each at the direct
exit. In full VPN mode each of the 24 names appeared at **both** exits.
Keep those results separate from the application socket measurements.

## Windows x64 observations for revision `d020c77b`

The Windows 11 tests used MSVC 19.44 Release and Qt 6.10.1. Both installers
were unsigned 5.1.1.11 laboratory builds. Verify the installer hash because
the initial ON build and the ON rebuild have the same version.

| Installation | Installer SHA-256 |
|---|---|
| Fresh Qt Installer Framework (IFW), ON | `df92004292268f08df9399f1f0e6969eb8c98392e13b0cc79d8744256489c092` |
| Final MSI in the ON → OFF → ON upgrade | `030c59cce51cb077853bf85afcb5cbe9d4cb4b670dc72f0e74ee3512c571de47` |

After reboot, all 287 installed files matched the corresponding manifest
on each machine. The service started automatically under LocalSystem.
The client and service kept their original process IDs and start times
throughout each routing matrix.

| Mode | Profile | Family | Disconnected | Full | Select A | Select B |
|---|---|---|---|---|---|---|
| Via VPN | Awg, Awg2 | IPv4, IPv6 | 12 | 12 | 12 | 12 |
| Via VPN | Xray | IPv4 | 12 | 12 | 12 | 12 |
| Via VPN | Xray | IPv6 | 12 | 0 | 12 | 12 |
| Directly | Awg, Awg2 | IPv4 | 12 | 12 | 9 | 9 |
| Directly | Awg, Awg2 | IPv6 | 12 | 12 | 6 | 6 |
| Directly | Xray | IPv4 | 12 | 12 | 9 | 9 |
| Directly | Xray | IPv6 | 12 | 0 | 0 | 0 |

Each count is per installation, profile and family, out of 12 expected
receipts. All 144 Via VPN selection requests on each installation matched
the expected exit. Including calibration, IPv4 yielded 144/144 and IPv6
yielded 132/144. The missing full Xray receipts keep IPv6 incomplete.

Directly remains incomplete. Across both selections for each profile,
the excluded app reached the direct IPv4 exit on all six HTTPS requests
over TCP and none of the six HTTP/3 requests. The control app used the VPN
on all 12 IPv4 requests. Record the local address at bind time. Test a
dual-stack UDP socket and an IPv4-only socket separately. Keep the original
HTTP/3 probe in the acceptance run.

Comparing Directly by executable, phase, family, transport and round gave
the same outcomes on MSI ON, IFW ON and IFW OFF. Each had 210 replies
and 78 missing receipts. Compared with `5af8a4de`, three more requests
reached the receiver during the disconnected Awg2 IPv4 calibration.
All selection losses remained. An earlier IFW ON attempt stopped at error
804 before measuring Xray with A excluded. The Directly counts for Xray
on IFW come from a repeat with a fresh receiver.

### Earlier comparison

The installed 5.1.1.11 build at `5812455a` had the same Via VPN counts
in each phase, including the missing Xray full-tunnel IPv6 receipts. Its
unsigned installer had SHA-256
`f3ec089ca52d61824817e924418ad9669a2926d322c36167fac0b4787d7c3344`.

## MSI service recovery at `fdae681f`

The previous MSI left the service stopped after a crash. With the new MSI,
check `sc.exe qfailure AmneziaVPN-service` after installation and after an
upgrade. Expect three restart actions with a delay of 2,000 ms and a reset
period of one day. A normal service stop should leave it stopped.

The final unsigned 5.1.1.11 MSI in the new ON → OFF → ON cycle had SHA-256
`c10137793ecf5a4fd89fe2b1a454b858afdea6864e5cb8901fe45e1d9a0576c0`.
All 287, 198 and 287 installed files matched their respective manifests.
All three unrelated test files survived. The new MSI reproduced the
individual results in the routing table above, including the missing replies.

In two Windows boots from that upgraded installation, the service restarted
automatically after a crash. The new processes appeared after 2.14 and
3.22 seconds. The GUI kept running. With A selected in Via VPN on Awg2,
the receiver confirmed 135/152 and 134/152 requests from A through the VPN
and none directly. B reached the direct exit on all 152 requests in each
run. Check new connections separately from sockets opened before the crash.

## Check new sockets in running apps

Start both apps while disconnected. Record each full executable path, process
ID and creation time. Keep both processes alive while you disconnect,
change the selection in the UI and reconnect. Open fresh TCP and QUIC
connections in each phase. Return to Via VPN after testing Directly and
check that B is still selected. Restart both apps while connected and
repeat the requests.

On the upgraded MSIs at `fdae681f` and `f52de481`, the receiver confirmed
the following results across Awg, Awg2 and Xray. Each run used one client
process and one service process. The counts are per run.

| Phase | IPv4 | IPv6 |
|---|---|---|
| Via VPN, select A then B | 72/72 | 72/72 |
| Return to Via VPN with B selected | 36/36 | 36/36 |
| Restart both apps with B selected | 36/36 | 36/36 |
| Disconnect | 36/36 | 36/36 |

All 288 requests in the first three rows matched the expected exits.
At `f52de481` we also matched each of those replies to a distinct network
flow. The selected app used the VPN 144 times and its peer went directly
144 times. This checks new connections after reconnecting. Test sockets
opened before the change separately.

Directly remained **INCOMPLETE**. The receiver got 42/72 IPv4 replies
on each build and 14/72 and 48/72 IPv6 replies respectively. On
`f52de481` the full VPN calibration yielded 36/72 replies with this
probe. Record the initial QUIC datagram size as described below.

### Check a launcher and its child process

Put a launcher P in a third directory. Give it the same filename as A and
B. Have P start A, keep P alive and start B independently. Record the full
paths, process IDs and creation times. Check that the parent of A is the
live instance of P. Only A and B open test sockets.

1. Save B in Via VPN. In Directly, select P with A already running.
   Repeat with fresh processes started while connected. Switch to B and
   back to P, disconnecting before each change.
2. Return to Via VPN and verify B's saved path. Select only P, then repeat
   with fresh processes while connected. Finally select B and then A.
3. Match each new HTTPS and HTTP/3 request to its own receiver record.
   Check for missing replies even when every observed exit is correct.

On the upgraded x64 MSI at `8cfce5cc`, one client and service session
covered Awg, Awg2 and Xray over both IP families. Each cell below counts
replies from the indicated exit across all three profiles.

| Via VPN selection | A | B |
|---|---|---|
| B restored after Directly | Direct 36/36 | VPN 36/36 |
| P only, A already running | Direct 36/36 | Direct 36/36 |
| P only, A started while connected | Direct 36/36 | Direct 36/36 |
| B only | Direct 36/36 | VPN 36/36 |
| A only | VPN 36/36 | Direct 36/36 |

Select the executable that opens the socket in Via VPN. Selecting P alone
left A on the direct path in both launch orders.

Directly remained **INCOMPLETE**. Across the three phases excluding P,
A reached the direct exit 81/108 times. All 27 missing requests used
IPv4 HTTP/3 on dual-stack sockets and reported [10049][winsock].
B reached the VPN exit 54/108 times. With B excluded, B went directly
27/36 times and A reached the VPN exit 18/36 times. Use the same probe
binary when testing A without the launcher. Different QUIC Initial
datagram sizes can change the number of replies.

### Check the list limit and service availability

With the ON package, the client allows 10 seconds for the capability
object to appear on a verified service connection. Discovery and the
reply share an 18-second budget, with at most 15 seconds for the reply.
Preparation also allows 10 seconds for its service object. At startup
both service objects and the instance ID share one 10-second deadline.
The socket and instance ID waits are each limited to 1.5 seconds.
When connecting in Via VPN, a missing object, an unanswered check or an
explicit refusal must leave the client disconnected with error 105.
The Windows desktop test delays publication by 3.4 seconds and also
checks an unpublished object.

On Xray, start with 255 valid paths. Add A through the file picker,
try to add B, then repeat from 255 with B first. The client accepted
the 256th path and refused the 257th. Windows filtering rules covered
the 255 original paths and the accepted path. The rejected path was absent.
All 24 requests per run matched the expected exits across IPv4 and IPv6.

Restore settings with one invalid condition at a time. Press **Connect**
and check that the client stays disconnected. On `f52de481` an empty
Via VPN list produced error 106. A missing file, a relative path and a
list of 257 valid paths each produced 105. Combining Via VPN with site
split tunneling or Strict Kill Switch produced 108. In the file picker,
check that changing the case and slashes of an existing path does not
add a second entry.

With A saved in Via VPN and B in Directly, stop the service while
disconnected. Check that the warning appears and A remains selected.
You can still switch to Directly. Once there, Via VPN stays disabled
until the service is available again. Check both lists after restarting
the service.

On the installed ON package at `f52de481`, we switched back to Via VPN
and verified A's path. We then selected Directly again without editing B.
The first Xray connection stayed at Connecting for over 100 seconds.
Error 101 was visible about 523 seconds after the click. No traffic probe
started. We also saw 101 during the
[MSI upgrade test](#upgrade-the-msi-with-saved-app-lists).

If this happens, record service process IDs, creation times and executable
paths alongside the Service Control Manager state. In our ON run, the
stop command timed out after 38 seconds. Windows reported Stopped, yet the
old process was still present alongside the new one in Start Pending.
Six independent checks opened the Windows Filtering Platform engine but
timed out waiting for a filter enumeration handle, twice with a 47-second
limit. These observations do not identify the blocking call in the service.

Record a retry after restarting Windows separately. With the same ON
installation and B still selected in Directly, the receiver got 9/12
IPv4 replies and 6/12 IPv6 replies. Switching back to Via VPN restored
A's path without using the file picker. All 24 requests then reached
the expected exits. Keep the first attempt **INCOMPLETE**.

We repeated the service restart on a separate copy of the ON installation
with only one path per list. Via VPN A delivered 24/24 requests. Directly B
showed 101 about 309 seconds after Connect. Event Tracing for Windows
recorded the service issuing `IOCTL_SET_CONFIGURATION`. The same
thread entered a wait 37 microseconds later and remained there for the
last 27.59 seconds of the trace. We saw no subsequent state query on
that handle. The trace did not establish whether the request completed
or `DeviceIoControl` returned to the service.

### Record the size of the first QUIC datagram

Record the UDP payload length of the QUIC Initial and the Windows path
MTU. The earlier routing table used a lab build of RouteProbe with two
test destinations and a 1200-byte Initial. The running apps above used
[the 1280-byte default in quic-go v0.55.0](https://github.com/quic-go/quic-go/blob/v0.55.0/internal/protocol/params.go#L12).
Keep the two results separate.

In a third run, two instances of one probe varied only the Initial size
in each phase on Awg2. The full tunnel had an MTU of 1280. Each cell below
counts HTTP/3 replies at the expected exit out of six attempts.

| Phase | Family | 1200 | 1232 | 1233 | 1252 | 1253 | 1280 |
|---|---|---|---|---|---|---|---|
| Disconnected | IPv4, IPv6 | 6 | 6 | 6 | 6 | 6 | 6 |
| Full tunnel | IPv4 | 6 | 6 | 6 | 6 | 0 | 0 |
| Full tunnel | IPv6 | 6 | 6 | 0 | 0 | 0 | 0 |
| Via VPN, B only | IPv4, IPv6 | 6 | 6 | 6 | 6 | 6 | 6 |

Counts are per family. All 216 concurrent HTTPS/TCP requests reached
the expected exit. In Via VPN, Windows reported an MTU of 1376 on the
capture interface. We reassembled the IP fragments and matched the
larger datagrams at the VPN peer and the receiver. Count the entire
[UDP payload size](https://www.rfc-editor.org/rfc/rfc9000.html#section-14).
The missing full-tunnel replies still count as failures.

## Check a second error during Xray recovery

1. Select only A in **Via VPN**. On a test Xray server, present a certificate
   for the wrong hostname. Verify error 113 while the client reconnects.
2. Leave the warning open. In **Add**, enter an invalid key such as four
   digits and press **Continue**. Check that the import error (900) replaces
   113. Return to **Home**.
3. Restore the valid certificate and verify both exits using new sockets.
   Repeat the test, this time disconnecting while the certificate is still
   invalid. In both runs, read the error number and text after the state
   change. Error 900 should remain until you close it.

On the upgraded MSI at `fdae681f`, the receiver saw no requests from A
during the certificate failure in either run (0/28 per run). B reached the
direct exit 28/28 times in each run. After recovery, A reached the VPN
exit 24/24 times and B reached the direct exit 24/24 times. After the
normal disconnect, all 24 requests went directly. Error 900 stayed visible
in both runs until closed manually.

## Check error 113 across sleep and resume

1. Sign in as a standard Windows user. Select only A in **Via VPN**,
   connect to Xray and confirm both exits over IPv4 and IPv6. Record the
   process IDs and creation times of the client and the LocalSystem service.
2. Put Windows into S3. Make the test DNS server unavailable and wake the
   machine. Sign back in and read the warning while **Reconnecting** is
   visible. Leave the warning open. Confirm that the DNS failure persists.
3. Restore DNS and verify the certificate and name resolution. Record
   **Connected** and the disappearance of error 113 separately. Observe
   the window for at least 150 seconds after recovery. The original report
   still showed the warning after 148 seconds.
4. Match fresh TCP and QUIC requests to the independent receiver log.
   Count probes launched after the first recovered **Connected** state.
   A request from the same round may have started before the window
   changed. Check the entire cycle for direct receipts from A. Repeat
   with DNS available throughout.

On the `7cd4641b` IFW installation, Windows recorded Kernel-Power events
42 and 107 and Power-Troubleshooter event 1. DNS was unavailable for
115 seconds, including an eight-second link interruption. Between the
first and last application snapshots showing error 113 during the DNS
failure, 11 complete rounds yielded 0/44 replies to A and 44/44 direct
replies to B. The warning cleared without a click. It stayed absent in
90 observations of **Connected** spanning 207 seconds.

The receiver confirmed 304/472 requests across that cycle, including all
144 launched after the observed recovery. A used Xray 72/72 times and B
went directly 72/72 times after recovery. No direct receipt from A
appeared in any of its 236 attempts.

Repeat the DNS interruption. While error 113 is visible, trigger
[the unrelated import error](#check-a-second-error-during-xray-recovery).
In this run, error 900 replaced 113, remained visible after recovery
and disappeared only on **Close**. The receiver confirmed 306/472
requests, including all 152 launched after recovery. A had no direct
receipts in this run either.

With DNS and TLS available throughout, UI Automation reported **Connected**
once, **Reconnecting** six times and then **Connected** again, all while
the desktop was locked. Between the first two samples (0.9 seconds), A
received 0/4 replies and B got 4/4 directly. The receiver confirmed
406/424 requests launched after the initial sample and 368/368 after the
return to **Connected**. Across the whole cycle, 448/472 arrived, with no
direct receipts from A.

Check what the user could see separately. The first readable **Connected**
after sign-in appeared 56 seconds after wake. The first screenshot showing
that state with a matching UI Automation sequence number was sample 32.
For requests launched after that sample, A used Xray 108/108 times and B
went directly 108/108 times.

After all three cycles, disconnect and check that Via VPN still lists A.
Replace A with B, reopen the page and check the full path before
reconnecting. On the same client and service processes, all 12 new
requests from A went directly and all 12 from B used Xray. After the
final disconnect, all 24 requests went directly.

## Check Xray when the old server stops accepting connections

Select only A in Via VPN and connect to Xray by name. Prepare two addresses
with valid certificates for that name. Change the DNS answer, then change
it back. First keep both listeners available. Repeat with fresh request
IDs, stopping the old listener at each change. Verify that it refuses new
connections and that TLS still works on the replacement.

On the upgraded MSI at `8cfce5cc`, leaving both listeners available gave
488/488 receipts. With the old listener stopped, we measured the following
times in seconds from each DNS change. That version waited 75 seconds
between the two lookups that confirmed the change.

| Change | First two DNS replies with replacement | First TLS ClientHello to replacement | First VPN receipt from A |
|---|---|---|---|
| Outbound | 56.481 and 131.477 | 133.620 | 137.083 |
| Return | 57.672 and 132.663 | 134.695 | 136.865 |

For 15 consecutive rounds in each direction, the GUI showed **Connected**
at sampling time while all four requests from A went unanswered. Each
round covered HTTPS and HTTP/3 over IPv4 and IPv6. Check the receiver
even when the GUI shows no warning. Across all 60 rounds, A had 120 VPN
receipts, 120 missing and zero direct. B had 240/240 direct receipts.

### Check the second DNS lookup

The Windows service at `0376e958` still checks the name every 75 seconds.
When a reply omits the current address and offers a usable replacement
on the same uplink, the service schedules another system lookup four
seconds later. DNS caching by the OS still applies. Measure the time
from each DNS change to the first request that reaches the receiver
through the replacement.

With the old listener stopped, we measured these times in seconds.

| Change | First two DNS replies with replacement | First TLS ClientHello to replacement | First VPN receipt from A |
|---|---|---|---|
| Outbound | 56.455 and 60.464 | 62.502 | 68.135 |
| Return | 61.917 and 65.917 | 67.955 | 69.651 |

A had 182 VPN receipts, 58 missing and zero direct. B had 240/240 direct
receipts. In seven consecutive rounds each way the GUI showed **Connected**
while all four requests from A went unanswered. Keep the two extra TCP
connections seen at the receiver on the return trip separate from the
90 HTTPS receipts from A. Neither connection had a matching request ID.

When both listeners stayed up, we received 486/488 replies on this build.
The two missing replies were HTTPS requests from A, one per IP family,
during the switch to the second address. Both HTTP/3 requests from A in
that round reached the receiver through the VPN.

## Check the source of Awg2 replies

When repeating the DNS change with Awg2, record the outer UDP packets on
the physical adapter. Check which address replies to each client port.
A server listening on two addresses can reply from the first address even
when the client sends to the second.

On the same MSI at `0376e958`, A had 132/240 VPN receipts when all replies
came from the first address. We repeated the run with the test server
using the current DNS address as its reply source. The first VPN receipts
from A arrived 68.400 and 77.137 seconds after the two changes. A had
180/240 VPN receipts. In each run A had zero direct receipts and B had
240/240 direct receipts. Keep the two runs separate when comparing builds.

In 13 rounds of the second run, **Connected** was visible while all four
requests from A went unanswered. Verify the request IDs on the receiver.

## Directly and the UDP socket family

On the upgraded MSI, repeat each exclusion with both a dual-stack UDP
socket and an IPv4-only socket. Record the local address after binding
with `getsockname`. Check the receiver separately. Keep the original
HTTP/3 probe in the main test.

To isolate the effect of binding, open a fresh dual-stack socket and
verify that `IPV6_V6ONLY` is zero. Before sending, record its local address
and port. Send to an [IPv4-mapped destination][dual] and to a native IPv6
destination on that socket, then try IPv4 on a separate IPv4-only socket
in the same process. Repeat with IPv6 first. Give each datagram and each
HTTP/3 request a different identifier. Check the datagrams in the receiver's
packet capture and the HTTP/3 replies in its application log.

### Directly on the upgraded MSI at `0376e958`

With B saved in Via VPN, the receiver confirmed 372/432 tagged datagrams
and 372/432 HTTP/3 requests. All 432 outcomes matched the same probe at
`8cfce5cc`. Keep this diagnostic run separate from the HTTPS and HTTP/3
acceptance test.

In 36 launches of excluded apps, the dual-stack socket was bound to the
physical adapter's IPv6 address before the first send. IPv4 failed with
[10049][winsock] on all 36, including 18 with IPv6 first. No matching
datagram reached the adapter. In the same processes, IPv6 on that socket
and IPv4 on a separate socket both went directly 36/36 times. The other
24 missing receipts were on the full Xray IPv6 path, including the
control app in Directly. Windows reported [10051][winsock] for all 24.

### Check an IPv4 uplink with link-local IPv6

On an isolated test adapter, keep IPv6 enabled with its link-local address
but no other IPv6 address or IPv6 default gateway. Save B in Via VPN, then
exclude A and B in turn in Directly. Check the saved Via VPN path after
each exclusion. Match the address on the socket before its first send to
the addresses on the physical adapter. Record both bind redirect layers
and check the UDP source port at the adapter.

On the upgraded MSI at `8cfce5cc`, the excluded apps gave the following
results across both destination orders and both selections. Each count
applies separately to tagged datagrams and HTTP/3 requests.

| Physical adapter | Profile | IPv4 on dual-stack socket | IPv4 on IPv4 socket | IPv6 on dual-stack socket |
|---|---|---|---|---|
| IPv4 and link-local IPv6 | Awg, Awg2, Xray, each | 0/12 | 12/12 | 0/12 |
| IPv4 and routed IPv6 restored | Xray | 0/12 | 12/12 | 12/12 |

With only link-local IPv6, all 36 excluded dual-stack sockets were bound
to that address. After restoring routed IPv6, all 12 new sockets were
bound to the adapter's routed IPv6 address. Both sets returned
[10049][winsock] for IPv4-mapped destinations. No matching datagram
appeared on the physical adapter. The separate IPv4 sockets in the same
processes sent directly and retained their source ports.

Check the full tunnel independently. Without native IPv6 connectivity,
Awg and Awg2 each delivered all 12 IPv6 requests through the tunnel.
Full Xray delivered none, including after routed IPv6 was restored.

### IFW results with the `7cd4641b` launcher

We repeated the two selections on Awg, Awg2 and Xray with a diagnostic
probe. Each app made three HTTPS requests and six HTTP/3 requests per
address family, half of the HTTP/3 requests on family-specific sockets.
Via VPN delivered 216/216 requests to the expected exits. In Directly,
reopening Via VPN after each exclusion confirmed that B was still listed.

| Excluded app, both selections combined | Awg | Awg2 | Xray |
|---|---|---|---|
| IPv4 HTTPS | 6/6 | 6/6 | 6/6 |
| IPv4 HTTP/3, dual-stack socket | 0/6 | 0/6 | 0/6 |
| IPv4 HTTP/3, IPv4-only socket | 6/6 | 6/6 | 6/6 |
| IPv6, all three cases | 18/18 | 18/18 | 18/18 |

All 18 failed sockets had the physical adapter's IPv6 address before
the first send. Windows reported [10049][winsock]. No corresponding UDP
packet appeared on the physical adapter. The control apps reached the VPN
exit on all 54 IPv4 requests. On IPv6 they reached it on 36/36 requests
on Awg and Awg2 combined and 0/18 on Xray.

We also tested both destination orders on the same socket. Across 36
excluded processes, all 36 IPv6 requests went directly and all 36
IPv4-mapped requests failed with 10049. A separate IPv4 socket in each
process delivered 36/36. The receiver confirmed the same outcomes for
the tagged datagrams and HTTP/3. In Via VPN it confirmed all 216 datagrams
and 216 HTTP/3 requests, including both selections on every profile.

Record the socket error even if the send reports a positive byte count.
On the full Xray path, including control apps in Directly, the probe
reported 32 bytes and [10051][winsock] for all 24 IPv6 datagrams.
None reached the receiver.

### Earlier MSI diagnostics

In two diagnostic runs each for Xray and Awg2, the excluded app reached the
direct IPv4 exit on 12/12 HTTP/3 requests with IPv4-only sockets. With
dual-stack sockets, it received 0/12. Each failed socket had a specific
local IPv6 address and reported [Winsock error 10049][winsock].
The other app reached the VPN exit on 12/12 dual-stack HTTP/3 requests.
Counts are per profile.

With the VPN disconnected, a separate UDP test reproduced 10049 on 12/12
sends to an IPv4-mapped destination when bound to the local IPv6 address.
The receiver saw all 12 datagrams with a wildcard bind.

Check IPv6 separately. In one Awg2 run we excluded B, then A. In the
other we excluded A, then B, and reversed the request order. Each time,
the first excluded app received 15/15 direct IPv6 replies across HTTPS and
HTTP/3 and the second received 0/15.

Before switching apps, reconnect with the same Directly selection. Repeat
with B, then switch back to A. In a separate test on the upgraded MSI,
each connection used five HTTPS and ten HTTP/3 requests from the excluded
app over IPv6. Both apps reached the direct exit on all 30 requests
before connecting and again after disconnecting on each profile.

| Profile | A | Reconnect A | B | Reconnect B | Back to A |
|---|---|---|---|---|---|
| Awg2 | 15/15 | 15/15 | 0/15 | 0/15 | 0/15 |
| Xray | 3/15 | 0/15 | 0/15 | 0/15 | 0/15 |

Compare the physical adapter capture with the receiver log. On Xray,
reconnecting with A sent 23 packets to the IPv6 receiver and none came
back. After switching to B, no packets to that receiver left the adapter.
Record the IPv6 gateway state with `Get-NetNeighbor -AddressFamily IPv6`
before and after each phase. A single snapshot cannot establish delivery.

[winsock]: https://learn.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2
[dual]: https://learn.microsoft.com/en-us/windows/win32/winsock/dual-stack-sockets

## IPv6 gateway discovery in Directly

With the `fdae681f` MSI, the excluded apps reported physical IPv6
addresses, but the receiver saw none of their 36 IPv6 requests.
Windows Packet Monitor recorded dropped Neighbor Solicitations for
the default gateway. With a temporary neighbor entry on the isolated
test machine, all 24 excluded IPv6 requests on Xray and Awg2 arrived.
The client does not install static neighbor entries.

On `8bdf47c3`, verify gateway resolution while Directly is connected.
Check the rules for ICMPv6 Neighbor Solicitation and Advertisement on
the physical adapter. They apply to System. Check that the rules disappear
on disconnect and stay absent in Via VPN. If the gateway changes on the
same adapter, inspect the addresses in the rules before and after
reconnecting. The previous addresses can remain until reconnect.
Testing two addresses on one router does not cover changing routers.

### MSI results at `8bdf47c3`

The unsigned x64 ON installer had SHA-256
`2946c0920d76f136b12780e11570ed77ec7e6a9ea89680e28d04b49e3d5d1c80`.
After an ON → OFF → ON upgrade and reboot, all 287 installed files
matched and the service started automatically under LocalSystem.
The same client and service processes ran all six combinations of
profile and mode.
Each count is out of 12 per profile and family.

| Mode | Profile | Family | Disconnected | Full | Select A | Select B |
|---|---|---|---|---|---|---|
| Via VPN | Awg, Awg2 | IPv4, IPv6 | 12 | 12 | 12 | 12 |
| Via VPN | Xray | IPv4 | 12 | 12 | 12 | 12 |
| Via VPN | Xray | IPv6 | 12 | 0 | 12 | 12 |
| Directly | Awg, Awg2, Xray | IPv4 | 12 | 12 | 9 | 9 |
| Directly | Awg, Awg2 | IPv6 | 12 | 12 | 12 | 12 |
| Directly | Xray | IPv6 | 12 | 0 | 6 | 6 |

All 144 requests in the Via VPN selection phases reached the expected
exit. Full Xray keeps IPv6 calibration incomplete. In Directly, the
excluded apps reached the direct IPv6 exit on 36/36 requests. The six
IPv6 replies in each Xray selection came from the excluded app. On IPv4
the excluded apps received 18/18 HTTPS responses and 0/18 dual-stack HTTP/3
responses. Control apps received 36/36 IPv4 responses through the VPN.

The OFF MSI had SHA-256
`6d118f0908f31a476ab5903b6bf78174cac1f74538847ff67fb63541afb5b85f`.
After upgrading ON to OFF and rebooting, the Directly tests gave the
same exit and probe result on all 288 pairs, including 42 missing replies.
Compare the executable and path hashes, profile, family, phase, transport
and round. DNS and socket samples differed between runs.

If OFF opens with a saved Via VPN selection, verify that it still shows
the selected path and warns that Via VPN is unavailable. Switch to
Directly and check that Via VPN can no longer be selected.

Keep incomplete runs separately. An earlier installation of the ON MSI
reported error 101 before the first Xray exclusion could be measured.
After a cold boot of that disk, Xray completed both exclusion phases.
The first Directly captures lost packets on Xray with ON and on Xray
and Awg with OFF. New receivers gave the same per-request exit codes
on repeat runs with no capture drops. The cause of error 101 remains open.

### Change IPv6 routers while Directly is connected

Use two routers on the same physical adapter. Check the return path at
each router and the exit recorded by the receiver. Keep the interface
LUID and the client and service processes unchanged.

1. Exclude A in Directly and connect with Awg2. Replace the IPv6 default
   route. Before reconnecting, check that the System rules for Neighbor
   Solicitation and Advertisement now refer to the new gateway. Open new
   connections from both apps.
2. Disconnect, change the exclusion to B and reconnect. Switch back to
   the original router while connected. Verify that B goes directly and A
   uses the VPN. Check that the gateway rules disappear on disconnect.
3. Repeat with a fresh receiver and clear dynamic neighbor entries in
   the lab when changing routers. Record packet times on both sides.
   Count late replies as timeouts.

With the neighbor cache left intact, Awg2 gave these IPv6 results on
the two MSI installations. Each cell covers both apps, three rounds
and two transports.

| Revision | Disconnected | Full | Exclude A, second router | Exclude B, original router |
|---|---|---|---|---|
| `8bdf47c3` | 12/12 | 12/12 | 6/12 | 6/12 |
| `349e079b` | 12/12 | 12/12 | 12/12 | 12/12 |

All 12 recovered replies came from the direct exit. The other 84 outcomes
across IPv4 and IPv6 were unchanged, including six missing dual-stack
HTTP/3 replies on IPv4. In a separate router change test with Awg2 in
Via VPN, both revisions passed all 96 requests.

With dynamic entries cleared, `349e079b` received 10/12 in the final
IPv6 phase. Both first-round requests from B timed out at 5.03 seconds.
The receiver sent its first reply at 17 ms. Incoming packets reached
the Windows adapter at 6.17 seconds. This case remains incomplete.

## Automated routing checks

The [Directly CI job](../.github/workflows/deploy.yml) runs the Go tests
in `recipes/windows-direct` and `client/tests/windows` on Windows,
Linux and macOS. They cover flow ownership and relay lifetime,
mixed-family traffic on a shared UDP socket, and HTTP/3 through the
in-memory Directly mux. In both destination orders, a recovery test
injects error 10049 on the first dial per family and withholds the socket
owner for one lookup. The same socket must complete both HTTP/3 requests
without sending a retry through the ordinary VPN. A separate test raises
the simulated tunnel MTU from 1280 to 1420 during a UDP flow.
Windows-specific cases also check the native socket owner tables and
control pipe.

On disposable GitHub-hosted Windows x64, the
[native probe runner](../client/tests/windows/runNativeWindowsTests.py)
uses temporary Wintun adapters for two additional checks.
`TestNativeWintunDirectly` sends dual-stack packets from a child process
through the first adapter. The relay binds sockets to a second adapter
with less specific routes. A socket bound to the second adapter's
IPv6 address must reproduce Winsock 10049 on an IPv4-mapped send.
The child checks the dual-stack wildcard binding before sending.
Local receivers check source addresses and ports, UDP checksums and
HTTP/3 replies in both destination orders. The probe repeats the
requests with both primary interface MTUs set to 1280. The UDP
receiver sends a 1280-byte payload so that the IP packet exceeds the
tunnel MTU. With only the IPv6 uplink route withdrawn, IPv4 UDP and
HTTP/3 must still work. Selected traffic
with no matching uplink must stay off the ordinary VPN path.
`TestWindowsNativeXrayIPv6` checks for zero TLS/TCP, HTTP/3 and DNS
receipts with a loopback route. It uses a documentation `/127` with
an IPv4 peer and a random unique local `/64` with an IPv6 peer.
With a more specific Wintun `/128`, all three probes must reach IPv6
loopback through tun2socks and local VLESS without Vision. Removing
the tunnel route must stop all three. The DNS probe sends an AAAA
query to UDP/53 and verifies the reply without changing system DNS.
The probe also installs a second `/128` on loopback. It checks both
route entries and the interface chosen by IP Helper. The receiver must
get no query while loopback wins and exactly one after increasing the
loopback route metric. Only the test adapter's interface metric changes.

The [MSI checks](../client/tests/windows/testWindowsMsi.ps1) use a fresh
Windows x64 runner per package and verify the artifact ID and SHA-256
from its build. Routing changes on a branch also trigger an OFF build.
The tests check the expected helper, callout files and IPC endpoint for
each mode, driver signatures, the running service and GUI startup without
a profile. Check that the service starts automatically and its idle
process has loaded Qt without loading the Xray engine. They repeat the
local IPv6 probe with the installed
`amnezia_xray.dll` in a test process and the installed `tun2socks.exe`
before removing the package. The server uses the Xray CLI version from
the repository's Dockerfile.

Both MSI jobs build a separate [Directly test client](../client/tests/testWindowsDirectSession.cpp)
with the service's `WindowsDirect::Session` code. The test verifies the
client hash and runs it in a temporary LocalSystem service on a disposable
runner. The installed `tun2socks.exe` owns the primary Wintun adapter.
The test checks the PID of the pipe server and the owner of UDP sockets
on a second adapter. At MTU 1280 the selected executable must first
complete three pairs of concurrent IPv4 and IPv6 HTTP/3 requests on fresh
dual-stack sockets without UDP warmup. Each request has five seconds.
Check the receiver counts and request IDs. Then test the local UDP and
HTTP/3 receivers in both address orders. A different
executable must use the local SOCKS5 echo server. The selected executable
must also use SOCKS5 before activation and after the stop acknowledgement.
The next probe runs the installed `AmneziaVPN-service.exe tunneldaemon`
with `tunnel.dll` in a separate temporary service. Its profile contains
only host routes to the two test receivers. The test checks the adapter
GUID, both MTUs and the owner of each direct socket. The selected executable
must receive UDP and HTTP/3 replies on both families while Directly is active.
There is no remote peer endpoint. The unselected executable and the
inactive controls must receive no reply. Check the encrypted Awg and Awg2
paths with a separate peer. Both probes exercise the control pipe
independently of GUI selection and the client's Kill Switch.

`XrayIpv6RoutePolicyTest` exercises route creation, repair and removal
on the hosted Windows runner. A child process exits with an active
guard on a unique documentation prefix. The parent checks recovery,
LUID mismatches, partial rollback and preservation of an unrelated
route and a modified metric. The suite checks installation of the WFP transition
blocks and the Directly TCP and UDP permits for both address families in
a transaction that is always aborted.

These probes establish behavior for their isolated test cases. Use the
installed-package receiver tests to verify the service, WFP and kill
switch transitions, public uplinks and complete ON/OFF behavior.

## Regression checks

- After an OFF → ON upgrade, reboot twice without opening the GUI. Check
  that the service runs as LocalSystem with a new process, the Directly
  driver runs and the Include pipe responds. Check the System log for
  service events 7009 and 7000 since each boot. A manual start is a
  separate recovery check. Repeat on OFF expecting no Include pipe.
- During AWG and AWG2 startup, a Wintun creation timeout or device unavailability
  may trigger one retry while at least half the 90-second budget remains.
  [Wintun 0.14.1](https://git.zx2c4.com/wintun/tree/api/adapter.c?h=0.14.1)
  can replace a device query timeout with the Plug and Play status.
  For a missing file error, require both callbacks from the same creation
  in order, first the query timeout (258), then setup failure with
  problem 31, status `0xC00002F0` and error 2. A missing file alone
  must remain a failure. Keep the original error in the tunnel log.
  Check cancellation and permanent failures separately. Verify that a
  temporary Running status without stop support never signals readiness.
- During Via VPN activation, a busy WFP writer can return `FWP_E_TIMEOUT`
  before the permit transaction starts. The static guard must remain in
  place with no tunnel routes added. Allow one more attempt on the next
  startup check, after rechecking the helper, adapter and addresses.
  A second timeout, a failed ownership check or a commit failure must
  enter recovery. Never treat contention as evidence of a bad guard.
- When Via VPN is stopping, a missed 15-second reply triggers a fresh
  session query. On a healthy connection accept the original stop reply
  or a verified release for the same owner. Reconnect if verification
  fails. Keep the UI disconnecting until release is confirmed.
  An unconfirmed stop must still report 603 after 30 seconds, or earlier
  after repeated explicit failures. A second click must not reset either
  limit. A lost request outside a stop still reports the first timeout.
- Queue a disconnect before the helper exits, then process it after
  disconnection or error 804. Verify that the GUI leaves the spinner,
  preserves any error and waits for a pending stop to finish. Reconnect
  and repeat with a second close request during disconnection.

- On forks, desktop import and server model jobs use
  [synthetic profiles](../client/tests/prepareDesktopImports.py) for
  missing test data. They preserve configured profiles. The generated
  data is limited to offline tests and cannot verify a VPN connection.
- Check the individual method results in `ConnectionTest`. A successful
  suite can include a skipped `testConnect` when no profiles are configured.
  Run that method separately with the GUI closed and the installed service
  running. Supply one isolated test profile per process. Require a passing
  method and a verified fixture message in the Qt XML. On the IFW upgrade
  from 5.1.1.10 to ON, Awg, Awg2 and Xray each passed three times with
  the same service process. All 301 installed files and three extra files
  were unchanged. Use the receiver tests above to check app routing.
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
  cannot identify the message. In six sleep and resume cycles on
  `d020c77b` under standard user accounts, none of 354 UI samples showed
  Connected and Close together. All 1,568 requests made after recovery
  used the expected exits. Across the entire cycles, including outages,
  the receiver confirmed 2,264 of 2,832 requests.
- Restart the Include helper during a controlled test. New control connections
  kept working in the Awg2 test. Test existing TCP and QUIC connections
  independently. A change of tunnel can interrupt either application's
  existing connections.
- Repeat **Directly** with A and B on both ON and OFF packages.
  Keep B in the Via VPN list on builds with Include enabled. Disconnect
  Xray and verify that the exclusion rules disappear and both apps can
  reach the direct exit.
  Reconnect using Via VPN and repeat both selections. Compare the outcomes
  by executable path, transport, family and round.
- Reconfigure ON → OFF → ON in one build directory. Compare staged,
  packaged and installed files. Check that OFF omits the Include helper
  and callout package, and that upgrades preserve unrelated files. On
  `d020c77b`, the MSI sequence installed 287, 198 and 287 matching files.
  All three unrelated test files survived both upgrades and another reboot.

## Verify the signed Windows packages

Record the build environment with the file inventory. On the same MSVC
2022 Release build of `8d952971` with Qt 6.10.1 and Include enabled,
`cmake --install` deployed 287 files from a plain shell and 290 from
a shell initialized with `vcvars64.bat`. The two trees shared 286
identical files. The latter used the name `d3dcompiler_47.dll` instead
of `D3Dcompiler_47.dll` and also deployed `dxcompiler.dll`, `dxil.dll`
and `vc_redist.x64.exe`.

1. Save separate inventories after signing the IFW and WiX payloads.
   Verify all signatures on files with multiple signers using
   `signtool verify /pa /all`. Check the timestamp on each added signature.
2. Compare the SHA-256 hashes of Box, Wintun and the driver's SYS, INF
   and CAT files with the five values embedded in the signed service.
   Check the installed service against its own package's final hash.
   In the laboratory build the two packages had different
   bytes for 66 signed files, including the GUI and service. The other
   224 files matched, including Box and Wintun.
3. Check both the IFW launcher and its embedded installer. Unpack all
   seven IFW archives and compare each file with its signed staging copy.
   Verify the MSI separately and map its extracted files back to their
   paths using `files.wxs`. All 290 files matched in each package.
   For each package, the 67 added signatures on payload files, including
   Box, matched their recorded RFC 3161 timestamp tokens.
4. After installing IFW, verify the registered service image, all 290
   payload files and any additional files created by the installer.
   Repeat after reboot. Both a clean Windows 11 installation and an
   upgrade from 5.1.1.10 kept all 304 files unchanged across the reboot.
   The service started as LocalSystem. On both installations Windows
   reported valid signatures for all 68 EXE and DLL files at the root of
   the payload and `NotSigned` for the generated `maintenancetool.exe`.

We also tested the two installations in different orders. On the clean
installation the first Via VPN connection used Xray. On the upgraded
installation we first ran `ConnectionTest::testConnect` with the GUI
closed. Awg, Awg2 and Xray each passed three times with the same service
process. This left Wintun installed. On both machines the first Xray
selection delivered 24/24 requests to the expected exits. On disconnect
the Box process exited and Wintun stopped. The Proton driver stayed
loaded.

Run the four Via VPN phases with all three profiles on each installation.
We tested Xray first on the clean system and last on the upgraded system.
Each installation delivered all 144 requests in the A and B selection
phases. With calibration, each installation delivered 144/144 for IPv4
and 132/144 for IPv6. The 12 missing replies on each were in the full
Xray IPv6 phase. Keep the IPv6 result incomplete.

On the clean installation we then ran Directly in the same GUI and
service processes. B remained in the Via VPN list
after each Directly trial. Compare these trials with the two
[runs before first use](#compare-directly-before-the-first-via-vpn-connection).
All 288 Directly requests agreed with both runs on exit or missing
receipt, error category, executable path, route type, prefix length,
metric and WFP filter count. The receiver confirmed 246/288. DNS query
counts differed from ON in one phase and from OFF in three phases,
all on Xray. Socket polling recorded 186/288 launches. The process
handles identified all 288 executables.

These packages used a temporary laboratory certificate. Publisher
signing still needs a separate check on the release artifacts.

### Check the Windows SDK files across MSI upgrades

Use the same x64 Visual Studio developer environment for ON and OFF.
Record the Windows SDK version and inspect the `File` and `Component`
tables of both packages. Match `d3dcompiler_47.dll` by destination and
component GUID, ignoring filename case. Check its version and hash.
Signing can change the bytes without changing the version.

Run ON → OFF → ON with verbose Windows Installer logging. After each
step, compare the whole installation with the incoming manifest and
verify the service image. Check three unrelated files by hash. Repeat
the inventory after reboot.

We tested two OFF packages against the same lab-signed ON. Both OFF
installers returned zero.

| OFF build | DLL version in ON | DLL version in OFF | Files matching OFF |
|---|---|---|---|
| Earlier build without the developer shell | 10.0.26100.9457 | 6.3.9600.16384 | 197/198 |
| Reconfigured in the ON environment | 10.0.26100.9457 | 10.0.26100.9457 | 201/201 |

In the first run, Windows Installer found the newer installed DLL and
scheduled no action for the incoming component. `RemoveExistingProducts`
then removed the DLL. There was no subsequent `FileCopy` for it. In
the second run, the log showed a copy after the removal and the file
matched the incoming hash. Check this order when investigating a
[file versioning decision][msi-version].

[msi-version]: https://learn.microsoft.com/en-us/windows/win32/msi/file-versioning-rules

With the same SDK, all 290 ON files matched on the first install, on
returning to ON and after reboot. All three unrelated files survived
both upgrades. The automatic LocalSystem service restarted with the
expected ON hash. The Directly driver was running. This offline MSI
test did not activate Wintun or the Proton driver. Check activation
separately on the [first Via VPN connection](#verify-the-first-via-vpn-connection).

### Upgrade the MSI with saved app lists

Use the same-SDK packages above. Install ON and select A in **Via VPN**.
Connect to Xray and verify both exits. Disconnect, add B in **Directly**,
switch back to **Via VPN** and verify A's full path. Exit the GUI from
Settings, leave the service running and install OFF.

OFF removed Box and the bundled Proton files. The system copies of Proton
and Wintun remained installed. Proton was still running. OFF showed A's
path and warned that Via VPN was unavailable. Pressing **Connect** produced
error 105. The client stayed disconnected. We found no Box process, tunnel
adapter or Include filters.

Switch to **Directly** without editing the list. Our first Xray attempt
stayed at Connecting for over 100 seconds and later showed error 101.
The same tun2socks process was still running after dismissal. A second
attempt did not connect within 56 seconds. Neither reached the traffic
test. We restarted Windows with OFF still installed. The service started
automatically. Proton and Wintun were stopped.

On `f52de481` we saw error 101 again before reboot. The last service
event we recorded was `Pushing new Ruleset for Split-Tunnel`. Eight subsequent
attempts to list Windows Filtering Platform filters timed out. No probe
started. Keep this attempt **INCOMPLETE** and record the first connection
after reboot separately. The last log line alone cannot identify the
blocking call.

Connect with the saved list on OFF. Upgrade to ON, reboot and reconnect
without editing either list. In our run all 24 pairs agreed on exit,
probe status and error category. The receiver got 9/12 replies on IPv4
and 6/12 on IPv6 on each build. B went directly except for its three
dual-stack IPv4 HTTP/3 requests, which failed locally. A used Xray for
all six IPv4 requests and had no IPv6 replies.

Switch to **Via VPN** and check A's original path before connecting.
On both the first and final ON installations the receiver confirmed
12/12 requests from A through Xray and 12/12 from B directly. All 290
installed files and the three unrelated files matched their expected
hashes after reboot.

Check the Proton SYS hash and both signatures. Before driver installation
Windows reported the embedded signature. After the upgrade back to ON,
[Get-AuthenticodeSignature][catalog-signer] reported the catalog signature
for the same bytes. We verified the catalog signer and timestamp against
the signed manifest and checked the embedded certificate separately.

[catalog-signer]: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature

## Check the IFW upgrade from 5.1.1.10

Use an isolated Windows x64 installation of the signed 5.1.1.10 release.
Record the installer hash, the registered version, the running service
process and a recursive inventory of the installation directory.

1. Add three unrelated files with unique contents, one at the top level,
   one inside a new subdirectory of `licenses` and one in
   `proton-wfp-callout`. Record their hashes.
2. Try the ON and OFF installers separately with the previous package
   available for rollback. Expect exit code 1625 from both. Verify the
   original installation, registration, service process and three files
   are unchanged.
3. Remove only the test files and any empty directories you created.
   Check the original inventory again. Upgrade to ON. Compare every
   packaged file with the final ON manifest before and after reboot.
   Check that a new service process starts automatically as LocalSystem.
   Verify the signatures of Wintun and the Proton callout driver.
4. Repeat the clean upgrade and reboot on a separate installation with
   OFF. Use the final OFF manifest and repeat the service checks.
   Check for Box and the Proton callout package in the installation
   directory. Compare system drivers with an inventory taken before
   installing 5.1.1.10, including hashes, state and startup type.
5. Try both ON over OFF and OFF over ON at the same version. Test a clean
   directory first, then repeat with the three extra files. Check the
   return code, registered version, service process and file hashes after
   each attempt.

The launcher's 5.1.1.10 inventory covers 215 files and 48 directories.
To reproduce its SHA-256, sort the UTF-8 relative paths by byte value.
Use forward slashes and end each directory path with a slash. For each
entry append the path, a zero byte, the file's lowercase hexadecimal
SHA-256 and a zero byte. Leave the digest field empty for directories
and for the five nonempty files generated by IFW (`InstallationLog.txt`,
`components.xml`, `network.xml`, `maintenancetool.dat` and
`maintenancetool.ini`). Test modified package files, empty extra directories,
reparse points, hard links and named streams separately. Each must prevent
the upgrade.

On Windows 11 x64, both launchers built from `7cd4641b` refused the
three-file case with 1625. All 215 original files, all three extra files
and the running service process survived each attempt. The clean upgrade
to ON returned 0. All 287 packaged files matched before and after the
reboot, and the service started automatically under LocalSystem.

The clean upgrade to OFF also returned 0. Both inventories matched all
198 packaged files, with 12 additional IFW files. The OFF directory
contained neither Box nor the Proton callout package. The first OFF
test failed the check for a system without Proton. A pre-existing signed
driver remained stopped with manual startup and the same hash.

### Check which drivers the installer adds

Before installing 5.1.1.10, inventory the driver store with
`Get-WindowsDriver -Online`. Check the system driver files, service
registry and `Win32_SystemDriver` too. Repeat after starting the service,
after upgrading and after rebooting.

We repeated the two upgrades on separate Windows 11 x64 systems (build
26300) without Proton, Wintun or the Directly driver. Starting the
5.1.1.10 service loaded the signed Directly driver. It was still running
after each upgrade and reboot. Both installations included a signed
`wintun.dll`. Only ON included the Proton driver package. Both systems
passed the checks for absent Proton and Wintun system drivers.

Both directions of the same-version test at 5.1.1.11 returned 1625 with
and without the extra files. The 301 ON files and 210 OFF files, the
registrations and the service processes were unchanged. All three extra
files survived on each system. The successful ON → OFF → ON sequence
above applies to MSI. These four IFW attempts tested refusal.

### IFW upgrades at `0376e958`

Both MSVC x64 installers upgraded clean copies of 5.1.1.10 with exit
code 0. Every installed file matched its pre-reboot hash. Windows
started a new LocalSystem service process on each system.

| 5.1.1.11 package | Packaged files | IFW additions | Total on disk |
| --- | ---: | ---: | ---: |
| ON, laboratory signature | 290 | 14 | 304 |
| OFF, unsigned installer | 201 | 12 | 213 |

With three extra files, both upgrades returned 1625. Both same-version
replacements returned 1625 with and without the files. Each refusal
preserved all files, registration and the running service process.
Only ON installed Box and the Proton files. All 201 files in OFF
matched the OFF MSI byte for byte.

With the laboratory certificate trusted, Windows validated all 131 ON
executables, libraries, drivers and catalogs in the manifest. In OFF,
119 of the 128 files checked had valid signatures and nine were unsigned.
The generated IFW maintenance tool was unsigned on both systems.

Compare the signed ON payloads from MSI and IFW by signer index. Eight
files in each package had three signatures with the laboratory signature
in the middle. We verified all 262 signatures and timestamps across the
two sets of 67 files. The 66 pairs with different SHA-256 hashes matched
byte for byte outside the [PE checksum and certificate fields][pe-hash].

[pe-hash]: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#what-is-covered-in-an-authenticode-pe-image-hash

### Verify the driver catalogs

Record the signature type as well as the signer. For the same Proton SYS,
[Get-AuthenticodeSignature][catalog-signer] reported an embedded signature
on the clean upgrade and the catalog signer on the build system. Verify
[each driver against its catalog][driver-signature] from the directory
containing its files. For Proton, run these commands with SignTool on PATH.

```powershell
signtool verify /kp /v /c protonvpn.calloutdriver.cat ProtonVPN.CalloutDriver.sys
signtool verify /pa /all /v ProtonVPN.CalloutDriver.sys
```

On Windows 11 x64 with SDK 10.0.26100.0, both Proton and Mullvad passed
`/kp` and `/pa` for their SYS and INF with the matching catalog. Each
policy rejected the other driver's catalog. The `/pa /all` check verified
both embedded signatures on each SYS. Running `/kp /v` on each SYS alone
returned 1 for an untrusted root. This SDK rejected `/kp` with
`/all` or `/ds` before checking the file.

[driver-signature]: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-release-signature

### Compare Directly before the first Via VPN connection

After each upgrade, reboot and check that only the Directly driver is
running. In the ON build, save B in **Via VPN** without connecting in
that mode. Run the four phases in **Directly** on both installations.
Check the saved Via VPN list after each profile in the ON build.

Pair requests by profile, address family, phase, app, transport and
round. Check the executable path through the process handle and match
the request ID against the receiver log. Keep the two machines' clocks
separate. In two Awg2 runs with ON, the offset between Windows and the
receiver changed by about 4.68 seconds between phases. We kept both
runs as inconclusive and repeated all four phases with fresh IDs.

The receiver confirmed 90/96 requests on Awg, 90/96 on Awg2 and 66/96
on Xray on each installation. All 288 pairs agreed on exit path or
missing receipt, probe exit code, socket error category, route type,
prefix length, metric and WFP filter count. DNS query counts differed
in three of the twelve phases, all on Xray. Socket polling caught
189/288 launches with ON and 196/288 with OFF. The process handles
confirmed the executable path for all 576 launches.

On each system, 18 excluded HTTP/3 requests to IPv4 failed with
[10049][winsock]. The remaining 24 missing replies were on the full
Xray IPv6 path, including the control app in Directly. Both failures
occurred before the first Via VPN connection. After disconnecting,
Wintun was stopped and Proton was absent from the driver store.

On the upgraded ON installation we then switched to Via VPN without
restarting the GUI or service. For each profile we selected A, then B.
The receiver confirmed all 144 requests in these selection phases.
Each selected app used the VPN and the other app went directly. With
calibration included, we received 96/96 on Awg, 96/96 on Awg2 and 84/96
on Xray. The 12 missing replies were all in the full Xray IPv6 phase.

### Verify the first Via VPN connection

On a third system we installed ON directly, rebooted and started the
client. All 301 files matched across the reboot. Windows had no previous
AmneziaVPN registration, service or split tunnel driver, but the account
had saved WireGuard settings. Check the driver inventory again with the
GUI open. At this point Proton and Wintun were still absent from the
system driver store.

Import a separate Xray profile, select only A in **Via VPN** and connect.
Check the driver signatures and compare the loaded Proton driver hash
with the packaged file. During the first connection Windows reported
both Proton and Wintun as running. Both signatures were valid and the
Proton hashes matched. The receiver confirmed all 12 requests from A
through Xray and all 12 from B directly across IPv4, IPv6, HTTPS and
HTTP/3.

After a normal disconnect, Box had exited and Wintun had stopped.
The Proton driver was still running. Both packages remained in the
driver store. Verify routing separately from driver state.

We then repeated both routing matrices on this installation, keeping
the same GUI and service processes. All 576 outcomes and probe exit codes
matched the previous IFW run, including missing receipts. The Via VPN
list still contained only B after each Directly test. All 301 files still
matched after the final disconnect.

The unsigned test installers used the unchanged IFW payloads from
`349e079b`. Their outer SHA-256 values were
`fe392ddca3625c2fb057d5a0a5eaa3ff42cc7f7138c9e228eba2b12bd96cf36f`
for ON and
`c912617fcd5c5fdd466afb8263cf59446ef6f57ca364ba15e157d1c1bea92bfb`
for OFF.
