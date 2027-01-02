# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: 631e60a84b579a56efceb01c4afae630b4d65acb
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: Direct child of AWG timeout fix. Select CI by actual HEAD from the [handoff check](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. Hosted CI and local evaluation VM. No global changes, external publication or deadline. GPT-6.3 Astra only if delegating.
- Evidence: strict-live7/awg. Cross-built tunnel.dll. Wine 18 cases and Go callback, six mutants rejected. Previous ee7550af [53232488931](https://github.com/Master-sniffer/amnezia-client/actions/runs/53232488931) 36 passed after retries, 6 skips. Six MSI checks, cold HTTP/3 72/72. Local TCG 52/52 after retests, OFF 840/840. Boot checks without 804/603.
- Interruption: Receiver outage 0/24. AWG three Wintun failures before traffic, query timeout overwritten by PnP 31/0xc00002f0. Qt sessions 2/8 passed. AWG2 late 5/8, Xray 6/8. Qt reports nominal steps. See strict-live6/timing.
- Next: Inspect strict-live7/checks, fresh CI and ON/OFF MSI. Verify live paths, startup and cancellation. Await scope for Linux SIGTERM, idle Mullvad and hosted KVM licensing. No Gateway credentials, dedicated VPS or release keys.
