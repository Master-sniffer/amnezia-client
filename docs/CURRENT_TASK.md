# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: e47823c79cf26913c79e21a777f8ff32a3041416
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: Includes the bounded WFP fix. Select CI by the actual HEAD printed by the [handoff check](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. GitHub-hosted CI and isolated evaluation VM. Downloads allowed. No global changes, external publication or deadline. Only GPT-6.3 Astra if delegating.
- Evidence: Local Qt 57 passed, 5 skips. WFP model 13/13, six mutants rejected. Previous b18da89e [53211529319](https://github.com/Master-sniffer/amnezia-client/actions/runs/53211529319) ON/OFF 4/4 plus OFF repeat 164840185184. Cold HTTP/3 60/60. Windows Qt 965/2 skips, Linux 925/6, Intel 173/6, guest VPS 51/0. macos-15 unallocated four times.
- Interruption: Server 2022 TCG b18da89e ON 14 phases 432/432. Qt AWG2/Xray late. Full Xray first 101. Via A stopped without 603. AWG B hit WFP_E_TIMEOUT. AWG2 Directly step 12 Wintun timed out twice before traffic. See amnezia-windows-b18da89e/windows-2022.
- Next: Inspect strict-live5/wait-load1.log and net-a2dx-b18da89e. Verify current HEAD CI, both MSI and live paths including OFF 46 (two losses da97d6f1) and reboots. Pending Linux SIGTERM, idle Mullvad and KVM licensing. No accounts, signing keys or dedicated VPS.
