# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: fbfb0c7f81232a8abba9808a8b57f8ef7b6219b2
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: Verified baseline push and clean clone. Test changes follow that revision. See [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. GitHub-hosted CI and isolated evaluation VM. Downloads allowed. No global changes, external publication or deadline. Only GPT-6.3 Astra if delegating.
- Evidence: Baseline da97d6f1 OFF 934/936. [53164811012](https://github.com/Master-sniffer/amnezia-client/actions/runs/53164811012) ON/OFF Server 2022/2025 passed as on 7fb96219. Cold HTTP/3 48/48. Qt Windows 959 passes, two skips. Linux 922 passes, six skips. Receipts amnezia-windows-fbfb0c7f.
- Interruption: VPS exports skipped and Xray lost its totals. Testing server inventory, UDP forwarding and bounded output. macOS DNS and ARM capacity. Linux SIGTERM exit −15. Approval pending for that and idle Mullvad handling (PR 3344). Signing constraint PR 2598.
- Next: Check native-cid, net-reboot-wlan-eval-02 and preflight. Verify macOS and repeat CI with 38 required Windows cases, both MSIs and VPS. Run isolated Windows Qt, startup and routing. No subscription accounts, signing credentials or dedicated VPS.
