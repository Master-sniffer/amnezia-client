# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: be7e31a13a737dcb17e432b3ad251f122bf5868b
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: Verify the branch tip and receiving clone after push. See [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. GitHub-hosted CI and isolated evaluation VM. Downloads allowed. No global changes, external publication or deadline. Only GPT-6.3 Astra if delegating.
- Evidence: Baseline da97d6f1 OFF 934/936. fbfb0c7f [53164811012](https://github.com/Master-sniffer/amnezia-client/actions/runs/53164811012) ON/OFF Server 2022/2025 passed as on 7fb96219. Cold HTTP/3 48/48. Qt Windows 959 passes, two skips. Linux 922 passes, six skips. Receipts amnezia-windows-fbfb0c7f.
- Interruption: VPS exports skipped, Xray totals truncated. Both macOS architectures compiled against 3.6.3 but shipped 3.6.2. Apple DNS and ARM capacity failures. Linux SIGTERM exit −15. Approval pending for that and idle Mullvad handling (PR 3344). Signing constraint PR 2598.
- Next: Verify server inventory, mKCP forwarding, OpenSSL and 38 Windows checks in CI. Verify both MSIs and net-reboot-wlan-eval-02. Run isolated Windows Qt, startup and routing. No subscription accounts, signing credentials or dedicated VPS.
