# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: bf8c3a810c51919dfcefb2dc5a3bea6add5e23ed
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: 7fb96219 verified in clean clone. Push server and packaging fixes with this record. See [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. GitHub-hosted CI and isolated evaluation VM. Downloads allowed. No global changes, external publication or deadline. Only GPT-6.3 Astra if delegating.
- Evidence: Baseline da97d6f1 OFF 934/936. [7fb96219](https://github.com/Master-sniffer/amnezia-client/actions/runs/53156467396) ON/OFF on Server 2022/2025 passed. Cold HTTP/3 48/48. Windows Qt 959 passes, two skips. Linux 922 passes, six skips. Receipts amnezia-windows-7fb96219.
- Interruption: Fixed VPS fixture 205 and empty pkgbuild identity locally. Apple ARM capacity. Linux SIGTERM exit −15. Approval pending for that and idle Mullvad handling (PR 3344). Signing limitation PR 2598.
- Next: Verify Deploy, both MSIs, macOS, VPS, net-owner-strict-01 and net-preflight-strict-01. Check wlanapi.dll after guest rollback. Run isolated receiver and live Qt on final SHA. No subscription accounts, signing credentials or dedicated VPS.
