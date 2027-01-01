# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: d177c564c56c3b1a9fdc07693518825fdbff4bda
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: Code followed by this record. Verify checkout and artifacts separately per [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. GitHub-hosted CI and isolated evaluation VM. Downloads allowed. No global changes, external publication or deadline. Only GPT-6.3 Astra if delegating.
- Evidence: Server 2022 TCG baseline da97d6f1 automatic boots passed. ON 1056/1056, OFF 934/936. Receipts amnezia-windows-da97d6f1. [53145122703](https://github.com/Master-sniffer/amnezia-client/actions/runs/53145122703) passed both MSI checks, Android builds, unsigned iOS. Windows Qt 953 passed, two skipped.
- Interruption: Wintun double failures, 603, Qt timeouts, OFF losses. JDK 11 failed Android setup, VPS skipped six, eleven Apple jobs lacked runners. Upstream dev c7323d9d run 52479613283 failed two Android jobs. PR 2598 documents driver signing limits.
- Next: Match Deploy and MSI digests to HEAD. Check 37 routing cases and the disposable guest. Verify startup after both reboots, receiver paths and live Qt. No release credentials, subscription accounts or independent VPS.
