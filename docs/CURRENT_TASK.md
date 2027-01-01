# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: 0fe9cf77612233f38b857efdc0b0c142b9a32dee
- Goal: Fix four [Windows App Include](windows-app-include.md) failures starting with ON automatic startup, plus the approved GUI startup error.
- Criteria: Automatic service, driver and expected pipe after reboot. Resolve Xray 101/804, AWG2 adapter timeout and stuck Disconnecting. Keep startup cleanup, saved selections, Directly HTTP/3, Xray IPv6 and Via VPN. Verify CI, both MSIs and upgrades on final revision.
- Transfer: Code followed by this record. Verify checkout and artifacts separately per [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Commit and push only this fork branch as Master-sniffer. GitHub-hosted CI, isolated Windows Server 2022 Evaluation and GPT-6.3 Astra allowed. No global changes or new dependencies. No deadline.
- Evidence: Previous [Deploy 53054645307](https://github.com/Master-sniffer/amnezia-client/actions/runs/53054645307) passed both packages. Isolated Xray reproduced GUI 0 for 603. Corrected Qt test passed, four regressions required in CI. Mutations failed as expected.
- Interruption: Superseded 9902d9bd had 528/528 receiver matches before retiring ON. Initial Xray failure unclassified. Warm and fresh service Xray connected. VM amnezia-local-win22, startup-confirm run-retire. Check removal and isolated receiver before reuse.
- Next: Verify Deploy on actual HEAD, both MSI packages, Windows Qt connections, receiver matrix and Linux. Reserve three automatic logins for OFF then ON twice after OFF → ON, no GUI between boots.
