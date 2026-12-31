# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: 85d22cf9efb1ad748fdb252b69cdfb4c543e2cdc
- Goal: Fix four [Windows App Include](windows-app-include.md) failures, starting with ON automatic startup.
- Criteria: Automatic service, driver and expected pipe after reboot. Resolve Xray 101/804, AWG2 adapter timeout and stuck Disconnecting. Keep startup cleanup, saved selections, Directly HTTP/3, Xray IPv6 and Via VPN. Verify CI, both MSIs and upgrades on final revision.
- Transfer: Code above, then a record-only commit. Use actual HEAD for CI and artifacts. Check the [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Commit and push only this fork branch as Master-sniffer. GitHub-hosted CI, isolated Windows Server 2022 Evaluation and GPT-6.3 Astra allowed. No global changes or new dependencies. No deadline.
- Evidence: Baseline [Deploy 52538966010](https://github.com/Master-sniffer/amnezia-client/actions/runs/52538966010/attempts/12) passed. amnezia-checks-580e586c.zip records seven timer trials and 1824/1824 receipts after retries.
- Interruption: Baseline ON timed out twice with SCM 7009/7000 before pipe creation. Manual start succeeded. Four fixes committed. Portable tests passed for the timers, adapter failures and disconnect races. Runtime confirmation pending.
- Next: Locate Deploy for the checkpoint SHA, inspect actual job conclusions and digests. Run both packages on the isolated Windows guest and record independent receipts and skips.
