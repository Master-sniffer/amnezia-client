# Desktop and Windows tests

- Run commands from the repository root. Use `$desktop-qt-tests` for Qt and
  `$windows-app-include` for the Go probes, installers and routing checks.
- Use synthetic profiles in a separate test account or sandbox. Keep raw test
  output and JUnit XML private. Report suite failures and individual Qt skips.
- A CTest pass can include Qt skips. When renaming a required Windows data row,
  update `WINDOWS_ROUTING` in `reportDesktopTests.py` and verify that removing
  its PASS line fails the check.
- Use the portable mocks for runner changes. Leave native adapter, service
  and installer probes on disposable Windows runners with their guards intact.
