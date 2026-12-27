# Deploy workflow

- Check both the fork branch and the normal branch and tag paths in `deploy.yml`.
  A skipped optional dependency can also skip its downstream jobs. Verify the
  actual job conclusions for the pushed SHA, including both MSI installations.
- Trace YAML aliases before editing a shared step. Keep ON and OFF artifacts
  bound to their own build IDs and digests. Check runner permissions and ensure
  fork tests can run without repository secrets.
- Use `$windows-app-include` for the compact job list. Inspect the first failing
  step before retrying. Check the repository Actions page for a usage pause
  when jobs are cancelled with `repository invocation blocked`.
