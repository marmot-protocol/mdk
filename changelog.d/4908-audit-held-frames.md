### Breaking changes

- `marmot_forensics::AuditEventKind` adds `RecoveryRunnerHeld` for the new v5 `recovery_runner_held` row. The enum is
  not `#[non_exhaustive]`, so exhaustive matches add an arm (`#4908`).
