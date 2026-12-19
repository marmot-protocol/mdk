# Scale and Process-Kill Tier

Dedicated runner and bare-metal systemd units for the heavy `#[ignore]` scale
and process-kill suites that are intentionally kept out of PR, Canary, and RC
release gates.

## Lanes

List lanes and descriptions:

```sh
just scale-tier --list
```

Default lanes (`--lane default`):

- `pq-wire-sizes`: 2/16/64/256-member post-quantum wire-size fixture check
- `recovery-proofs`: seven slow public-app recovery-runner proofs (5k owed events, 6k backlog, stalled relays)
- `large-account`: 396-group startup/send acceptance case plus release-mode startup and DM scaling suites
- `process-kills`: real-process kill schedule and cross-route restart soaks

Opt-in lane (`--lane strfry-scale`):

- `strfry-scale`: process-isolated 25-200 member public-app probe against a local loopback `strfry` relay (`--strfry-url ws://127.0.0.1:<port> --strfry-members 25,50`). Pass `--strfry-restart-cmd "<cmd>"` to restart the local relay between phases and also execute `resumed_group_after_strfry_restart`; without `--strfry-restart-cmd`, only `app_group_through_strfry_processes` runs. Account homes stay inside a temporary directory outside `--out` and are deleted when each count finishes; only validated `milestone-*.json` summaries are copied into `--out`.

## Local usage

```sh
just scale-tier --dry-run
just scale-tier --verify-selectors
just scale-tier --lane pq-wire-sizes --out target/scale-tier-local
just scale-tier --lane default --use-verify-lock --continue-on-error --out target/scale-tier-local
```

## Bare-metal deployment (`mdk-ci-1`)

`deploy/mdk-scale-tier.service` and `deploy/mdk-scale-tier.timer` run directly
as the unprivileged `mdk-runner` user (never as `mdk-bot` and never loading
`/srv/mdk/env` credentials). Systemd creates and owns the `0700`
`StateDirectory=mdk-scale-tier` (lock + `latest/summary.v1.json` + logs) and
`CacheDirectory=mdk-scale-tier` (`--cargo-target-dir`), keeping weekly scale
runs isolated from both `/srv/mdk/repo` and the 30-minute Canary loop.
