### Security

- On Unix, the user-directory cache, the legacy projection import, the agent connector's allowlist and send-idempotency stores, and `wn`'s private data and log directories now create missing directories owner-only (0700) instead of at the process umask. The allowlist and `wn` directories no longer exist briefly at the umask mode before being tightened; directories that already exist keep their mode, except the allowlist directory and `wn`'s own layout, which are tightened to 0700 as before.
