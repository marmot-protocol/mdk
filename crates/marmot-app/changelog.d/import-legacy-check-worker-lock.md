### Fixed

- **The import's legacy-setup check no longer caches the database of an account that is being removed (`marmot-app`)**: The check at the start of an import opened the account database without `worker_transactions`, so a removal that had evicted the caches but not yet renamed the account directory could have its deleted handle cached again, and the next sign-in under that label reused it. The check now runs under `worker_transactions`, the lock is released before the rest of the import, and nothing the check decides changes. Other unlocked storage opens are listed in #4484.
