### Fixed

- While `wnd` runs, `wn login --relay` and `wn create-identity --relay` set the account up on the relay they name, as they do without a daemon. The daemon used its own relays instead and did not say so. Without `--relay` nothing changes (mdk#4936).
- A remote-signer login through `wnd` without relay options publishes the daemon's account relays in the account's relay lists. It published the daemon's first discovery relay (mdk#4936).
- `wn accounts create <npub> --default-relays` fails with `public_account_cannot_sign` while `wnd` runs too. The daemon added the account and ignored the relays, which nobody can publish for an account that cannot sign (mdk#4936).
