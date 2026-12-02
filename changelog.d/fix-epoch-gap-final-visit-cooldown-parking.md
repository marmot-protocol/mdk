### Fixed

- Hold the final exhausting epoch-gap recovery visit open for up to one `backoff_cap_seconds` interval while a required relay with servable debt in the visit window is in transient cooldown instead of parking `NeedsDeepRepair` prematurely, while still letting an answered final visit park once that bound elapses so a permanently unreachable sibling relay cannot wedge recovery indefinitely, keeping non-final visits advancing on healthy relays, and scoping pursuit checks to `[since, ceiling]`.
