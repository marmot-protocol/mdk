### Fixed

- Hold the final exhausting epoch-gap recovery visit open while any required relay with servable debt in the visit window is still in transient cooldown instead of parking `NeedsDeepRepair` prematurely, while keeping non-final visits advancing on healthy relays and scoping pursuit checks to the visit's `[since, ceiling]` window so unrelated newer debt past a retired visit window never wedges parking.
