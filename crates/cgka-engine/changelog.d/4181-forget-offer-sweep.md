### Fixed

- `Engine::forget_group_local` and `forget_group_chain_local` treat the `ReInit` offer sweep that follows the committed wipe as best-effort: a failing sweep logs a privacy-safe warning instead of reporting a failed forget that already happened (#4181).
