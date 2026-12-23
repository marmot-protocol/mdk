### Fixed

- Kept open-time secondary KeyPackage maintenance behind `marmot-session`'s 5–25 second consumption-replacement jitter when a Welcome consumes the current `0x0020` KeyPackage during startup catch-up, while preserving immediate explicit publication and urgent replacements (`#4462`).
- Kept incomplete own-slot sign-in retries within one hour even at maximum jitter (`50–60` minutes instead of `60–70` minutes) for both scheduled and host-initiated checks (`#4462`).
