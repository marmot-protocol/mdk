### Fixed

- Trust the validated deployment `profile_image_endpoint` origin (such as `https://blossom.primal.net` in `MarmotDeployment::white_noise()`) for automatic `RemoteImage` avatar acquisition under `AutoFetchHostPolicy::TrustedServersOnly`, while keeping group attachment host policy separate and preserving network, sender-audience, pending-invitation, block-list, and cross-origin redirect restrictions (`#4530`).
