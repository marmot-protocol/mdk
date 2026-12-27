# MDK client integration guides

Version-by-version upgrade guides for apps that embed MDK through MarmotKit (Swift/Kotlin) or the C ABI. Each guide
explains required compatibility changes, new defaults, optional feature adoption and validation for one release. They
complement the short [release notes](../release/) and the
[current binding integration reference](../../crates/marmot-uniffi/README.md).

| Upgrade | Detailed guide | Release notes |
| --- | --- | --- |
| 0.24.0 → 0.25.0 | [0.25.0 integration](0.25.0.md) | [0.25.0 notes](../release/0.25.0.md) |
| 0.23.0 → 0.24.0 | [0.24.0 integration](0.24.0.md) | [0.24.0 notes](../release/0.24.0.md) |
| 0.22.0 → 0.23.0 | [0.23.0 integration](0.23.0.md) | [0.23.0 notes](../release/0.23.0.md) |
| 0.21.0 → 0.22.0 | [0.22.0 integration](0.22.0.md) | [0.22.0 notes](../release/0.22.0.md) |
| 0.20.0 → 0.21.0 | [0.21.0 integration](0.21.0.md) | [0.21.0 notes](../release/0.21.0.md) |
| 0.19.0 → 0.20.0 | [0.20.0 integration](0.20.0.md) | [0.20.0 notes](../release/0.20.0.md) |
| 0.18.0 → 0.19.0 | [0.19.0 integration](0.19.0.md) | [0.19.0 notes](../release/0.19.0.md) |
| 0.17.0 → 0.18.0 | [0.18.0 integration](0.18.0.md) | [0.18.0 notes](../release/0.18.0.md) |
| 0.16.0 → 0.17.0 | [0.17.0 integration](0.17.0.md) | [0.17.0 notes](../release/0.17.0.md) |
| 0.15.0 → 0.16.0 | [0.16.0 integration](0.16.0.md) | [0.16.0 notes](../release/0.16.0.md) |
| 0.14.0 → 0.15.0 | [0.15.0 integration](0.15.0.md) | [0.15.0 notes](../release/0.15.0.md) |
| 0.13.0 → 0.14.0 | [0.14.0 integration](0.14.0.md) | [0.14.0 notes](../release/0.14.0.md) |
| 0.12.0 → 0.13.0 | [0.13.0 integration](0.13.0.md) | [0.13.0 notes](../release/0.13.0.md) |
| 0.11.0 → 0.12.0 | [0.12.0 integration](0.12.0.md) | [0.12.0 notes](../release/0.12.0.md) |
| 0.10.4 → 0.11.0 | [0.11.0 integration](0.11.0.md) | [0.11.0 notes](../release/0.11.0.md) |
| 0.10.3 → 0.10.4 | [0.10.4 integration](0.10.4.md) | [0.10.4 notes](../release/0.10.4.md) |
| 0.10.2 → 0.10.3 | [0.10.3 integration](0.10.3.md) | [0.10.3 notes](../release/0.10.3.md) |
| 0.10.1 → 0.10.2 | [0.10.2 integration](0.10.2.md) | [0.10.2 notes](../release/0.10.2.md) |

## How to use these guides

Start at the guide matching the binary you are adopting. Read every intervening guide
when skipping versions; this series begins at 0.10.2 and does not replace older release
notes. New clients should first read the current binding README and complete method
reference, then the guide for their selected release.

Guides describe source contracts, not proof that artifacts have been published or that a
particular app has adopted them. Check release assets and their provenance separately.
A guide added after its release was tagged is a documentation supplement: link to its merged documentation
commit, not a path under the older tag that does not contain it.

## Writing a guide

Start from [TEMPLATE.md](TEMPLATE.md) and follow [Release documentation](../../release.md#release-documentation).
Keep historical guides scoped to their named release; explain later corrections without silently assigning
future behavior to an older release. Do not move release tags to add documentation.
