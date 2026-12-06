### Breaking changes

- Adapted `EngineOpenMlsProvider`, `device_tag::seal_device_tag`, and `history_key::generate_history_key_pair` to OpenMLS `d8f4c85cd4` (`openmls#2328`), removing `OpenMlsRand` bounds and `OpenMlsProvider::rand()`.
- Updated `pq-ciphersuites-experimental` ciphersuite codepoints to `draft-08` (`openmls#2354`: `0x0020`, `0x0021`, `0x0022` replacing provisional `0x0052`, `0x0051`, `0x0907`), keeping `pq-ciphersuites-experimental` off by default and production `supported_ciphersuites` gated strictly on `0x0001` (`#3973`).

### Fixed

- Adopted OpenMLS `d8f4c85cd4` with the `ResumptionPskStore` oldest-first overflow eviction fix (`openmls#2229`).
