### Breaking changes

- `marmot-app`: `MarmotDeployment` gains the public field `push_server_kems: Vec<PushServerKem>`; struct literals must set it or use `..MarmotDeployment::neutral()` (`#4236`).

### Added

- **Deployment push-server keys (`marmot-app`, `marmot-uniffi`)**: `MarmotDeployment::push_server_kems` (`MarmotDeploymentFfi.push_server_kems`, empty by default in Swift and Kotlin) lists each push server's `marmot-push-v2` key (`0x647a`) with its key id. A device registered with a listed server encrypts its push token to that key without calling `set_push_server_kem_public_key`, and a key set that way still wins. An entry whose key does not hash to its key id is dropped. `MarmotDeployment::white_noise()` lists White Noise's staging push server; its production server is added once it serves push v2 (`#4236`).

### Changed

- **`marmot-app`**: a post-quantum group takes push v2 only, so while native push is registered with a server the device has no `marmot-push-v2` key for, the device founds new groups on a classical suite, holds its automatic post-quantum upgrades and offers no KeyPackage for another admin's, logging the reason `push_v2_server_kem_missing`. Post-quantum groups no longer silently lose this device's notifications (`#4236`).
- **`marmot-session`**: `AccountDeviceRuntime::set_post_quantum_upgrade_hold` lets the host hold automatic upgrades to a post-quantum suite: the device neither schedules one nor answers another admin's request for one. The first component recheck after the hold lifts schedules them again, and the admin's next request is answered (`#4236`).
