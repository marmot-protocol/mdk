### Breaking changes

- Added no-op account schema migration `0269_openmls_key_packages_v3` so older binaries capped at schema 268 refuse databases containing binary v3 (`[0x00, 0x03]`) OpenMLS `KeyPackage` rows with `StorageError::UnsupportedSchemaVersion` instead of retiring them as invalid JSON; existing legacy JSON and v2 MessagePack `KeyPackage` rows remain readable indefinitely.
