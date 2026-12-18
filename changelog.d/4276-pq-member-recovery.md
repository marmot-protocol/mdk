### Fixed

- Member recovery now completes in post-quantum (`0x0020`) groups. The recovering device's grant carried a classical
  (`0x0001`) KeyPackage, which its own engine rejected; it now carries one in the group's ciphersuite, signed with the
  device's key for that suite (#4276).
