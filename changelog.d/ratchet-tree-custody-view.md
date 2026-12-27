### Breaking changes

- `cgka-engine` and `marmot-session`: the methods for outbound ratchet trees and the invitations that wait for them moved
  from `Engine`, `AccountDeviceSession` and `AccountDeviceRuntime` to `RatchetTreeCustody`, which each of the three lends
  with `ratchet_tree_custody()`. They have shorter names there, such as `attach_locators` for
  `attach_staged_ratchet_tree_locators`, and they fail with `EngineError`. `condemn_ratchet_tree_blob_by_commit`, which
  nothing called, is gone. On the session and the runtime, `set_ratchet_tree_custody_policy` needs the `test-support`
  feature (mdk#4936).
