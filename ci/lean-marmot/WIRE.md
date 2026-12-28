# Experimental wire format

These are complete messages. The C boundary supplies the input length and returns the output length. There is no framing or version negotiation inside the message. Keep inputs at or below 65,536 bytes. A successful ABI call with a one-byte reply of `ee` (hex) means malformed input, including a trailing byte. API failures have separate nonzero return codes in the header.

* Integers are unsigned, eight bytes little-endian. Host usize fields are modeled as 64-bit.
* A boolean is one byte, 0 or 1. Priority 0 is privileged and 1 is ordinary.
* An optional value is 0 for none or 1 followed by its payload.
* Lists repeat 1 and an element, ending with 0. Variable byte strings are lists of individual bytes under this rule. The digest is exactly 32 raw bytes.
* IDs are opaque byte strings. To interoperate with MDK supply unique UTF-8 IDs. The Lean decoder does not validate UTF-8 or uniqueness. Sender and committer fields may contain any bytes.
* Products concatenate their fields in the order below. An outer test file may frame each message with a separate little-endian u32 size. That size is removed before calling the ABI.

| Record | Consecutive fields |
|---|---|
| Request | current tip, policy, list of branches |
| Policy | max rewind, quorum senders per epoch, quorum epochs, max override |
| Branch | ID, fork epoch, tip epoch, priority, committer, digest, list of witnesses |
| Witness | epoch, sender |
| Reply | policy valid, optional winner ID, optional runner ID, reason byte, list of rows, effects byte |
| Row | ID, eligible, valid depth, effective depth, quorum met, witness score |

The selector is a diagnostic primitive. It computes the raw result even if validation fails, matching independent calls to the Rust methods. An invalid policy never emits a persistence or signing request. The caller must enforce policy validity. Rows are in stable ID order. A runner exists only if a winner has an eligible competitor with a different ID.

| Reason | Meaning | Policy fixture label |
|---:|---|---|
| 0 | No comparison | — |
| 1 | Higher effective depth | effective_depth |
| 2 | Has quorum | quorum_tie |
| 3 | Higher capped witness score | witness_score_tie |
| 4 | Preferred priority | priority_tie |
| 5 | Lower committer | committer_tie |
| 6 | Lower digest | digest_tie |
| 7 | All six equal, last input wins | — |

Effects request persistence (bit 0) and signing (bit 1) of a valid selected decision. The base ABI only returns the plan. A host must choose how to realize these effects. This experiment provides neither MLS authentication nor a stable storage schema.

The proofs cover typed Lean requests and replies through ByteArray conversion, including complete consumption. They do not prove that native callers encode fields correctly, all byte sequences decode, arbitrary Lean values fit into the ABI, the compiler is correct, or the runtime has sufficient memory.
