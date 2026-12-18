# Native binding runtime

`marmot-ffi-runtime` provides Rust helpers for [Marmot C](../marmot-c/README.md).
It depends on Tokio and zeroize. It defines no C symbols, account types, or status numbers.
The binding implements `Status` to map runtime failures to its published codes.

Generated wrappers use [Boundary](src/abi.rs) to read borrowed inputs and clear outputs before
calling the client. The binding implements `InputStatus` for NULL and invalid UTF-8 errors.
A successful result transfers ownership to the caller only after the output passes validation.

Use [memory](src/memory.rs) for owned strings, arrays, and handles. The binding implements
`CFree` for each mirror that owns nested allocations. With `alloc-audit` enabled, all of
these allocations share one counter, including allocations on callback threads.

[Subscriptions](src/callbacks.rs) borrow a mirror for the duration of a callback. Clearing
the callback requests cancellation without waiting for a running call. The host must keep
its context alive until that call returns. [Blocking calls](src/blocking.rs) can reenter a
multithreaded runtime from one of its workers.

Run the ownership and callback tests through the C binding:

```sh
cargo test --locked -p marmot-c --features alloc-audit
```
