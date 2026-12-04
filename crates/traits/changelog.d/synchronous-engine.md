### Breaking changes

- `CgkaEngine` methods now return results directly. Remove `async` from implementations and `.await` from calls. `InboxSealer` and `TransportAdapter` remain asynchronous (mdk#3502).
