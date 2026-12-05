### Breaking changes

- `Engine` and `CgkaEngine` operations now return directly and need no async runtime. Remove `.await` from engine calls and `async` from implementations of `CgkaEngine`. Session networking and account-inbox signing remain asynchronous (mdk#3502).
