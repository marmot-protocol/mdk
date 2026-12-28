import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import runtime_hygiene  # noqa: E402


class RuntimeHygieneTest(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return root

    def test_flags_detached_spawns_in_production(self):
        root = self.tree({
            "crates/a/src/lib.rs": """
                use tokio::task::{JoinHandle, spawn_blocking};

                fn start() {
                    tokio::spawn(async move {});
                    tokio::task::spawn(async move {
                        let _ = (1 + 2);
                    });
                    tokio::task::spawn_blocking(|| 42);
                    ::tokio::spawn_local(async {});
                    tokio::runtime::Handle::current().spawn(async {});
                    Handle::current().spawn_blocking(|| 1);
                    spawn_blocking(|| 2);
                    let _ = tokio::spawn(async {});
                    _ = tokio::spawn(async {});
                    let _: JoinHandle<()> = tokio::task::spawn(async {});
                    drop(tokio::spawn(async {}));
                    std::mem::drop(tokio::task::spawn_blocking(|| ()));
                    #[expect(clippy::let_underscore_future, reason = "test")]
                    tokio::spawn(async {});
                }
            """,
        })
        violations = runtime_hygiene.check(root)
        self.assertEqual(len(violations), 13, violations)
        self.assertTrue(all(v.endswith("[detached-tokio-spawn]") for v in violations))

    def test_allows_owned_awaited_and_returned_spawns(self):
        root = self.tree({
            "crates/a/src/lib.rs": """
                use tokio::task::spawn_blocking;

                async fn run(tasks: &mut Vec<tokio::task::JoinHandle<()>>) -> tokio::task::JoinHandle<()> {
                    let handle = tokio::spawn(async {});
                    let _kept = tokio::task::spawn_blocking(|| 1);
                    let _direct = spawn_blocking(|| 1).await;
                    let _from_handle = Handle::current().spawn(async {});
                    tasks.push(tokio::spawn(async {}));
                    let opt = Some(tokio::spawn(async {}));
                    let _ = tokio::task::spawn_blocking(|| 2).await;
                    tokio::spawn(async {}).await.unwrap();
                    let abort = tokio::spawn(async {}).abort_handle();
                    let _ = (handle, _kept, _direct, _from_handle, opt, abort);
                    if false {
                        return tokio::spawn(async {});
                    }
                    let chosen = match 1 {
                        1 => tokio::spawn(async {}),
                        _ => tokio::task::spawn(async {}),
                    };
                    let _ = chosen;
                    let _: ();
                    let named = tokio::spawn(async {});
                    let _ = named;
                    // tokio::spawn(async {});
                    let _s = "tokio::spawn(async {});";
                    tokio::spawn(async {})
                }
            """,
        })
        self.assertEqual(runtime_hygiene.check(root), [])

    def test_flags_mem_forget_and_box_leak_in_production(self):
        root = self.tree({
            "crates/a/src/lib.rs": """
                use std::mem::forget;
                use core::mem::{self, forget as _f};
                use std::{fmt, mem::forget as _g};
                use std::{io, mem::{self, forget as _h}};

                fn bad(x: String) {
                    mem::forget(x.clone());
                    std::mem::forget(x.clone());
                    core::mem::forget::<Option<Vec<u8>>>(None);
                    let _s = Box::leak(x.clone().into_boxed_str());
                    let _t = std::boxed::Box::leak::<Option<Vec<u8>>>(Box::new(None));
                }
            """,
        })
        violations = runtime_hygiene.check(root)
        self.assertEqual(len(violations), 9, violations)
        self.assertTrue(all(v.endswith("[no-mem-forget-or-leak]") for v in violations))

    def test_ignores_comments_strings_custom_paths_and_cfg_test_imports(self):
        root = self.tree({
            "crates/a/src/lib.rs": """
                #[cfg(test)]
                use std::mem::forget;
                #[cfg(all(test, unix))]
                use tokio::task::spawn_blocking;

                fn ok() {
                    // std::mem::forget(x); Box::leak(b);
                    let _s = "std::mem::forget(x); Box::leak(b);";
                    let _ = my_mod::mem::forget(1);
                    let _ = my_mod::Box::leak(1);
                    let _ = my_tokio::spawn(1);
                    spawn_blocking(|| 1);
                }
            """,
        })
        self.assertEqual(runtime_hygiene.check(root), [])

    def test_excludes_tests_out_of_line_test_mods_benches_examples_harnesses_and_conformance_suite(self):
        root = self.tree({
            "crates/a/src/lib.rs": """
                #[cfg(test)]
                mod out_of_line;

                #[cfg(test)]
                mod tests {
                    fn helper() {
                        tokio::spawn(async {});
                        std::mem::forget(1);
                        let _ = Box::leak(Box::new(1));
                    }
                }

                #[test]
                fn direct_test() {
                    tokio::spawn(async {});
                    std::mem::forget(1);
                }
            """,
            "crates/a/src/out_of_line.rs": """
                pub fn helper() {
                    tokio::spawn(async {});
                    std::mem::forget(1);
                    let _ = Box::leak(Box::new(1));
                }
            """,
            "crates/a/tests/integration.rs": "fn t() { tokio::spawn(async {}); std::mem::forget(1); }\n",
            "crates/a/benches/bench.rs": "fn b() { tokio::spawn(async {}); std::mem::forget(1); }\n",
            "crates/a/examples/ex.rs": "fn e() { tokio::spawn(async {}); std::mem::forget(1); }\n",
            "crates/cgka-conformance-simulator/src/lib.rs": "fn s() { tokio::spawn(async {}); std::mem::forget(1); }\n",
            "crates/media-store/src/conformance.rs": "pub fn crash() { std::mem::forget(1); }\n",
        })
        self.assertEqual(runtime_hygiene.check(root), [])


if __name__ == "__main__":
    unittest.main()
