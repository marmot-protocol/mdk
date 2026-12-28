use std::{env, fs, path::PathBuf};
fn main() {
    println!("cargo:rerun-if-env-changed=MDK");
    let root = PathBuf::from(env::var_os("MDK").expect("set MDK to the MDK checkout"));
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let module = root.join("crates/cgka-engine/src/convergence.rs");
    let types = root.join("crates/traits/src/engine.rs");
    for path in [&types, &module] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let source = fs::read_to_string(types).unwrap();
    let pos = source.find("pub enum CommitOrderingPriority {").unwrap();
    let first = source[..pos].rfind("#[derive(").unwrap();
    let last = pos + source[pos..].find("\n}").unwrap() + 2;
    fs::write(out.join("priority.rs"), &source[first..last]).unwrap();
    fs::write(
        out.join("module.rs"),
        format!("#[path = {module:?}] mod convergence;"),
    )
    .unwrap();
}
