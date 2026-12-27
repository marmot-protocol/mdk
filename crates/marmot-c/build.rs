use std::process::Command;

fn main() {
    for input in [
        "build.rs",
        "src",
        "abi.json",
        "../marmot-c-bindgen/src",
        "../marmot-c-bindgen/Cargo.toml",
        "../marmot-uniffi/src",
        "../marmot-uniffi/Cargo.toml",
        "../marmot-uniffi-macros/src",
        "../marmot-uniffi-macros/Cargo.toml",
        "../../Cargo.lock",
        "../../Cargo.toml",
        "../../scripts/check_c_binding_parity.py",
        "../../scripts/c_record_parity.py",
    ] {
        println!("cargo::rerun-if-changed={input}");
    }
    println!("cargo::rerun-if-env-changed=MARMOT_C_PREBUILT_GENERATED_DIR");
    let python = if cfg!(windows) { "python" } else { "python3" };
    let status = Command::new(python)
        .args(["-B", "../../scripts/check_c_binding_parity.py", "--build"])
        .status()
        .expect("generating the C bindings requires Python 3");
    assert!(status.success(), "C binding generation failed: {status}");
}
