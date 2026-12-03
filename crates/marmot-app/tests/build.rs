//! Turns the features marmot-app was built with into
//! `cfg(marmot_app_feature = "...")`, so these tests gate on the library they
//! link rather than on this package's own features (see marmot-app's build.rs).

const FEATURES: [&str; 3] = [
    "test-policy-overrides",
    "otlp-export",
    "product-analytics-export",
];

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!(
        "cargo::rustc-check-cfg=cfg(marmot_app_feature, values({}))",
        FEATURES.map(|feature| format!("\"{feature}\"")).join(", ")
    );
    for feature in FEATURES {
        let key = feature.to_ascii_uppercase().replace('-', "_");
        println!("cargo::rerun-if-env-changed=DEP_MARMOT_APP_FEATURES_{key}");
        if std::env::var_os(format!("DEP_MARMOT_APP_FEATURES_{key}")).is_some() {
            println!("cargo::rustc-cfg=marmot_app_feature=\"{feature}\"");
        }
    }
}
