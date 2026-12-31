use super::*;

fn render(items: &str, owners: &Owners) -> Result<String> {
    let udl =
        format!(r#"namespace bindings {{}}; [Error] enum MarmotKitError {{ "Invalid" }}; {items}"#);
    let ci = ComponentInterface::from_webidl(&udl, "marmot_uniffi").unwrap();
    let (commands, types, subscriptions) = generate(&ci, owners)?;
    Ok(commands + &types + &subscriptions)
}

const PAGE: &str = r#"
    interface Marmot {
        [Throws=MarmotKitError] PageFfi page(string? after, u32 limit);
        [Async, Throws=MarmotKitError] PageFfi refresh(boolean force);
    };
    dictionary PageFfi { sequence<RowFfi> rows; string? cursor; };
    dictionary RowFfi { string label; u32? age; StateFfi state; };
    enum StateFfi { "Ready", "Unknown" };
"#;

#[test]
fn nested_fields_and_methods_follow_the_interface() {
    let owners = Owners::default();
    let before = render(PAGE, &owners).unwrap();
    assert!(before.contains("fn marmot_page(client: *const MarmotClient, after: *const c_char, limit: u32, out: *mut *mut MarmotPage)"));
    assert!(before.contains(
        "client.marmot.page(try_arg!(unsafe { crate::Abi::optional_str(after) }), limit)"
    ));
    assert!(
        before.contains("client.block_on(client.marmot.refresh(crate::memory::c_bool(force)))")
    );
    assert_eq!(before.matches("fn marmot_page_free(").count(), 1);
    assert!(!before.contains("marmot_row_free"));
    assert!(before.contains("pub rows: *mut MarmotRow"));
    assert!(before.contains("pub has_age: bool,"));
    assert!(before.contains("pub age: u32,"));
    assert!(before.contains("free_vec(*rows, *rows_len)"));
    assert!(before.contains("&[Self::Ready, Self::Unknown]"));
    let next = PAGE
        .replace("string label;", "boolean extra; string label;")
        .replace("u32 limit", "u64 limit")
        .replace(
            "interface Marmot {",
            "interface Marmot { [Throws=MarmotKitError] RowFfi first();",
        );
    let after = render(&next, &owners).unwrap();
    assert!(after.contains("pub extra: bool,\n        pub label: *mut ::std::ffi::c_char,"));
    assert!(after.contains("limit: u64"));
    assert!(
        after.contains("fn marmot_first(client: *const MarmotClient, out: *mut *mut MarmotRow)")
    );
    assert_eq!(after.matches("fn marmot_row_free(").count(), 1);
}

#[test]
fn nested_payloads_use_published_tag_order_and_existing_mirrors() {
    let udl = PAGE
        .replace(
            r#"enum StateFfi { "Ready", "Unknown" };"#,
            "[Enum] interface StateFfi { Ready(u64 count); Unknown(); };",
        )
        .replace(
            "StateFfi state;",
            "sequence<StateFfi> states; sequence<double> samples;",
        );
    let mut owners = Owners::default();
    owners
        .read_tags("MarmotState MARMOT_STATE_UNKNOWN MARMOT_STATE_READY")
        .unwrap();
    let generated = render(&udl, &owners).unwrap();
    assert!(
        generated
            .contains("pub enum MarmotState {\n    Unknown,\n    Ready {\n        count: u64,")
    );
    assert!(generated.contains("StateFfi::Ready { count } =>"));
    assert!(generated.contains("Self::Ready { count }"));
    owners
        .mirrors
        .insert("StateFfi".into(), "crate::manual::MarmotState".into());
    let text = render(&udl, &owners).unwrap();
    assert!(text.contains("pub states: *mut crate::manual::MarmotState"));
    assert!(text.contains("pub samples: *mut f64"));
    assert!(!text.contains("pub enum MarmotState"));
}

#[test]
fn optional_boolean_arrays_take_bytes_and_numeric_arrays_keep_their_width() {
    let output = render(
        "interface Marmot { void configure(sequence<boolean>? flags, sequence<u64>? ids); };",
        &Owners::default(),
    )
    .unwrap();
    assert!(output.contains("flags: *const u8, flags_len: usize, ids: *const u64, ids_len: usize"));
    assert!(output.contains("crate::Abi::optional_bool_array(flags, flags_len)"));
    assert!(output.contains("crate::Abi::opt_num_array(ids, ids_len)"));
}

#[test]
fn unsupported_input_names_its_method_and_parameter() {
    let error = render(
        &PAGE.replace("u32 limit", "sequence<sequence<u64>> filter"),
        &Owners::default(),
    )
    .unwrap_err();
    let diagnostic = format!("{error:#}");
    assert!(
        diagnostic.contains("Marmot::page: unsupported argument filter"),
        "{diagnostic}"
    );
}

#[test]
fn family_records_preserve_order_and_ownership_when_fields_change() {
    let mut owners = Owners::default();
    owners.read_abi("MarmotState MARMOT_STATE_READY MARMOT_STATE_UNKNOWN\n\nstruct pages marmot_uniffi::PageFfi marmot_owned_page_free marmot_page_list_free cursor:char rows:struct\n\
        struct pages marmot_uniffi::RecoveryWordsFfi - -").unwrap();
    let changed = PAGE.replace("RowFfi", "RecoveryWordsFfi").replace(
        "string label;",
        "string label; sequence<string> words; boolean? selected;",
    );
    let output = render(&changed, &owners).unwrap();
    assert!(output.contains("fn marmot_owned_page_free(ptr: *mut MarmotPage)"));
    assert!(output.contains("fn marmot_page_list_free(list: *mut MarmotPageList)"));
    assert!(
        output.find("pub cursor: *mut ::std::ffi::c_char,").unwrap()
            < output
                .find("pub rows: *mut crate::types::pages::MarmotRecoveryWords")
                .unwrap()
    );
    assert!(output.contains("free_secret_c_strings(*words, *words_len)"));
    assert!(output.contains("pub has_selected: bool,"));
    assert!(output.contains("Free with `marmot_owned_page_free`"));
    assert!(!output.contains("marmot_recovery_words_free"));
    assert!(!output.contains("marmot_page_free"));
}

#[test]
fn layout_reader_preserves_escaped_columns_and_uses_integer_inputs() {
    let mut owners = Owners::default();
    owners.read_abi("MarmotState MARMOT_STATE_READY MARMOT_STATE_UNKNOWN\n\nstruct pages marmot_uniffi::ProductEventFfi - - operator_:char\n\
        enum pages marmot_uniffi::StateFfi - -").unwrap();
    let udl = PAGE.replace("RowFfi", "ProductEventFfi").replace(
        "string label; u32? age;",
        "boolean enabled; string operator;",
    );
    let ci = ComponentInterface::from_webidl(
        &format!(r#"namespace bindings {{}}; [Error] enum MarmotKitError {{ "Invalid" }}; {udl}"#),
        "marmot_uniffi",
    )
    .unwrap();
    let (_, output, _) = generate(&ci, &owners).unwrap();
    assert!(
        output
            .find("pub operator: *mut ::std::ffi::c_char")
            .unwrap()
            < output.find("pub enabled: u8").unwrap()
    );
    assert!(output.contains("pub state: u32"));
    let mut reader = String::new();
    inputs::reader(
        &mut reader,
        &ci,
        &owners,
        "ProductEventFfi",
        "MarmotProductEvent",
    )
    .unwrap();
    assert!(reader.contains("c_bool(self.enabled)"));
    assert!(reader.contains("::from_c(self.state)?"));
}

#[test]
fn flattened_target_follows_published_columns_before_new_fields() {
    let mut owners = Owners::default();
    owners.read_abi("MarmotState MARMOT_STATE_READY MARMOT_STATE_UNKNOWN\n\nstruct pages marmot_uniffi::RetainedAttachmentSummaryFfi - - label:char cursor:char").unwrap();
    let items = PAGE
        .replace("PageFfi", "RetainedAttachmentSummaryFfi")
        .replace(
            "sequence<RowFfi> rows; string? cursor;",
            "u32 count; string? cursor; RowFfi target;",
        )
        .replace(
            "string label; u32? age; StateFfi state;",
            "u64 index; string label;",
        );
    let output = render(&items, &owners).unwrap();
    let (_, summary) = output
        .split_once("pub struct MarmotRetainedAttachmentSummary {")
        .unwrap();
    let (fields, _) = summary.split_once('}').unwrap();
    let columns: Vec<_> = fields
        .lines()
        .filter_map(|line| {
            let field = line.trim().strip_prefix("pub ")?;
            Some(field.split_once(':').unwrap().0)
        })
        .collect();
    assert_eq!(columns, ["label", "cursor", "count", "index"]);
}

#[test]
fn flattened_target_rejects_an_ambiguous_member() {
    let mut owners = Owners::default();
    owners.read_abi("MarmotState MARMOT_STATE_READY MARMOT_STATE_UNKNOWN\n\nstruct pages marmot_uniffi::RetainedAttachmentSummaryFfi - -").unwrap();
    for (outer, key) in [
        ("RowFfi target; string? cursor;", "cursor"),
        ("RowFfi target; u32? age;", "has_age"),
        ("sequence<string> rows; RowFfi target;", "rows_len"),
        ("RowFfi target; bytes data;", "data_len"),
    ] {
        let items = PAGE
            .replace("PageFfi", "RetainedAttachmentSummaryFfi")
            .replace("sequence<RowFfi> rows; string? cursor;", outer)
            .replace(
                "string label; u32? age; StateFfi state;",
                &format!("string {key};"),
            );
        let error = render(&items, &owners).unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("duplicate flattened field {key}")),
            "{error:#}"
        );
    }
}

#[test]
fn borrowed_fields_follow_the_metadata_in_both_directions() {
    let mut owners = Owners::default();
    owners.read_abi("MarmotState MARMOT_STATE_READY MARMOT_STATE_UNKNOWN\n\nstruct pages marmot_uniffi::UserProfileMetadataFfi - -").unwrap();
    let input = PAGE.replace("RowFfi", "UserProfileMetadataFfi").replace(
        "u32? age; StateFfi state;",
        "boolean selected; string? nickname;",
    );
    let output = render(&input, &owners).unwrap();
    assert!(output.contains("pub selected: u8"));
    assert!(output.contains("label: crate::memory::owned_c_string(value.label),"));
    assert!(output.contains("selected: u8::from(value.selected),"));
    assert!(output.contains("nickname: crate::memory::owned_opt_c_string(value.nickname),"));
    assert!(output.contains("selected: crate::memory::c_bool(self.selected)"));
    assert!(output.contains("label: unsafe { crate::Abi::required_str(self.label) }?"));
    assert!(output.contains("nickname: unsafe { crate::Abi::optional_str(self.nickname) }?"));
}

#[test]
fn optional_enum_layout_is_a_field_policy() {
    let mut owners = Owners::default();
    owners.read_abi("MarmotState MARMOT_STATE_READY MARMOT_STATE_UNKNOWN\n\nstruct pages marmot_uniffi::RowFfi - - has_state:bool state:MarmotState fallback:enum\n\
        enum pages marmot_uniffi::StateFfi - -").unwrap();
    let udl = PAGE.replace("StateFfi state;", "StateFfi? state; StateFfi? fallback;");
    let output = render(&udl, &owners).unwrap();
    assert!(output.contains("pub has_state: bool,"));
    assert!(output.contains("pub state: crate::types::pages::MarmotState,"));
    assert!(output.contains("pub fallback: *mut crate::types::pages::MarmotState,"));
}

#[test]
fn stale_or_ambiguous_exceptions_fail_generation() {
    let mut owners = Owners::default();
    let abi = "MarmotState MARMOT_STATE_READY MARMOT_STATE_UNKNOWN\n\nstruct pages marmot_uniffi::RecoveryWordsFfi - -";
    owners.read_abi(abi).unwrap();
    let page = PAGE.replace("RowFfi", "RecoveryWordsFfi");
    for (field, reason) in [
        ("label", "unknown field words"),
        ("words", "invalid policy secret"),
    ] {
        let error = render(&page.replace("label", field), &owners).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("RecoveryWordsFfi") && message.contains(reason),
            "{message}"
        );
    }
    let error = Owners::default()
        .read_abi(&format!("{abi} words:char words:char"))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("duplicate published field words")
    );
}

#[test]
fn existing_mirror_owns_its_layout_and_free() {
    let mut owners = Owners::default();
    let page = String::from("crate::pages::MarmotPage");
    owners.mirrors.insert("PageFfi".into(), page.clone());
    owners.frees.insert(page, "marmot_owned_page_free".into());
    owners.methods.insert("page".into());
    let text = render(PAGE, &owners).unwrap();
    assert!(text.contains("Free with `marmot_owned_page_free`"));
    assert!(!text.contains("pub struct MarmotPage {"));
    assert!(!text.contains("fn marmot_page("));
    assert!(!text.contains("marmot_page_free"));
    owners.frees.clear();
    let text = render(PAGE, &owners).unwrap();
    assert_eq!(
        text.matches("fn marmot_page_free(ptr: *mut crate::pages::MarmotPage)")
            .count(),
        1
    );
}

#[test]
fn infallible_inputs_and_list_results_follow_the_signature() {
    let changed = PAGE
        .replace(
            "string label; u32? age; StateFfi state;",
            "string label; boolean pinned;",
        )
        .replace(
            "[Throws=MarmotKitError] PageFfi page(string? after, u32 limit);",
            "sequence<RowFfi> page(RowFfi filter, sequence<string> tags, u64? limit);",
        );
    let output = render(&changed, &Owners::default()).unwrap();
    assert!(output.contains("fn marmot_row_list_free(list: *mut MarmotRowList)"));
    assert!(output.contains("pinned: crate::memory::c_bool(self.pinned)"));
    assert!(output.contains("fn marmot_page(client: *const MarmotClient, filter: *const MarmotRow, tags: *const *const c_char, tags_len: usize, has_limit: u8, limit: u64, out: *mut *mut MarmotRowList)"));
    assert!(output.contains(
        "Ok(client.marmot.page(\
         try_arg!(unsafe { crate::Abi::borrowed(filter).and_then(|v| v.to_ffi()) }), \
         try_arg!(unsafe { crate::Abi::str_array(tags, tags_len) }), \
         crate::memory::c_bool(has_limit).then_some(limit)))"
    ));
    assert!(!output.contains("marmot_row_free"));
}

#[test]
fn existing_record_gains_one_owned_list_without_a_second_layout() {
    let mut owners = Owners::default();
    owners
        .read_abi(
            "MarmotState MARMOT_STATE_UNKNOWN MARMOT_STATE_READY\n\n\
        struct pages marmot_uniffi::PageFfi marmot_page_free -\n\
        struct pages marmot_uniffi::RowFfi - -\n\
        enum pages marmot_uniffi::StateFfi - -",
        )
        .unwrap();
    let text = render(
        &PAGE.replace("PageFfi page(", "sequence<PageFfi> page("),
        &owners,
    )
    .unwrap();
    assert_eq!(text.matches("pub struct MarmotPage {").count(), 1);
    assert!(text.contains("pub rows: *mut crate::types::pages::MarmotRow"));
    assert!(text.contains("&[Self::Unknown, Self::Ready]"));
    assert!(text.contains("fn marmot_page_free(ptr: *mut MarmotPage)"));
    assert_eq!(text.matches("fn marmot_page_list_free(").count(), 1);
    assert!(text.contains("Free with `marmot_page_list_free`"));
    assert!(text.contains("out: *mut *mut crate::types::pages::MarmotPageList"));
    assert!(text.contains("From<Vec<PageFfi>> for MarmotPageList"));
}

#[test]
fn type_modules_reject_reserved_names_and_colliding_routes() {
    let abi = "MarmotState MARMOT_STATE_READY\n\nstruct directory_search marmot_uniffi::RowFfi - -";
    let mut owners = Owners::default();
    owners.read_abi(abi).unwrap();
    let modules = syn::parse_file(&render(PAGE, &owners).unwrap()).unwrap();
    let types = modules
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Mod(m)
                if m.ident == "types" && matches!(m.vis, syn::Visibility::Public(_)) =>
            {
                m.content.as_ref()
            }
            _ => None,
        })
        .unwrap();
    assert!(types.1.iter().any(|item| matches!(item, syn::Item::Mod(m) if m.ident == "directory" && matches!(m.vis, syn::Visibility::Public(_)))));
    for (name, reason) in [
        ("directory", "two families for directory"),
        ("layouts", "invalid C type module layouts"),
        ("mod", "invalid C type module mod"),
        ("not-rust", "invalid C type module not-rust"),
    ] {
        let mut owners = Owners::default();
        let error = owners
            .read_abi(&format!("{abi}\nstruct {name} marmot_uniffi::PageFfi - -"))
            .and_then(|_| render(PAGE, &owners))
            .unwrap_err();
        assert_eq!(error.to_string(), reason);
    }
}

#[test]
fn subscription_discovers_item_ownership_and_read_contract() {
    let stream = r#"
        interface Marmot { [Async, Throws=MarmotKitError] FeedSubscription subscribe_feed(string account); };
        interface FeedSubscription {
            FeedItemFfi? snapshot();
            [Async] FeedItemFfi? next();
            void cancel();
        };
        dictionary FeedItemFfi { string body; };
    "#;
    let output = render(stream, &Owners::default()).unwrap();
    assert!(output.contains("marmot_subscribe_feed(client: *const MarmotClient, account: *const c_char, out_sub: *mut *mut MarmotFeedSubscription"));
    assert!(output.contains("fn marmot_feed_item_free("));
    assert!(output.contains("callback:MarmotFeedCallback, user_data:*mut c_void"));
    assert!(output.contains("block_next(timeout_ms, sub.inner.next())"));
    let update = render(
        &stream.replace("next()", "next_update()"),
        &Owners::default(),
    )
    .unwrap();
    assert!(update.contains("fn marmot_feed_subscription_next(sub: *const MarmotFeedSubscription, timeout_ms: u32, out: *mut *mut"));
    assert!(update.contains("block_next(timeout_ms, sub.inner.next_update())"));
    assert!(update.contains("inner.next_update().await"));
    assert!(output.contains("deliver_record(result, out)"));
    assert!(output.contains("sub.inner.cancel()"));
    let fallible = stream.replace("[Async]", "[Async, Throws=MarmotKitError]");
    let output = render(&fallible, &Owners::default()).unwrap();
    assert!(!output.contains("marmot_feed_subscription_set_callback"));
    assert!(output.contains("block_fallible(timeout_ms, sub.inner.next())"));
    assert!(
        output.contains("let Some(item) = sub.inner.snapshot() else {return MarmotStatus::Closed;")
    );
    let invalid = stream.replace("FeedItemFfi? next()", "FeedItemFfi next()");
    let error = render(&invalid, &Owners::default()).unwrap_err();
    assert!(format!("{error:#}").contains("FeedSubscription::next must return an optional item"));
}

#[test]
fn opaque_cursor_requires_an_owning_record() {
    let items = r#"
        interface Marmot {
            [Throws=MarmotKitError] PageFfi page(AttachmentHistoryCursor? after);
        };
        interface AttachmentHistoryCursor {};
        dictionary PageFfi { AttachmentHistoryCursor? next_cursor; };
    "#;
    let owners = Owners::default();
    let page = render(items, &owners).unwrap();
    assert!(page.contains("after: *const crate::handles::MarmotAttachmentHistoryCursor"));
    assert!(page.contains("pub next_cursor: *mut crate::handles::MarmotAttachmentHistoryCursor"));
    let standalone = items.replace("PageFfi page", "AttachmentHistoryCursor page");
    let err = render(&standalone, &owners).unwrap_err();
    assert!(format!("{err:#}").contains("AttachmentHistoryCursor has no standalone C owner"));
}

#[test]
fn control_progress_rejects_owned_fields_in_caller_storage() {
    let ci = ComponentInterface::from_webidl(
        r#"
        namespace bindings {};
        interface EmojiSetInstallControlFfi {
            constructor();
            EmojiSetInstallProgressFfi progress();
        };
        dictionary EmojiSetInstallProgressFfi { u32 completed_emoji; string label; };
    "#,
        "marmot_uniffi",
    )
    .unwrap();
    let err = handles::emit_control(
        &ci,
        &Owners::default(),
        "EmojiSetInstallControlFfi",
        &mut String::new(),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("progress must contain only scalars"),
        "{err:#}"
    );
}

#[test]
fn published_filter_keeps_its_borrowed_reader() {
    let udl = "interface Marmot { void search(FilterFfi filter); }; dictionary FilterFfi { string query; boolean pinned; };";
    let mut owners = Owners::default();
    owners.read_abi("MarmotState MARMOT_STATE_READY\n\nstruct search marmot_uniffi::conversions::FilterFfi - - query:char pinned:uint8_t").unwrap();
    let output = render(udl, &owners).unwrap();
    assert!(output.contains("filter: *const crate::types::search::MarmotFilter"));
    assert!(output.contains("unsafe fn to_ffi(&self) -> Result<FilterFfi, crate::MarmotStatus>"));
    assert!(output.contains("pinned: crate::memory::c_bool(self.pinned)"));
    assert!(output.contains("query: unsafe { crate::Abi::required_str(self.query) }?"));
}

#[test]
fn unreadable_library_metadata_maps_to_distinct_exit_code() {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let err = match run_with_args([manifest]) {
        Err(RunError::MetadataUnusable(err)) => err,
        Err(RunError::Generation(err)) => {
            panic!("expected MetadataUnusable, got Generation: {err:#}")
        }
        Err(RunError::SurfaceFallback(reason)) => {
            panic!("expected MetadataUnusable, got SurfaceFallback: {reason}")
        }
        Ok(()) => panic!("expected MetadataUnusable for non-library input"),
    };
    assert_eq!(
        exit_code_for_result(Err(RunError::MetadataUnusable(err))),
        ExitCode::from(METADATA_UNUSABLE_EXIT_CODE)
    );
}

#[test]
fn missing_library_argument_maps_to_ordinary_generation_failure() {
    let err = match run_with_args(std::iter::empty::<&str>()) {
        Err(RunError::Generation(err)) => err,
        Err(RunError::MetadataUnusable(err)) => {
            panic!("expected Generation, got MetadataUnusable: {err:#}")
        }
        Err(RunError::SurfaceFallback(reason)) => {
            panic!("expected Generation, got SurfaceFallback: {reason}")
        }
        Ok(()) => panic!("expected Generation error when library argument is missing"),
    };
    assert_eq!(
        exit_code_for_result(Err(RunError::Generation(err))),
        ExitCode::FAILURE
    );
}

#[test]
fn extract_surface_proves_self_containment_and_falls_back_on_external_or_dynamic_inputs() {
    type FileList<'a> = &'a [(&'a str, &'a str)];
    type FallbackCase<'a> = (&'a str, FileList<'a>, &'a str);

    let to_map = |files: FileList<'_>| -> BTreeMap<std::path::PathBuf, String> {
        files
            .iter()
            .map(|(rel, body)| (std::path::PathBuf::from(rel), (*body).to_owned()))
            .collect()
    };

    // Valid self-contained mini crate with submodules, pub use, defaults, and foreign trait.
    let valid = to_map(&[
        (
            "lib.rs",
            r#"
            use std::sync::Arc;
            use marmot_app::MarmotApp;
            pub use marmot_app::SOME_CONST;
            mod types;
            pub use types::ItemFfi;
            uniffi::setup_scaffolding!();
            #[derive(uniffi::Error)]
            pub enum MyError { Bad { msg: String } }
            #[uniffi::export(with_foreign)]
            pub trait MyTrait: Send + Sync {
                fn call(&self, x: String) -> Result<bool, MyError>;
            }
            #[derive(uniffi::Object)]
            pub struct Marmot { inner: MarmotApp }
            #[marmot_uniffi_macros::on_tokio_runtime]
            #[uniffi::export]
            impl Marmot {
                pub async fn get(&self, s: Arc<dyn MyTrait>) -> Result<Option<ItemFfi>, MyError> {
                    let _ = &self.inner;
                    todo!()
                }
            }
            "#,
        ),
        (
            "types.rs",
            r#"
            macro_rules! non_uniffi { ($t:ty) => { impl Copy for $t {} }; }
            #[derive(Clone, uniffi::Record)]
            pub struct ItemFfi {
                #[uniffi(default = false)]
                pub flag: bool,
                pub label: String,
            }
            non_uniffi!(u8);
            "#,
        ),
    ]);
    let extracted = surface::extract_surface_from_files(&valid).unwrap_or_else(|e| match e {
        surface::SurfaceError::Fallback(r) => panic!("unexpected fallback: {r}"),
        surface::SurfaceError::Io(e) => panic!("io error: {e:#}"),
    });
    assert!(extracted.contains("uniffi::setup_scaffolding!();"));
    assert!(extracted.contains("pub struct Marmot;"));
    assert!(extracted.contains("pub mod types {"));
    assert!(extracted.contains("pub flag: bool,"));
    assert!(extracted.contains("dyn crate::MyTrait"));
    assert!(!extracted.contains("MarmotApp"));

    // Fallback cases: every hazardous construct must fail closed with SurfaceFallback (exit 4).
    let fallback_cases: &[FallbackCase<'_>] = &[
        (
            "external_type_import",
            &[(
                "lib.rs",
                "use marmot_app::TransitiveAlias;\nuniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: TransitiveAlias }\n",
            )],
            "externally imported type",
        ),
        (
            "external_qualified_type",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: marmot_app::TransitiveAlias }\n",
            )],
            "external qualified type",
        ),
        (
            "local_type_alias",
            &[(
                "lib.rs",
                "type LocalAlias = marmot_app::Id;\nuniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: LocalAlias }\n",
            )],
            "local non-UniFFI type or alias",
        ),
        (
            "external_glob_shadowing_prelude",
            &[(
                "lib.rs",
                "use marmot_app::*;\nuniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub s: String }\n",
            )],
            "unresolved or external type",
        ),
        (
            "pub_use_external_shadow_via_internal_glob",
            &[
                (
                    "lib.rs",
                    "mod reexp; use reexp::*; uniffi::setup_scaffolding!();\n\
                     #[derive(uniffi::Record)] pub struct R { pub s: String }\n",
                ),
                ("reexp.rs", "pub use marmot_app::String;\n"),
            ],
            "re-exported name `String` via glob",
        ),
        (
            "macro_rules_mentioning_uniffi",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 macro_rules! gen_rec { ($n:ident) => { #[derive(uniffi::Record)] pub struct $n { pub x: u32 } }; }\n\
                 gen_rec!(R);\n",
            )],
            "mentions uniffi",
        ),
        (
            "unknown_module_macro",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\nsome_crate::define_records!();\n",
            )],
            "unsupported module-level macro",
        ),
        (
            "cfg_on_uniffi_item",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[cfg(feature = \"extra\")] #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "non-test #[cfg",
        ),
        (
            "cfg_attr_uniffi_on_struct",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[cfg_attr(all(), derive(uniffi::Record))] pub struct R { pub x: u32 }\n",
            )],
            "referencing uniffi",
        ),
        (
            "non_literal_default",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { #[uniffi(default = marmot_app::DEF)] pub x: u32 }\n",
            )],
            "non-literal UniFFI default",
        ),
        (
            "build_rs_present",
            &[
                ("build.rs", "fn main() {}\n"),
                ("lib.rs", "uniffi::setup_scaffolding!();\n"),
            ],
            "build.rs",
        ),
        (
            "udl_file_present",
            &[
                ("api.udl", "namespace api {};\n"),
                ("lib.rs", "uniffi::setup_scaffolding!();\n"),
            ],
            "UDL file",
        ),
        (
            "nested_uniffi_in_fn_body",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 fn helper() { #[derive(uniffi::Record)] pub struct Hidden { pub x: u32 } }\n",
            )],
            "nested item in function body",
        ),
        (
            "passthrough_macro_tt",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Object)] pub struct Marmot;\n\
                 macro_rules! family { ($($t:tt)*) => { $($t)* }; }\n\
                 family! { #[uniffi::export] impl Marmot { pub fn x(&self) {} } }\n",
            )],
            "forwards items/tt/meta",
        ),
        (
            "passthrough_macro_item",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Object)] pub struct Marmot;\n\
                 macro_rules! forward { ($i:item) => { $i }; }\n\
                 forward!(#[uniffi::export] impl Marmot { pub fn x(&self) {} });\n",
            )],
            "forwards items/tt/meta",
        ),
        (
            "safe_macro_invoked_with_uniffi_tokens",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 macro_rules! safe_m { ($x:ident) => {}; }\n\
                 safe_m!(uniffi);\n",
            )],
            "contains uniffi tokens or attributes",
        ),
        (
            "imported_uniffi_export_attr",
            &[(
                "lib.rs",
                "use uniffi::export;\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Object)] pub struct Marmot;\n\
                 #[export] impl Marmot { pub fn x(&self) {} }\n",
            )],
            "direct import from `uniffi`",
        ),
        (
            "imported_uniffi_record_derive",
            &[(
                "lib.rs",
                "use uniffi::Record;\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(Record)] pub struct R { pub x: u32 }\n",
            )],
            "direct import from `uniffi`",
        ),
        (
            "extern_crate_uniffi_alias",
            &[(
                "lib.rs",
                "extern crate uniffi as u;\n\
                 u::setup_scaffolding!();\n",
            )],
            "non-test extern crate",
        ),
        (
            "unknown_attr_macro_on_skipped_impl",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Object)] pub struct Marmot;\n\
                 #[custom_export_macro] impl Marmot { pub fn x(&self) {} }\n",
            )],
            "unknown attribute macro",
        ),
        (
            "unknown_derive_on_skipped_struct",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[derive(CustomRecordMacro)] pub struct Hidden { pub x: u32 }\n",
            )],
            "unsupported derive",
        ),
        (
            "primitive_shadowed_by_internal_rename",
            &[
                (
                    "lib.rs",
                    "mod types; use types::Counter as u32;\n\
                     uniffi::setup_scaffolding!();\n\
                     #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
                ),
                ("types.rs", "pub type Counter = u64;\n"),
            ],
            "does not resolve to a local UniFFI type",
        ),
        (
            "primitive_shadowed_by_internal_glob_type_alias",
            &[
                (
                    "lib.rs",
                    "mod types; use types::*;\n\
                     uniffi::setup_scaffolding!();\n\
                     #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
                ),
                ("types.rs", "pub type u32 = u64;\n"),
            ],
            "re-exported name `u32` via glob",
        ),
        (
            "primitive_shadowed_by_external_glob",
            &[(
                "lib.rs",
                "use marmot_app::*;\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "unresolved or external type `u32`",
        ),
        // Arbiter regression 1: macro_rules! expanding to `mod $name;` to introduce an
        // exported submodule (even using imported `#[export]`).
        (
            "macro_rules_expanding_to_mod",
            &[
                (
                    "lib.rs",
                    "uniffi::setup_scaffolding!();\n\
                     #[derive(uniffi::Object)] pub struct Marmot;\n\
                     macro_rules! commands { ($name:ident) => { mod $name; }; }\n\
                     commands!(extra);\n",
                ),
                (
                    "extra.rs",
                    "use crate::Marmot;\nuse uniffi::export;\n\
                     #[export] impl Marmot { pub fn hidden_cmd(&self) {} }\n",
                ),
            ],
            "expands to `mod`",
        ),
        // Arbiter regression 2: `pub use std::primitive::u64 as u32;` imported via glob.
        (
            "std_primitive_rename_via_glob",
            &[(
                "lib.rs",
                "mod widths { pub use std::primitive::u64 as u32; }\n\
                 use widths::*;\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "primitive module import",
        ),
        // Arbiter regression 2a: renamed std item re-exported via glob shadowing a primitive.
        (
            "std_rename_shadowing_primitive_via_glob",
            &[(
                "lib.rs",
                "mod widths { pub use std::string::String as u32; }\n\
                 use widths::*;\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "re-exported name `u32` via glob",
        ),
        // Arbiter regression 2b: restricted-visibility re-export shadowing via glob.
        (
            "restricted_visibility_reexport_via_glob",
            &[(
                "lib.rs",
                "mod widths { pub(super) use marmot_app::u32; }\n\
                 use widths::*;\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "re-exported name `u32` via glob",
        ),
        // Arbiter regression 2c: `use super::*;` inheriting parent private non-UniFFI shadow.
        (
            "super_glob_inherits_parent_private_shadow",
            &[(
                "lib.rs",
                "use marmot_app::u32;\n\
                 uniffi::setup_scaffolding!();\n\
                 mod child {\n\
                     use super::*;\n\
                     #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n\
                 }\n",
            )],
            "ancestor private external or non-UniFFI name `u32` via glob",
        ),
        // Arbiter regression 3: file-level inner `#![cfg(...)]` and `#![cfg_attr(...)]`.
        (
            "file_level_inner_cfg",
            &[(
                "lib.rs",
                "#![cfg(feature = \"extra\")]\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "unsupported file-level inner attribute `#![cfg]`",
        ),
        (
            "file_level_inner_cfg_attr",
            &[(
                "lib.rs",
                "#![cfg_attr(all(), allow(dead_code))]\n\
                 uniffi::setup_scaffolding!();\n\
                 #[derive(uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "unsupported file-level inner attribute `#![cfg_attr]`",
        ),
        // Arbiter regression 4: arbitrary extra derive on a recognized UniFFI item.
        (
            "arbitrary_extra_derive_on_uniffi_record",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 #[derive(CustomMacro, uniffi::Record)] pub struct R { pub x: u32 }\n",
            )],
            "unsupported derive `#[derive(CustomMacro)]`",
        ),
        // Additional defense-in-depth regressions: const block item, meta metavar, `#` in macro invocation.
        (
            "nested_uniffi_inside_const_block",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 const _: () = { #[derive(uniffi::Record)] pub struct Hidden { pub x: u32 } };\n",
            )],
            "nested item in function body",
        ),
        (
            "macro_rules_meta_metavar",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 macro_rules! wrap_attr { ($m:meta, $t:ty) => { #[$m] impl Copy for $t {} }; }\n\
                 wrap_attr!(allow(dead_code), u8);\n",
            )],
            "forwards items/tt/meta",
        ),
        (
            "safe_macro_invoked_with_hash_attr_tokens",
            &[(
                "lib.rs",
                "uniffi::setup_scaffolding!();\n\
                 macro_rules! safe_m { ($x:expr) => {}; }\n\
                 safe_m!(#[allow(dead_code)] 1);\n",
            )],
            "contains uniffi tokens or attributes",
        ),
    ];

    for (name, files, expected_substr) in fallback_cases {
        let res = surface::extract_surface_from_files(&to_map(files));
        match res {
            Err(surface::SurfaceError::Fallback(reason)) => {
                assert!(
                    reason.contains(expected_substr),
                    "case {name}: expected `{expected_substr}` in `{reason}`"
                );
                assert_eq!(
                    exit_code_for_result(Err(RunError::SurfaceFallback(reason))),
                    ExitCode::from(SURFACE_FALLBACK_EXIT_CODE)
                );
            }
            Err(surface::SurfaceError::Io(err)) => panic!("case {name}: unexpected Io: {err:#}"),
            Ok(_) => panic!("case {name}: expected SurfaceFallback, succeeded"),
        }
    }
}
