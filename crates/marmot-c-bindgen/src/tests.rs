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
        Ok(()) => panic!("expected Generation error when library argument is missing"),
    };
    assert_eq!(
        exit_code_for_result(Err(RunError::Generation(err))),
        ExitCode::FAILURE
    );
}
