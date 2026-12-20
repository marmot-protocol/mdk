#!/usr/bin/env python3
"""Command and record drift at the C boundary."""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_c_binding_parity as parity
from c_record_parity import parity_errors, record_fields


class Publication(unittest.TestCase):
    def test_interrupted_generation_exposes_only_published_modules(self):
        out = Path(self.enterContext(TemporaryDirectory())) / "src"
        published = out / parity.OUTPUTS[0]
        published.parent.mkdir(parents=True)
        published.write_text("fn previous() {}")

        def interrupted():
            yield b"fn pending() {}"
            self.assertEqual(list(parity.sources(out)), [(published, "fn previous() {}")])
            raise InterruptedError

        with self.assertRaises(InterruptedError):
            parity._publish(out, interrupted())
        self.assertEqual(published.read_text(), "fn previous() {}")


class HandleCoverage(unittest.TestCase):
    def test_test_only_reads_do_not_cover_a_handle_method(self):
        with TemporaryDirectory() as directory, patch.object(parity, "C_SRC", Path(directory)):
            (Path(directory) / "generated.rs").write_text("fn review() { session.review_permissions(); }")
            (Path(directory) / "tests.rs").write_text("fn inspect() { session.permissions(); }")
            covered = parity.subscription_coverage()
        self.assertIn("review_permissions", covered)
        self.assertNotIn("permissions", covered)

    def test_generated_command_and_handwritten_helpers_share_coverage(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        generated = root / "out" / "src"
        generated.mkdir(parents=True)
        (generated / "generated.rs").write_text('pub unsafe extern "C" fn marmot_refresh() { client.marmot.refresh(); }')
        (root / "src").mkdir()
        (root / "src/lib.rs").write_text('pub unsafe extern "C" fn marmot_close() { client.marmot.close(); }')
        with patch.object(parity, "C_SRC", root / "src"):
            self.assertEqual(parity.c_coverage(generated), {"refresh", "close"})

    def test_other_instance_constructor_cannot_cover_missing_handle(self):
        with (
            patch.object(parity, "uniffi_exports", return_value={
                "MissingHandle::new": "media.rs",
            }),
            patch.object(parity, "c_coverage", return_value=set()),
            patch.object(parity, "_c_source", return_value="other.new();OtherHandle::new();"),
            patch.object(parity, "DELIBERATELY_UNEXPORTED", {}),
            redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(parity.check(Path(self.enterContext(TemporaryDirectory())), False), 1)
        self.assertIn("MissingHandle::new", errors.getvalue())


class RecordParity(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.ffi = Path(directory.name) / "uniffi"
        self.c = Path(directory.name) / "c"
        self.ffi.mkdir()
        (self.c / "commands").mkdir(parents=True)

    def errors(self, rust, c):
        (self.ffi / "types.rs").write_text(rust)
        (self.c / "commands" / "generated.rs").write_text(c)
        return "\n".join(parity_errors(record_fields(self.ffi), self.c))

    def test_record_named_list_is_not_an_owned_sequence(self):
        (self.ffi / "emoji.rs").write_text("pub struct EmojiFfi {} pub struct EmojiListFfi {}")
        (self.c.parent / "abi.json").write_text(json.dumps({
            "types": {
                "MarmotState": "typedef enum MarmotState { MARMOT_STATE_READY } MarmotState;",
                "MarmotEmoji": "typedef struct MarmotEmoji { char *name; } MarmotEmoji;",
                "MarmotEmojiList": "typedef struct MarmotEmojiList { char *id; } MarmotEmojiList;",
            },
            "functions": {"marmot_emoji_list_free": "void marmot_emoji_list_free(struct MarmotEmojiList *ptr);"},
        }))
        with patch.object(parity, "C_SRC", self.c), patch.object(parity, "UNIFFI_SRC", self.ffi):
            rows = {name: (root, items) for _, _, name, root, items, *_ in (
                line.split() for line in parity.published_abi().split("\n\n")[1].splitlines()
            )}
        self.assertEqual(rows["marmot_uniffi::EmojiFfi"], ("-", "-"))
        self.assertEqual(rows["marmot_uniffi::EmojiListFfi"], ("marmot_emoji_list_free", "-"))

    def test_internal_calls_do_not_own_exports(self):
        (self.c / "lib.rs").write_text('''
            pub unsafe extern "C" fn marmot_refresh() {
                client.marmot.clear();
                client.marmot.refresh();
            }
            pub unsafe extern "C" fn marmot_start_direct_chat() {
                client.block_on(client.marmot.start_direct_conversation());
            }
            pub unsafe extern "C" fn marmot_unreact_matching() {
                client.marmot.unreact_from_message();
            }
        ''')
        with patch.object(parity, "C_SRC", self.c):
            self.assertEqual(parity.c_coverage(), {"refresh", "start_direct_conversation"})

    def test_listing_includes_unwrapped_methods_with_unsupported_results(self):
        (self.c / "types.rs").write_text("""#[repr(C)] pub struct MarmotRow { pub label: *mut c_char }
            impl From<RowFfi> for MarmotRow { fn from(v: RowFfi) -> Self { Self { label: owned_c_string(v.label) } } }""")
        (self.ffi / "api.rs").write_text("""
            #[derive(uniffi::Record)]
            pub struct RowFfi { pub label: String }
            #[uniffi::export]
            impl Marmot {
                pub async fn refresh(&self) -> Result<(), MarmotKitError> {}
            }
        """)
        with (
            patch.multiple(parity, UNIFFI_SRC=self.ffi, C_SRC=self.c),
            patch.object(parity, "generated_src", return_value=Path(self.enterContext(TemporaryDirectory()))),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--list"]),
            redirect_stdout(io.StringIO()) as listing,
        ):
            self.assertEqual(parity.main(), 0)
        self.assertIn("    refresh", listing.getvalue().splitlines())

    def test_record_order_types_and_attributes_survive_extraction(self):
        (self.ffi / "types.rs").write_text("""
            #[derive(uniffi::Object)] pub struct HandleFfi { inner: String }
            #[derive(Clone, uniffi::Record)]
            pub struct PageFfi {
                /// Nested list with punctuation: } , {
                #[uniffi(default = [])]
                pub tags: Vec< Vec<String> >,
                pub count: Option<
                    u64
                >,
                pub child: super::NestedFfi,
            }
        """)
        fields = record_fields(self.ffi)
        self.assertEqual(list(fields), ["PageFfi"])
        self.assertEqual(list(fields["PageFfi"].items()), [
            ("tags", "Vec<Vec<String>>"), ("count", "Option<u64>"), ("child", "super::NestedFfi"),
        ])

    def test_empty_or_unparseable_record_source_fails_closed(self):
        for rust, diagnostic in [
            ("", "no .*records"),
            ("#[derive(uniffi::Object)] pub struct HandleFfi {}", "no .*records"),
            ("#[derive(uniffi::Record)] pub struct PageFfi(pub String);", "PageFfi"),
            ("#[derive(uniffi::Record)] pub struct PageFfi { pub tags: String, other: u64 }",
             "PageFfi.*other"),
        ]:
            with self.subTest(rust=rust), self.assertRaisesRegex(ValueError, diagnostic):
                (self.ffi / "types.rs").write_text(rust)
                record_fields(self.ffi)

    def test_c_only_presence_and_length_members_cannot_cover_new_fields(self):
        rust = """#[derive(uniffi::Record)]
            pub struct PageFfi { pub rows: Vec<String>, pub count: Option<u64>, %s }"""
        c = """
            #[repr(C)] pub struct MarmotPage {
                pub rows: *mut *mut c_char, pub rows_len: usize,
                pub has_count: bool, pub count: u64,
            }
            impl From<marmot_uniffi::PageFfi> for MarmotPage {
                fn from(v: marmot_uniffi::PageFfi) -> Self {
                    let (rows, rows_len) = owned_vec(v.rows);
                    Self { rows, rows_len, has_count: v.count.is_some(), count: v.count.unwrap_or_default() }
                }
            }
        """
        self.assertEqual(self.errors(rust % "", c), "")
        required = rust.replace("Option<u64>", "u64") % ""
        self.assertIn("PageFfi.has_count: unknown C member", self.errors(required, c))
        removed = rust.replace("pub count: Option<u64>,", "") % ""
        self.assertIn("PageFfi.count: unknown C member", self.errors(removed, c))
        for wrong, field in [("count: u32", "count"), ("rows_len: u32", "rows")]:
            original = "count: u64" if field == "count" else "rows_len: usize"
            self.assertIn(f"PageFfi.{field}", self.errors(rust % "", c.replace(original, wrong)))
        errors = self.errors(rust % "pub has_count: bool, pub rows_len: u64,", c)
        self.assertIn("PageFfi.has_count", errors)
        self.assertIn("PageFfi.rows_len", errors)

    def test_flattened_attachment_target_requires_its_own_reads_and_widths(self):
        rust = """#[derive(uniffi::Record)]
            pub struct AttachmentLocalTargetFfi { pub index: u32 }
            #[derive(uniffi::Record)]
            pub struct RetainedAttachmentSummaryFfi { pub target: AttachmentLocalTargetFfi, pub size: u64 }"""
        c = """#[repr(C)] pub struct MarmotAttachmentLocalTarget { pub index: u32 }
            impl MarmotAttachmentLocalTarget { fn read(&self) -> AttachmentLocalTargetFfi { AttachmentLocalTargetFfi { index: self.index } } }
            #[repr(C)] pub struct MarmotRetainedAttachmentSummary { pub index: u32, pub size: u64 }
            impl From<RetainedAttachmentSummaryFfi> for MarmotRetainedAttachmentSummary {
                fn from(v: RetainedAttachmentSummaryFfi) -> Self { Self { index: v.target.index, size: v.size } }
            }"""
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("RetainedAttachmentSummaryFfi.index: expected u32, found u64",
                      self.errors(rust, c.replace("index: u32,", "index: u64,")))
        self.assertIn("RetainedAttachmentSummaryFfi.target: missing",
                      self.errors(rust, c.replace("v.target.index", "v.size as u32")))
        collision = rust.replace("pub size: u64", "pub index: u64, pub size: u64")
        both_reads = c.replace("size: v.size", "size: v.size + v.index")
        self.assertIn("RetainedAttachmentSummaryFfi.target: missing", self.errors(collision, both_reads))
        presence = rust.replace("index: u32", "has_size: bool").replace("size: u64", "size: Option<u64>")
        shared_flag = c.replace("index: u32", "has_size: bool").replace("index", "has_size").replace(
            "v.target.has_size, size: v.size", "v.target.has_size || v.size.is_some(), size: v.size.unwrap_or_default()"
        )
        self.assertIn("RetainedAttachmentSummaryFfi.target: missing", self.errors(presence, shared_flag))

    def test_conversion_drift_with_unchanged_member_widths(self):
        rust = """#[derive(uniffi::Record)] pub struct PageFfi {
            pub bytes: Vec<u8>, pub mode: ModeFfi, pub radius: u8, pub enabled: bool,
        }"""
        c = """
            #[repr(C)] pub struct MarmotPage {
                pub bytes: *mut u8, pub bytes_len: usize, pub mode: u32, pub radius: u8, pub enabled: u8,
            }
            impl From<PageFfi> for MarmotPage {
                fn from(v: PageFfi) -> Self {
                    let (bytes, bytes_len) = crate::memory::owned_vec(v.bytes);
                    Self { bytes, bytes_len, mode: MarmotMode::from(v.mode) as u32,
                           radius: v.radius, enabled: u8::from(v.enabled) }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        wrapped = c.replace("u8::from(v.enabled)", "u8::from(\n v.enabled,\n)")
        self.assertEqual(self.errors(rust, wrapped), "")
        for field, old, new in [("bytes", "Vec<u8>", "Option<Vec<u8>>"), ("mode", "ModeFfi", "u32"),
                                ("radius", "u8", "bool"), ("enabled", "bool", "u8")]:
            with self.subTest(field=field):
                changed = rust.replace(f"{field}: {old}", f"{field}: {new}")
                self.assertIn(f"PageFfi.{field}", self.errors(changed, c))

    def test_same_pointer_layout_does_not_hide_handle_optionality_changes(self):
        rust = """#[derive(uniffi::Record)] pub struct PageFfi {
            pub version: Arc<Version>, pub cursor: Option<Arc<Cursor>>,
        }"""
        c = """
            #[repr(C)] pub struct MarmotPage {
                pub version: *mut MarmotVersion, pub cursor: *mut MarmotCursor,
            }
            impl From<PageFfi> for MarmotPage {
                fn from(page: PageFfi) -> Self {
                    Self {
                        version: crate::memory::boxed(page.version.into()),
                        cursor: crate::memory::boxed_opt(page.cursor.map(MarmotCursor::from)),
                    }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        optional = rust.replace("Arc<Version>", "Option<Arc<Version>>")
        required = rust.replace("Option<Arc<Cursor>>", "Arc<Cursor>")
        self.assertIn("PageFfi.version: wrong handle optionality", self.errors(optional, c))
        self.assertIn("PageFfi.cursor: wrong handle optionality", self.errors(required, c))

    def test_other_records_comments_and_test_fixtures_do_not_cover_missing_mirror(self):
        rust = """#[derive(uniffi::Record)] pub struct NewFfi { pub name: String }
                  #[derive(uniffi::Record)] pub struct OldFfi { pub name: String }"""
        c = """
            #[repr(C)] pub struct MarmotOld { pub name: *mut c_char }
            impl From<OldFfi> for MarmotOld { fn from(v: OldFfi) -> Self { Self { name: owned_c_string(v.name) } } }
            /* #[repr(C)] pub struct MarmotNew { pub name: *mut c_char }
            impl From<NewFfi> for MarmotNew { fn from(v: NewFfi) -> Self { Self { name: owned_c_string(v.name) } } } */
            const EXAMPLE: &str = r#"#[repr(C)] pub struct MarmotNew { pub name: *mut c_char }
            impl From<NewFfi> for MarmotNew { fn from(v: NewFfi) -> Self { Self { name: owned_c_string(v.name) } } }"#;
            #[cfg(test)] mod tests {
                fn fixture() { let example = NewFfi { name: String::new() }; }
            }
        """
        self.assertIn("NewFfi.name", self.errors(rust, c))

    def test_input_needs_both_borrowed_layout_and_conversion(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub limit: Option<u32> }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub has_limit: u8, pub limit: u32 }
            impl MarmotQuery {
                fn to_ffi(&self) -> QueryFfi {
                    QueryFfi { limit: c_bool(self.has_limit).then_some(self.limit) }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("QueryFfi.limit", self.errors(rust, c.replace("pub has_limit: u8,", "")))
        incomplete = c.replace("limit: c_bool(self.has_limit).then_some(self.limit)", "..Default::default()")
        self.assertIn("QueryFfi.limit", self.errors(rust, incomplete))

    def test_only_the_legacy_initial_admins_default_is_explained(self):
        rust = """#[derive(uniffi::Record)]
            pub struct CreateGroupOptionsFfi { pub initial_admins: Vec<String> }"""
        c = """
            impl MarmotCreateGroupOptions {
                fn to_ffi(&self) -> CreateGroupOptionsFfi {
                    CreateGroupOptionsFfi { initial_admins: Vec::new() }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        for source, conversion in [
            (rust.replace("String", "u64"), c),
            (rust, c.replace("Vec::new()", "Default::default()")),
        ]:
            with self.subTest(source=source, conversion=conversion):
                self.assertIn("CreateGroupOptionsFfi.initial_admins", self.errors(source, conversion))

    def test_output_only_display_name_still_needs_a_mirror(self):
        rust = """#[derive(uniffi::Record)] pub struct MediaAttachmentReferenceFfi { pub display_name: String }"""
        mirror = """#[repr(C)] pub struct MarmotMediaAttachmentReference { pub display_name: *mut c_char }
            impl From<MediaAttachmentReferenceFfi> for MarmotMediaAttachmentReference { fn from(v: MediaAttachmentReferenceFfi) -> Self { Self { display_name: owned_c_string(v.display_name) } } }"""
        conversion = """fn to_ffi(&self) -> MediaAttachmentReferenceFfi {
            MediaAttachmentReferenceFfi { display_name: String::new() }
        }"""
        self.assertEqual(self.errors(rust, mirror + conversion), "")
        self.assertIn("MediaAttachmentReferenceFfi.display_name", self.errors(rust, conversion))

    def test_opaque_deployment_presets_do_not_cover_another_key_field(self):
        rust = """#[derive(uniffi::Record)]
            pub struct MarmotDeploymentFfi { pub push_server_kems: Vec<PushServerKemFfi> }
            #[derive(uniffi::Record)]
            pub struct PushServerKemFfi {
                pub server_pubkey_hex: String, pub server_kem_pk_hex: String, pub server_key_id_hex: String,
            }"""
        c = "".join(
            f"fn marmot_deployment_{preset}() {{ out.write(boxed(MarmotDeployment {{ inner: marmot_uniffi::marmot_deployment_{preset}() }})) }}"
            for preset in ("neutral", "white_noise")
        )
        self.assertEqual(self.errors(rust, c), "")
        self.assertEqual(self.errors(rust, c.replace("() }", "(),\n}")), "")
        wrong = c.replace("::marmot_deployment_neutral()", "::marmot_deployment_white_noise()")
        self.assertIn("MarmotDeploymentFfi.push_server_kems", self.errors(rust, wrong))
        changed = rust.replace("pub server_pubkey_hex", "pub expires: u64, pub server_pubkey_hex")
        self.assertIn("PushServerKemFfi.expires", self.errors(changed, c))
        self.assertIn("MarmotDeploymentFfi.push_server_kems", self.errors(rust, c.replace("neutral", "other")))

    def test_deployment_assignment_must_use_a_setter_argument(self):
        rust = """#[derive(uniffi::Record)] pub struct MarmotDeploymentFfi { pub timeout: u32 }"""
        c = """
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn marmot_deployment_set_timeout(deployment: *mut MarmotDeployment, ms: u32) {
                ffi_guard(|| { deployment.inner.timeout = ms; })
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("MarmotDeploymentFfi.timeout", self.errors(rust, c.replace("= ms;", "= 500;")))
        unrelated = c.replace("set_timeout", "set_mode").replace("= ms;", "= if ms == 0 { 0 } else { 500 };")
        self.assertIn("MarmotDeploymentFfi.timeout", self.errors(rust, unrelated))

    def test_input_initializer_cannot_borrow_an_unrelated_read(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub filter: bool, pub active: bool }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub filter: u8, pub active: u8 }
            impl MarmotQuery {
                fn to_ffi(&self) -> QueryFfi {
                    QueryFfi { filter: self.filter != 0 && self.active != 0, active: false }
                }
            }
        """
        self.assertIn("QueryFfi.active", self.errors(rust, c))

    def test_input_shorthand_needs_its_own_binding(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub active: bool }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub active: u8 }
            impl MarmotQuery {
                fn to_ffi(&self, active: bool) -> QueryFfi {
                    let _checked = self.active != 0;
                    let active = self.active != 0;
                    QueryFfi { active }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        binding = "let active = self.active != 0;"
        for replacement in [
            "let active = false;",
            "",
            "{ let active = self.active != 0; }",
            "let active = self.active != 0; let active = false;",
            "let active = { let _ = self.active; false };",
        ]:
            with self.subTest(binding=replacement):
                self.assertIn("QueryFfi.active", self.errors(rust, c.replace(binding, replacement)))

    def test_input_shorthand_cannot_borrow_a_length_check(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub ids: Vec<u8> }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub ids: *const u8, pub ids_len: usize }
            impl MarmotQuery {
                unsafe fn to_ffi(&self) -> Result<QueryFfi, Error> {
                    if self.ids_len > 100 { return Err(Error); }
                    let ids = unsafe { borrowed_slice(self.ids, self.ids_len) }?.to_vec();
                    Ok(QueryFfi { ids })
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("QueryFfi.ids", self.errors(rust, c.replace("self.ids_len)", "0)")))

    def test_manual_output_requires_read_in_the_right_from_impl(self):
        rust = """#[derive(uniffi::Record)] pub struct PageFfi { pub count: u32 }"""
        c = """
            #[repr(C)] pub struct MarmotPage { pub count: u32 }
            impl From<PageFfi> for MarmotPage {
                fn from(page: PageFfi) -> Self { Self { count: page.count } }
            }
            fn unrelated(page: PageFfi) -> u32 { page.count }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("PageFfi.count", self.errors(rust, c.replace("count: page.count", "count: 0")))

    def test_borrowed_dual_record_u8_presence_and_u32_enum_fields(self):
        rust = """
            #[derive(uniffi::Record)]
            pub struct ProposalFfi {
                pub scope: ScopeFfi,
                pub created_at: Option<u64>,
                pub reason: Option<ReasonFfi>,
                pub roles: Vec<RoleFfi>,
            }
        """
        c = """
            #[repr(C)]
            pub struct MarmotProposal {
                pub scope: u32,
                pub has_created_at: u8,
                pub created_at: u64,
                pub has_reason: u8,
                pub reason: u32,
                pub roles: *mut u32,
                pub roles_len: usize,
            }
            impl From<ProposalFfi> for MarmotProposal {
                fn from(value: ProposalFfi) -> Self {
                    let (ptr_roles, len_roles) = owned_vec(
                        value.roles.into_iter().map(|v| MarmotRole::from(v) as u32).collect()
                    );
                    Self {
                        scope: MarmotScope::from(value.scope) as u32,
                        has_created_at: u8::from(value.created_at.is_some()),
                        created_at: value.created_at.unwrap_or_default(),
                        has_reason: u8::from(value.reason.is_some()),
                        reason: value.reason.map(|v| MarmotReason::from(v) as u32).unwrap_or(0),
                        roles: ptr_roles,
                        roles_len: len_roles,
                    }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn(
            "ProposalFfi.created_at",
            self.errors(rust, c.replace("pub has_created_at: u8", "pub has_created_at: bool")),
        )
        self.assertIn(
            "ProposalFfi.reason",
            self.errors(rust, c.replace("pub has_reason: u8", "pub has_reason: bool")),
        )
        self.assertIn(
            "ProposalFfi.roles",
            self.errors(rust, c.replace("pub roles: *mut u32", "pub roles: *mut MarmotRole")),
        )


if __name__ == "__main__":
    unittest.main()
