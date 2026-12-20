//! Borrowed C records with const pointers or a separate output layout.
use super::*;
use std::fmt::Write;
use uniffi_bindgen::interface::Enum;

const INPUTS: &[(&str, &str)] = &[
    ("AccountAttachmentQueryFfi", "MarmotAccountAttachmentQuery"),
    ("AttachmentLocalTargetFfi", "MarmotAttachmentLocalTarget"),
    (
        "AttachmentAutomaticPermissionFfi",
        "MarmotAttachmentAutomaticPermissionInput",
    ),
    ("AutomaticFetchPolicyFfi", "MarmotAutomaticFetchPolicyInput"),
    (
        "AttachmentDownloadPolicyFfi",
        "MarmotAttachmentDownloadPolicyInput",
    ),
    (
        "MediaFileUploadAttachmentRequestFfi",
        "MarmotMediaFileUploadAttachmentRequest",
    ),
    ("MediaFileUploadRequestFfi", "MarmotMediaFileUploadRequest"),
];

pub fn mirror(name: &str) -> Option<&'static str> {
    INPUTS
        .iter()
        .find_map(|&(ffi, mirror)| (ffi == name).then_some(mirror))
}

pub fn generate(ci: &ComponentInterface, owners: &Owners, out: &mut String) -> Result<()> {
    out.push_str("\npub mod inputs {\nuse std::ffi::c_char;\nuse crate::MarmotStatus;\n");
    for &(ffi, ty) in INPUTS {
        let record = ci
            .get_record_definition(ffi)
            .with_context(|| format!("missing borrowed input {ffi}"))?;
        writeln!(out, "use marmot_uniffi::conversions::{ffi};")?;
        header::docs(out, record.docstring());
        out.push_str("/// Borrowed for the call. Nonzero integer flags mean true.\n");
        match ffi {
            "AccountAttachmentQueryFfi" => {
                out.push_str("/// Pass at most 100 groups and 100 senders.\n")
            }
            "MediaFileUploadRequestFfi" => out.push_str("/// Pass 1 to 64 attachments.\n"),
            _ => {}
        }
        writeln!(out, "#[repr(C)]\npub struct {ty} {{")?;
        for field in record.fields() {
            let n = field.name();
            header::docs(out, field.docstring());
            if (ffi, n) == ("MediaFileUploadAttachmentRequestFfi", "expected_size") {
                out.push_str("/// Nonzero requires the immutable snapshot to contain exactly expected_size bytes.\n");
            }
            layouts::field(out, n, &field.as_type(), true, owners)?;
        }
        out.push_str("}\n");
        reader(out, ci, owners, ffi, ty)?;
    }
    out.push_str("}\n");
    Ok(())
}

pub(super) const LAYOUT_RECORDS: &[&str] = &[
    "MediaAttachmentReferenceFfi",
    "ProductPropertySchemaFfi",
    "ProductEventFfi",
    "ProductEventSchemaFfi",
    "ProductAnalyticsRuntimeConfigFfi",
];

pub(super) fn layout_readers(
    out: &mut String,
    ci: &ComponentInterface,
    owners: &mut Owners,
) -> Result<()> {
    for ffi in LAYOUT_RECORDS.iter().copied().chain([
        "ChatListFilterNodeFfi",
        "ChatListViewQueryFfi",
        "MessageDraftAttachmentInputFfi",
    ]) {
        let path: &str = match ffi {
            "ChatListFilterNodeFfi" => "crate::types::chat_window::MarmotChatListFilterNode",
            "ChatListViewQueryFfi" => "crate::types::chat_window::MarmotChatListViewQuery",
            "MessageDraftAttachmentInputFfi" => {
                "crate::types::draft::MarmotMessageDraftAttachmentSaveInput"
            }
            _ => owners
                .mirrors
                .get(ffi)
                .with_context(|| format!("missing mirror for {ffi}"))?,
        };
        writeln!(out, "use marmot_uniffi::conversions::{ffi};")?;
        let fallible = reader(out, ci, owners, ffi, path)?;
        ensure!(
            owners
                .readers
                .insert(ffi.into(), (path.into(), fallible))
                .is_none(),
            "duplicate reader for {ffi}"
        );
    }
    Ok(())
}

pub(super) fn reader(
    out: &mut String,
    ci: &ComponentInterface,
    owners: &Owners,
    ffi: &str,
    ty: &str,
) -> Result<bool> {
    let value = ffi == "DirectConversationOptionsFfi";
    writeln!(out, "impl {ty} {{")?;
    if value {
        writeln!(out, "pub(crate) fn to_ffi(&self) -> {ffi} {{")?;
    } else {
        let safety = match ffi {
            "ChatListViewQueryFfi" => {
                "`filter` must be NULL with length 0 or point to `filter_len` nodes with valid arrays for each node's kind."
            }
            "ChatListFilterNodeFfi" => {
                "Pointers used by the selected kind must be valid for this read."
            }
            "MessageDraftAttachmentInputFfi" => {
                "Each ID must be NULL or valid. If both are NULL, the attachment and its buffers must be valid."
            }
            "MediaAttachmentReferenceFfi" => {
                "Keep the input strings and `locators_len` locators valid for the call. `display_name` is ignored."
            }
            _ => "All nested pointers must remain valid for this read.",
        };
        writeln!(
            out,
            "/// # Safety\n/// {safety}\npub(crate) unsafe fn to_ffi(&self) -> Result<{ffi},crate::MarmotStatus> {{"
        )?;
    }
    if let Some(en) = ci.get_enum_definition(ffi) {
        match ffi {
            "ChatListFilterNodeFfi" => filter_node(out, en, owners)?,
            "MessageDraftAttachmentInputFfi" => draft_input(out, en, owners)?,
            _ => bail!("unsupported input enum {ffi}"),
        }
    } else {
        let rec = ci
            .get_record_definition(ffi)
            .with_context(|| format!("missing input {ffi}"))?;
        record_body(out, rec, owners, value)?;
    }
    out.push_str("}\n}\n");
    Ok(!value)
}

fn record_body(
    out: &mut String,
    rec: &uniffi_bindgen::interface::Record,
    owners: &Owners,
    value: bool,
) -> Result<()> {
    let ffi = rec.name();
    match ffi {
        "ProductPropertySchemaFfi" => out.push_str("if self.choices_len > 16 {return Err(crate::MarmotStatus::InvalidArgument);}\n"),
        "AccountAttachmentQueryFfi" => out.push_str("if self.groups_len>100 || self.senders_len>100 {return Err(MarmotStatus::InvalidArgument);}\n"),
        "MediaFileUploadRequestFfi" => out.push_str(r#"if !(1..=64).contains(&self.attachments_len) {
            crate::status::set_last_error("invalid file attachment count");
            return Err(MarmotStatus::InvalidArgument);
        }
        if self.attachments.is_null() {return Err(MarmotStatus::NullPointer);}
        "#),
        "TimelineMessageQueryFfi" => out.push_str(r#"if self.attachment_type > 5 {
            crate::status::set_last_error("timeline attachment_type must be in 0..=5");
            return Err(crate::MarmotStatus::InvalidArgument);
        }
        "#),
        _ => {}
    }
    let mut fields = String::new();
    for field in rec.fields() {
        let n = field.name();
        let t = field.as_type();
        let expr = if value {
            records::input_field(n, &t, None, records::Input::Value, owners)?
        } else {
            read_field(ffi, n, &t, owners).with_context(|| format!("{ffi}.{n}"))?
        };
        // Validate buffers and nested options before strings, even if they occur later in the layout.
        if matches!(
            (ffi, n),
            (_, "plaintext")
                | ("ChatListViewQueryFfi", "filter")
                | ("MediaAttachmentReferenceFfi", "locators")
                | ("MessageDraftAttachmentFfi", "waveform_samples")
                | ("CreateGroupOptionsFfi", "initial_image")
        ) {
            writeln!(out, "let {n} = {expr};")?;
            writeln!(fields, "{n},")?;
        } else {
            writeln!(fields, "{n}: {expr},")?;
        }
    }
    if value {
        writeln!(out, "{ffi} {{ {fields} }}")?;
    } else {
        writeln!(out, "Ok({ffi} {{ {fields} }})")?;
    }
    Ok(())
}

fn filter_node(out: &mut String, en: &Enum, owners: &Owners) -> Result<()> {
    let ffi = en.name();
    let kind = format!("Marmot{}Kind", base(ffi)?);
    writeln!(
        out,
        "Ok(match <{kind} as crate::CEnum>::from_c(self.kind)? {{"
    )?;
    for variant in en.variants() {
        let tag = variant.name();
        writeln!(out, "{kind}::{tag} => {ffi}::{tag} {{")?;
        for field in variant.fields() {
            let n = field.name();
            let expr = if (tag, n) == ("Not", "child") {
                // NOT shares the children array with ALL and ANY, but needs only one index.
                r#"match unsafe { crate::Abi::borrowed_slice(self.children, self.children_len, "scalar array was NULL with nonzero length") }? {
                    [child] => *child,
                    _ => {
                        crate::status::set_last_error("a NOT filter node needs exactly one child");
                        return Err(crate::MarmotStatus::InvalidArgument);
                    }
                }"#.into()
            } else {
                read_field(ffi, n, &field.as_type(), owners)?
            };
            writeln!(out, "{n}: {expr},")?;
        }
        out.push_str("},\n");
    }
    out.push_str("})\n");
    Ok(())
}

fn draft_input(out: &mut String, en: &Enum, owners: &Owners) -> Result<()> {
    let ffi = en.name();
    ensure!(en.variants().len() == 3, "unexpected draft input variants");
    let mut arms = String::new();
    out.push_str("match (\n");
    for (tag, pattern) in [
        ("Retained", "Some(value), None"),
        ("Removed", "None, Some(value)"),
    ] {
        let [field] = layouts::payload(en, tag)? else {
            bail!("expected one ID for {ffi}::{tag}")
        };
        ensure!(
            field.as_type() == Type::String,
            "expected a string ID for {ffi}::{tag}"
        );
        let n = field.name();
        writeln!(
            out,
            "unsafe {{ crate::Abi::optional_str(self.{}_{n}) }}?,",
            tag.to_snake_case()
        )?;
        writeln!(arms, "({pattern}) => Ok({ffi}::{tag} {{ {n}: value }}),")?;
    }
    writeln!(
        out,
        ") {{\n{arms}(Some(_), Some(_)) => Err(crate::MarmotStatus::InvalidArgument),\n(None, None) => Ok({ffi}::Inline {{"
    )?;
    for field in layouts::payload(en, "Inline")? {
        let n = field.name();
        let expr = read_field(ffi, n, &field.as_type(), owners)?;
        writeln!(out, "{n}: {expr},")?;
    }
    out.push_str("}),\n}\n");
    Ok(())
}

fn read_field(ffi: &str, n: &str, ty: &Type, owners: &Owners) -> Result<String> {
    let slice = || {
        format!(
            r#"unsafe {{crate::Abi::borrowed_slice(self.{n},self.{n}_len,"{n} was NULL with nonzero length")}}?"#
        )
    };
    Ok(match ty {
        Type::String if (ffi, n) == ("MediaAttachmentReferenceFfi", "display_name") => {
            "String::new()".into()
        }
        Type::Enum { name, .. } => {
            let mirror = owners
                .mirrors
                .get(name)
                .with_context(|| format!("missing enum mirror for {name}"))?;
            format!("<{mirror} as crate::CEnum>::from_c(self.{n})?.into()")
        }
        Type::Record { .. } => format!("unsafe {{ self.{n}.to_ffi() }}?"),
        Type::Optional { inner_type }
            if scalar(inner_type).is_some() && **inner_type != Type::Boolean =>
        {
            format!("crate::memory::c_bool(self.has_{n}).then_some(self.{n})")
        }
        Type::Optional { inner_type } if matches!(**inner_type, Type::Record { .. }) => {
            format!("unsafe {{ self.{n}.as_ref().map(|value|value.to_ffi()).transpose() }}?")
        }
        Type::Bytes => format!("{}.to_vec()", slice()),
        Type::Sequence { inner_type } => match &**inner_type {
            Type::String if (ffi, n) == ("CreateGroupOptionsFfi", "initial_admins") => {
                "Vec::new()".into()
            }
            Type::String if (ffi, n) == ("ProductPropertySchemaFfi", "choices") => {
                format!("unsafe {{crate::Abi::str_array(self.{n}.cast(),self.{n}_len)}}?")
            }
            Type::String => format!("unsafe {{crate::Abi::str_array(self.{n},self.{n}_len)}}?"),
            Type::Sequence { inner_type } if **inner_type == Type::String => format!(
                "unsafe {{crate::Abi::struct_array(self.{n},self.{n}_len,|row|crate::Abi::str_array(row.values,row.values_len))}}?"
            ),
            Type::Record { .. } | Type::Enum { .. }
                if matches!(
                    ffi,
                    "MediaUploadRequestFfi"
                        | "MediaAttachmentReferenceFfi"
                        | "ChatListViewQueryFfi"
                ) =>
            {
                format!(
                    "{}.iter().map(|item| unsafe {{item.to_ffi()}}).collect::<Result<_,_>>()?",
                    slice()
                )
            }
            Type::Record { .. } => {
                let read = format!(
                    "unsafe {{crate::Abi::struct_array(self.{n},self.{n}_len,|item|item.to_ffi())}}?"
                );
                // Analytics rejects a missing nonempty array as InvalidArgument before borrowing it.
                let limit = match (ffi, n) {
                    ("ProductEventFfi" | "ProductEventSchemaFfi", "properties") => 32,
                    ("ProductAnalyticsRuntimeConfigFfi", "registry") => 64,
                    _ => return Ok(read),
                };
                format!(
                    "{{ if self.{n}_len > {limit} || (self.{n}_len != 0 && self.{n}.is_null()) {{ return Err(crate::MarmotStatus::InvalidArgument); }} {read} }}"
                )
            }
            Type::UInt8 => format!("{}.to_vec()", slice()),
            t if scalar(t).is_some() && *t != Type::Boolean => format!(
                "unsafe {{crate::Abi::opt_num_array(self.{n},self.{n}_len)}}?.unwrap_or_default()"
            ),
            _ => bail!("unsupported borrowed sequence {ty:?}"),
        },
        _ => records::input_field(
            n,
            ty,
            matches!(ty, Type::Boolean).then_some("flag"),
            records::Input::Borrowed,
            owners,
        )?,
    })
}
