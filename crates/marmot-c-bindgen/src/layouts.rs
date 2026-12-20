//! Published layouts for borrowed inputs and enums that share storage across variants.
use super::*;
use crate::fields::Fields;
use std::fmt::Write;
use uniffi_bindgen::interface::{Enum, Field, Variant};

pub(super) fn payload<'a>(en: &'a Enum, tag: &str) -> Result<&'a [Field]> {
    en.variants()
        .iter()
        .find(|v| v.name() == tag)
        .map(|v| v.fields())
        .with_context(|| format!("missing {}::{tag}", en.name()))
}

fn element(ty: &Type, borrowed: bool, owners: &Owners) -> Result<String> {
    Ok(match ty {
        Type::String => if borrowed {
            "*const c_char"
        } else {
            "*mut c_char"
        }
        .into(),
        Type::Boolean if borrowed => "u8".into(),
        Type::Enum { name, .. } if borrowed && owners.enums.contains_key(name) => "u32".into(),
        Type::Sequence { inner_type } if borrowed && **inner_type == Type::String => {
            "crate::types::common::MarmotStringArray".into()
        }
        Type::Record { name, .. } | Type::Enum { name, .. } if borrowed => {
            match inputs::mirror(name) {
                Some(mirror) => mirror.to_owned(),
                None => format!("Marmot{}", base(name)?),
            }
        }
        Type::Record { name, .. } | Type::Enum { name, .. } => owners
            .mirrors
            .get(name)
            .with_context(|| format!("no mirror for {name}"))?
            .clone(),
        _ => scalar(ty)
            .with_context(|| format!("unsupported layout type {ty:?}"))?
            .into(),
    })
}

pub(super) fn field(
    out: &mut String,
    n: &str,
    ty: &Type,
    borrowed: bool,
    owners: &Owners,
) -> Result<()> {
    let ptr = if borrowed { "*const" } else { "*mut" };
    match ty {
        Type::Bytes => writeln!(out, "pub {n}: {ptr} u8, pub {n}_len:usize,")?,
        Type::Sequence { inner_type } => writeln!(
            out,
            "pub {n}: {ptr} {}, pub {n}_len:usize,",
            element(inner_type, borrowed, owners)?
        )?,
        Type::Optional { inner_type } => {
            let t = element(inner_type, borrowed, owners)?;
            match **inner_type {
                Type::String => writeln!(out, "/// Nullable.\npub {n}:{t},")?,
                Type::Record { .. } => writeln!(out, "/// Nullable.\npub {n}:{ptr} {t},")?,
                _ => writeln!(
                    out,
                    "/// Set nonzero to supply `{n}`.\npub has_{n}:{}, pub {n}:{t},",
                    if borrowed { "u8" } else { "bool" }
                )?,
            }
        }
        t => writeln!(out, "pub {n}:{},", element(t, borrowed, owners)?)?,
    }
    Ok(())
}

fn record(
    out: &mut String,
    ci: &ComponentInterface,
    owners: &Owners,
    stem: &str,
) -> Result<String> {
    let ffi = format!("{stem}Ffi");
    let rec = ci
        .get_record_definition(&ffi)
        .with_context(|| format!("missing {ffi}"))?;
    let name = if stem == "MessageDraftAttachment" {
        "MessageDraftAttachmentInput"
    } else {
        stem
    };
    header::docs(out, rec.docstring());
    out.push_str("/// Borrowed for this call.\n");
    match stem {
        "ChatListViewQuery" => {
            out.push_str("/// (NULL, 0) means no filter. Otherwise node zero is the root.\n")
        }
        "TimelineMessageQuery" => out.push_str(
            "/// attachment_type: 0 any, 1 image, 2 video, 3 audio, 4 file, 5 attachment.\n",
        ),
        _ => {}
    }
    writeln!(out, "#[repr(C)] pub struct Marmot{name} {{")?;
    let mut fields: Vec<_> = rec.fields().iter().collect();
    if stem == "TimelineMessageQuery" {
        // Paging fields preceded sender and search refinements in the C ABI.
        fields.sort_by_key(|f| match f.name() {
            "group_id_hex" | "search" => 0,
            "before" | "before_message_id" | "after" | "after_message_id" | "limit" => 1,
            _ => 2,
        });
    }
    for f in fields {
        let n = f.name();
        let ty = f.as_type();
        if stem == "CreateGroupOptions" && n == "initial_admins" {
            continue;
        }
        header::docs(out, f.docstring());
        field(out, n, &ty, true, owners)?;
    }
    out.push_str("}\n");
    Ok(format!("Marmot{name}"))
}

fn slot(name: &str) -> &str {
    match name {
        "last_problem" | "cause" => "problem",
        "reason" => "cancel_reason",
        n => n,
    }
}

fn unpack(
    out: &mut String,
    variants: &[&Variant],
    ffi: &str,
    kind: &str,
    names: &[&str],
) -> Result<()> {
    writeln!(out, "let (tag, {}) = match value {{", names.join(", "))?;
    for (index, v) in variants.iter().enumerate() {
        let tag = v.name();
        write!(out, "{ffi}::{tag}")?;
        let mut values = vec![None; names.len()];
        if v.has_fields() {
            out.push_str(" { ");
            for f in v.fields() {
                let n = f.name();
                let i = names
                    .iter()
                    .position(|&name| name == slot(n))
                    .with_context(|| format!("no C field for {ffi}::{tag}.{n}"))?;
                ensure!(
                    values[i].replace(f).is_none(),
                    "duplicate {ffi}::{tag} field {}",
                    names[i]
                );
                write!(out, "{n}, ")?;
            }
            out.push('}');
        }
        if kind == "u32" {
            write!(out, " => ({index}")?;
        } else {
            write!(out, " => ({kind}::{tag}")?;
        }
        for value in values {
            match value {
                None => out.push_str(", None"),
                Some(f) if matches!(f.as_type(), Type::Optional { .. }) => {
                    write!(out, ", {}", f.name())?
                }
                Some(f) => write!(out, ", Some({})", f.name())?,
            }
        }
        out.push_str("),\n");
    }
    out.push_str("};\n");
    Ok(())
}

fn output_field(fields: &mut Fields, name: &str, ty: &Type, owners: &Owners) -> Result<()> {
    let ty = if let Type::Optional { inner_type } = ty {
        fields.field(
            &format!("/// Read `{name}` only when this flag is true.\n"),
            &format!("has_{name}"),
            "bool",
            &format!("{name}.is_some()"),
        );
        inner_type.as_ref()
    } else {
        if name == "failure" {
            fields.field("", "has_failure", "bool", "failure.is_some()");
        }
        ty
    };
    match ty {
        Type::String => fields.string(
            "",
            name,
            &format!("crate::memory::owned_opt_c_string({name})"),
        ),
        Type::Record { .. } => fields.boxed(
            "",
            name,
            &element(ty, false, owners)?,
            &format!("crate::memory::boxed_opt({name}.map(Into::into))"),
        ),
        Type::Enum { .. } => {
            let mirror = element(ty, false, owners)?;
            let init = if name == "cancel_reason" {
                format!("{name}.map(Into::into).unwrap_or({mirror}::Withdrawn)")
            } else {
                format!("{name}.map(Into::into).unwrap_or_default()")
            };
            fields.field("", name, &mirror, &init);
        }
        _ => bail!("unexpected tagged field {name}: {ty:?}"),
    }
    Ok(())
}

fn tagged(out: &mut String, en: &Enum, owners: &Owners) -> Result<()> {
    let stem = base(en.name())?;
    let mirror = format!("Marmot{stem}");
    let local = stem == "LocalSendStatus";
    let policy = enums::Policy::new(
        if local {
            mirror.clone()
        } else {
            format!("{mirror}Kind")
        },
        en.name().into(),
    );
    let failure = stem == "AppInvitePlanMemberFailure";
    let attrs = if failure { "#[derive(Default)]\n" } else { "" };
    let variants = owners.ordered(en, &policy)?;
    if !local {
        out.push_str(&enums::flat(
            &policy.mirror,
            attrs,
            None,
            variants.iter().map(|v| {
                let mut docs = header::attrs(v.docstring());
                if failure && v.name() == "StageFailed" {
                    docs.push_str("#[default] ");
                }
                (v.name(), docs)
            }),
        )?);
    }
    header::docs(out, en.docstring());
    let (note, tags): (&str, &[&str]) = match stem {
        "ChatListFilterNode" => (
            "Borrowed. NOT takes one entry in children. TEXT and MESSAGE_TEXT share text.",
            &["Condition", "All", "GroupIds", "Text"],
        ),
        "LocalSendStatus" => (
            "0 queued, 1 engine-owned, 2 completed, 3 rejected, 4 refused. Only 0 and 1 set message_id_hex; only 2 sets summary.",
            &["Completed", "Queued"],
        ),
        "AppInvitePlanMemberFailure" => (
            "Read artifact and size_class only when has_event_too_large is true.",
            &["EventTooLarge"],
        ),
        "AppInvitePlanMemberStatus" => (
            "Only CONFIRMED has a non-NULL commit_id_hex. Check has_failure before reading failure.",
            &["Confirmed", "Failed"],
        ),
        "InviteDeliveryState" => (
            "Check has_problem before reading problem. Only CANCELLED sets cancel_reason.",
            &["Sending", "Cancelled"],
        ),
        _ => bail!("unknown tagged record {stem}"),
    };
    writeln!(out, "/// {note}")?;
    if stem == "ChatListFilterNode" {
        writeln!(out, "#[repr(C)] pub struct {mirror} {{pub kind:u32,")?;
        for tag in tags {
            for f in payload(en, tag)? {
                field(out, f.name(), &f.as_type(), true, owners)?;
            }
        }
        out.push_str("}\n");
        return Ok(());
    }
    let mut fields = Fields::record();
    let kind = if local { "u32" } else { &policy.mirror };
    fields.field("", if local { "state" } else { "kind" }, kind, "tag");
    if failure {
        out.push_str("#[derive(PartialEq,Eq,Default)]\n");
        fields.field(
            "",
            "has_event_too_large",
            "bool",
            &format!("tag == {kind}::EventTooLarge"),
        );
    }
    if !local {
        out.push_str("#[derive(Clone,Copy,Debug)]\n");
    }
    let mut names = Vec::new();
    for tag in tags {
        for f in payload(en, tag)? {
            let name = slot(f.name());
            names.push(name);
            output_field(&mut fields, name, &f.as_type(), owners)?;
        }
    }
    let root = if local {
        "marmot_uniffi"
    } else {
        "marmot_uniffi::conversions"
    };
    let ffi = format!("{root}::{}", en.name());
    unpack(&mut fields.prepare, &variants, &ffi, kind, &names)?;
    fields.emit(out, "", &mirror, &ffi)?;
    if local {
        fields::root_free(out, &mirror, "marmot_local_send_status_free", "ptr")?;
    }
    Ok(())
}

fn markdown(out: &mut String, en: &Enum, owners: &Owners) -> Result<()> {
    let rows = payload(en, "Table")?
        .iter()
        .find(|f| f.name() == "rows")
        .context("missing table rows")?;
    let Type::Sequence { inner_type } = rows.as_type() else {
        bail!("invalid table rows")
    };
    let Type::Sequence { inner_type: cell } = *inner_type else {
        bail!("invalid table cells")
    };
    let Type::Record { name, .. } = &*cell else {
        bail!("expected a table cell record")
    };
    let mut row = Fields::record();
    row.vector(
        "",
        "cells",
        &element(&cell, false, owners)?,
        "value.into_iter().map(Into::into).collect()",
    );
    row.emit(
        out,
        "",
        "MarmotMarkdownTableRow",
        &format!("Vec<marmot_uniffi::{name}>"),
    )?;
    out.push_str("#[repr(C)] pub struct MarmotMarkdownDetails {\n");
    let mut release = String::new();
    for f in payload(en, "Details")? {
        let n = f.name();
        let ty = f.as_type();
        field(out, n, &ty, false, owners)?;
        match ty {
            Type::Sequence { .. } | Type::Bytes => {
                writeln!(release, "crate::memory::free_vec(self.{n}, self.{n}_len);")?
            }
            t if scalar(&t).is_some() => {}
            t => bail!("unexpected Markdown details field {n}: {t:?}"),
        }
    }
    writeln!(
        out,
        "}}\nimpl crate::memory::CFree for MarmotMarkdownDetails {{ unsafe fn free_in_place(&mut self) {{ unsafe {{ {release} }} }} }}"
    )?;
    Ok(())
}

fn draft(out: &mut String, en: &Enum, owners: &Owners) -> Result<()> {
    out.push_str("/// Both IDs NULL selects the inline attachment. Set at most one ID.\n#[repr(C)] pub struct MarmotMessageDraftAttachmentSaveInput {\n");
    for tag in ["Retained", "Inline", "Removed"] {
        for f in payload(en, tag)? {
            match f.as_type() {
                Type::Record { name, .. } if name == "MessageDraftAttachmentFfi" => {
                    writeln!(out, "pub {}:Marmot{}Input,", f.name(), base(&name)?)?
                }
                Type::String => field(
                    out,
                    &format!("{}_{}", tag.to_snake_case(), f.name()),
                    &Type::String,
                    true,
                    owners,
                )?,
                ty => bail!("unexpected draft attachment {ty:?}"),
            }
        }
    }
    out.push_str("}\n");
    Ok(())
}

pub fn generate(ci: &ComponentInterface, owners: &mut Owners) -> Result<String> {
    let mut out = String::from(
        "// Generated by marmot-c-bindgen. Run `just c-generate`.\nuse std::ffi::c_char;\n",
    );
    let mut list = Fields::record();
    list.prepare.push_str("let (items, len) = crate::memory::owned_vec(value.into_iter().map(crate::memory::owned_c_string).collect());\n");
    list.field("", "items", "*mut *mut c_char", "items");
    list.field("", "len", "usize", "len");
    list.free("items", "crate::memory::free_vec(*items, *len)");
    list.owned.push("len".into());
    list.emit(
        &mut out,
        "/// Free owned roots with marmot_string_list_free.\n",
        "MarmotStringList",
        "Vec<String>",
    )?;
    out.push_str("/// Borrowed row. (NULL, 0) is empty.\n#[repr(C)] pub struct MarmotStringArray { pub values:*const *const c_char, pub values_len:usize, }\n");
    record(&mut out, ci, owners, "ChatListViewQuery")?;
    for (module, stem) in [
        ("group", "InitialGroupImage"),
        ("group", "CreateGroupOptions"),
        ("group", "DirectConversationOptions"),
        ("media", "MediaUploadAttachmentRequest"),
        ("media", "MediaUploadRequest"),
        ("draft", "MessageDraftAttachment"),
        ("draft", "MessageDraftAttachmentFileRequest"),
        ("timeline", "TimelineMessageQuery"),
    ] {
        let ty = record(&mut out, ci, owners, stem)?;
        let ffi = format!("{stem}Ffi");
        let root = if module == "group" {
            "marmot_uniffi"
        } else {
            "marmot_uniffi::conversions"
        };
        writeln!(out, "use {root}::{ffi};")?;
        let fallible = inputs::reader(&mut out, ci, owners, &ffi, &ty)?;
        let path = format!("crate::types::{module}::{ty}");
        ensure!(
            owners
                .readers
                .insert(ffi.clone(), (path, fallible))
                .is_none(),
            "duplicate reader for {ffi}"
        );
    }
    for ffi in [
        "ChatListFilterNodeFfi",
        "AppInvitePlanMemberFailureFfi",
        "AppInvitePlanMemberStatusFfi",
        "InviteDeliveryStateFfi",
        "MarkdownBlockFfi",
        "MessageDraftAttachmentInputFfi",
        "LocalSendStatusFfi",
    ] {
        let en = ci
            .get_enum_definition(ffi)
            .with_context(|| format!("missing {ffi}"))?;
        match ffi {
            "MarkdownBlockFfi" => markdown(&mut out, en, owners)?,
            "MessageDraftAttachmentInputFfi" => draft(&mut out, en, owners)?,
            _ => tagged(&mut out, en, owners)?,
        }
    }
    inputs::layout_readers(&mut out, ci, owners)?;
    Ok(out)
}
