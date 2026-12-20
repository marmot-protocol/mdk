//! C ownership, documentation and layout exceptions for pre-existing ABI records.
use super::*;
use crate::fields::Fields;
use std::fmt::Write;

#[derive(Default)]
pub struct Record {
    pub ffi: String,
    pub free: Option<String>,
    pub list_free: Option<String>,
    input: Option<Input>,
    columns: BTreeMap<String, (usize, String)>,
    rules: BTreeMap<&'static str, &'static str>,
}

#[derive(Clone, Copy)]
pub enum Input {
    Borrowed,
    Value,
}

impl Record {
    pub fn published<'a>(
        ffi: &str,
        columns: impl Iterator<Item = &'a str>,
        defaults: &mut BTreeSet<String>,
    ) -> Result<Self> {
        let mut record = Self {
            ffi: ffi.into(),
            ..Self::default()
        };
        for (index, column) in columns.enumerate() {
            let (field, ty) = column
                .split_once(':')
                .with_context(|| format!("invalid C column {column}"))?;
            if ty.starts_with("Marmot") && record.columns.contains_key(&format!("has_{field}")) {
                defaults.insert(ty.into());
            }
            ensure!(
                record
                    .columns
                    .insert(field.into(), (index, ty.into()))
                    .is_none(),
                "{ffi}: duplicate published field {field}"
            );
        }
        record.input = match ffi {
            "AuditLogSettingsFfi" | "AuditLogRetentionFfi" | "RelayTelemetrySettingsFfi" => {
                Some(Input::Value)
            }
            "UserProfileMetadataFfi"
            | "ConversationWindowRevisionFfi"
            | "AuditLogSourceFfi"
            | "AuditOtlpConfigV5Ffi"
            | "AppBlobEndpointFfi"
            | "MediaLocatorFfi"
            | "ProductEventPropertyFfi"
            | "ProductAnalyticsMetadataFfi"
            | "RelayTelemetryResourceFfi"
            | "RelayTelemetryRuntimeConfigFfi"
            | "RelayRepairProposalFfi"
            | "RelayRepairTagChangeFfi"
            | "RelayRepairEntryFfi" => Some(Input::Borrowed),
            _ => None,
        };
        let rules: &[(&str, &str)] = match ffi {
            "RecoveryWordsFfi" => &[("words", "secret")],
            "OnboardingRelayTagFfi" | "OnboardingRelayTagChangeFfi" => {
                &[("fields", "json"), ("endpoint", "json")]
            }
            "OnboardingRelayRepairFfi" => {
                &[("original_content", "json"), ("proposed_content", "json")]
            }
            "OnboardingRepairProposalFfi" => &[("follows", "string_list")],
            "RetainedAttachmentSummaryFfi" => &[("target", "flatten")],
            "AccountRelayHealthFfi" => &[("active_highest_severity", "inline")],
            _ => &[],
        };
        record.rules.extend(rules.iter().copied());
        Ok(record)
    }

    pub fn borrowed(&self) -> Option<bool> {
        self.input.map(|m| matches!(m, Input::Borrowed))
    }

    fn rule(
        &self,
        name: &str,
        ty: &Type,
        column: Option<&str>,
        is_input: bool,
    ) -> Option<&'static str> {
        let layout_reader = inputs::LAYOUT_RECORDS.contains(&self.ffi.as_str());
        match (ty, column) {
            (Type::Boolean, Some("uint8_t")) => Some("flag"),
            (Type::Boolean, Some("bool")) if self.input.is_some() => Some("native_bool"),
            (Type::Boolean, None) if is_input || layout_reader => Some("flag"),
            (Type::Enum { .. }, None) if is_input || layout_reader => Some("enum_val"),
            (Type::Enum { .. }, Some("uint32_t")) => Some("enum_val"),
            (Type::Optional { inner_type }, None | Some("uint32_t"))
                if (is_input || layout_reader) && matches!(**inner_type, Type::Enum { .. }) =>
            {
                Some("inline_enum_val")
            }
            (Type::Optional { inner_type }, _)
                if (is_input || layout_reader)
                    && scalar(inner_type).is_some()
                    && **inner_type != Type::Boolean =>
            {
                Some("flag_scalar")
            }
            (Type::Sequence { inner_type }, None | Some("uint32_t" | "uint32_t*"))
                if (is_input || layout_reader) && matches!(**inner_type, Type::Enum { .. }) =>
            {
                Some("enum_val_vec")
            }
            (Type::Optional { inner_type }, Some(t))
                if t.starts_with("Marmot") && matches!(**inner_type, Type::Enum { .. }) =>
            {
                Some("inline")
            }
            _ => self.rules.get(name).copied(),
        }
    }
}

fn ownership(ffi: &str) -> Option<&'static str> {
    Some(match ffi {
        "UserProfileMetadataFfi" => {
            "Borrowed on input. Free the owned result with `marmot_user_profile_metadata_free`."
        }
        "AuditOtlpConfigV5Ffi" => {
            "The host owns the input strings. The returned copy redacts credentials."
        }
        "CreatedGroupFfi" => {
            "The enclosing result owns this record. Do not free its fields separately."
        }
        "RecoveryWordsFfi" => {
            "Free promptly. The library erases the returned word buffers, not copies made by the host."
        }
        "MediaAttachmentReferenceFfi" => {
            "On input, keep the reference and its nested locators alive for the call."
        }
        "AccountAttachmentPageFfi" => {
            "Borrow handles while the result is live, or clone the version baseline."
        }
        "AttachmentLocalAssetFfi" => {
            "A NULL reference also means NULL verification. A non-NULL reference with byte_count zero identifies a verified empty file."
        }
        "AttachmentLocalBytesFfi" => {
            "The host controls decoding and the lifetime of any plaintext it copies."
        }
        "AttachmentPageFfi" => {
            "Keep this result live while borrowing its cursor or version. Do not free fields separately."
        }
        "ChatStoragePageFfi" => "Borrow next_cursor only while this page is live.",
        "RetainedAttachmentSummaryFfi" => {
            "The target fields are inline. The containing page owns the strings."
        }
        "RetainedAttachmentsPageFfi" => "Borrow next_cursor only while this page is live.",
        "AttachmentBodyRemovalFfi" => {
            "Source-slot identity borrowed from its containing removal page."
        }
        "AttachmentBodyRemovalPageFfi" => {
            "Owned durable removal page; free only with marmot_body_removal_page_free, including its strings and array. Copy next_cursor before freeing if it will be persisted or reused."
        }
        "Nip46StatusFfi" => {
            "Only read last_error when has_last_error is true. Strings are nullable."
        }
        _ => return None,
    })
}

impl Generator<'_> {
    pub fn command_record(&mut self, ffi: &str, out: &mut String) -> Result<()> {
        let record = Record {
            ffi: ffi.into(),
            ..Record::default()
        };
        self.write_record(&record, out)
            .with_context(|| format!("C record {ffi}"))
    }

    pub(super) fn write_record(&mut self, record: &Record, out: &mut String) -> Result<()> {
        let ffi = &record.ffi;
        let input = record
            .input
            .or_else(|| self.inputs.contains(ffi).then_some(Input::Borrowed));
        let mirror = format!("Marmot{}", base(ffi)?);
        let definition = self
            .ci
            .get_record_definition(ffi)
            .context("not a UniFFI record")?;
        for &name in record.rules.keys() {
            ensure!(
                definition.fields().iter().any(|f| f.name() == name),
                "unknown field {name}"
            );
        }
        // Flatten before ordering so new child fields also follow every published column.
        let mut fields = Vec::with_capacity(definition.fields().len());
        let mut flattened = false;
        for field in definition.fields() {
            let name = field.name();
            if record.rules.get(name) != Some(&"flatten") {
                fields.push((field, None));
                continue;
            }
            flattened = true;
            let Type::Record { name: child, .. } = field.as_type() else {
                bail!("{name}: flatten requires a record");
            };
            ensure!(input.is_none(), "{name}: flatten requires an owned output");
            let child = self
                .ci
                .get_record_definition(&child)
                .context("missing nested record")?;
            ensure!(
                !child.fields().is_empty(),
                "{name}: cannot flatten an empty record"
            );
            fields.extend(child.fields().iter().map(|member| (member, Some(name))));
        }
        // cbindgen escapes C++ keywords (e.g. operator_) but a literal trailing _ wins.
        let column = |name: &str| {
            record.columns.get(name).or_else(|| {
                record.columns.iter().find_map(|(key, value)| {
                    (key.strip_suffix('_') == Some(name)
                        && !definition.fields().iter().any(|f| f.name() == key))
                    .then_some(value)
                })
            })
        };
        if !record.columns.is_empty() {
            fields.sort_by_key(|(f, _)| column(f.name()).map_or(usize::MAX, |(index, _)| *index));
        }
        let mut docs = header::attrs(definition.docstring());
        header::docs(&mut docs, ownership(ffi));
        let mut layout = Fields::record();
        let mut inputs = String::new();
        let mut nested = String::new();
        for (field, parent) in fields {
            let name = field.name();
            let ty = field.as_type();
            let mut attrs = header::attrs(field.docstring());
            let note = match (ffi.as_str(), name) {
                ("MediaAttachmentReferenceFfi", "display_name") => Some(
                    "Output only. Ignored on input and may be NULL. Display this instead of `file_name`.",
                ),
                ("OnboardingDevicePackageFfi", "client") => {
                    Some("Nullable. Treat this peer-controlled label as untrusted text.")
                }
                ("StickerImportResultFfi", "skipped_signal_sticker_ids") => {
                    Some("The pair is (NULL, 0) when no IDs were skipped.")
                }
                _ => None,
            };
            header::docs(&mut attrs, note);
            let rule = record.rule(
                name,
                &ty,
                column(name).map(|(_, ty)| ty.as_str()),
                input.is_some(),
            );
            let note = match (rule, &ty) {
                (Some("json"), Type::Sequence { .. }) => Some(
                    "Each element is a JSON string literal. Decode once, preserving embedded NULs."
                        .into(),
                ),
                (Some("json"), Type::Optional { .. }) => Some(
                    "NULL or a JSON string literal. Decode once, preserving embedded NULs.".into(),
                ),
                (Some("json"), _) => {
                    Some("JSON string literal. Decode once, preserving embedded NULs.".into())
                }
                (Some("enum_val"), Type::Enum { name, .. }) => Some(format!(
                    "Marmot{} discriminant carried as uint32_t.",
                    base(name)?
                )),
                (Some("inline_enum_val"), Type::Optional { inner_type }) => {
                    if let Type::Enum { name: en, .. } = &**inner_type {
                        Some(format!(
                            "Nonzero `has_{name}` selects Marmot{} discriminant carried as uint32_t.",
                            base(en)?
                        ))
                    } else {
                        None
                    }
                }
                (Some("enum_val_vec"), Type::Sequence { inner_type }) => {
                    if let Type::Enum { name: en, .. } = &**inner_type {
                        Some(format!(
                            "Array of Marmot{} discriminants carried as uint32_t.",
                            base(en)?
                        ))
                    } else {
                        None
                    }
                }
                (Some("flag_scalar"), _) => {
                    Some(format!("Read `{name}` only when `has_{name}` is nonzero."))
                }
                (Some("flag"), _) => Some("Nonzero means true.".into()),
                (Some("inline"), _) => Some(format!("Read only when has_{name} is true.")),
                _ => None,
            };
            if let Some(note) = note {
                write!(attrs, "#[doc = {note:?}] ")?;
            }
            let value = if let Some(parent) = parent {
                ensure!(
                    ty == Type::String || scalar(&ty).is_some(),
                    "{parent}.{name}: expected a string or scalar"
                );
                format!("value.{parent}.{name}")
            } else {
                format!("value.{name}")
            };
            self.record_field(&mut layout, &attrs, name, &ty, rule, value)
                .with_context(|| format!("field {name}"))?;
            if let Some(mode) = input {
                let enum_mirror = match (&ty, rule) {
                    (Type::Enum { .. }, Some("enum_val")) => Some(self.mirror(&ty)?),
                    (Type::Optional { inner_type }, Some("inline_enum_val"))
                    | (Type::Sequence { inner_type }, Some("enum_val_vec")) => {
                        Some(self.mirror(inner_type)?)
                    }
                    _ => None,
                };
                let expr = input_field_with_mirror(
                    name,
                    &ty,
                    rule,
                    mode,
                    self.owners,
                    enum_mirror.as_deref(),
                )?;
                // Borrowed children must validate before the enclosing strings, regardless of layout.
                let dest = if matches!(ty, Type::Optional { inner_type } if matches!(*inner_type, Type::Record { .. }))
                {
                    &mut nested
                } else {
                    &mut inputs
                };
                writeln!(dest, "                    {name}: {expr},")?;
            }
        }
        if flattened {
            // Initializers include the generated presence flags and vector lengths, in either field order.
            let mut names = BTreeSet::new();
            for init in &layout.init {
                let name = init.split_once(':').map_or(init.as_str(), |(name, _)| name);
                ensure!(names.insert(name), "duplicate flattened field {name}");
            }
        }
        layout.emit(out, &docs, &mirror, ffi)?;
        // Debug output for removal pages must never include target identifiers or pointers.
        let debug_fields = match ffi.as_str() {
            "AttachmentBodyRemovalFfi" => r#".field("state", &self.state)"#,
            "AttachmentBodyRemovalPageFfi" => {
                r#".field("removal_count", &self.removals_len)
                .field("reset_required", &self.reset_required).field("has_more", &self.has_more)"#
            }
            _ => "",
        };
        if !debug_fields.is_empty() {
            writeln!(
                out,
                r#"impl std::fmt::Debug for {mirror} {{
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{
                    f.debug_struct("{mirror}"){debug_fields}.finish_non_exhaustive()
                }}
            }}"#
            )?;
        }
        if let Some(free) = &record.free {
            fields::root_free(out, &mirror, free, "ptr")?;
        }
        if let Some(free) = record.list_free.as_ref().or_else(|| self.lists.get(ffi)) {
            fields::list(out, &format!("{mirror}List"), &mirror, ffi, free)?;
        }
        if let Some(mode) = input {
            writeln!(out, "        impl {mirror} {{")?;
            match mode {
                Input::Value => writeln!(
                    out,
                    "            pub(crate) fn to_ffi(&self) -> {ffi} {{\n                {ffi} {{\n{inputs}                }}"
                )?,
                Input::Borrowed => writeln!(
                    out,
                    "            /// # Safety\n            /// Non-null input pointers must be valid for the duration of the call.\n            pub(crate) unsafe fn to_ffi(&self) -> Result<{ffi}, crate::MarmotStatus> {{\n                Ok({ffi} {{\n{nested}{inputs}                }})"
                )?,
            }
            out.push_str("            }\n        }\n");
        }
        Ok(())
    }

    fn record_field(
        &mut self,
        fields: &mut Fields,
        attrs: &str,
        name: &str,
        ty: &Type,
        rule: Option<&str>,
        value: String,
    ) -> Result<()> {
        let string = |inner: &Type| *inner == Type::String;
        let vector = |t: &Type| matches!(t,Type::Sequence{inner_type} if string(inner_type));
        let optional = |fields: &mut Fields, ty: &str, expr: &str| {
            fields.field(
                attrs,
                &format!("has_{name}"),
                "bool",
                &format!("{value}.is_some()"),
            );
            fields.field(
                "#[doc = \"Only meaningful when the matching `has_` flag is set.\"] ",
                name,
                ty,
                expr,
            );
        };
        const JSON: &str =
            "serde_json::to_string(&text).expect(\"JSON string encoding is infallible\")";
        match (rule, ty) {
            (None | Some("json"), Type::String) => {
                let text = if rule.is_some() {
                    format!(
                        "serde_json::to_string(&{value}).expect(\"JSON string encoding is infallible\")"
                    )
                } else {
                    value
                };
                fields.string(
                    attrs,
                    name,
                    &format!("crate::memory::owned_c_string({text})"),
                );
            }
            (None | Some("json"), Type::Optional { inner_type }) if string(inner_type) => {
                let text = if rule.is_some() {
                    format!("{value}.map(|text| {JSON})")
                } else {
                    value
                };
                fields.string(
                    attrs,
                    name,
                    &format!("crate::memory::owned_opt_c_string({text})"),
                );
            }
            (None | Some("secret" | "json"), t) if vector(t) => {
                let convert = if rule == Some("json") {
                    format!("|text| crate::memory::owned_c_string({JSON})")
                } else {
                    "crate::memory::owned_c_string".into()
                };
                let free = if rule == Some("secret") {
                    "free_secret_c_strings"
                } else {
                    "free_vec"
                };
                fields.owned_vector(
                    attrs,
                    name,
                    "*mut ::std::ffi::c_char",
                    &format!("{value}.into_iter().map({convert}).collect()"),
                    free,
                );
            }
            (Some("flag"), Type::Boolean) => {
                fields.field(attrs, name, "u8", &format!("u8::from({value})"))
            }
            (Some("native_bool"), Type::Boolean) => fields.field(attrs, name, "bool", &value),
            (Some("inline"), Type::Optional { inner_type }) => {
                let Type::Enum { name: en, .. } = &**inner_type else {
                    bail!("expected an optional enum");
                };
                ensure!(
                    self.ci
                        .get_enum_definition(en)
                        .is_some_and(|e| !e.variants().is_empty()
                            && e.variants().iter().all(|v| v.fields().is_empty())),
                    "inline requires a fieldless enum"
                );
                optional(
                    fields,
                    &self.mirror(inner_type)?,
                    &format!("{value}.map(Into::into).unwrap_or_default()"),
                );
            }
            (Some("enum_val"), Type::Enum { name: en, .. })
                if self.ci.get_enum_definition(en).is_some_and(|e| e.is_flat()) =>
            {
                fields.field(
                    attrs,
                    name,
                    "u32",
                    &format!("{}::from({value}) as u32", self.mirror(ty)?),
                );
            }
            (Some("inline_enum_val"), Type::Optional { inner_type }) => {
                let Type::Enum { name: en, .. } = &**inner_type else {
                    bail!("expected an optional enum");
                };
                ensure!(
                    self.ci
                        .get_enum_definition(en)
                        .is_some_and(|e| !e.variants().is_empty() && e.is_flat()),
                    "inline_enum_val requires a flat enum"
                );
                let mirror = self.mirror(inner_type)?;
                fields.field(
                    attrs,
                    &format!("has_{name}"),
                    "u8",
                    &format!("u8::from({value}.is_some())"),
                );
                fields.field(
                    "#[doc = \"Only meaningful when the matching `has_` flag is nonzero.\"] ",
                    name,
                    "u32",
                    &format!("{value}.map(|v| {mirror}::from(v) as u32).unwrap_or(0)"),
                );
            }
            (Some("flag_scalar"), Type::Optional { inner_type }) => {
                let t = scalar(inner_type).context("flag_scalar requires a scalar")?;
                fields.field(
                    attrs,
                    &format!("has_{name}"),
                    "u8",
                    &format!("u8::from({value}.is_some())"),
                );
                fields.field(
                    "#[doc = \"Only meaningful when the matching `has_` flag is nonzero.\"] ",
                    name,
                    t,
                    &format!("{value}.unwrap_or_default()"),
                );
            }
            (Some("enum_val_vec"), Type::Sequence { inner_type }) => {
                let Type::Enum { name: en, .. } = &**inner_type else {
                    bail!("expected an enum sequence");
                };
                ensure!(
                    self.ci.get_enum_definition(en).is_some_and(|e| e.is_flat()),
                    "enum_val_vec requires a flat enum"
                );
                let mirror = self.mirror(inner_type)?;
                fields.vector(
                    attrs,
                    name,
                    "u32",
                    &format!("{value}.into_iter().map(|v| {mirror}::from(v) as u32).collect()"),
                );
            }
            (Some("string_list"), Type::Optional { inner_type }) if vector(inner_type) => {
                fields.optional_record(attrs, name, "crate::types::common::MarmotStringList")
            }
            (Some(policy), _) => bail!("invalid policy {policy} for {ty:?}"),
            (None, Type::Optional { inner_type }) => {
                if let Some(t) = scalar(inner_type) {
                    optional(fields, t, &format!("{value}.unwrap_or_default()"));
                } else {
                    fields.optional_record(attrs, name, &self.mirror(inner_type)?);
                }
            }
            (None, Type::Bytes) => fields.vector(attrs, name, "u8", &value),
            (None, Type::Sequence { inner_type }) => {
                if let Some(t) = scalar(inner_type) {
                    fields.vector(attrs, name, t, &value);
                } else {
                    let item = self.mirror(inner_type)?;
                    fields.vector(
                        attrs,
                        name,
                        &item,
                        &format!("{value}.into_iter().map({item}::from).collect()"),
                    );
                }
            }
            (None, Type::Object { .. }) => fields.boxed(
                attrs,
                name,
                &self.mirror(ty)?,
                &format!("crate::memory::boxed({value}.into())"),
            ),
            (None, t) => {
                if let Some(t) = scalar(t) {
                    fields.field(attrs, name, t, &value);
                } else {
                    fields.field(attrs, name, &self.mirror(t)?, &format!("{value}.into()"));
                    if !matches!(t,Type::Enum{name,..} if self.ci.get_enum_definition(name).is_some_and(|e|e.is_flat()))
                    {
                        fields.free(
                            name,
                            &format!("crate::memory::CFree::free_in_place({name})"),
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

pub fn input_field(
    name: &str,
    ty: &Type,
    rule: Option<&str>,
    mode: Input,
    owners: &Owners,
) -> Result<String> {
    input_field_with_mirror(name, ty, rule, mode, owners, None)
}

fn input_field_with_mirror(
    name: &str,
    ty: &Type,
    rule: Option<&str>,
    mode: Input,
    owners: &Owners,
    enum_mirror: Option<&str>,
) -> Result<String> {
    Ok(match (ty, rule) {
        (Type::Boolean, Some("flag")) => format!("crate::memory::c_bool(self.{name})"),
        (Type::Boolean, Some("native_bool")) => format!("self.{name}"),
        (Type::Boolean, None) => bail!("{name}: borrowed booleans require flag"),
        (t, None) if scalar(t).is_some() => format!("self.{name}"),
        _ if matches!(mode, Input::Value) => bail!("{name}: value inputs must be scalars"),
        (Type::Enum { .. }, Some("enum_val")) => {
            let mirror = enum_mirror.context("missing enum mirror for enum_val")?;
            format!("<{mirror} as crate::CEnum>::from_c(self.{name})?.into()")
        }
        (Type::Optional { .. }, Some("inline_enum_val")) => {
            let mirror = enum_mirror.context("missing enum mirror for inline_enum_val")?;
            format!(
                "if crate::memory::c_bool(self.has_{name}) {{ Some(<{mirror} as crate::CEnum>::from_c(self.{name})?.into()) }} else {{ None }}"
            )
        }
        (Type::Optional { .. }, Some("flag_scalar")) => {
            format!("crate::memory::c_bool(self.has_{name}).then_some(self.{name})")
        }
        (Type::Sequence { .. }, Some("enum_val_vec")) => {
            let mirror = enum_mirror.context("missing enum mirror for enum_val_vec")?;
            format!(
                r#"unsafe {{ crate::Abi::borrowed_slice(self.{name}, self.{name}_len, "{name} was NULL with nonzero length") }}?.iter().map(|&raw| <{mirror} as crate::CEnum>::from_c(raw).map(Into::into)).collect::<Result<Vec<_>, _>>()?"#
            )
        }
        (Type::Sequence { inner_type }, None) if **inner_type == Type::String => {
            format!("unsafe {{ crate::Abi::str_array(self.{name}.cast(), self.{name}_len) }}?")
        }
        (Type::Sequence { inner_type }, None) if matches!(**inner_type, Type::Record { .. }) => {
            let Type::Record { name: child, .. } = &**inner_type else {
                unreachable!()
            };
            let convert = match owners.records.get(child).and_then(|r| r.input) {
                Some(Input::Value) => "|item| Ok(item.to_ffi())",
                _ => "|item| item.to_ffi()",
            };
            format!(
                "unsafe {{ crate::Abi::struct_array(self.{name}, self.{name}_len, {convert}) }}?"
            )
        }
        (Type::String, None) => format!("unsafe {{ crate::Abi::required_str(self.{name}) }}?"),
        (Type::Optional { inner_type }, None) if **inner_type == Type::String => {
            format!("unsafe {{ crate::Abi::optional_str(self.{name}) }}?")
        }
        (Type::Optional { inner_type }, None) => {
            let Type::Record { name: child, .. } = &**inner_type else {
                bail!("{name}: unsupported borrowed field {ty:?}")
            };
            let read = match owners.records.get(child).and_then(|r| r.input) {
                Some(Input::Borrowed) => "unsafe { value.to_ffi() }?",
                Some(Input::Value) => "value.to_ffi()",
                None => bail!("{name}: {child} needs a borrowed reader"),
            };
            format!(
                "if let Some(value) = unsafe {{ self.{name}.as_ref() }} {{ Some({read}) }} else {{ None }}"
            )
        }
        _ => bail!("{name}: unsupported borrowed input {ty:?}; provide an explicit reader"),
    })
}
