//! Each payload field supplies its C layout, ownership transfer and matching release.
use super::*;
use crate::enums::Policy;
use std::fmt::Write;
use uniffi_bindgen::interface::Variant;

use crate::fields::Fields;

impl Generator<'_> {
    fn payload_field(
        &mut self,
        payload: &mut Fields,
        policy: &Policy,
        tag: &str,
        field: &uniffi_bindgen::interface::Field,
    ) -> Result<()> {
        let name = field.name();
        let ty = &field.as_type();
        let ffi = policy.ffi();
        let attrs = policy.documented(&format!("{tag}.{name}"), field.docstring());
        let attrs = attrs.as_str();
        match ty {
            Type::String => payload.string(
                attrs,
                name,
                &format!("crate::memory::owned_c_string({name})"),
            ),
            Type::Bytes => payload.vector(attrs, name, "u8", name),
            Type::Sequence { inner_type } => {
                let (item, values) = match &**inner_type {
                    Type::String => (
                        "*mut ::std::ffi::c_char".into(),
                        format!("{name}.into_iter().map(crate::memory::owned_c_string).collect()"),
                    ),
                    t if scalar(t).is_some() => (scalar(t).unwrap().into(), name.to_owned()),
                    Type::Sequence { inner_type: cell }
                        if ffi == "MarkdownBlockFfi"
                            && matches!(&**cell,Type::Record{name,..} if name == "MarkdownTableCellFfi") =>
                    {
                        (
                            "MarmotMarkdownTableRow".into(),
                            format!("{name}.into_iter().map(Into::into).collect()"),
                        )
                    }
                    t => (
                        self.mirror(t)?,
                        format!("{name}.into_iter().map(Into::into).collect()"),
                    ),
                };
                payload.vector(attrs, name, &item, &values);
            }
            Type::Optional { inner_type } => {
                match &**inner_type {
                    Type::String => payload.string(
                        attrs,
                        name,
                        &format!("crate::memory::owned_opt_c_string({name})"),
                    ),
                    Type::Enum { name: en, .. }
                        if ffi == "GroupEventKindFfi" && en == "OversizedArtifactFfi" =>
                    {
                        payload.string(attrs,name,&format!("crate::memory::owned_opt_c_string({name}.map(|item| item.to_string()))"));
                    }
                    t if scalar(t).is_some()
                        || matches!(t,Type::Enum{name,..} if name == "EventSizeClassFfi") =>
                    {
                        payload.field(
                            policy.attrs(&format!("{tag}.has_{name}")),
                            &format!("has_{name}"),
                            "bool",
                            &format!("{name}.is_some()"),
                        );
                        if let Some(t) = scalar(t) {
                            payload.field(attrs, name, t, &format!("{name}.unwrap_or_default()"));
                        } else {
                            payload.field(
                                attrs,
                                name,
                                &self.mirror(t)?,
                                &format!("{name}.map(Into::into).unwrap_or_default()"),
                            );
                        }
                    }
                    t => payload.boxed(
                        attrs,
                        name,
                        &self.mirror(t)?,
                        &format!("crate::memory::boxed_opt({name}.map(Into::into))"),
                    ),
                }
            }
            Type::Enum { name: en, .. }
                if ffi == "MarkdownInlineFfi" && en == "MarkdownLinkVerdictFfi" =>
            {
                payload.boxed(
                    attrs,
                    name,
                    &self.mirror(ty)?,
                    &format!("crate::memory::boxed({name}.into())"),
                );
            }
            t if scalar(t).is_some() => payload.field(attrs, name, scalar(t).unwrap(), name),
            t => {
                payload.field(attrs, name, &self.mirror(t)?, &format!("{name}.into()"));
                if !matches!(t,Type::Enum{name,..} if self.ci.get_enum_definition(name).is_some_and(|en|en.is_flat()))
                {
                    payload.free(
                        name,
                        &format!("crate::memory::CFree::free_in_place({name})"),
                    );
                }
            }
        }
        Ok(())
    }

    pub fn union(&mut self, policy: &Policy, variants: &[&Variant], attrs: &str) -> Result<String> {
        let mirror = &policy.mirror;
        let ffi = &policy.source;
        let mut out = format!("{attrs}#[repr(C)]\npub enum {mirror} {{\n");
        let mut convert = String::new();
        let mut cleanup = Vec::new();
        for v in variants {
            let tag = v.name();
            let docs = policy.documented(tag, v.docstring());
            if !v.has_fields() {
                writeln!(out, "    {docs}{tag},")?;
                writeln!(convert, "            {ffi}::{tag} => Self::{tag},")?;
                continue;
            }
            let mut body = Fields::default();
            let mut args = Vec::new();
            for field in v.fields() {
                let name = field.name();
                ensure!(
                    syn::parse_str::<syn::Ident>(name).is_ok(),
                    "{ffi}::{tag} needs named fields, got {name:?}"
                );
                args.push(name);
                self.payload_field(&mut body, policy, tag, field)
                    .with_context(|| format!("{ffi}::{tag}.{name}"))?;
            }
            writeln!(
                convert,
                "            {ffi}::{tag} {{ {} }} => {{",
                args.join(", ")
            )?;
            convert.push_str(&body.prepare);
            if ffi == "MarkdownBlockFfi" && tag == "Details" {
                // The original public union has room for a pointer, not all four fields.
                let value = format!(
                    "crate::memory::boxed(MarmotMarkdownDetails {{ {} }})",
                    body.init.join(", ")
                );
                body = Fields::default();
                body.boxed("", "details", "MarmotMarkdownDetails", &value);
            }
            writeln!(out, "    {docs}{tag} {{\n{}    }},", body.fields)?;
            writeln!(
                convert,
                "                Self::{tag} {{ {} }}\n            }}",
                body.init.join(", ")
            )?;
            if !body.owned.is_empty() {
                let pattern = format!("Self::{tag} {{ {}, .. }}", body.owned.join(", "));
                cleanup.push((pattern, body.release.concat()));
            }
        }
        writeln!(
            out,
            "}}\nimpl From<{ffi}> for {mirror} {{\n    fn from(value: {ffi}) -> Self {{\n        match value {{\n{convert}        }}\n    }}\n}}"
        )?;
        writeln!(
            out,
            "impl crate::memory::CFree for {mirror} {{\n    unsafe fn free_in_place(&mut self) {{"
        )?;
        match cleanup.as_slice() {
            [] => {}
            [(pattern, release)] if variants.len() == 1 => writeln!(
                out,
                "        let {pattern} = self;\n        unsafe {{{release} }}"
            )?,
            [(pattern, release)] => writeln!(
                out,
                "        if let {pattern} = self {{\n            unsafe {{{release} }}\n        }}"
            )?,
            arms => {
                out.push_str("        match self {\n");
                for (pattern, release) in arms {
                    writeln!(out, "            {pattern} => unsafe {{{release} }},")?;
                }
                if arms.len() != variants.len() {
                    out.push_str("            _ => {}\n");
                }
                out.push_str("        }\n");
            }
        }
        out.push_str("    }\n}");
        Ok(out)
    }
}
