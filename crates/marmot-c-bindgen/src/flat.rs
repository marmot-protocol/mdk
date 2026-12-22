//! C callers pass these records as separate parameters, not struct pointers.
use super::*;
use std::fmt::Write;

pub struct Reader {
    params: String,
    args: String,
    helper: String,
    pub source: String,
}

impl Reader {
    fn new(ci: &ComponentInterface, name: &str, optional: bool) -> Result<Self> {
        let record = ci
            .get_record_definition(name)
            .with_context(|| format!("missing flat input {name}"))?;
        let helper = format!("read_{}", base(name)?.to_snake_case());
        let mut params = Vec::new();
        let mut args = Vec::new();
        let mut fields = String::new();
        let mut flags = Vec::new();
        let mut source = String::new();
        for field in record.fields() {
            let n = field.name();
            let read = match field.as_type() {
                Type::String => {
                    params.push(format!("{n}: *const c_char"));
                    args.push(n.to_owned());
                    format!("unsafe {{crate::Abi::required_str({n})}}?")
                }
                Type::Sequence { inner_type } if *inner_type == Type::String => {
                    params.push(format!("{n}: *const *const c_char, {n}_len: usize"));
                    args.push(format!("{n}, {n}_len"));
                    format!("unsafe {{crate::Abi::str_array({n},{n}_len)}}?")
                }
                Type::Boolean if name == "OnboardingOptionsFfi" => {
                    let flag = format!("MARMOT_ONBOARDING_{}", n.to_ascii_uppercase());
                    let bit = match n {
                        "create_missing_inbox_list" => 1,
                        "pass_device_notice_when_none_found" => 2,
                        "selected_relays_only" => 4,
                        _ => bail!("assign a C onboarding flag for {n}"),
                    };
                    header::docs(&mut source, field.docstring());
                    writeln!(source, "pub const {flag}:u32 = {bit};")?;
                    let expr = format!("flags & {flag} != 0");
                    flags.push(flag);
                    expr
                }
                ty => bail!("unsupported flat field {name}.{n}: {ty:?}"),
            };
            writeln!(fields, "{n}: {read},")?;
        }
        let params = params.join(", ");
        let args = args.join(", ");
        let extra = if flags.is_empty() {
            ""
        } else {
            writeln!(
                source,
                "const ONBOARDING_FLAGS:u32 = {};",
                flags.join(" | ")
            )?;
            ", flags: u32"
        };
        let mut result = format!("marmot_uniffi::{name}");
        let mut literal = format!("{result} {{ {fields} }}");
        let mut guard = "";
        if optional {
            ensure!(
                record
                    .fields()
                    .iter()
                    .any(|f| f.name() == "recipient_pubkey" && f.as_type() == Type::String),
                "missing moderation recipient"
            );
            // NULL clears reporting without reading the unused relay array.
            guard = "if recipient_pubkey.is_null() {return Ok(None);}";
            result = format!("Option<{result}>");
            literal = format!("Some({literal})");
        }
        writeln!(
            source,
            "unsafe fn {helper}({params}{extra}) -> Result<{result},MarmotStatus> {{ {guard} Ok({literal}) }}"
        )?;
        Ok(Self {
            params,
            args,
            helper,
            source,
        })
    }
}

impl Generator<'_> {
    pub fn flat_argument(
        &mut self,
        method: &str,
        field: &str,
        ty: &Type,
        with_flags: bool,
    ) -> Result<(String, String)> {
        let (ffi, optional) = match (method, field) {
            ("begin_onboarding" | "begin_nip46_onboarding", "options") => {
                ("OnboardingOptionsFfi", false)
            }
            ("configure_moderation_reporting", "config") => ("ModerationReportConfigFfi", true),
            (
                "fetch_sticker_asset"
                | "send_sticker"
                | "send_tagged_sticker"
                | "submit_tagged_sticker",
                "sticker_ref",
            ) => ("StickerRefFfi", false),
            _ => return self.argument(method, field, ty),
        };
        let inner = match ty {
            Type::Optional { inner_type } if optional => inner_type.as_ref(),
            _ if !optional => ty,
            _ => bail!("expected optional {ffi}"),
        };
        ensure!(
            matches!(inner,Type::Record{name,..} if name==ffi),
            "expected {ffi}"
        );
        let reader = match self.flat.entry(ffi) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(Reader::new(self.ci, ffi, optional)?)
            }
        };
        let mut params = reader.params.clone();
        let extra = if with_flags {
            params.push_str(", flags: u32");
            ", flags"
        } else if ffi == "OnboardingOptionsFfi" {
            ", 0"
        } else {
            ""
        };
        Ok((
            params,
            format!(
                "try_arg!(unsafe {{ {}({}{extra}) }})",
                reader.helper, reader.args
            ),
        ))
    }
}
