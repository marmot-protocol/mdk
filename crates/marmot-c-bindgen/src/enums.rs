//! Published tags come from abi.json. Integer-only inputs have no C enum to read.
use super::*;
use std::fmt::Write;
use uniffi_bindgen::interface::{Enum, Variant};

pub const C_ENUM: &str = r#"
pub(crate) trait CEnum: Copy + 'static {
    const VARIANTS: &'static [Self];
    const OUT_OF_RANGE: &'static str;

    // C passes integers. Never construct a Rust enum before checking its discriminant.
    fn from_c(value: u32) -> Result<Self, MarmotStatus> {
        Self::VARIANTS.get(value as usize).copied().ok_or_else(|| {
            status::set_last_error(Self::OUT_OF_RANGE);
            MarmotStatus::InvalidArgument
        })
    }
}
"#;

pub const INTEGER_INPUTS: &[(&str, &str, &[&str])] = &[
    (
        "attachment_controls",
        "RuntimeNetworkClassFfi",
        &["Unknown", "Offline", "Metered", "Unmetered", "Restricted"],
    ),
    (
        "product_analytics",
        "UsageDiagnosticsDecisionFfi",
        &["AcceptanceRequired", "Declined", "Granted"],
    ),
    (
        "product_analytics",
        "ProductEventModeFfi",
        &["Journey", "Aggregate"],
    ),
    (
        "product_analytics",
        "ProductAnalyticsActivityFfi",
        &[
            "Foreground",
            "Background",
            "AccountChanged",
            "ForegroundNotification",
            "ForegroundDeepLink",
        ],
    ),
    (
        "product_analytics",
        "DiagnosticsExporterStatusFfi",
        &[
            "Disabled",
            "ConsentRequired",
            "Unconfigured",
            "UnsupportedBuild",
            "Ready",
            "ConfigurationRejected",
        ],
    ),
    (
        "product_analytics",
        "ProductPropertyKindFfi",
        &["Enum", "Boolean", "CountBucket", "DurationBucket"],
    ),
];

#[derive(Default)]
pub struct Policy {
    pub mirror: String,
    pub source: String,
    attrs: BTreeMap<String, String>,
    pins: &'static [&'static str],
}

impl Policy {
    pub fn new(mirror: String, source: String) -> Self {
        let pins: &[&str] = match source.as_str() {
            "RelayPolicyFfi" => &["PublicOnly", "AllowLoopback", "AllowLoopbackRelaysAndBlobs"],
            "LocalSendStatusFfi" => &[
                "Queued",
                "EngineOwned",
                "Completed",
                "Rejected",
                "RefusedNewMembers",
            ],
            _ => INTEGER_INPUTS
                .iter()
                .find_map(|&(_, ffi, tags)| (ffi == source).then_some(tags))
                .unwrap_or_default(),
        };
        let mut attrs = BTreeMap::new();
        let docs: &[(&str, &str)] = match source.as_str() {
            "GroupEventKindFfi" => &[(
                "QueuedIntentRefused.size_class",
                "Read only when `has_size_class` is true.",
            )],
            "MarmotEventFfi" => &[(
                "WelcomeDeliveryPending.size_class",
                "Read only when `has_size_class` is true.",
            )],
            "MarkdownInlineFfi" => &[
                ("Link.verdict", "Owned, never NULL."),
                ("Autolink.verdict", "Owned, never NULL."),
            ],
            _ => &[],
        };
        for &(key, note) in docs {
            attrs.insert(key.into(), header::attrs(Some(note)));
        }
        Self {
            mirror,
            source,
            pins,
            attrs,
        }
    }

    pub fn ffi(&self) -> &str {
        self.source.rsplit("::").next().unwrap()
    }

    pub fn documented(&self, key: &str, doc: Option<&str>) -> String {
        format!("{}{}", header::attrs(doc), self.attrs(key))
    }

    pub fn attrs(&self, key: &str) -> &str {
        self.attrs.get(key).map(String::as_str).unwrap_or_default()
    }
}

// cbindgen prefixes each screaming-snake-case variant with its enum name.
// Ignore word boundaries but reject collisions rather than guessing a tag.
fn key(name: &str) -> String {
    name.replace('_', "").to_ascii_uppercase()
}

impl Owners {
    pub fn read_tags(&mut self, text: &str) -> Result<()> {
        for line in text.lines() {
            let mut cols = line.split_whitespace();
            let name = cols.next().context("missing C enum name")?;
            let prefix = key(name);
            let mut order = Vec::new();
            for tag in cols {
                let tag = key(tag);
                order.push(
                    tag.strip_prefix(&prefix)
                        .with_context(|| format!("unexpected {name} tag {tag}"))?
                        .to_owned(),
                );
            }
            ensure!(
                !order.is_empty() && self.tags.insert(name.to_owned(), order).is_none(),
                "empty or duplicate tag list for {name}"
            );
        }
        Ok(())
    }

    pub fn ordered<'a>(&self, en: &'a Enum, policy: &Policy) -> Result<Vec<&'a Variant>> {
        let name = &policy.mirror;
        let mut variants = BTreeMap::new();
        for (i, v) in en.variants().iter().enumerate() {
            if !self.tags.contains_key(name) && policy.pins.is_empty() && en.is_flat() {
                ensure!(
                    matches!(en.variant_discr(i)?, uniffi_bindgen::interface::Literal::UInt(n,..) if n==i as u64),
                    "{name} has nonsequential discriminants; pin the C values explicitly"
                );
            }
            ensure!(
                variants.insert(key(v.name()), v).is_none(),
                "ambiguous C tag for {name}::{}",
                v.name()
            );
        }
        for item in policy.attrs.keys() {
            let (tag, field) = item
                .split_once('.')
                .map_or((item.as_str(), None), |(t, f)| (t, Some(f)));
            ensure!(
                en.variants().iter().any(|v| v.name() == tag
                    && field.is_none_or(|f| v.fields().iter().any(|x| x.name() == f
                        || (f.strip_prefix("has_") == Some(x.name())
                            && matches!(x.as_type(), Type::Optional { .. }))))),
                "stale C policy {name}.{item}"
            );
        }
        let mut ordered = Vec::with_capacity(variants.len());
        if let Some(tags) = self.tags.get(name) {
            for tag in tags {
                ordered.push(variants.remove(tag).with_context(|| {
                    format!("missing or repeated published C tag {name}::{tag}")
                })?);
            }
        } else if !policy.pins.is_empty() {
            // Input discriminants without a named enum in the public header.
            for pin in policy.pins {
                ordered.push(
                    variants
                        .remove(&key(pin))
                        .with_context(|| format!("unknown C pin {name}::{pin}"))?,
                );
            }
            ensure!(
                variants.is_empty(),
                "{name} needs an explicit pin for each integer input"
            );
        }
        // New variants append. Regenerating the ABI snapshot pins their positions.
        ordered.extend(
            en.variants()
                .iter()
                .filter(|v| variants.contains_key(&key(v.name()))),
        );
        Ok(ordered)
    }
}

impl Generator<'_> {
    pub fn enum_definition(&mut self, en: &Enum, policy: &Policy) -> Result<String> {
        let mut attrs = header::attrs(en.docstring());
        match en.name() {
            "TimelineMessageChangeFfi" => attrs.push_str(r#"#[expect(clippy::large_enum_variant, reason = "a boxed Upsert would change the exported C layout")] "#),
            "SelectedAvatarFfi"=>header::docs(&mut attrs,Some("The containing record owns the group image data.")),
            "MarkdownInlineFfi"=>header::docs(&mut attrs,Some("Child arrays belong to the parent. Free only the document root.")),
            "Nip46StateFfi"=>header::docs(&mut attrs,Some("Shared signer lifecycle state. Approval is an intermediate auth challenge.")),
            "Nip46ErrorFfi"=>header::docs(&mut attrs,Some("Signer error codes are distinct from `MarmotStatus` codes.")),
            _=>{}
        }
        let variants = self.owners.ordered(en, policy)?;
        let mirror = &policy.mirror;
        let source = &policy.source;
        if variants.iter().all(|v| !v.has_fields()) {
            // Inactive inline slots use the first published tag unless the ABI chose another sentinel.
            let default = match en.name() {
                "ChatListAttachmentKindFfi" => Some("File"),
                "OversizedArtifactFfi" => Some("Other"),
                "InviteDeliveryProblemFfi" | "EventSizeClassFfi" => {
                    variants.first().map(|v| v.name())
                }
                _ if self.owners.defaults.contains(mirror) => variants.first().map(|v| v.name()),
                _ => None,
            };
            if default.is_some() {
                attrs.push_str("#[derive(Default)] ");
            }
            return flat(
                mirror,
                &attrs,
                Some(source),
                variants.iter().map(|v| {
                    let mut doc = policy.documented(v.name(), v.docstring());
                    if Some(v.name()) == default {
                        doc.push_str("#[default] ");
                    }
                    (v.name(), doc)
                }),
            );
        }
        self.union(policy, &variants, &attrs)
    }
}

pub fn flat<'a>(
    mirror: &str,
    attrs: &str,
    source: Option<&str>,
    variants: impl IntoIterator<Item = (&'a str, String)>,
) -> Result<String> {
    let mut out = format!(
        "{attrs}#[repr(C)]\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum {mirror} {{\n"
    );
    let mut names = Vec::new();
    for (name, docs) in variants {
        writeln!(out, "    {docs}{name},")?;
        names.push(name);
    }
    ensure!(!names.is_empty(), "empty C enum {mirror}");
    let tags = names
        .iter()
        .map(|tag| format!("Self::{tag}"))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(
        out,
        "}}\nimpl crate::CEnum for {mirror} {{\n    const VARIANTS: &'static [Self] = &[{tags}];\n    const OUT_OF_RANGE: &'static str = \"{mirror} value was out of range\";\n}}"
    )?;
    writeln!(
        out,
        "impl crate::memory::CFree for {mirror} {{\n    unsafe fn free_in_place(&mut self) {{}}\n}}"
    )?;
    if let Some(ffi) = source {
        for (from, to) in [(ffi, mirror), (mirror, ffi)] {
            writeln!(
                out,
                "impl From<{from}> for {to} {{\n    fn from(value: {from}) -> Self {{\n        match value {{"
            )?;
            for name in &names {
                writeln!(out, "            {from}::{name} => Self::{name},")?;
            }
            out.push_str("        }\n    }\n}\n");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_discriminants_survive_reordering_and_insertions() {
        let mut owners = Owners::default();
        owners
            .read_tags("MarmotState MARMOT_STATE_READY MARMOT_STATE_PENDING")
            .unwrap();
        let policy = Policy {
            mirror: "MarmotState".into(),
            ..Policy::default()
        };
        let order = |variants: &str| -> Result<Vec<String>> {
            let udl = format!("namespace bindings {{}}; enum StateFfi {{ {variants} }};");
            let ci = ComponentInterface::from_webidl(&udl, "marmot_uniffi").unwrap();
            let en = ci.get_enum_definition("StateFfi").unwrap();
            Ok(owners
                .ordered(en, &policy)?
                .iter()
                .map(|v| v.name().to_owned())
                .collect())
        };
        assert_eq!(
            order(r#""Pending", "Stopped", "Ready""#).unwrap(),
            ["Ready", "Pending", "Stopped"]
        );
        assert!(
            order(r#""Pending""#)
                .unwrap_err()
                .to_string()
                .contains("MarmotState::READY")
        );
    }
}
