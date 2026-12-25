//! Generate guarded C entry points from Marmot method signatures.
use super::*;
use std::fmt::Write;

// The released ABI predates the UniFFI names and, for tagged sends, argument order.
pub fn symbol(method: &str) -> &str {
    match method {
        "start" => "client_start",
        "shutdown" => "client_shutdown",
        "shutdown_and_close" => "client_shutdown_and_close",
        "is_stopping" => "client_is_stopping",
        "start_direct_conversation" => "start_direct_chat",
        "start_direct_conversation_with_options" => "start_direct_chat_with_options",
        "unreact_from_message_matching" => "unreact_matching",
        // The free functions of the same names serve hosts before a client exists.
        "set_network_policy" => "client_set_network_policy",
        "load_network_policy" => "client_load_network_policy",
        _ => method,
    }
}

fn parameter<'a>(method: &str, name: &'a str) -> &'a str {
    match (method, name) {
        ("set_product_analytics_runtime_config", "config") | ("record_product_event", "event") => {
            "input"
        }
        ("save_message_draft" | "save_message_draft_if_revision", "media_attachments") => {
            "attachments"
        }
        ("save_message_draft_inputs_if_revision", "media_attachments") => "inputs",
        (
            "save_message_draft_if_revision" | "save_message_draft_inputs_if_revision",
            "reply_to_message_id_hex",
        ) => "reply",
        ("upload_message_draft_attachments", "attachment_ids") => "ids",
        ("create_tagged_poll" | "send_tagged_sticker", "message_tags") => "tags",
        ("send_tagged_text", "text") => "content",
        _ => name,
    }
}

// Lookups check the slice before the client but read its strings afterwards.
// Snapshots and subscriptions read every target first and leave NULL detail untouched.
fn target_checks(n: &str, lookup: bool) -> String {
    let (limit, null) = if lookup {
        (
            "too many attachment asset lookups",
            r#"crate::status::set_last_error("attachment targets were NULL with nonzero length");"#,
        )
    } else {
        ("too many attachment targets", "")
    };
    format!(
        r#"if {n}_len > marmot_uniffi::MAX_ATTACHMENT_ASSET_LOOKUPS {{
        crate::status::set_last_error("{limit}");
        return MarmotStatus::InvalidArgument;
    }}
    if {n}_len != 0 && {n}.is_null() {{
        {null}
        return MarmotStatus::NullPointer;
    }}"#
    )
}

fn bytes(ty: &Type) -> bool {
    matches!(ty, Type::Bytes)
        || matches!(ty, Type::Sequence { inner_type } if **inner_type == Type::UInt8)
}

// When two inputs are invalid, the first reader determines the status returned to C.
// Most methods validate in UniFFI order. These older calls checked a discriminant
// before the client, or validated cheap inputs before copying payloads.
fn validation_order(method: &str, field: &str) -> i8 {
    match (method, field) {
        (
            "save_message_draft_if_revision"
            | "save_message_draft_inputs_if_revision"
            | "send_message_draft_with_client_token"
            | "read_message_draft_attachment"
            | "message_draft_attachment_if_revision"
            | "open_message_draft_attachment_handoff",
            "revision",
        ) => 1,
        (
            "save_message_draft_if_revision"
            | "save_message_draft_inputs_if_revision"
            | "send_message_draft_with_client_token",
            "attachments" | "inputs",
        )
        | ("open_message_draft_attachment_handoff", "control") => 2,
        (
            "request_automatic_attachment"
            | "request_explicit_attachment"
            | "download_attachment_again",
            "target",
        )
        | ("attachment_transfer_snapshot", "targets")
        | ("control_attachment", "control")
        | ("collect_notifications_after_wake", "source")
        | ("set_runtime_network_class", "network_class")
        | ("set_attachment_keep_media", "keep")
        | ("set_periodic_maintenance_policy", "policy")
        | ("record_host_performance", "operation" | "outcome") => -2,
        ("upsert_push_registration" | "upsert_push_registration_v2", "platform") => -1,
        ("upload_media_files_with_client_token", "control") => 2,
        ("upload_media_files_with_client_token" | "upload_media_with_client_token", "request")
        | ("update_group_image" | "stage_prepared_group_image", "plaintext")
        | ("upload_profile_image", "data")
        | ("submit_tagged_media" | "submit_thread_message", "attachments") => 1,
        (
            "send_tagged_media"
            | "submit_tagged_media"
            | "submit_tagged_sticker"
            | "submit_thread_message"
            | "react_with_media"
            | "submit_tagged_text"
            | "submit_tagged_reply"
            | "send_custom_event"
            | "send_custom_event_with_client_token"
            | "send_custom_event_to_members_with_client_token",
            "tags",
        ) => 2,
        ("send_tagged_media" | "submit_tagged_media", "caption") => 3,
        _ => 0,
    }
}

// C passes a single presence flag for the timestamp and the nullable tie-breaker.
struct Cursor<'a> {
    flag: &'static str,
    time: &'a str,
    id: &'a str,
}

impl<'a> Cursor<'a> {
    fn for_method(method: &'a Method) -> Result<Option<Self>> {
        let flag = match method.name() {
            "poll_votes" => "has_after",
            "message_edit_history" => "has_before",
            _ => return Ok(None),
        };
        let args = method.arguments();
        let [.., time, id, limit] = args.as_slice() else {
            bail!("missing cursor pair and limit")
        };
        ensure!(
            matches!(time.as_type(),Type::Optional{inner_type} if *inner_type==Type::UInt64)
                && matches!(id.as_type(),Type::Optional{inner_type} if *inner_type==Type::String)
                && limit.name() == "limit"
                && limit.as_type() == Type::UInt32,
            "expected an optional timestamp, optional id and u32 limit"
        );
        Ok(Some(Self {
            flag,
            time: time.name(),
            id: id.name(),
        }))
    }
}

pub fn event_verifier(ci: &ComponentInterface, out: &mut String) -> Result<()> {
    let name = "verify_public_nostr_event_json";
    let function = ci
        .get_function_definition(name)
        .context("missing public event verifier")?;
    let args = function.arguments();
    let [arg] = args.as_slice() else {
        bail!("expected one event JSON argument")
    };
    ensure!(
        !function.is_async()
            && function.throws_name().is_none()
            && function.return_type() == Some(&Type::Boolean)
            && !arg.by_ref()
            && arg.as_type() == Type::String,
        "unsupported {name} signature"
    );
    let n = arg.name();
    header::docs(out, function.docstring());
    out.push_str(
        "/// # Safety\n/// Pass a NUL-terminated UTF-8 string and a writable output byte.\n",
    );
    out.push_str(&format!(
        r#"#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_{name}({n}:*const c_char,out:*mut u8)->MarmotStatus {{
    ffi_guard(|| {{
        try_arg!(unsafe {{crate::Abi::preflight(out)}});
        let value=try_arg!(unsafe {{crate::Abi::required_str({n})}});
        unsafe {{out.write(u8::from(marmot_uniffi::{name}(value)))}};
        MarmotStatus::Ok
    }})
}}
"#
    ));
    Ok(())
}

/// Installation-wide network policy functions serve hosts before any client
/// exists. Their records are generated with the client methods that share them.
pub fn network_policy(ci: &ComponentInterface, out: &mut String) -> Result<()> {
    let record = |ty: Option<&Type>, want: &str| matches!(ty, Some(Type::Record { name, .. } | Type::Enum { name, .. }) if name == want);
    let optional_status = |ty: Option<&Type>| matches!(ty, Some(Type::Optional { inner_type }) if matches!(inner_type.as_ref(), Type::Record { name, .. } if name == "NetworkStatusFfi"));
    let policy_arg = |arg: &uniffi_bindgen::interface::Argument| {
        !arg.by_ref()
            && matches!(arg.as_type(), Type::Record { name, .. } if name == "NetworkPolicyFfi")
    };
    let string_arg =
        |arg: &uniffi_bindgen::interface::Argument| !arg.by_ref() && arg.as_type() == Type::String;
    const FUNCTIONS: [&str; 4] = [
        "set_network_policy",
        "load_network_policy",
        "network_status",
        "check_network_policy",
    ];
    let present = FUNCTIONS
        .iter()
        .filter(|name| ci.get_function_definition(name).is_some())
        .count();
    // Fixture interfaces omit the whole family; a partial family is a broken export.
    if present == 0 {
        return Ok(());
    }
    let function = |name: &str| {
        ci.get_function_definition(name)
            .with_context(|| format!("missing {name}"))
    };
    let set = function("set_network_policy")?;
    ensure!(
        !set.is_async()
            && set.throws_name() == Some("MarmotKitError")
            && record(set.return_type(), "NetworkPolicySaveFfi")
            && matches!(set.arguments().as_slice(), [root, service, policy]
                if string_arg(root) && string_arg(service) && policy_arg(policy)),
        "unsupported set_network_policy signature"
    );
    let load = function("load_network_policy")?;
    ensure!(
        !load.is_async()
            && load.throws_name() == Some("MarmotKitError")
            && optional_status(load.return_type())
            && matches!(load.arguments().as_slice(), [root] if string_arg(root)),
        "unsupported load_network_policy signature"
    );
    let status = function("network_status")?;
    ensure!(
        !status.is_async()
            && status.throws_name() == Some("MarmotKitError")
            && optional_status(status.return_type())
            && status.arguments().is_empty(),
        "unsupported network_status signature"
    );
    let check = function("check_network_policy")?;
    ensure!(
        !check.is_async()
            && check.throws_name().is_none()
            && record(check.return_type(), "NetworkCheckOutcomeFfi")
            && matches!(check.arguments().as_slice(), [policy] if policy_arg(policy)),
        "unsupported check_network_policy signature"
    );
    let safety = |out: &mut String, text: &str| {
        out.push_str("/// # Safety\n");
        for line in text.lines() {
            out.push_str(&format!("/// {line}\n"));
        }
    };

    header::docs(out, set.docstring());
    safety(
        out,
        "Strings, including the policy's, must be valid NUL-terminated UTF-8 for the call.\n`policy` must point to a readable record; `out_saved` must be writable.",
    );
    out.push_str(r#"#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_network_policy(root_path: *const c_char, keychain_service: *const c_char,
    policy: *const crate::types::network::MarmotNetworkPolicy, out_saved: *mut crate::types::network::MarmotNetworkPolicySave) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(crate::Abi::check_out(out_saved));
        let root_path = try_arg!(unsafe { crate::Abi::required_str(root_path) });
        let keychain_service = try_arg!(unsafe { crate::Abi::required_str(keychain_service) });
        let policy = try_arg!(unsafe { crate::Abi::borrowed(policy).and_then(|v| v.to_ffi()) });
        let result = marmot_uniffi::set_network_policy(root_path, keychain_service, policy);
        unsafe { crate::Abi::deliver(result, out_saved, Into::into) }
    })
}
"#);
    header::docs(out, load.docstring());
    out.push_str("/// NULL with OK means no saved override. Free a non-NULL result with\n/// `marmot_network_status_free`.\n");
    safety(
        out,
        "`root_path` must be valid NUL-terminated UTF-8; `out_policy` must be writable.",
    );
    out.push_str(r#"#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_load_network_policy(root_path: *const c_char,
    out_policy: *mut *mut crate::types::network::MarmotNetworkStatus) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { crate::Abi::preflight(out_policy) });
        let root_path = try_arg!(unsafe { crate::Abi::required_str(root_path) });
        unsafe { crate::Abi::deliver_record(marmot_uniffi::load_network_policy(root_path), out_policy) }
    })
}
"#);
    header::docs(out, status.docstring());
    out.push_str("/// NULL with OK means nothing is installed yet. Free a non-NULL result with\n/// `marmot_network_status_free`.\n");
    safety(out, "`out_status` must be writable.");
    out.push_str(r#"#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_network_status(out_status: *mut *mut crate::types::network::MarmotNetworkStatus) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { crate::Abi::preflight(out_status) });
        unsafe { crate::Abi::deliver_record(marmot_uniffi::network_status(), out_status) }
    })
}
"#);
    header::docs(out, check.docstring());
    out.push_str("/// Every candidate result is an outcome, including an invalid policy\n/// (`INVALID_CANDIDATE`). Only a malformed record or a NULL output returns an\n/// error status. Blocks the calling thread.\n");
    safety(
        out,
        "`policy` must point to a readable record whose strings are valid for the call.\n`out_outcome` must be writable.",
    );
    out.push_str(r#"#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_check_network_policy(policy: *const crate::types::network::MarmotNetworkPolicy,
    out_outcome: *mut crate::types::network::MarmotNetworkCheckOutcome) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(crate::Abi::check_out(out_outcome));
        let policy = try_arg!(unsafe { crate::Abi::borrowed(policy).and_then(|v| v.to_ffi()) });
        unsafe { out_outcome.write(marmot_uniffi::check_network_policy(policy).into()) };
        MarmotStatus::Ok
    })
}
"#);
    Ok(())
}

pub fn reference_decoder(ci: &ComponentInterface, out: &mut String) -> Result<()> {
    let function = ci
        .get_function_definition("decode_reference")
        .context("missing reference decoder")?;
    let args = function.arguments();
    ensure!(
        !function.is_async()
            && function.throws_name() == Some("ReferenceDecodeErrorFfi")
            && matches!(function.return_type(), Some(Type::Record { name, .. }) if name == "DecodedReferenceFfi")
            && matches!(args.as_slice(), [text, context] if text.as_type() == Type::String
                && matches!(context.as_type(), Type::Enum { name, .. } if name == "ReferenceContextFfi")),
        "unsupported decode_reference signature"
    );
    out.push_str(r#"
use crate::types::reference::{MarmotDecodedReference, MarmotReferenceContext, MarmotReferenceDecodeError};
impl MarmotDecodedReference {
    pub(crate) fn try_from_ffi(value: marmot_uniffi::conversions::DecodedReferenceFfi) -> Result<Self, &'static str> {
        use marmot_uniffi::conversions::ReferenceTargetFfi;
        // Validate identity fields before allocating. Stripping a NUL could select another coordinate.
        fn check(s: &str, field: &'static str) -> Result<(), &'static str> {
            if s.contains('\0') { Err(field) } else { Ok(()) }
        }
        match &value.target {
            ReferenceTargetFfi::Identity { public_key_hex } => check(public_key_hex,"public_key_hex")?,
            ReferenceTargetFfi::Event { event_id_hex } => check(event_id_hex,"event_id_hex")?,
            ReferenceTargetFfi::Coordinate { author_hex, d, kind: _ } => {
                check(author_hex,"author_hex")?;
                check(d,"d")?;
            }
        }
        Ok(value.into())
    }
}
"#);
    header::docs(out, function.docstring());
    out.push_str(r#"/// Free a successful result with `marmot_decoded_reference_free`.
/// A bounded rejection returns OK, writes NULL and sets only `out_reason`.
/// An identifier containing NUL returns REFERENCE_UNREPRESENTABLE. Status errors
/// leave `out_reason` untouched. Pass a `MarmotReferenceContext` discriminant.
/// # Safety
/// Pass a NUL-terminated UTF-8 string and two writable, disjoint outputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_decode_reference(reference: *const c_char, context: u32,
    out: *mut *mut MarmotDecodedReference, out_reason: *mut MarmotReferenceDecodeError) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { crate::Abi::preflight(out) });
        try_arg!(crate::Abi::check_out(out_reason));
        let context = try_arg!(MarmotReferenceContext::from_c(context));
        let reference = try_arg!(unsafe { crate::Abi::required_str(reference) });
        match marmot_uniffi::decode_reference(reference, context.into()) {
            Ok(value) => match MarmotDecodedReference::try_from_ffi(value) {
                Ok(root) => unsafe { out.write(crate::memory::boxed(root)) },
                Err(field) => {
                    crate::status::set_last_error(format!("the reference decodes, but its `{field}` value carries a U+0000 byte that a NUL-terminated C string cannot hold unaltered; nothing was returned"));
                    return MarmotStatus::ReferenceUnrepresentable;
                }
            },
            Err(reason) => unsafe { out_reason.write(reason.into()) },
        }
        MarmotStatus::Ok
    })
}
"#);
    Ok(())
}

// Keep each output's declaration, failure state and successful write together.
struct Output {
    params: String,
    preflight: String,
    delivery: String,
    free: Option<String>,
}

impl Output {
    fn scalar(out: &str, ty: &str) -> Self {
        Self {
            params: format!(", {out}: *mut {ty}"),
            preflight: format!("try_arg!(unsafe {{ crate::Abi::preflight({out}) }});"),
            delivery: format!(
                "unsafe {{ crate::Abi::deliver(result, {out}, std::convert::identity) }}"
            ),
            free: None,
        }
    }

    fn bytes(optional: bool) -> Self {
        let mut params = String::new();
        let mut preflight = String::new();
        let delivery = if optional {
            params.push_str(", out_found: *mut u8");
            preflight.push_str("try_arg!(unsafe { crate::Abi::preflight(out_found) });");
            "unsafe { crate::Abi::deliver_bytes(result, Some(out_found), out_data, out_len) }"
        } else {
            "unsafe { crate::Abi::deliver_bytes(result.map(Some), None, out_data, out_len) }"
        };
        params.push_str(", out_data: *mut *mut u8, out_len: *mut usize");
        preflight.push_str(
            "try_arg!(unsafe { crate::Abi::preflight(out_data) });
                            try_arg!(unsafe { crate::Abi::preflight(out_len) });",
        );
        Self {
            params,
            preflight,
            delivery: delivery.into(),
            free: Some("marmot_bytes_free".into()),
        }
    }
}

impl Generator<'_> {
    pub fn command(&mut self, method: &Method, symbol: &str, wrappers: &mut String) -> Result<()> {
        let with_flags = matches!(
            symbol,
            "begin_onboarding_with_options" | "begin_nip46_onboarding"
        );
        let cursor = Cursor::for_method(method)?;
        let name = method.name();
        ensure!(
            !method.takes_self_by_arc(),
            "owned receiver needs a handle adapter"
        );
        if let Some(other) = method.throws_name()
            && other != "MarmotKitError"
        {
            bail!("unsupported error {other}");
        }
        let mut params = Vec::new();
        let mut expressions = Vec::new();
        let mut readers = Vec::new();
        for arg in method.arguments() {
            let field = parameter(name, arg.name());
            ensure!(!arg.by_ref(), "unsupported borrowed argument {field}");
            let (param, expr) = if let Some(cursor) = &cursor
                && field == cursor.time
            {
                let flag = cursor.flag;
                (
                    format!("{flag}: u8, {field}: u64"),
                    format!("crate::memory::c_bool({flag}).then_some({field})"),
                )
            } else {
                self.flat_argument(name, field, &arg.as_type(), with_flags)
                    .with_context(|| format!("unsupported argument {field}"))?
            };
            params.push((field, param));
            readers.push((validation_order(name, field), field));
            expressions.push(expr);
        }
        let mut early = String::new();
        let mut reads = String::new();
        if with_flags {
            early.push_str(
                r#"if flags & !ONBOARDING_FLAGS != 0 {
                crate::status::set_last_error("unknown onboarding option flags");
                return MarmotStatus::InvalidArgument;
            }"#,
            );
        }
        if name == "attachment_local_assets" {
            early.push_str(&target_checks("targets", true));
        }
        if cursor.is_some() || readers.iter().any(|(order, _)| *order != 0) {
            let mut bindings = Vec::new();
            for ((order, field), expr) in readers.into_iter().zip(&mut expressions) {
                if expr != field {
                    bindings.push((order, format!("let {field} = {expr};")));
                    *expr = field.to_owned();
                }
            }
            if let Some(Cursor { time, id, .. }) = cursor {
                bindings.push((0,format!("if {time}.is_some() != {id}.is_some() || !(1..=100).contains(&limit) {{ return MarmotStatus::InvalidArgument; }}")));
            }
            bindings.sort_by_key(|(order, _)| *order);
            for (order, statement) in bindings {
                if order == -2 {
                    early.push_str(&statement);
                } else {
                    reads.push_str(&statement);
                }
            }
        }
        let before = match name {
            "send_tagged_media" | "submit_tagged_media" => Some(("tags", "caption")),
            "react_with_media" => Some(("attachments", "tags")),
            "send_tagged_text" => Some(("tags", "content")),
            _ => None,
        };
        if let Some((left, right)) = before {
            let i = params
                .iter()
                .position(|(n, _)| *n == left)
                .context("missing ordered parameter")?;
            let j = params
                .iter()
                .position(|(n, _)| *n == right)
                .context("missing ordered parameter")?;
            if i > j {
                params.swap(i, j);
            }
        }
        let mut signature = String::new();
        for (_, param) in params {
            write!(signature, ", {param}")?;
        }
        let Output {
            params: outputs,
            preflight,
            delivery,
            free,
        } = self.output(name, method.return_type())?;
        let mut call = format!("client.marmot.{name}({})", expressions.join(", "));
        if method.is_async() {
            call = format!("client.block_on({call})");
        }
        let body = if method.throws_name().is_none() && method.return_type().is_none() {
            format!("{call}; MarmotStatus::Ok")
        } else {
            if method.throws_name().is_none() {
                call = format!("Ok({call})");
            }
            format!("let result = {call}; {delivery}")
        };
        let mut docs = String::new();
        header::docs(&mut docs, method.docstring());
        if let Some(c) = cursor {
            docs.push_str(&format!(
                "/// Set `{}` and supply `{}` together, or pass zero and NULL.\n",
                c.flag, c.id
            ));
        }
        match symbol {
            "configure_moderation_reporting"=>docs.push_str("/// A NULL recipient clears reporting without reading the relay array.\n"),
            "begin_onboarding"=>docs.push_str("/// Equivalent to marmot_begin_onboarding_with_options with flags = 0.\n"),
            "begin_onboarding_with_options" | "begin_nip46_onboarding"=>docs.push_str("/// Combine MARMOT_ONBOARDING_* flags with bitwise OR. Unknown bits are invalid.\n"),
            _=>{}
        }
        if let Some(free) = free
            && !docs.contains(&free)
        {
            docs.push_str(&format!("/// Free with `{free}`.\n"));
        }
        writeln!(
            wrappers,
            r#"
{docs}///
/// # Safety
/// `client` must be a live handle. Inputs are borrowed for the call.
/// Strings must be NUL-terminated. Required inputs and outputs must be
/// valid; arrays must hold the stated length (NULL only with length 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_{symbol}(client: *const MarmotClient{signature}{outputs}) -> MarmotStatus {{
    ffi_guard(|| {{
        {preflight}
        {early}
        let client = try_arg!(unsafe {{ client_ref(client) }});
        {reads}
        {body}
    }})
}}"#
        )?;
        Ok(())
    }

    pub(super) fn argument(
        &mut self,
        method: &str,
        n: &str,
        ty: &Type,
    ) -> Result<(String, String)> {
        let ptr = |t: &str| format!("{n}: *const {t}");
        let array = |t: &str| format!("{n}: *const {t}, {n}_len: usize");
        let read = |f: &str| format!("try_arg!(unsafe {{ {f}({n}) }})");
        let slice = |f: &str| format!("try_arg!(unsafe {{ {f}({n}, {n}_len) }})");
        Ok(match ty {
            Type::Object { name, .. } if name == nip46::SESSION => (
                ptr("crate::nip46::MarmotNip46Session"),
                format!("{}.inner.clone()", nip46::checked_session(n, method)),
            ),
            Type::Object { name, .. } => (
                ptr(&handles::argument(name)?),
                format!("{}.inner.clone()", handles::required(name, n, method)),
            ),
            Type::Boolean => (format!("{n}: u8"), format!("crate::memory::c_bool({n})")),
            Type::String => (ptr("c_char"), read("crate::Abi::required_str")),
            t if bytes(t) => (array("u8"), slice("crate::Abi::byte_array")),
            Type::Optional { inner_type } => match &**inner_type {
                Type::Object { name, .. } => (
                    ptr(&handles::mirror(name)?),
                    format!("unsafe {{ {n}.as_ref() }}.map(|v| v.inner.clone())"),
                ),
                Type::String => (ptr("c_char"), read("crate::Abi::optional_str")),
                Type::Boolean => (
                    format!("has_{n}: u8, {n}: u8"),
                    format!("crate::memory::c_optional_bool(has_{n}, {n})"),
                ),
                t if bytes(t) => (array("u8"), slice("crate::Abi::optional_byte_array")),
                Type::Sequence { inner_type } => match &**inner_type {
                    Type::Boolean => (array("u8"), slice("crate::Abi::optional_bool_array")),
                    element => (
                        array(scalar(element).context("unsupported optional sequence element")?),
                        slice("crate::Abi::opt_num_array"),
                    ),
                },
                Type::Record { .. } => {
                    let (mirror, fallible) = self.record_input(inner_type)?;
                    let expr = if fallible {
                        format!(
                            "try_arg!(unsafe {{ {n}.as_ref().map(|v| v.to_ffi()) }}.transpose())"
                        )
                    } else {
                        format!("unsafe {{ {n}.as_ref() }}.map({mirror}::to_ffi)")
                    };
                    (ptr(&mirror), expr)
                }
                t => (
                    format!(
                        "has_{n}: u8, {n}: {}",
                        scalar(t).context("unsupported optional type")?
                    ),
                    format!("crate::memory::c_bool(has_{n}).then_some({n})"),
                ),
            },
            Type::Sequence { inner_type } => match &**inner_type {
                Type::String => (array("*const c_char"), slice("crate::Abi::str_array")),
                Type::Sequence {
                    inner_type: element,
                } if **element == Type::String => (
                    array("crate::types::common::MarmotStringArray"),
                    format!(
                        "try_arg!(unsafe {{ crate::Abi::struct_array({n}, {n}_len, |row| crate::Abi::str_array(row.values, row.values_len)) }})"
                    ),
                ),
                Type::Record { name, .. }
                    if name == "AttachmentLocalTargetFfi"
                        && method != "attachment_local_assets" =>
                {
                    let checks = target_checks(n, false);
                    (
                        array(&self.record_input(inner_type)?.0),
                        format!(
                            "{{ {checks} try_arg!(unsafe {{ crate::Abi::struct_array({n}, {n}_len, |target| target.to_ffi()) }}) }}"
                        ),
                    )
                }
                Type::Record { .. } | Type::Enum { .. } => {
                    let (mirror, fallible) = self.record_input(inner_type)?;
                    let read = if fallible {
                        "value.to_ffi()"
                    } else {
                        "Ok(value.to_ffi())"
                    };
                    (
                        array(&mirror),
                        format!(
                            "try_arg!(unsafe {{ crate::Abi::struct_array({n}, {n}_len, |value| {read}) }})"
                        ),
                    )
                }
                other => bail!("unsupported sequence element {other:?}"),
            },
            Type::Record { name, .. } => {
                let (mirror, fallible) = self.record_input(ty)?;
                let expr = if inputs::mirror(name).is_some()
                    || matches!(
                        name.as_str(),
                        "MessageDraftAttachmentFileRequestFfi" | "ConversationWindowRevisionFfi"
                    ) {
                    let value = handles::required(name, n, method);
                    format!("{{ let value = {value}; try_arg!(unsafe {{ value.to_ffi() }}) }}")
                } else if fallible {
                    format!(
                        "try_arg!(unsafe {{ crate::Abi::borrowed({n}).and_then(|v| v.to_ffi()) }})"
                    )
                } else {
                    format!("{}.to_ffi()", read("crate::Abi::borrowed"))
                };
                (ptr(&mirror), expr)
            }
            Type::Enum { name, .. } => {
                let mirror = self.mirror(ty)?;
                let en = self.ci.get_enum_definition(name).context("missing enum")?;
                ensure!(
                    en.variants().iter().all(|v| !v.has_fields()),
                    "payload enum requires an input adapter"
                );
                (
                    format!("{n}: u32"),
                    format!("try_arg!({mirror}::from_c({n})).into()"),
                )
            }
            t => (
                format!("{n}: {}", scalar(t).context("not a plain value")?),
                n.to_owned(),
            ),
        })
    }

    fn record_input(&mut self, ty: &Type) -> Result<(String, bool)> {
        let (Type::Record { name, .. } | Type::Enum { name, .. }) = ty else {
            unreachable!()
        };
        if let Some(mirror) = inputs::mirror(name) {
            return Ok((format!("crate::commands::inputs::{mirror}"), true));
        }
        if let Some(reader) = self.owners.readers.get(name) {
            return Ok(reader.clone());
        }
        ensure!(
            matches!(ty, Type::Record { .. }),
            "{name} needs a borrowed input reader"
        );
        let mirror = self.mirror(ty)?;
        if let Some(record) = self.owners.records.get(name) {
            if let Some(borrowed) = record.borrowed() {
                return Ok((mirror, borrowed));
            }
        } else {
            ensure!(
                !self.owners.mirrors.contains_key(name),
                "{name} needs a borrowed input reader"
            );
        }
        self.mark_input_records(name);
        Ok((mirror, true))
    }

    fn mark_input_records(&mut self, name: &str) {
        if !self.inputs.insert(name.to_owned()) {
            return;
        }
        let Some(rec) = self.ci.get_record_definition(name) else {
            return;
        };
        let nested: Vec<String> = rec
            .fields()
            .iter()
            .filter_map(|field| match field.as_type() {
                Type::Record { name, .. } => Some(name),
                Type::Optional { inner_type } | Type::Sequence { inner_type } => {
                    match *inner_type {
                        Type::Record { name, .. } => Some(name),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect();
        for child in nested {
            self.mark_input_records(&child);
        }
    }

    fn output(&mut self, method: &str, ty: Option<&Type>) -> Result<Output> {
        if method == "attachment_keep_media" {
            let Some(ty @ Type::Enum { .. }) = ty else {
                bail!("expected a retention enum")
            };
            let mirror = self.mirror(ty)?;
            let mut output = Output::scalar("out_keep", "u32");
            output.delivery = format!(
                "let result = result.map(|value| {mirror}::from(value) as u32); {}",
                output.delivery
            );
            return Ok(output);
        }
        let Some(ty) = ty else {
            return Ok(Output {
                params: String::new(),
                preflight: String::new(),
                delivery: "crate::Abi::finish(result)".into(),
                free: None,
            });
        };
        if let Some(t) = scalar(ty) {
            let out = match method {
                "is_stopping" => "out_stopping",
                "storage_is_closed" => "out_closed",
                "remove_chat_attachments"
                | "remove_attachments_older_than"
                | "set_attachment_keep_media" => "out_removed",
                _ => "out",
            };
            return Ok(Output::scalar(out, t));
        }
        let (optional, inner) = match ty {
            Type::Optional { inner_type } => (true, inner_type.as_ref()),
            _ => (false, ty),
        };
        if bytes(inner) {
            return Ok(Output::bytes(optional));
        }
        if let Type::Enum { name, .. } = inner
            && !optional
            && self
                .ci
                .get_enum_definition(name)
                .is_some_and(|e| e.is_flat())
        {
            let mirror = self.mirror(inner)?;
            let mut preflight = String::from("try_arg!(crate::Abi::check_out(out));");
            if name == "ProductRecordResultFfi" {
                write!(preflight, "unsafe {{ *out = {mirror}::IgnoredDisabled; }}")?;
            }
            return Ok(Output {
                params: format!(", out: *mut {mirror}"),
                preflight,
                delivery: "unsafe { crate::Abi::deliver(result, out, Into::into) }".into(),
                free: None,
            });
        }
        let result = if optional {
            "result"
        } else {
            "result.map(Some)"
        };
        let (mirror, free, deliver) = if matches!(inner, Type::String) {
            (
                "c_char".into(),
                "marmot_string_free".into(),
                "deliver_string",
            )
        } else {
            let (mirror, free) = self.owned_result(inner)?;
            (mirror, free, "deliver_record")
        };
        Ok(Output {
            params: format!(", out: *mut *mut {mirror}"),
            preflight: "try_arg!(unsafe { crate::Abi::preflight(out) });".into(),
            delivery: format!("unsafe {{ crate::Abi::{deliver}({result}, out) }}"),
            free: Some(free),
        })
    }

    pub(super) fn owned_result(&mut self, inner: &Type) -> Result<(String, String)> {
        Ok(match inner {
            Type::Object { name, .. } => handles::owned(name)?,
            Type::Sequence { inner_type } if **inner_type == Type::String => (
                "crate::types::common::MarmotStringList".into(),
                "marmot_string_list_free".into(),
            ),
            Type::Sequence { inner_type } => {
                let Type::Record { name, .. } = &**inner_type else {
                    bail!("unsupported list result {inner_type:?}")
                };
                let item = self.mirror(inner_type)?;
                if let Some(free) = self
                    .owners
                    .records
                    .get(name)
                    .and_then(|r| r.list_free.as_ref())
                {
                    (format!("{item}List"), free.clone())
                } else {
                    let free = format!("marmot_{}_list_free", base(name)?.to_snake_case());
                    self.lists.insert(name.clone(), free.clone());
                    let list = if self.owners.mirrors.contains_key(name)
                        && !self.owners.records.contains_key(name)
                    {
                        format!("crate::commands::Marmot{}List", base(name)?)
                    } else {
                        format!("{item}List")
                    };
                    (list, free)
                }
            }
            Type::Record { name, .. } | Type::Enum { name, .. } => {
                let mirror = self.mirror(inner)?;
                let free = if let Some(existing) = self.owners.frees.get(&mirror) {
                    existing.clone()
                } else {
                    let stem = if name == "MarmotEventFfi" {
                        "event".into()
                    } else {
                        base(name)?.to_snake_case()
                    };
                    self.roots
                        .entry(name.clone())
                        .or_insert_with(|| format!("marmot_{stem}_free"))
                        .clone()
                };
                (mirror, free)
            }
            _ => bail!("unsupported result {inner:?}"),
        })
    }
}
