//! Client constructors borrow a fixed C options layout and a separate deployment handle.
use super::*;
use std::fmt::Write;
use uniffi_bindgen::interface::Constructor;

const CLIENT: &str = r#"
use std::ffi::c_char;
use std::sync::Arc;
use marmot_uniffi::{Marmot, MarmotKitError, MarmotOptions, MarmotDeploymentFfi};
use secret_store::{CSecretStore, MarmotSecretStore};
use status::set_last_error;

impl MarmotClient {
    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        block_on_handle(self.runtime.handle(), future)
    }
}

/// # Safety
/// A non-NULL handle must remain live for the duration of the borrow.
pub(crate) unsafe fn client_ref<'a>(client: *const MarmotClient) -> Result<&'a MarmotClient, MarmotStatus> {
    unsafe { client.as_ref() }.ok_or_else(|| {
        set_last_error("client handle was NULL");
        MarmotStatus::NullPointer
    })
}

unsafe fn optional_store(store: *const MarmotSecretStore) -> Result<Option<Arc<CSecretStore>>, MarmotStatus> {
    if store.is_null() { return Ok(None); }
    unsafe { CSecretStore::from_c(store) }.map(|store| Some(Arc::new(store)))
}

/// # Safety
/// Constructors preflight out_client before reading any inputs. Root and relay strings
/// must be readable for the call, and out_client must remain writable through publication.
unsafe fn open_client(
    root_path: *const c_char,
    relay_urls: *const *const c_char,
    relay_urls_len: usize,
    out_client: *mut *mut MarmotClient,
    store: Option<&CSecretStore>,
    construct: impl FnOnce(String, Vec<String>) -> Result<Arc<Marmot>, MarmotKitError>,
) -> MarmotStatus {
    let root = try_arg!(unsafe { Abi::required_str(root_path) });
    let relays = try_arg!(unsafe { Abi::str_array(relay_urls, relay_urls_len) });
    let runtime = try_arg!(tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|err| {
        set_last_error(format!("failed to build tokio runtime: {err}"));
        MarmotStatus::Runtime
    }));
    // Synchronous constructors spawn workers on the current runtime.
    let result = {
        let _guard = runtime.enter();
        construct(root, relays)
    };
    let marmot = try_arg!(result.map_err(|err| status::status_from_error(&err)));
    unsafe { out_client.write(memory::boxed(MarmotClient { runtime, marmot })) };
    // A failed open never takes the host's user_data, even if it copied the vtable.
    if let Some(store) = store { store.arm(); }
    MarmotStatus::Ok
}
"#;

pub fn generate(ci: &ComponentInterface, owners: &Owners, client: &mut String) -> Result<String> {
    client.push_str(CLIENT);
    let marmot = ci
        .get_object_definition("Marmot")
        .context("missing Marmot metadata")?;
    header::docs(client, marmot.docstring());
    writeln!(client, "/// Opaque handle. Release with `marmot_client_free`.
        pub struct MarmotClient {{ pub(crate) runtime: tokio::runtime::Runtime, pub(crate) marmot: Arc<{}> }}", marmot.name())?;
    relay_policy(ci, owners, client)?;
    options(ci, owners, client)?;
    let mut constructors = marmot.constructors();
    ensure!(!constructors.is_empty(), "Marmot has no constructors");
    constructors.sort_by_key(|ctor| ctor.name());
    for ctor in constructors {
        constructor(ctor, owners, client).with_context(|| format!("Marmot::{}", ctor.name()))?;
    }
    client.push_str("/// Call `marmot_client_shutdown` first for a graceful stop. Host threads wait for worker cleanup.\n/// From a Tokio runtime, cleanup continues in the background.\n");
    free(
        client,
        "client",
        "client: *mut MarmotClient",
        "if let Some(client) = memory::take_box(client) {
            let MarmotClient { runtime, marmot } = *client;
            drop(marmot);
            marmot_ffi_runtime::shutdown_client_runtime(runtime);
        }",
        "Pass NULL or a live client with no calls in progress.",
    )?;
    client.push_str("/// Take this thread's last error, or NULL. Free the result with `marmot_string_free`.
        #[unsafe(no_mangle)]
        pub extern \"C\" fn marmot_last_error_message() -> *mut c_char {
            std::panic::catch_unwind(status::take_last_error).ok().flatten().map_or(std::ptr::null_mut(), memory::owned_c_string)
        }\n");
    free(
        client,
        "string",
        "s: *mut c_char",
        "memory::free_c_string(s)",
        "Pass NULL or an unfreed string returned by this library.",
    )?;
    free(
        client,
        "bytes",
        "data: *mut u8, len: usize",
        "memory::free_vec(data, len)",
        "Pass (NULL, 0) or an unfreed (data, len) pair returned by this library.",
    )?;
    deployment(ci)
}

fn free(out: &mut String, name: &str, args: &str, call: &str, safety: &str) -> Result<()> {
    writeln!(
        out,
        "/// # Safety\n/// {safety}\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn marmot_{name}_free({args}) {{"
    )?;
    if matches!(name, "client" | "string") {
        writeln!(
            out,
            "let _ = ffi_guard(|| {{ unsafe {{ {call} }}; MarmotStatus::Ok }});"
        )?;
    } else {
        writeln!(out, "crate::memory::free_guard(|| unsafe {{ {call} }});")?;
    }
    out.push_str("}\n");
    Ok(())
}

fn relay_policy(ci: &ComponentInterface, owners: &Owners, out: &mut String) -> Result<()> {
    // This integer input uses repr(u32), not the repr(C) used by fieldless mirrors.
    let policy = enums::Policy::new("MarmotRelayPolicy".into(), "RelayPolicyFfi".into());
    let en = ci
        .get_enum_definition(policy.ffi())
        .context("missing RelayPolicyFfi")?;
    let variants = owners.ordered(en, &policy)?;
    header::docs(out, en.docstring());
    writeln!(out, "#[repr(u32)] pub enum {} {{", policy.mirror)?;
    let mut cases = String::new();
    for (tag, variant) in variants.iter().enumerate() {
        ensure!(!variant.has_fields(), "relay policy must be fieldless");
        header::docs(out, variant.docstring());
        let name = variant.name();
        writeln!(out, "{name} = {tag},")?;
        writeln!(cases, "{tag} => Ok(marmot_uniffi::RelayPolicyFfi::{name}),")?;
    }
    writeln!(out, "}}
        impl MarmotRelayPolicy {{
            fn from_c(value: u32) -> Result<marmot_uniffi::RelayPolicyFfi, MarmotStatus> {{
                match value {{ {cases} _ => {{ set_last_error(\"invalid relay policy\"); Err(MarmotStatus::InvalidArgument) }} }}
            }}
        }}")?;
    Ok(())
}

// RelayPolicyFfi has a dedicated integer reader. Other policies use the published
// mirror, including its out-of-range diagnostic and discriminant order.
fn policy_read(owners: &Owners, ffi: &str, value: &str) -> Result<String> {
    if ffi == "RelayPolicyFfi" {
        return Ok(format!("MarmotRelayPolicy::from_c({value})"));
    }
    let mirror = owners
        .mirrors
        .get(ffi)
        .with_context(|| format!("missing client policy {ffi}"))?;
    Ok(format!("{mirror}::from_c({value}).map(Into::into)"))
}

fn options(ci: &ComponentInterface, owners: &Owners, out: &mut String) -> Result<()> {
    let record = ci
        .get_record_definition("MarmotOptions")
        .context("missing MarmotOptions")?;
    let mut fields: BTreeMap<_, _> = record.fields().iter().map(|f| (f.name(), f)).collect();
    header::docs(out, record.docstring());
    out.push_str("/// Zero-initialize this borrowed struct. Pass deployment separately.\n#[repr(C)]\n#[derive(Default)]\npub struct MarmotClientOptions {\n");
    let mut slots = BTreeMap::new();
    let mut reads = String::new();
    let mut values = String::new();
    // Validation order is observable when several arguments are invalid. It differs
    // from both UniFFI declaration order and the published C layout below.
    for name in [
        "relay_policy",
        "attachment_acquisition_mode",
        "cursor_persistence",
        "client_name",
        "device_platform",
        "secret_store",
        "disable_public_avatar_acquisition",
        "deployment",
        "moderation_report_config",
    ] {
        let field = fields
            .remove(name)
            .with_context(|| format!("missing MarmotOptions.{name}"))?;
        let ty = field.as_type();
        let slot = if name == "secret_store" {
            "store"
        } else {
            name
        };
        let mut decl = String::new();
        let (c_type, read) = match (&ty, name) {
            (Type::Record { name: record, .. }, "deployment")
                if record == "MarmotDeploymentFfi" =>
            {
                values.push_str("deployment,");
                continue;
            }
            (Type::Boolean, "disable_public_avatar_acquisition") => {
                ("u8", format!("memory::c_bool(options.{slot})"))
            }
            (Type::Optional { inner_type }, _) => match (inner_type.as_ref(), name) {
                (Type::Record { name: record, .. }, "moderation_report_config")
                    if record == "ModerationReportConfigFfi" =>
                {
                    values.push_str("moderation_report_config: None,");
                    continue;
                }
                (Type::String, "client_name" | "device_platform") => {
                    decl.push_str("/// A borrowed UTF-8 C string or NULL.\n");
                    (
                        "*const c_char",
                        format!("unsafe {{ Abi::optional_str(options.{slot}) }}?"),
                    )
                }
                (Type::Object { name: object, .. }, "secret_store") if object == "SecretStore" => {
                    decl.push_str("/// A borrowed vtable or NULL for the platform keychain.\n");
                    (
                        "*const MarmotSecretStore",
                        format!("unsafe {{ optional_store(options.{slot}) }}?"),
                    )
                }
                (Type::Enum { name: en, .. }, _) if base(en)?.to_snake_case() == name => {
                    writeln!(decl, "/// A `Marmot{}` discriminant.", base(en)?)?;
                    let read = policy_read(owners, en, &format!("options.{slot}"))?;
                    ("u32", format!("Some({read}?)"))
                }
                _ => bail!("unsupported MarmotOptions.{name}: {ty:?}"),
            },
            _ => bail!("unsupported MarmotOptions.{name}: {ty:?}"),
        };
        header::docs(&mut decl, field.docstring());
        writeln!(decl, "pub {slot}: {c_type},")?;
        slots.insert(slot, decl);
        writeln!(reads, "let {slot} = {read};")?;
        if slot == "store" {
            values.push_str("secret_store: store.as_ref().map(|s| s.clone() as _),");
        } else {
            writeln!(values, "{name},")?;
        }
    }
    ensure!(
        fields.is_empty(),
        "unassigned MarmotOptions fields: {:?}",
        fields.keys()
    );
    for slot in [
        "relay_policy",
        "cursor_persistence",
        "client_name",
        "store",
        "attachment_acquisition_mode",
        "device_platform",
        "disable_public_avatar_acquisition",
    ] {
        out.push_str(
            &slots
                .remove(slot)
                .with_context(|| format!("missing MarmotClientOptions.{slot}"))?,
        );
    }
    ensure!(slots.is_empty(), "unplaced C options: {:?}", slots.keys());
    writeln!(out, "}}
        impl MarmotClientOptions {{
            unsafe fn read(options: *const Self, deployment: MarmotDeploymentFfi) -> Result<(MarmotOptions, Option<Arc<CSecretStore>>), MarmotStatus> {{
                let defaults = Self::default();
                let options = unsafe {{ options.as_ref() }}.unwrap_or(&defaults);
                {reads}
                Ok((MarmotOptions {{ {values} }}, store))
            }}
        }}")?;
    Ok(())
}

fn constructor(ctor: &Constructor, owners: &Owners, out: &mut String) -> Result<()> {
    ensure!(
        !ctor.is_async() && ctor.throws_name() == Some("MarmotKitError"),
        "unsupported call mode"
    );
    let args = ctor.arguments();
    let [root, relays, params @ .., last] = args.as_slice() else {
        bail!("missing constructor inputs")
    };
    ensure!(
        root.name() == "root_path"
            && root.as_type() == Type::String
            && relays.name() == "relay_urls"
            && matches!(relays.as_type(), Type::Sequence { inner_type } if *inner_type == Type::String)
            && !args.iter().any(|a| a.by_ref()),
        "unsupported root or relay inputs"
    );
    let mut signature = String::from(
        "root_path: *const c_char, relay_urls: *const *const c_char, relay_urls_len: usize,",
    );
    let mut reads = String::new();
    let mut values = String::from("root, relays,");
    let mut pending_store = None;
    for arg in params {
        let name = arg.name();
        let ty = arg.as_type();
        match &ty {
            Type::Enum { name: en, .. } => {
                writeln!(signature, "{name}: u32,")?;
                // Validate policy discriminants before reading any optional strings.
                let read = policy_read(owners, en, name)?;
                reads.insert_str(0, &format!("let {name} = try_arg!({read});\n"));
                write!(values, "{name},")?;
            }
            Type::Optional { inner_type } if **inner_type == Type::String => {
                writeln!(signature, "{name}: *const c_char,")?;
                writeln!(
                    reads,
                    "let {name} = try_arg!(crate::Abi::optional_str({name}));"
                )?;
                write!(values, "{name},")?;
            }
            Type::Optional { inner_type } if matches!(inner_type.as_ref(), Type::Object { name, .. } if name == "SecretStore") =>
            {
                signature.push_str("store: *const MarmotSecretStore,");
                reads.push_str("let store = try_arg!(optional_store(store));");
                pending_store = Some("store.as_deref()");
                values.push_str("store.as_ref().map(|s| s.clone() as _),");
            }
            Type::Object { name, .. } if name == "SecretStore" => {
                signature.push_str("store: *const MarmotSecretStore,");
                reads.push_str("let store = Arc::new(try_arg!(CSecretStore::from_c(store)));");
                pending_store = Some("Some(&store)");
                values.push_str("store.clone(),");
            }
            _ => bail!("unsupported constructor argument {name}: {ty:?}"),
        }
    }
    let configured = match last.as_type() {
        Type::Record { name, .. } if name == "MarmotOptions" && params.is_empty() => {
            signature.push_str("options: *const MarmotClientOptions,");
            reads.push_str(
                "let (options, store) = try_arg!(MarmotClientOptions::read(options, deployment));",
            );
            pending_store = Some("store.as_deref()");
            values.push_str("options");
            true
        }
        Type::Record { name, .. } if name == "MarmotDeploymentFfi" => {
            values.push_str("deployment");
            false
        }
        _ => bail!("expected final deployment or options argument"),
    };
    let name = ctor.name();
    header::docs(out, ctor.docstring());
    if configured {
        out.push_str(
            "/// NULL options select defaults. The deployment is a separate required argument.\n",
        );
    }
    out.push_str("/// # Safety\n");
    if name == "new" {
        out.push_str("/// Pass a NUL-terminated UTF-8 root path and `relay_urls_len` such strings (or NULL with length zero).\n/// The deployment must be live and is copied during the call. `out_client` must be writable.\n");
    } else {
        out.push_str("/// Follow `marmot_client_new` for root, relays, deployment and output.\n");
    }
    if pending_store.is_some() {
        out.push_str("/// Keep borrowed inputs readable for the call. The library copies the store vtable.\n/// Only success transfers ownership of `user_data`. Keep it live until `destroy`.\n");
    }
    let pending_store = pending_store.unwrap_or("None");
    writeln!(out, "#[unsafe(no_mangle)]
        pub unsafe extern \"C\" fn marmot_client_{name}({signature} deployment: *const deployment::MarmotDeployment, out_client: *mut *mut MarmotClient) -> MarmotStatus {{
            ffi_guard(|| unsafe {{
                try_arg!(crate::Abi::preflight(out_client));
                let deployment = try_arg!(deployment.as_ref().ok_or_else(deployment::missing)).inner.clone();
                {reads}
                open_client(root_path, relay_urls, relay_urls_len, out_client, {pending_store}, |root, relays| Marmot::{name}({values}))
            }})
        }}")?;
    Ok(())
}

fn deployment(ci: &ComponentInterface) -> Result<String> {
    let record = ci
        .get_record_definition("MarmotDeploymentFfi")
        .context("missing MarmotDeploymentFfi")?;
    let mut out = String::from(
        r#"// Generated by marmot-c-bindgen. Run `just c-generate`.
use std::ffi::c_char;
use marmot_uniffi::{MarmotDeploymentFfi, OpenRankingProviderFfi, RelayEventLimitFfi};
use crate::memory::{CFree, boxed, free_boxed};
use crate::{MarmotStatus, ffi_guard, try_arg};

pub(super) fn missing() -> MarmotStatus {
    crate::status::set_last_error("deployment argument was NULL");
    MarmotStatus::NullPointer
}
"#,
    );
    header::docs(&mut out, record.docstring());
    writeln!(
        out,
        "pub struct MarmotDeployment {{pub(crate) inner: {}}}",
        record.name()
    )?;
    out.push_str("impl CFree for MarmotDeployment { unsafe fn free_in_place(&mut self) {} }\n");
    let mut presets: Vec<_> = ci
        .function_definitions()
        .iter()
        .filter(|f| f.name().starts_with("marmot_deployment_"))
        .collect();
    ensure!(!presets.is_empty(), "missing deployment presets");
    presets.sort_by_key(|f| f.name());
    for preset in presets {
        let name = preset.name();
        ensure!(
            !preset.is_async()
                && preset.throws_name().is_none()
                && preset.arguments().is_empty()
                && preset.return_type() == Some(&record.as_type()),
            "unsupported deployment preset {name}"
        );
        header::docs(&mut out, preset.docstring());
        writeln!(
            out,
            "/// Free with `marmot_deployment_free`.\n/// # Safety\n/// `out` must be writable.
            #[unsafe(no_mangle)]
            pub unsafe extern \"C\" fn {name}(out: *mut *mut MarmotDeployment) -> MarmotStatus {{
                ffi_guard(|| unsafe {{
                    try_arg!(crate::Abi::preflight(out));
                    out.write(boxed(MarmotDeployment {{ inner: marmot_uniffi::{name}() }}));
                    MarmotStatus::Ok
                }})
            }}"
        )?;
    }
    free(
        &mut out,
        "deployment",
        "deployment: *mut MarmotDeployment",
        "free_boxed(deployment)",
        "Pass NULL or a live deployment with no calls in progress. Clients keep their own copy.",
    )?;
    for field in record.fields() {
        let name = field.name();
        let arg = name.rsplit('_').next().unwrap();
        let (args, read, safety) = match field.as_type() {
            Type::String => ("name: *const c_char".into(), "try_arg!(crate::Abi::required_str(name))".into(), "Pass a NUL-terminated UTF-8 string."),
            Type::Optional { inner_type } if *inner_type == Type::String => (
                format!("{arg}: *const c_char"), format!("try_arg!(crate::Abi::optional_str({arg}))"), "Pass a NUL-terminated UTF-8 string or NULL to unset."),
            Type::Sequence { inner_type } if *inner_type == Type::String => (
                format!("{arg}: *const *const c_char, {arg}_len: usize"), format!("try_arg!(crate::Abi::str_array({arg}, {arg}_len))"), "Pass the indicated number of UTF-8 C strings or NULL with length zero."),
            Type::Optional { inner_type } if matches!(*inner_type, Type::Record { ref name, .. } if name == "OpenRankingProviderFfi") => (
                "search_endpoint: *const c_char, profile_relays: *const *const c_char, profile_relays_len: usize".into(),
                "{
                    let profile_relays = try_arg!(crate::Abi::str_array(profile_relays, profile_relays_len));
                    try_arg!(crate::Abi::optional_str(search_endpoint)).map(|search_endpoint| OpenRankingProviderFfi {search_endpoint, profile_relays})
                }".into(),
                "Pass UTF-8 C strings. The endpoint may be NULL to unset. The relay array may be NULL with length zero."),
            Type::Sequence { inner_type } if matches!(*inner_type, Type::Record { ref name, .. } if name == "RelayEventLimitFfi") => (
                "relays: *const *const c_char, max_event_bytes: *const u64, len: usize".into(),
                r#"{
                    let relays = try_arg!(crate::Abi::str_array(relays, len));
                    let limits = try_arg!(crate::Abi::borrowed_slice(max_event_bytes, len, "scalar array was NULL with nonzero length"));
                    relays.into_iter().zip(limits).map(|(relay, &max_event_bytes)| RelayEventLimitFfi {relay, max_event_bytes}).collect()
                }"#.into(),
                "Pass `len` UTF-8 relay strings and `len` byte limits in the same order, or two NULLs and zero."),
            // The C ABI takes push keys only from the preset.
            Type::Sequence { inner_type } if name == "push_server_kems" && matches!(*inner_type, Type::Record { ref name, .. } if name == "PushServerKemFfi") => continue,
            ty => bail!("unsupported deployment field {name}: {ty:?}"),
        };
        header::docs(&mut out, field.docstring());
        writeln!(out, "/// # Safety\n/// The deployment must be live and exclusively borrowed. {safety}
            #[unsafe(no_mangle)]
            pub unsafe extern \"C\" fn marmot_deployment_set_{name}(deployment: *mut MarmotDeployment, {args}) -> MarmotStatus {{
                ffi_guard(|| unsafe {{
                    let deployment = try_arg!(deployment.as_mut().ok_or_else(missing));
                    deployment.inner.{name} = {read};
                    MarmotStatus::Ok
                }})
            }}")?;
    }
    out.push_str(
        r#"/// Rust test support: a White Noise deployment handle freed on drop. Pass
/// `OwnedDeployment::white_noise().as_ptr()` to a constructor; the temporary
/// is freed at the end of that statement, after the client copied it.
#[doc(hidden)]
pub struct OwnedDeployment(*mut MarmotDeployment);

impl OwnedDeployment {
    #[doc(hidden)]
    pub fn white_noise() -> Self {
        let mut out = std::ptr::null_mut();
        assert_eq!(
            unsafe { marmot_deployment_white_noise(&mut out) },
            MarmotStatus::Ok
        );
        Self(out)
    }

    #[doc(hidden)]
    pub fn as_ptr(&self) -> *const MarmotDeployment {
        self.0
    }
}

impl Drop for OwnedDeployment {
    fn drop(&mut self) {
        unsafe { marmot_deployment_free(self.0) };
    }
}
"#,
    );
    Ok(out)
}
