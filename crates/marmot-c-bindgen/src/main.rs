//! Generate C bindings from host UniFFI metadata.
mod bindings;
mod callbacks;
mod commands;
mod enums;
mod fields;
mod flat;
mod handles;
mod header;
mod inputs;
mod layouts;
mod lifecycle;
mod nip46;
mod owners;
mod records;
mod status;
mod subscriptions;
mod surface;
mod unions;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use heck::ToSnakeCase;
use owners::Owners;
use uniffi_bindgen::interface::{AsType, Method, Type};
use uniffi_bindgen::{ComponentInterface, EmptyCrateConfigSupplier, library_mode};

/// Distinct exit code for unreadable or missing UniFFI metadata in the host
/// `marmot-uniffi` library (for example, stripped symbols). Matches
/// `FALLBACK_EXIT_CODE` in `scripts/check_c_binding_parity.py` so callers only
/// retry an isolated host build for unusable artifacts, never for ordinary
/// binding-generation errors.
const METADATA_UNUSABLE_EXIT_CODE: u8 = 3;

/// Distinct exit code when `--extract-surface` encounters a construct that
/// requires compiling the full `marmot-uniffi` crate rather than the smaller
/// surface stub.
const SURFACE_FALLBACK_EXIT_CODE: u8 = 4;

enum RunError {
    MetadataUnusable(anyhow::Error),
    SurfaceFallback(String),
    Generation(anyhow::Error),
}

fn load_component_interface(library: &str) -> Result<ComponentInterface> {
    library_mode::find_components(camino::Utf8Path::new(library), &EmptyCrateConfigSupplier)?
        .into_iter()
        .find(|component| component.ci.crate_name() == "marmot_uniffi")
        .context("library has no marmot_uniffi metadata")
        .map(|component| component.ci)
}

fn run_with_args<I, S>(args: I) -> std::result::Result<(), RunError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args = args.into_iter().map(Into::into);
    let first = args
        .next()
        .context("expected the host marmot-uniffi library path")
        .map_err(RunError::Generation)?;
    if first == "--extract-surface" {
        let crate_dir = args
            .next()
            .context("expected the marmot-uniffi crate directory")
            .map_err(RunError::Generation)?;
        let source =
            surface::extract_surface(std::path::Path::new(&crate_dir)).map_err(
                |err| match err {
                    surface::SurfaceError::Fallback(reason) => RunError::SurfaceFallback(reason),
                    surface::SurfaceError::Io(err) => RunError::Generation(err),
                },
            )?;
        print!("{source}");
        return Ok(());
    }
    let ci = load_component_interface(&first).map_err(RunError::MetadataUnusable)?;
    generate_from_ci(&ci, args).map_err(RunError::Generation)
}

fn generate_from_ci(ci: &ComponentInterface, args: impl Iterator<Item = String>) -> Result<()> {
    let mut owners = Owners::published(&std::io::read_to_string(std::io::stdin().lock())?)?;
    owners.methods.extend(args);
    let layouts = layouts::generate(ci, &mut owners)?;
    owners.frees.insert(
        owners
            .mirrors
            .get("LocalSendStatusFfi")
            .context("no local status conversion")?
            .clone(),
        "marmot_local_send_status_free".into(),
    );
    let (mut commands, types, subscriptions) = generate(ci, &owners)?;
    commands.push_str(
        r#"
/// # Safety
/// Pass NULL or an unfreed list returned by the library, never an embedded list.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_string_list_free(list:*mut crate::types::common::MarmotStringList) {
    crate::memory::free_guard(|| unsafe { crate::memory::free_boxed(list) });
}
"#,
    );
    inputs::generate(ci, &owners, &mut commands)?;
    commands::event_verifier(ci, &mut commands)?;
    commands::reference_decoder(ci, &mut commands)?;
    commands::network_policy(ci, &mut commands)?;
    let status = status::generate(ci)?;
    let callbacks = callbacks::generate(ci)?;
    let handles = handles::generate(ci, &owners)?;
    let mut root = bindings::root()?;
    let deployment = lifecycle::generate(ci, &owners, &mut root)?;
    let nip46 = nip46::generate(ci, &owners)?;
    print!(
        "{commands}\0{status}\0{subscriptions}\0{callbacks}\0{handles}\0{root}\0{deployment}\0{nip46}\0{layouts}\0{types}"
    );
    Ok(())
}

fn exit_code_for_result(result: std::result::Result<(), RunError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(RunError::MetadataUnusable(err)) => {
            eprintln!("Error: {err:?}");
            ExitCode::from(METADATA_UNUSABLE_EXIT_CODE)
        }
        Err(RunError::SurfaceFallback(reason)) => {
            eprintln!("Surface fallback: {reason}");
            ExitCode::from(SURFACE_FALLBACK_EXIT_CODE)
        }
        Err(RunError::Generation(err)) => {
            eprintln!("Error: {err:?}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    exit_code_for_result(run_with_args(env::args().skip(1)))
}

fn scalar(ty: &Type) -> Option<&'static str> {
    Some(match ty {
        Type::Boolean => "bool",
        Type::UInt8 => "u8",
        Type::UInt16 => "u16",
        Type::UInt32 => "u32",
        Type::UInt64 => "u64",
        Type::Int8 => "i8",
        Type::Int16 => "i16",
        Type::Int32 => "i32",
        Type::Int64 => "i64",
        Type::Float32 => "f32",
        Type::Float64 => "f64",
        _ => return None,
    })
}

fn base(name: &str) -> Result<&str> {
    name.strip_suffix("Ffi")
        .with_context(|| format!("{name} needs a C mirror or an Ffi suffix"))
}

struct Generator<'a> {
    ci: &'a ComponentInterface,
    owners: &'a Owners,
    roots: BTreeMap<String, String>,
    pending: BTreeSet<String>,
    lists: BTreeMap<String, String>,
    inputs: BTreeSet<String>,
    flat: BTreeMap<&'static str, flat::Reader>,
    in_family: bool,
}

impl Generator<'_> {
    fn mirror(&mut self, ty: &Type) -> Result<String> {
        if let Type::Object { name, .. } = ty {
            return handles::mirror(name);
        }
        let (Type::Record { name, .. } | Type::Enum { name, .. }) = ty else {
            bail!("unsupported C field type {ty:?}");
        };
        if let Some(path) = self.owners.mirrors.get(name) {
            return Ok(path.clone());
        }
        self.pending.insert(name.clone());
        let prefix = if self.in_family {
            "crate::commands::records::"
        } else {
            ""
        };
        Ok(format!("{prefix}Marmot{}", base(name)?))
    }

    fn definition(&mut self, ffi: &str) -> Result<String> {
        let mirror = format!("Marmot{}", base(ffi)?);
        let mut out = String::new();
        if let Some(en) = self.ci.get_enum_definition(ffi) {
            let policy = enums::Policy::new(mirror.clone(), ffi.to_owned());
            out = self.enum_definition(en, &policy)?;
            out.push('\n');
        } else {
            self.command_record(ffi, &mut out)?;
        }
        if let Some(free) = self.roots.get(ffi) {
            fields::root_free(&mut out, &mirror, free, "ptr")?;
        }
        Ok(out)
    }
}

fn generate(ci: &ComponentInterface, owners: &Owners) -> Result<(String, String, String)> {
    let mut generator = Generator {
        ci,
        owners,
        roots: BTreeMap::new(),
        pending: BTreeSet::new(),
        lists: BTreeMap::new(),
        inputs: BTreeSet::new(),
        flat: BTreeMap::new(),
        in_family: true,
    };
    let mut methods = ci
        .get_object_definition("Marmot")
        .context("no Marmot object in UniFFI metadata")?
        .methods();
    ensure!(!methods.is_empty(), "Marmot has no methods");
    methods.sort_by_key(|m| m.name());
    let subscriptions = generator.subscriptions(&methods)?;
    generator.in_family = false;
    let mut wrappers = String::new();
    for method in methods {
        if !owners.methods.contains(method.name())
            && !nip46::client_method(method.name())
            && subscriptions::handle(method).is_none()
        {
            generator
                .command(method, commands::symbol(method.name()), &mut wrappers)
                .with_context(|| format!("Marmot::{}", method.name()))?;
            if method.name() == "begin_onboarding" {
                generator.command(method, "begin_onboarding_with_options", &mut wrappers)?;
            }
        }
    }
    generator.in_family = true;
    let types = generator.type_modules()?;
    generator.in_family = false;
    // Discover all roots before emitting fields: an embedded type can also be returned directly.
    let mut definitions = BTreeMap::new();
    while let Some(ffi) = generator.pending.pop_first() {
        if let std::collections::btree_map::Entry::Vacant(entry) = definitions.entry(ffi) {
            let spec = generator.definition(entry.key())?;
            entry.insert(spec);
        }
    }
    let mut out = String::from("// Generated by marmot-c-bindgen. Run `just c-generate`.\n");
    if !wrappers.is_empty() {
        out.push_str("use crate::{CEnum, MarmotClient, MarmotStatus, client_ref, ffi_guard};\nuse marmot_ffi_runtime::try_arg;\nuse std::ffi::c_char;\n");
    }
    for reader in generator.flat.into_values() {
        out.push_str(&reader.source);
    }
    if !definitions.is_empty() {
        out.push_str("use records::*;\n\npub mod records {\n");
        for ffi in definitions.keys() {
            out.push_str(&format!("    use marmot_uniffi::conversions::{ffi};\n"));
        }
        for definition in definitions.values() {
            out.push_str(&format!("\n{definition}\n"));
        }
        out.push_str("}\n");
    }
    for (ffi, free) in generator.lists {
        if owners.records.contains_key(&ffi) {
            continue;
        }
        if let Some(mirror) = owners.mirrors.get(&ffi) {
            let stem = base(&ffi)?;
            fields::list(
                &mut out,
                &format!("Marmot{stem}List"),
                mirror,
                &format!("marmot_uniffi::conversions::{ffi}"),
                &free,
            )?;
        }
    }
    for (ffi, free) in generator.roots {
        if let Some(mirror) = owners.mirrors.get(&ffi) {
            // Keep the published parameter names in the header.
            let param = match ffi.as_str() {
                "SelectedMessageDraftFfi" => "p",
                "MarmotEventFfi" => "event",
                "DisbandRequestFfi" => "request",
                "MessageUpdateFfi"
                | "TimelineSubscriptionUpdateFfi"
                | "ChatListSubscriptionUpdateFfi" => "update",
                "StickerImportResultFfi" => "value",
                "AttachmentPageReadFfi"
                | "AccountAttachmentPageReadFfi"
                | "ChatStoragePageFfi"
                | "RetainedAttachmentsPageFfi" => "value",
                _ => "ptr",
            };
            fields::root_free(&mut out, mirror, &free, param)?;
        }
    }
    out.push_str(&wrappers);
    Ok((out, types, subscriptions))
}

#[cfg(test)]
mod tests;
