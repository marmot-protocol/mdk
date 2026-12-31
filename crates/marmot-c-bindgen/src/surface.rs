//! Extract a self-contained UniFFI surface stub crate from `marmot-uniffi`.
//!
//! Used together with the content-verified audited input manifest
//! (`crates/marmot-c/surface-audit.json`). When `marmot-uniffi`'s audited
//! source tree exports UniFFI items that depend only on built-in Rust types
//! and locally-defined UniFFI types (no external type aliases, non-impl
//! macros, `build.rs`, UDL files, custom derives, or non-test `cfg` gates),
//! compiling the extracted surface stub against only `uniffi` and
//! `marmot-uniffi-macros` produces identical `UNIFFI_META_*` symbols without
//! compiling `marmot-app`, its transitive dependency graph, or linking the
//! ~400 MiB `cdylib`.
//!
//! Any unrecognized construct fails closed with [`SurfaceError::Fallback`] so
//! callers immediately fall back to the full host `marmot-uniffi` build.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::TokenTree;
use syn::{
    Attribute, Block, Expr, Fields, FnArg, GenericArgument, ImplItem, Item, ItemEnum, ItemFn,
    ItemImpl, ItemStruct, ItemTrait, Lit, Meta, Pat, PathArguments, ReturnType, Signature, Stmt,
    Type, TypeParamBound, UseTree,
};

pub(crate) enum SurfaceError {
    /// The crate uses a construct whose UniFFI metadata cannot be proven
    /// self-contained without compiling the full `marmot-uniffi` crate.
    Fallback(String),
    /// An I/O or CLI failure unrelated to surface self-containment.
    Io(anyhow::Error),
}

impl SurfaceError {
    fn fallback(msg: impl Into<String>) -> Self {
        Self::Fallback(msg.into())
    }
}

type SurfaceResult<T> = std::result::Result<T, SurfaceError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UniffiKind {
    Record,
    Enum,
    Error,
    Object,
    ForeignTrait,
}

#[derive(Clone, Debug)]
struct LocalDef {
    module_path: Vec<String>,
    name: String,
    kind: UniffiKind,
}

impl LocalDef {
    fn canonical(&self) -> String {
        if self.module_path.is_empty() {
            format!("crate::{}", self.name)
        } else {
            format!("crate::{}::{}", self.module_path.join("::"), self.name)
        }
    }
}

#[derive(Clone, Debug)]
enum ImportTarget {
    Internal(Vec<String>),
    Std(Vec<String>),
}

#[derive(Default)]
struct ModuleInfo {
    path: Vec<String>,
    file: PathBuf,
    items: Vec<Item>,
    children: BTreeMap<String, ModuleInfo>,
    /// Local UniFFI definitions directly inside this module.
    defs: BTreeMap<String, LocalDef>,
    /// Non-UniFFI local type names (`type`, non-UniFFI `struct`/`enum`/`trait`/`union`)
    /// defined in this module; rejected if referenced by a UniFFI signature.
    non_uniffi_types: BTreeSet<String>,
    /// Proven-non-UniFFI `macro_rules!` names defined in this module.
    safe_macros: BTreeSet<String>,
    /// Explicit single-name imports (`alias -> target`).
    imports: BTreeMap<String, ImportTarget>,
    /// Explicit single-name `pub use` re-exports (`alias -> target`).
    pub_imports: BTreeMap<String, ImportTarget>,
    /// Internal glob imports (`use crate::foo::*;`).
    internal_globs: Vec<Vec<String>>,
    /// Internal `pub use ...::*;` globs.
    pub_internal_globs: Vec<Vec<String>>,
    /// Names explicitly imported from non-local, non-std crates.
    external_names: BTreeSet<String>,
    /// Names publicly re-exported from non-local, non-std crates.
    pub_external_names: BTreeSet<String>,
    /// Whether this module has any external glob import (`use external::*;`).
    has_external_glob: bool,
    /// Whether this module has a public external glob (`pub use external::*;`).
    has_pub_external_glob: bool,
    /// Whether this module contains `uniffi::setup_scaffolding!()`.
    has_setup_scaffolding: bool,
}

#[derive(Default)]
struct ModuleExports {
    uniffi_defs: BTreeMap<String, LocalDef>,
    non_uniffi_names: BTreeSet<String>,
    external_names: BTreeSet<String>,
    has_external_glob: bool,
    /// Private external/non-UniFFI names in this module that are visible to
    /// descendant modules via `use super::*;`.
    private_shadow_names: BTreeSet<String>,
    has_private_external_glob: bool,
}

pub(crate) fn extract_surface(crate_dir: &Path) -> SurfaceResult<String> {
    if crate_dir.join("build.rs").exists() {
        return Err(SurfaceError::fallback(
            "marmot-uniffi has a build.rs script",
        ));
    }
    let src_dir = crate_dir.join("src");
    let mut files = BTreeMap::new();
    collect_source_tree(&src_dir, &src_dir, &mut files)?;
    extract_surface_from_files(&files)
}

pub(crate) fn extract_surface_from_files(
    files: &BTreeMap<PathBuf, String>,
) -> SurfaceResult<String> {
    if files.contains_key(Path::new("build.rs")) {
        return Err(SurfaceError::fallback(
            "marmot-uniffi has a build.rs script",
        ));
    }
    for path in files.keys() {
        if path.extension().is_some_and(|ext| ext == "udl") {
            return Err(SurfaceError::fallback(format!(
                "UDL file present: {}",
                path.display()
            )));
        }
    }
    let lib_rs = PathBuf::from("lib.rs");
    let mut root = load_module(Vec::new(), &lib_rs, true, &BTreeSet::new(), files)?;

    // Compute fixed-point public exports per module path so internal `use` / `pub use`
    // chains (including external re-exports that could shadow prelude names) resolve
    // identically to Rust.
    let mut exports: BTreeMap<Vec<String>, ModuleExports> = BTreeMap::new();
    seed_exports(&root, &mut exports);
    resolve_exports_fixed_point(&root, &mut exports)?;

    if !root.has_setup_scaffolding {
        return Err(SurfaceError::fallback(
            "marmot-uniffi root is missing uniffi::setup_scaffolding!()",
        ));
    }

    let mut out = String::from(
        "// Auto-generated UniFFI metadata surface stub for marmot-c-bindgen.\n\
         #![allow(dead_code, unused_imports, unused_variables, non_camel_case_types, clippy::all)]\n\n\
         uniffi::setup_scaffolding!();\n\n",
    );

    let has_tokio_runtime_mod = root.children.contains_key("tokio_runtime");
    if !has_tokio_runtime_mod {
        emit_tokio_runtime_helpers(&mut out, "");
    }
    emit_module_body(&mut root, &exports, has_tokio_runtime_mod, &mut out, "")?;
    Ok(out)
}

fn emit_tokio_runtime_helpers(out: &mut String, indent: &str) {
    let _ = writeln!(out, "{indent}pub(crate) mod tokio_runtime {{");
    let _ = writeln!(
        out,
        "{indent}    pub(crate) async fn spawn_export<F: ::std::future::Future>(f: F) -> F::Output {{ f.await }}"
    );
    let _ = writeln!(
        out,
        "{indent}    pub(crate) async fn spawn_detached_export<F: ::std::future::Future>(f: F) -> F::Output {{ f.await }}"
    );
    let _ = writeln!(
        out,
        "{indent}    pub(crate) async fn poll_on_caller<F: ::std::future::Future>(f: F) -> F::Output {{ f.await }}"
    );
    let _ = writeln!(out, "{indent}}}");
}

fn collect_source_tree(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<PathBuf, String>,
) -> SurfaceResult<()> {
    let entries = fs::read_dir(dir)
        .map_err(|e| SurfaceError::Io(anyhow::anyhow!("read_dir {}: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| SurfaceError::Io(anyhow::Error::from(e)))?;
        let path = entry.path();
        if path.is_dir() {
            collect_source_tree(root, &path, files)?;
        } else if path.extension().is_some_and(|ext| ext == "udl") {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            files.insert(rel, String::new());
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            let src = fs::read_to_string(&path)
                .map_err(|e| SurfaceError::Io(anyhow::anyhow!("read {}: {e}", path.display())))?;
            files.insert(rel, src);
        }
    }
    Ok(())
}

fn load_module(
    mod_path: Vec<String>,
    file_path: &Path,
    is_mod_rs: bool,
    inherited_macros: &BTreeSet<String>,
    files: &BTreeMap<PathBuf, String>,
) -> SurfaceResult<ModuleInfo> {
    let src = files.get(file_path).ok_or_else(|| {
        SurfaceError::Io(anyhow::anyhow!(
            "missing module source {}",
            file_path.display()
        ))
    })?;
    let parsed = syn::parse_file(src).map_err(|e| {
        SurfaceError::fallback(format!("failed to parse {}: {e}", file_path.display()))
    })?;
    validate_inner_file_attrs(&parsed.attrs, file_path)?;
    parse_module_items(
        mod_path,
        file_path,
        is_mod_rs,
        parsed.items,
        inherited_macros,
        files,
    )
}

fn parse_module_items(
    mod_path: Vec<String>,
    file_path: &Path,
    is_mod_rs: bool,
    items: Vec<Item>,
    inherited_macros: &BTreeSet<String>,
    files: &BTreeMap<PathBuf, String>,
) -> SurfaceResult<ModuleInfo> {
    let mut info = ModuleInfo {
        path: mod_path.clone(),
        file: file_path.to_path_buf(),
        ..ModuleInfo::default()
    };
    let mut active_macros = inherited_macros.clone();

    // Collect child module names first so Rust 2018 relative `use child::...` paths
    // are classified as internal rather than external crates.
    let mut child_names = BTreeSet::new();
    for item in &items {
        if let Item::Mod(m) = item
            && !has_cfg_test(&m.attrs)
        {
            child_names.insert(m.ident.to_string());
        }
    }

    let parent_dir = file_path
        .parent()
        .ok_or_else(|| SurfaceError::fallback("module file has no parent directory"))?;
    let child_dir = if is_mod_rs {
        parent_dir.to_path_buf()
    } else {
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| SurfaceError::fallback("non-UTF8 module filename"))?;
        parent_dir.join(stem)
    };

    for item in items {
        match item {
            Item::Mod(m) => {
                if has_cfg_test(&m.attrs) {
                    continue;
                }
                reject_non_doc_cfg(&m.attrs, &format!("mod {}", m.ident))?;
                validate_skipped_item_attrs(&m.attrs, &format!("mod {}", m.ident), file_path)?;
                if m.attrs.iter().any(|a| a.path().is_ident("path")) {
                    return Err(SurfaceError::fallback(format!(
                        "non-test #[path] attribute on mod {} in {}",
                        m.ident,
                        file_path.display()
                    )));
                }
                let child_name = m.ident.to_string();
                let mut child_path = mod_path.clone();
                child_path.push(child_name.clone());
                let child_info = if let Some((_, inline_items)) = m.content {
                    parse_module_items(
                        child_path,
                        file_path,
                        is_mod_rs,
                        inline_items,
                        &active_macros,
                        files,
                    )?
                } else {
                    let rs = child_dir.join(format!("{child_name}.rs"));
                    let mod_rs = child_dir.join(&child_name).join("mod.rs");
                    if files.contains_key(&rs) {
                        load_module(child_path, &rs, false, &active_macros, files)?
                    } else if files.contains_key(&mod_rs) {
                        load_module(child_path, &mod_rs, true, &active_macros, files)?
                    } else {
                        return Err(SurfaceError::fallback(format!(
                            "cannot locate module file for mod {child_name} from {}",
                            file_path.display()
                        )));
                    }
                };
                info.children.insert(child_name, child_info);
            }
            Item::Macro(m) => {
                if has_cfg_test(&m.attrs) {
                    continue;
                }
                reject_non_doc_cfg(&m.attrs, "macro item")?;
                if m.mac.path.is_ident("macro_rules") {
                    let Some(name) = &m.ident else {
                        return Err(SurfaceError::fallback("anonymous macro_rules!"));
                    };
                    validate_safe_macro_rules(&name.to_string(), &m.mac.tokens, file_path)?;
                    let name_s = name.to_string();
                    active_macros.insert(name_s.clone());
                    info.safe_macros.insert(name_s);
                } else if is_path_segments(&m.mac.path, &["uniffi", "setup_scaffolding"]) {
                    if !m.mac.tokens.is_empty() {
                        return Err(SurfaceError::fallback(
                            "uniffi::setup_scaffolding! with arguments requires full build",
                        ));
                    }
                    info.has_setup_scaffolding = true;
                } else if let Some(ident) = m.mac.path.get_ident()
                    && active_macros.contains(&ident.to_string())
                {
                    if tokens_mention_uniffi(&m.mac.tokens) || tokens_contain_hash(&m.mac.tokens) {
                        return Err(SurfaceError::fallback(format!(
                            "macro invocation `{ident}!` in {} contains uniffi tokens or attributes",
                            file_path.display()
                        )));
                    }
                    // Proven non-UniFFI local macro invocation (e.g. redact!, enums!, draft_row!).
                } else {
                    return Err(SurfaceError::fallback(format!(
                        "unsupported module-level macro `{}` in {}",
                        path_to_string(&m.mac.path),
                        file_path.display()
                    )));
                }
            }
            Item::ExternCrate(ec) => {
                if has_cfg_test(&ec.attrs) {
                    continue;
                }
                return Err(SurfaceError::fallback(format!(
                    "non-test extern crate `{}` in {}",
                    ec.ident,
                    file_path.display()
                )));
            }
            Item::Use(u) => {
                if has_cfg_test(&u.attrs) || has_cfg_feature_only(&u.attrs) {
                    continue;
                }
                reject_non_doc_cfg(&u.attrs, "use item")?;
                validate_skipped_item_attrs(&u.attrs, "use item", file_path)?;
                let is_visible = !matches!(u.vis, syn::Visibility::Inherited);
                collect_use_tree(
                    &u.tree,
                    &mut Vec::new(),
                    is_visible,
                    &mod_path,
                    &child_names,
                    &mut info,
                )?;
            }
            Item::Type(t) => {
                if has_cfg_test(&t.attrs) {
                    continue;
                }
                validate_skipped_item_attrs(&t.attrs, &format!("type {}", t.ident), file_path)?;
                info.non_uniffi_types.insert(t.ident.to_string());
            }
            Item::Union(u) => {
                if has_cfg_test(&u.attrs) {
                    continue;
                }
                validate_skipped_item_attrs(&u.attrs, &format!("union {}", u.ident), file_path)?;
                info.non_uniffi_types.insert(u.ident.to_string());
            }
            Item::Struct(s) => {
                if has_cfg_test(&s.attrs) {
                    continue;
                }
                if let Some(kind) = uniffi_struct_kind(&s.attrs)? {
                    let name = s.ident.to_string();
                    info.defs.insert(
                        name.clone(),
                        LocalDef {
                            module_path: mod_path.clone(),
                            name,
                            kind,
                        },
                    );
                    info.items.push(Item::Struct(s));
                } else {
                    validate_skipped_item_attrs(
                        &s.attrs,
                        &format!("struct {}", s.ident),
                        file_path,
                    )?;
                    info.non_uniffi_types.insert(s.ident.to_string());
                }
            }
            Item::Enum(e) => {
                if has_cfg_test(&e.attrs) {
                    continue;
                }
                if let Some(kind) = uniffi_enum_kind(&e.attrs)? {
                    let name = e.ident.to_string();
                    info.defs.insert(
                        name.clone(),
                        LocalDef {
                            module_path: mod_path.clone(),
                            name,
                            kind,
                        },
                    );
                    info.items.push(Item::Enum(e));
                } else {
                    validate_skipped_item_attrs(&e.attrs, &format!("enum {}", e.ident), file_path)?;
                    info.non_uniffi_types.insert(e.ident.to_string());
                }
            }
            Item::Trait(t) => {
                if has_cfg_test(&t.attrs) {
                    continue;
                }
                if has_uniffi_export(&t.attrs)? {
                    let name = t.ident.to_string();
                    info.defs.insert(
                        name.clone(),
                        LocalDef {
                            module_path: mod_path.clone(),
                            name,
                            kind: UniffiKind::ForeignTrait,
                        },
                    );
                    info.items.push(Item::Trait(t));
                } else {
                    validate_skipped_item_attrs(
                        &t.attrs,
                        &format!("trait {}", t.ident),
                        file_path,
                    )?;
                    info.non_uniffi_types.insert(t.ident.to_string());
                }
            }
            Item::Impl(imp) => {
                if has_cfg_test(&imp.attrs) {
                    continue;
                }
                if has_uniffi_export(&imp.attrs)? || has_on_tokio_runtime(&imp.attrs) {
                    for member in &imp.items {
                        if let ImplItem::Fn(f) = member
                            && !has_cfg_test(&f.attrs)
                        {
                            reject_nested_uniffi_in_block(&f.block, file_path)?;
                        }
                    }
                    info.items.push(Item::Impl(imp));
                } else {
                    validate_skipped_item_attrs(&imp.attrs, "impl", file_path)?;
                    for member in &imp.items {
                        if let ImplItem::Fn(f) = member
                            && !has_cfg_test(&f.attrs)
                        {
                            validate_skipped_item_attrs(
                                &f.attrs,
                                &format!("method {}", f.sig.ident),
                                file_path,
                            )?;
                            reject_nested_uniffi_in_block(&f.block, file_path)?;
                        }
                    }
                }
            }
            Item::Fn(f) => {
                if has_cfg_test(&f.attrs) {
                    continue;
                }
                reject_nested_uniffi_in_block(&f.block, file_path)?;
                if has_uniffi_export(&f.attrs)? {
                    info.items.push(Item::Fn(f));
                } else {
                    validate_skipped_item_attrs(
                        &f.attrs,
                        &format!("fn {}", f.sig.ident),
                        file_path,
                    )?;
                }
            }
            Item::Const(c) => {
                if has_cfg_test(&c.attrs) {
                    continue;
                }
                validate_skipped_item_attrs(&c.attrs, &format!("const {}", c.ident), file_path)?;
                reject_nested_uniffi_in_expr(&c.expr, file_path)?;
            }
            Item::Static(s) => {
                if has_cfg_test(&s.attrs) {
                    continue;
                }
                validate_skipped_item_attrs(&s.attrs, &format!("static {}", s.ident), file_path)?;
                reject_nested_uniffi_in_expr(&s.expr, file_path)?;
            }
            other => {
                let attrs = item_attrs(&other);
                if !has_cfg_test(attrs) {
                    validate_skipped_item_attrs(attrs, "item", file_path)?;
                }
            }
        }
    }

    Ok(info)
}

fn validate_inner_file_attrs(attrs: &[Attribute], file_path: &Path) -> SurfaceResult<()> {
    for attr in attrs {
        let p = attr.path();
        if p.is_ident("doc") {
            if let Meta::NameValue(nv) = &attr.meta
                && matches!(
                    nv.value,
                    Expr::Lit(syn::ExprLit {
                        lit: Lit::Str(_),
                        ..
                    })
                )
            {
                continue;
            }
            return Err(SurfaceError::fallback(format!(
                "non-literal inner #![doc] attribute in {}",
                file_path.display()
            )));
        }
        if p.is_ident("allow")
            || p.is_ident("expect")
            || p.is_ident("warn")
            || p.is_ident("deny")
            || p.is_ident("forbid")
        {
            if let Meta::List(list) = &attr.meta
                && tokens_mention_uniffi(&list.tokens)
            {
                return Err(SurfaceError::fallback(format!(
                    "inner attribute `#![{}]` referencing uniffi in {}",
                    path_to_string(p),
                    file_path.display()
                )));
            }
            continue;
        }
        return Err(SurfaceError::fallback(format!(
            "unsupported file-level inner attribute `#![{}]` in {}",
            path_to_string(p),
            file_path.display()
        )));
    }
    Ok(())
}

fn reject_nested_uniffi_in_expr(expr: &Expr, file_path: &Path) -> SurfaceResult<()> {
    if let Expr::Block(eb) = expr {
        reject_nested_uniffi_in_block(&eb.block, file_path)?;
    }
    Ok(())
}

fn reject_nested_uniffi_in_block(block: &Block, file_path: &Path) -> SurfaceResult<()> {
    for stmt in &block.stmts {
        if let Stmt::Item(item) = stmt {
            let attrs = item_attrs(item);
            if has_cfg_test(attrs) {
                continue;
            }
            validate_skipped_item_attrs(attrs, "nested item in function body", file_path)?;
            if let Item::Fn(inner) = item {
                reject_nested_uniffi_in_block(&inner.block, file_path)?;
            } else if let Item::Const(c) = item {
                reject_nested_uniffi_in_expr(&c.expr, file_path)?;
            } else if let Item::Static(s) = item {
                reject_nested_uniffi_in_expr(&s.expr, file_path)?;
            } else if let Item::Macro(m) = item
                && (tokens_mention_uniffi(&m.mac.tokens)
                    || macro_rules_has_unsafe_metavar(&m.mac.tokens))
            {
                return Err(SurfaceError::fallback(format!(
                    "nested macro mentioning uniffi in {}",
                    file_path.display()
                )));
            }
        }
    }
    Ok(())
}

fn validate_skipped_item_attrs(
    attrs: &[Attribute],
    context: &str,
    file_path: &Path,
) -> SurfaceResult<()> {
    for attr in attrs {
        let p = attr.path();
        if p.is_ident("doc") {
            continue;
        }
        if path_starts_with(p, "uniffi") || path_starts_with(p, "marmot_uniffi_macros") {
            return Err(SurfaceError::fallback(format!(
                "unhandled uniffi attribute `#[{}]` on {context} in {}",
                path_to_string(p),
                file_path.display()
            )));
        }
        if p.is_ident("derive") {
            for derive in parse_derives(attr)? {
                let ds = path_to_string(&derive);
                if !matches!(
                    ds.as_str(),
                    "Clone"
                        | "Copy"
                        | "Debug"
                        | "Default"
                        | "PartialEq"
                        | "Eq"
                        | "PartialOrd"
                        | "Ord"
                        | "Hash"
                        | "thiserror::Error"
                ) {
                    return Err(SurfaceError::fallback(format!(
                        "unsupported derive `#[derive({ds})]` on skipped {context} in {}",
                        file_path.display()
                    )));
                }
            }
            continue;
        }
        if p.is_ident("cfg")
            || p.is_ident("cfg_attr")
            || p.is_ident("allow")
            || p.is_ident("expect")
            || p.is_ident("warn")
            || p.is_ident("deny")
            || p.is_ident("forbid")
            || p.is_ident("deprecated")
            || p.is_ident("inline")
            || p.is_ident("must_use")
            || p.is_ident("cold")
            || p.is_ident("track_caller")
            || p.is_ident("repr")
            || p.is_ident("non_exhaustive")
            || p.is_ident("automatically_derived")
            || p.is_ident("default")
            || p.is_ident("error")
            || p.is_ident("from")
            || p.is_ident("source")
        {
            if let Meta::List(list) = &attr.meta
                && tokens_mention_uniffi(&list.tokens)
            {
                return Err(SurfaceError::fallback(format!(
                    "attribute `#[{}]` referencing uniffi on {context} in {}",
                    path_to_string(p),
                    file_path.display()
                )));
            }
            continue;
        }
        return Err(SurfaceError::fallback(format!(
            "unknown attribute macro `#[{}]` on skipped {context} in {}",
            path_to_string(p),
            file_path.display()
        )));
    }
    Ok(())
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn tokens_mention_uniffi(tokens: &proc_macro2::TokenStream) -> bool {
    for tt in tokens.clone() {
        match tt {
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if matches!(
                    s.as_str(),
                    "uniffi" | "on_tokio_runtime" | "no_mangle" | "export_name" | "macro_rules"
                ) {
                    return true;
                }
            }
            TokenTree::Group(g) if tokens_mention_uniffi(&g.stream()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// True when a `macro_rules!` definition uses `:item`, `:meta`, `:tt`,
/// `:block`, or `:vis` metavariables (which can forward arbitrary items or
/// attributes).
fn macro_rules_has_unsafe_metavar(tokens: &proc_macro2::TokenStream) -> bool {
    let mut iter = tokens.clone().into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == ':' => {
                if let Some(TokenTree::Ident(id)) = iter.peek()
                    && matches!(
                        id.to_string().as_str(),
                        "item" | "meta" | "tt" | "block" | "vis"
                    )
                {
                    return true;
                }
            }
            TokenTree::Group(g) if macro_rules_has_unsafe_metavar(&g.stream()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Prove that a module-level `macro_rules!` can only expand to attribute-free
/// `impl ... { ... }` blocks (or nothing), rejecting macros that generate
/// `mod`, `use`, types, functions, or attributes.
fn validate_safe_macro_rules(
    name: &str,
    tokens: &proc_macro2::TokenStream,
    file_path: &Path,
) -> SurfaceResult<()> {
    if tokens_mention_uniffi(tokens) || macro_rules_has_unsafe_metavar(tokens) {
        return Err(SurfaceError::fallback(format!(
            "macro_rules! {name} in {} mentions uniffi/export attributes or forwards items/tt/meta",
            file_path.display()
        )));
    }
    let mut iter = tokens.clone().into_iter().peekable();
    let mut saw_arm = false;
    while let Some(matcher_tt) = iter.next() {
        let TokenTree::Group(_) = matcher_tt else {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} has non-standard rule syntax",
                file_path.display()
            )));
        };
        let Some(TokenTree::Punct(eq)) = iter.next() else {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} missing `=>`",
                file_path.display()
            )));
        };
        let Some(TokenTree::Punct(gt)) = iter.next() else {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} missing `=>`",
                file_path.display()
            )));
        };
        if eq.as_char() != '=' || gt.as_char() != '>' {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} missing `=>`",
                file_path.display()
            )));
        }
        let Some(TokenTree::Group(expansion)) = iter.next() else {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} missing expansion group",
                file_path.display()
            )));
        };
        validate_impl_only_expansion(name, &expansion.stream(), file_path)?;
        saw_arm = true;
        if let Some(TokenTree::Punct(semi)) = iter.peek()
            && semi.as_char() == ';'
        {
            iter.next();
        }
    }
    if !saw_arm {
        return Err(SurfaceError::fallback(format!(
            "macro_rules! {name} in {} has no rules",
            file_path.display()
        )));
    }
    Ok(())
}

fn validate_impl_only_expansion(
    name: &str,
    tokens: &proc_macro2::TokenStream,
    file_path: &Path,
) -> SurfaceResult<()> {
    if tokens_contain_hash(tokens) || tokens_mention_uniffi(tokens) {
        return Err(SurfaceError::fallback(format!(
            "macro_rules! {name} in {} emits attributes or uniffi tokens",
            file_path.display()
        )));
    }
    let mut iter = tokens.clone().into_iter();
    while let Some(first) = iter.next() {
        let TokenTree::Ident(id) = first else {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} expands to non-impl item",
                file_path.display()
            )));
        };
        if id != "impl" {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} expands to `{id}` (only `impl` blocks are allowed)",
                file_path.display()
            )));
        }
        let mut saw_body = false;
        for tt in iter.by_ref() {
            match tt {
                TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Brace => {
                    saw_body = true;
                    break;
                }
                TokenTree::Punct(p) if p.as_char() == ';' => {
                    return Err(SurfaceError::fallback(format!(
                        "macro_rules! {name} in {} has unexpected `;` in impl header",
                        file_path.display()
                    )));
                }
                TokenTree::Ident(kw)
                    if matches!(
                        kw.to_string().as_str(),
                        "mod"
                            | "use"
                            | "struct"
                            | "enum"
                            | "trait"
                            | "type"
                            | "union"
                            | "fn"
                            | "extern"
                            | "macro_rules"
                            | "include"
                    ) =>
                {
                    return Err(SurfaceError::fallback(format!(
                        "macro_rules! {name} in {} contains `{kw}` in impl header",
                        file_path.display()
                    )));
                }
                _ => {}
            }
        }
        if !saw_body {
            return Err(SurfaceError::fallback(format!(
                "macro_rules! {name} in {} has unterminated impl block",
                file_path.display()
            )));
        }
    }
    Ok(())
}

fn tokens_contain_hash(tokens: &proc_macro2::TokenStream) -> bool {
    for tt in tokens.clone() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '#' => return true,
            TokenTree::Group(g) if tokens_contain_hash(&g.stream()) => return true,
            _ => {}
        }
    }
    false
}

fn collect_use_tree(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    is_pub: bool,
    cur_mod: &[String],
    child_names: &BTreeSet<String>,
    info: &mut ModuleInfo,
) -> SurfaceResult<()> {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_tree(&p.tree, prefix, is_pub, cur_mod, child_names, info)?;
            prefix.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree(item, prefix, is_pub, cur_mod, child_names, info)?;
            }
        }
        UseTree::Name(n) => {
            let mut full = prefix.clone();
            let ident = n.ident.to_string();
            if ident != "self" {
                full.push(ident);
            }
            let alias = full.last().cloned().unwrap_or_default();
            record_import(&full, &alias, is_pub, cur_mod, child_names, info)?;
        }
        UseTree::Rename(r) => {
            let mut full = prefix.clone();
            let ident = r.ident.to_string();
            if ident != "self" {
                full.push(ident);
            }
            let alias = r.rename.to_string();
            if alias != "_" {
                record_import(&full, &alias, is_pub, cur_mod, child_names, info)?;
            }
        }
        UseTree::Glob(_) => {
            if prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "uniffi" | "marmot_uniffi_macros"))
            {
                return Err(SurfaceError::fallback(format!(
                    "glob import from `{}` in {}",
                    prefix[0],
                    info.file.display()
                )));
            }
            if let Some(resolved) = resolve_internal_prefix(prefix, cur_mod, child_names) {
                info.internal_globs.push(resolved.clone());
                if is_pub {
                    info.pub_internal_globs.push(resolved);
                }
            } else {
                info.has_external_glob = true;
                if is_pub {
                    info.has_pub_external_glob = true;
                }
            }
        }
    }
    Ok(())
}

fn resolve_internal_prefix(
    segments: &[String],
    cur_mod: &[String],
    child_names: &BTreeSet<String>,
) -> Option<Vec<String>> {
    let first = segments.first()?.as_str();
    match first {
        "crate" => Some(segments[1..].to_vec()),
        "self" => {
            let mut path = cur_mod.to_vec();
            path.extend_from_slice(&segments[1..]);
            Some(path)
        }
        "super" => {
            let mut base = cur_mod.to_vec();
            let mut idx = 0;
            while idx < segments.len() && segments[idx] == "super" {
                base.pop()?;
                idx += 1;
            }
            base.extend_from_slice(&segments[idx..]);
            Some(base)
        }
        name if child_names.contains(name) => {
            let mut path = cur_mod.to_vec();
            path.extend_from_slice(segments);
            Some(path)
        }
        _ => None,
    }
}

fn record_import(
    full: &[String],
    alias: &str,
    is_pub: bool,
    cur_mod: &[String],
    child_names: &BTreeSet<String>,
    info: &mut ModuleInfo,
) -> SurfaceResult<()> {
    if full.is_empty() || alias.is_empty() {
        return Ok(());
    }
    if matches!(full[0].as_str(), "uniffi" | "marmot_uniffi_macros") {
        return Err(SurfaceError::fallback(format!(
            "direct import from `{}` (`use {}`) in {}",
            full[0],
            full.join("::"),
            info.file.display()
        )));
    }
    if let Some(resolved) = resolve_internal_prefix(full, cur_mod, child_names) {
        let target = ImportTarget::Internal(resolved);
        info.imports.insert(alias.to_owned(), target.clone());
        if is_pub {
            info.pub_imports.insert(alias.to_owned(), target);
        }
    } else if matches!(full[0].as_str(), "std" | "core" | "alloc") {
        if full.iter().any(|seg| seg == "primitive") {
            return Err(SurfaceError::fallback(format!(
                "primitive module import `use {}` in {}",
                full.join("::"),
                info.file.display()
            )));
        }
        if full.last().map(String::as_str) != Some(alias) {
            // Treat renamed std/core/alloc imports (e.g. `use std::sync::Mutex as StdMutex`
            // or `pub use std::string::String as u32`) as external names: harmless if unused
            // by UniFFI signatures, but rejected immediately if referenced directly, via
            // `use mod::*;`, or via `use super::*;`.
            info.external_names.insert(alias.to_owned());
            if is_pub {
                info.pub_external_names.insert(alias.to_owned());
            }
            return Ok(());
        }
        let target = ImportTarget::Std(full.to_vec());
        info.imports.insert(alias.to_owned(), target.clone());
        if is_pub {
            info.pub_imports.insert(alias.to_owned(), target);
            // Propagate visible std re-exports as external shadows across globs so
            // `mod m { pub use std::...; } use m::*;` can never silently fall through
            // to built-in/prelude name resolution.
            info.pub_external_names.insert(alias.to_owned());
        }
    } else {
        info.external_names.insert(alias.to_owned());
        if is_pub {
            info.pub_external_names.insert(alias.to_owned());
        }
    }
    Ok(())
}

fn seed_exports(module: &ModuleInfo, exports: &mut BTreeMap<Vec<String>, ModuleExports>) {
    let entry = exports.entry(module.path.clone()).or_default();
    for (name, def) in &module.defs {
        entry.uniffi_defs.insert(name.clone(), def.clone());
    }
    entry
        .non_uniffi_names
        .extend(module.non_uniffi_types.iter().cloned());
    entry
        .external_names
        .extend(module.pub_external_names.iter().cloned());
    entry.has_external_glob |= module.has_pub_external_glob;
    entry
        .private_shadow_names
        .extend(module.external_names.iter().cloned());
    entry
        .private_shadow_names
        .extend(module.non_uniffi_types.iter().cloned());
    entry.has_private_external_glob |= module.has_external_glob;
    for child in module.children.values() {
        seed_exports(child, exports);
    }
}

fn resolve_exports_fixed_point(
    root: &ModuleInfo,
    exports: &mut BTreeMap<Vec<String>, ModuleExports>,
) -> SurfaceResult<()> {
    for _ in 0..32 {
        let mut changed = false;
        propagate_exports(root, exports, &mut changed);
        if !changed {
            return Ok(());
        }
    }
    Err(SurfaceError::fallback(
        "pub use export resolution did not converge",
    ))
}

fn propagate_exports(
    module: &ModuleInfo,
    exports: &mut BTreeMap<Vec<String>, ModuleExports>,
    changed: &mut bool,
) {
    let mut def_additions = Vec::new();
    let mut non_uniffi_additions = Vec::new();
    let mut ext_additions = Vec::new();
    let mut glob_ext = false;

    for (alias, target) in &module.pub_imports {
        if let ImportTarget::Internal(path) = target
            && let Some((name, mod_path)) = path.split_last()
            && let Some(mod_exp) = exports.get(mod_path)
        {
            if let Some(def) = mod_exp.uniffi_defs.get(name) {
                def_additions.push((alias.clone(), def.clone()));
            }
            if mod_exp.non_uniffi_names.contains(name) {
                non_uniffi_additions.push(alias.clone());
            }
            if mod_exp.external_names.contains(name) {
                ext_additions.push(alias.clone());
            }
        }
    }
    for glob_mod in &module.pub_internal_globs {
        if let Some(mod_exp) = exports.get(glob_mod) {
            for (name, def) in &mod_exp.uniffi_defs {
                def_additions.push((name.clone(), def.clone()));
            }
            for non in &mod_exp.non_uniffi_names {
                non_uniffi_additions.push(non.clone());
            }
            for ext in &mod_exp.external_names {
                ext_additions.push(ext.clone());
            }
            glob_ext |= mod_exp.has_external_glob;
        }
    }

    let entry = exports.entry(module.path.clone()).or_default();
    for (name, def) in def_additions {
        if let std::collections::btree_map::Entry::Vacant(slot) = entry.uniffi_defs.entry(name) {
            slot.insert(def);
            *changed = true;
        }
    }
    for non in non_uniffi_additions {
        if entry.non_uniffi_names.insert(non) {
            *changed = true;
        }
    }
    for ext in ext_additions {
        if entry.external_names.insert(ext) {
            *changed = true;
        }
    }
    if glob_ext && !entry.has_external_glob {
        entry.has_external_glob = true;
        *changed = true;
    }

    for child in module.children.values() {
        propagate_exports(child, exports, changed);
    }
}

fn emit_module_body(
    module: &mut ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    emit_tokio_inside_child: bool,
    out: &mut String,
    indent: &str,
) -> SurfaceResult<()> {
    let mut impl_uses: BTreeMap<String, String> = BTreeMap::new();
    let mut body = String::new();

    for item in &module.items {
        match item {
            Item::Struct(s) => emit_struct(s, module, exports, &mut body, indent)?,
            Item::Enum(e) => emit_enum(e, module, exports, &mut body, indent)?,
            Item::Trait(t) => emit_trait(t, module, exports, &mut body, indent)?,
            Item::Impl(imp) => {
                emit_impl(imp, module, exports, &mut impl_uses, &mut body, indent)?;
            }
            Item::Fn(f) => emit_free_fn(f, module, exports, &mut body, indent)?,
            _ => {}
        }
    }

    if !body.is_empty() {
        let _ = writeln!(out, "{indent}use ::std::sync::Arc;");
        let _ = writeln!(out, "{indent}use ::std::collections::HashMap;");
        for (alias, canonical) in &impl_uses {
            if !module.defs.contains_key(alias) {
                let _ = writeln!(out, "{indent}use {canonical} as {alias};");
            }
        }
        out.push_str(&body);
    }

    let child_indent = format!("{indent}    ");
    for (name, child) in &mut module.children {
        let _ = writeln!(out, "{indent}pub mod {name} {{");
        if emit_tokio_inside_child && module.path.is_empty() && name == "tokio_runtime" {
            let _ = writeln!(
                out,
                "{child_indent}pub(crate) async fn spawn_export<F: ::std::future::Future>(f: F) -> F::Output {{ f.await }}"
            );
            let _ = writeln!(
                out,
                "{child_indent}pub(crate) async fn spawn_detached_export<F: ::std::future::Future>(f: F) -> F::Output {{ f.await }}"
            );
            let _ = writeln!(
                out,
                "{child_indent}pub(crate) async fn poll_on_caller<F: ::std::future::Future>(f: F) -> F::Output {{ f.await }}"
            );
        }
        emit_module_body(child, exports, false, out, &child_indent)?;
        let _ = writeln!(out, "{indent}}}");
    }
    Ok(())
}

fn emit_struct(
    s: &ItemStruct,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    out: &mut String,
    indent: &str,
) -> SurfaceResult<()> {
    reject_non_doc_cfg(&s.attrs, &format!("struct {}", s.ident))?;
    if !s.generics.params.is_empty() || s.generics.where_clause.is_some() {
        return Err(SurfaceError::fallback(format!(
            "generic UniFFI struct {}",
            s.ident
        )));
    }
    let kind = uniffi_struct_kind(&s.attrs)?
        .ok_or_else(|| SurfaceError::fallback("expected UniFFI struct"))?;
    validate_item_attrs(&s.attrs, &format!("struct {}", s.ident))?;
    emit_docs_and_uniffi_attrs(&s.attrs, out, indent)?;

    match kind {
        UniffiKind::Object => {
            let _ = writeln!(out, "{indent}#[derive(uniffi::Object)]");
            let _ = writeln!(out, "{indent}pub struct {};\n", s.ident);
        }
        UniffiKind::Record => {
            let _ = writeln!(out, "{indent}#[derive(uniffi::Record)]");
            match &s.fields {
                Fields::Named(named) => {
                    let _ = writeln!(out, "{indent}pub struct {} {{", s.ident);
                    for field in &named.named {
                        let fname = field
                            .ident
                            .as_ref()
                            .ok_or_else(|| SurfaceError::fallback("unnamed record field"))?;
                        reject_non_doc_cfg(&field.attrs, &format!("field {}.{}", s.ident, fname))?;
                        validate_field_attrs(&field.attrs, &format!("{}.{}", s.ident, fname))?;
                        let field_indent = format!("{indent}    ");
                        emit_docs_and_uniffi_attrs(&field.attrs, out, &field_indent)?;
                        let ty = render_type(&field.ty, module, exports, false)?;
                        let _ = writeln!(out, "{field_indent}pub {fname}: {ty},");
                    }
                    let _ = writeln!(out, "{indent}}}\n");
                }
                _ => {
                    return Err(SurfaceError::fallback(format!(
                        "non-named UniFFI record struct {}",
                        s.ident
                    )));
                }
            }
        }
        _ => return Err(SurfaceError::fallback("unexpected struct kind")),
    }
    Ok(())
}

fn emit_enum(
    e: &ItemEnum,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    out: &mut String,
    indent: &str,
) -> SurfaceResult<()> {
    reject_non_doc_cfg(&e.attrs, &format!("enum {}", e.ident))?;
    if !e.generics.params.is_empty() || e.generics.where_clause.is_some() {
        return Err(SurfaceError::fallback(format!(
            "generic UniFFI enum {}",
            e.ident
        )));
    }
    let kind = uniffi_enum_kind(&e.attrs)?
        .ok_or_else(|| SurfaceError::fallback("expected UniFFI enum"))?;
    validate_item_attrs(&e.attrs, &format!("enum {}", e.ident))?;
    emit_docs_and_uniffi_attrs(&e.attrs, out, indent)?;

    match kind {
        UniffiKind::Enum => {
            let _ = writeln!(out, "{indent}#[derive(uniffi::Enum)]");
        }
        UniffiKind::Error => {
            let _ = writeln!(out, "{indent}#[derive(uniffi::Error)]");
        }
        _ => return Err(SurfaceError::fallback("unexpected enum kind")),
    }
    let _ = writeln!(out, "{indent}pub enum {} {{", e.ident);
    let var_indent = format!("{indent}    ");
    for variant in &e.variants {
        reject_non_doc_cfg(
            &variant.attrs,
            &format!("variant {}::{}", e.ident, variant.ident),
        )?;
        validate_field_attrs(&variant.attrs, &format!("{}::{}", e.ident, variant.ident))?;
        if variant.discriminant.is_some() {
            return Err(SurfaceError::fallback(format!(
                "explicit discriminant on {}::{}",
                e.ident, variant.ident
            )));
        }
        emit_docs_and_uniffi_attrs(&variant.attrs, out, &var_indent)?;
        match &variant.fields {
            Fields::Unit => {
                let _ = writeln!(out, "{var_indent}{},", variant.ident);
            }
            Fields::Named(named) => {
                let _ = writeln!(out, "{var_indent}{} {{", variant.ident);
                let fld_indent = format!("{var_indent}    ");
                for field in &named.named {
                    let fname = field
                        .ident
                        .as_ref()
                        .ok_or_else(|| SurfaceError::fallback("unnamed variant field"))?;
                    reject_non_doc_cfg(
                        &field.attrs,
                        &format!("field {}::{}::{fname}", e.ident, variant.ident),
                    )?;
                    validate_field_attrs(
                        &field.attrs,
                        &format!("{}::{}::{fname}", e.ident, variant.ident),
                    )?;
                    emit_docs_and_uniffi_attrs(&field.attrs, out, &fld_indent)?;
                    let ty = render_type(&field.ty, module, exports, false)?;
                    let _ = writeln!(out, "{fld_indent}{fname}: {ty},");
                }
                let _ = writeln!(out, "{var_indent}}},");
            }
            Fields::Unnamed(unnamed) => {
                let mut tys = Vec::new();
                for field in &unnamed.unnamed {
                    reject_non_doc_cfg(
                        &field.attrs,
                        &format!("tuple field {}::{}", e.ident, variant.ident),
                    )?;
                    validate_field_attrs(&field.attrs, &format!("{}::{}", e.ident, variant.ident))?;
                    tys.push(render_type(&field.ty, module, exports, false)?);
                }
                let _ = writeln!(out, "{var_indent}{}({}),", variant.ident, tys.join(", "));
            }
        }
    }
    let _ = writeln!(out, "{indent}}}\n");

    if kind == UniffiKind::Error {
        let _ = writeln!(
            out,
            "{indent}impl ::std::fmt::Debug for {} {{ fn fmt(&self, _f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {{ Ok(()) }} }}",
            e.ident
        );
        let _ = writeln!(
            out,
            "{indent}impl ::std::fmt::Display for {} {{ fn fmt(&self, _f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {{ Ok(()) }} }}",
            e.ident
        );
        let _ = writeln!(
            out,
            "{indent}impl ::std::error::Error for {} {{}}\n",
            e.ident
        );
    }
    Ok(())
}

fn emit_trait(
    t: &ItemTrait,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    out: &mut String,
    indent: &str,
) -> SurfaceResult<()> {
    reject_non_doc_cfg(&t.attrs, &format!("trait {}", t.ident))?;
    if !t.generics.params.is_empty() || t.generics.where_clause.is_some() {
        return Err(SurfaceError::fallback(format!(
            "generic UniFFI trait {}",
            t.ident
        )));
    }
    validate_item_attrs(&t.attrs, &format!("trait {}", t.ident))?;
    let mut bounds = Vec::new();
    for bound in &t.supertraits {
        match bound {
            TypeParamBound::Trait(tb) if tb.lifetimes.is_none() => {
                let p = path_to_string(&tb.path);
                if matches!(p.as_str(), "Send" | "Sync" | "Debug" | "std::fmt::Debug") {
                    bounds.push(p);
                } else {
                    return Err(SurfaceError::fallback(format!(
                        "unsupported supertrait `{p}` on {}",
                        t.ident
                    )));
                }
            }
            _ => {
                return Err(SurfaceError::fallback(format!(
                    "unsupported supertrait bound on {}",
                    t.ident
                )));
            }
        }
    }
    emit_docs_and_uniffi_attrs(&t.attrs, out, indent)?;
    let colon = if bounds.is_empty() {
        String::new()
    } else {
        format!(": {}", bounds.join(" + "))
    };
    let _ = writeln!(out, "{indent}pub trait {}{colon} {{", t.ident);
    let m_indent = format!("{indent}    ");
    for item in &t.items {
        match item {
            syn::TraitItem::Fn(f) => {
                reject_non_doc_cfg(&f.attrs, &format!("{}::{}", t.ident, f.sig.ident))?;
                validate_method_attrs(&f.attrs, &format!("{}::{}", t.ident, f.sig.ident))?;
                emit_docs_and_uniffi_attrs(&f.attrs, out, &m_indent)?;
                let sig = render_signature(&f.sig, module, exports, true, false)?;
                let _ = writeln!(out, "{m_indent}{sig};");
            }
            _ => {
                return Err(SurfaceError::fallback(format!(
                    "unsupported item in exported trait {}",
                    t.ident
                )));
            }
        }
    }
    let _ = writeln!(out, "{indent}}}\n");
    Ok(())
}

fn emit_impl(
    imp: &ItemImpl,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    impl_uses: &mut BTreeMap<String, String>,
    out: &mut String,
    indent: &str,
) -> SurfaceResult<()> {
    reject_non_doc_cfg(&imp.attrs, "exported impl")?;
    if imp.trait_.is_some()
        || !imp.generics.params.is_empty()
        || imp.generics.where_clause.is_some()
    {
        return Err(SurfaceError::fallback(
            "trait or generic #[uniffi::export] impl requires full build",
        ));
    }
    validate_item_attrs(&imp.attrs, "exported impl")?;
    let Type::Path(tp) = &*imp.self_ty else {
        return Err(SurfaceError::fallback(
            "non-path Self type in exported impl",
        ));
    };
    let def = resolve_local_type_path(tp, module, exports)?;
    if def.kind != UniffiKind::Object {
        return Err(SurfaceError::fallback(format!(
            "exported impl target {} is not a local uniffi::Object",
            def.name
        )));
    }
    let target_ident = tp
        .path
        .segments
        .last()
        .ok_or_else(|| SurfaceError::fallback("empty impl target path"))?
        .ident
        .to_string();
    impl_uses.insert(target_ident.clone(), def.canonical());

    emit_docs_and_uniffi_attrs(&imp.attrs, out, indent)?;
    let _ = writeln!(out, "{indent}impl {target_ident} {{");
    let m_indent = format!("{indent}    ");
    for item in &imp.items {
        match item {
            ImplItem::Fn(f) => {
                if has_cfg_test(&f.attrs) {
                    continue;
                }
                reject_non_doc_cfg(&f.attrs, &format!("{target_ident}::{}", f.sig.ident))?;
                validate_method_attrs(&f.attrs, &format!("{target_ident}::{}", f.sig.ident))?;
                emit_docs_and_uniffi_attrs(&f.attrs, out, &m_indent)?;
                let sig = render_signature(&f.sig, module, exports, true, true)?;
                let _ = writeln!(out, "{m_indent}{sig} {{ ::core::unimplemented!() }}");
            }
            _ => {
                return Err(SurfaceError::fallback(format!(
                    "unsupported item in exported impl {target_ident}"
                )));
            }
        }
    }
    let _ = writeln!(out, "{indent}}}\n");
    Ok(())
}

fn emit_free_fn(
    f: &ItemFn,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    out: &mut String,
    indent: &str,
) -> SurfaceResult<()> {
    reject_non_doc_cfg(&f.attrs, &format!("fn {}", f.sig.ident))?;
    validate_item_attrs(&f.attrs, &format!("fn {}", f.sig.ident))?;
    emit_docs_and_uniffi_attrs(&f.attrs, out, indent)?;
    let sig = render_signature(&f.sig, module, exports, false, true)?;
    let _ = writeln!(out, "{indent}{sig} {{ ::core::unimplemented!() }}\n");
    Ok(())
}

fn render_signature(
    sig: &Signature,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    allow_self: bool,
    emit_pub: bool,
) -> SurfaceResult<String> {
    if sig.constness.is_some()
        || sig.unsafety.is_some()
        || sig.abi.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
        || sig.variadic.is_some()
    {
        return Err(SurfaceError::fallback(format!(
            "unsupported signature modifiers on {}",
            sig.ident
        )));
    }
    let mut args = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(r) => {
                if !allow_self || !r.attrs.is_empty() || r.mutability.is_some() {
                    return Err(SurfaceError::fallback(format!(
                        "unsupported receiver on {}",
                        sig.ident
                    )));
                }
                if r.colon_token.is_some() {
                    let ty = render_type(&r.ty, module, exports, true)?;
                    args.push(format!("self: {ty}"));
                } else if r.reference.is_some() {
                    args.push("&self".to_owned());
                } else {
                    args.push("self".to_owned());
                }
            }
            FnArg::Typed(pt) => {
                if !pt.attrs.is_empty() {
                    return Err(SurfaceError::fallback(format!(
                        "argument attribute on {}",
                        sig.ident
                    )));
                }
                let Pat::Ident(pat_ident) = &*pt.pat else {
                    return Err(SurfaceError::fallback(format!(
                        "non-identifier argument pattern on {}",
                        sig.ident
                    )));
                };
                if pat_ident.by_ref.is_some() || pat_ident.subpat.is_some() {
                    return Err(SurfaceError::fallback(format!(
                        "complex argument pattern on {}",
                        sig.ident
                    )));
                }
                let ty = render_type(&pt.ty, module, exports, allow_self)?;
                args.push(format!("{}: {ty}", pat_ident.ident));
            }
        }
    }
    let ret = match &sig.output {
        ReturnType::Default => String::new(),
        ReturnType::Type(_, ty) => format!(" -> {}", render_type(ty, module, exports, allow_self)?),
    };
    let vis = if emit_pub { "pub " } else { "" };
    let async_kw = if sig.asyncness.is_some() {
        "async "
    } else {
        ""
    };
    Ok(format!(
        "{vis}{async_kw}fn {}({}){ret}",
        sig.ident,
        args.join(", ")
    ))
}

fn render_type(
    ty: &Type,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    allow_self: bool,
) -> SurfaceResult<String> {
    match ty {
        Type::Tuple(t) if t.elems.is_empty() => Ok("()".to_owned()),
        Type::Reference(r) => {
            if r.mutability.is_some() || r.lifetime.as_ref().is_some_and(|lt| lt.ident != "static")
            {
                return Err(SurfaceError::fallback(
                    "mutable or non-static reference type in UniFFI signature",
                ));
            }
            let lt = r.lifetime.as_ref().map(|_| "'static ").unwrap_or_default();
            Ok(format!(
                "&{lt}{}",
                render_type(&r.elem, module, exports, allow_self)?
            ))
        }
        Type::Slice(s) => Ok(format!(
            "[{}]",
            render_type(&s.elem, module, exports, allow_self)?
        )),
        Type::TraitObject(to) => {
            if to.bounds.len() != 1 {
                return Err(SurfaceError::fallback(
                    "multi-bound trait object in UniFFI signature",
                ));
            }
            let TypeParamBound::Trait(tb) = &to.bounds[0] else {
                return Err(SurfaceError::fallback("non-trait bound in trait object"));
            };
            if tb.lifetimes.is_some() {
                return Err(SurfaceError::fallback(
                    "higher-ranked trait object in UniFFI signature",
                ));
            }
            let tp = syn::TypePath {
                qself: None,
                path: tb.path.clone(),
            };
            let def = resolve_local_type_path(&tp, module, exports)?;
            if def.kind != UniffiKind::ForeignTrait {
                return Err(SurfaceError::fallback(format!(
                    "trait object `{}` is not a local foreign trait",
                    def.name
                )));
            }
            Ok(format!("dyn {}", def.canonical()))
        }
        Type::Path(tp) => render_type_path(tp, module, exports, allow_self),
        _ => Err(SurfaceError::fallback(
            "unsupported syn::Type variant in UniFFI signature",
        )),
    }
}

fn render_type_path(
    tp: &syn::TypePath,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    allow_self: bool,
) -> SurfaceResult<String> {
    if tp.qself.is_some() {
        return Err(SurfaceError::fallback(
            "qualified associated type path in UniFFI signature",
        ));
    }
    let segs: Vec<&syn::PathSegment> = tp.path.segments.iter().collect();
    if segs.is_empty() {
        return Err(SurfaceError::fallback("empty type path"));
    }
    for seg in &segs[..segs.len() - 1] {
        if !matches!(seg.arguments, PathArguments::None) {
            return Err(SurfaceError::fallback(format!(
                "generic arguments on non-final path segment {}",
                seg.ident
            )));
        }
    }
    let last = *segs.last().unwrap();
    let names: Vec<String> = segs.iter().map(|s| s.ident.to_string()).collect();

    if names.len() == 1 {
        let name = names[0].as_str();
        if name == "Self" {
            if !allow_self || !matches!(last.arguments, PathArguments::None) {
                return Err(SurfaceError::fallback("invalid Self type"));
            }
            return Ok("Self".to_owned());
        }
        // Check every local definition, explicit import (internal/external/std),
        // non-UniFFI type/alias, and glob import BEFORE accepting primitive names
        // or std prelude items, because Rust allows shadowing primitives (e.g.
        // `use crate::types::Counter as u32;`).
        if module.external_names.contains(name) {
            return Err(SurfaceError::fallback(format!(
                "UniFFI signature references externally imported type `{name}` in {}",
                module.file.display()
            )));
        }
        if module.non_uniffi_types.contains(name) {
            return Err(SurfaceError::fallback(format!(
                "UniFFI signature references local non-UniFFI type or alias `{name}` in {}",
                module.file.display()
            )));
        }
        if let Some(def) = try_resolve_internal_name(name, module, exports)? {
            ensure_no_args(last, name)?;
            return Ok(def.canonical());
        }
        if let Some(ImportTarget::Std(std_path)) = module.imports.get(name) {
            return render_std_type(std_path, &last.arguments, module, exports, allow_self);
        }
        let mut glob_has_external_shadow = module.has_external_glob;
        for glob_mod in &module.internal_globs {
            if let Some(mod_exp) = exports.get(glob_mod) {
                if mod_exp.external_names.contains(name) || mod_exp.non_uniffi_names.contains(name)
                {
                    return Err(SurfaceError::fallback(format!(
                        "UniFFI signature references externally or non-UniFFI re-exported name `{name}` via glob in {}",
                        module.file.display()
                    )));
                }
                glob_has_external_shadow |= mod_exp.has_external_glob;
                // A child module doing `use super::*;` (or globbing any ancestor) can
                // see that ancestor's private imports and non-UniFFI definitions too.
                if module.path.starts_with(glob_mod) {
                    if mod_exp.private_shadow_names.contains(name) {
                        return Err(SurfaceError::fallback(format!(
                            "UniFFI signature references ancestor private external or non-UniFFI name `{name}` via glob in {}",
                            module.file.display()
                        )));
                    }
                    glob_has_external_shadow |= mod_exp.has_private_external_glob;
                }
            }
        }
        if !glob_has_external_shadow && is_primitive_keyword(name) {
            ensure_no_args(last, name)?;
            return Ok(name.to_owned());
        }
        if !glob_has_external_shadow
            && matches!(name, "String" | "Vec" | "Option" | "Result" | "Box")
        {
            return render_std_type(
                &["std".to_owned(), name.to_owned()],
                &last.arguments,
                module,
                exports,
                allow_self,
            );
        }
        return Err(SurfaceError::fallback(format!(
            "unresolved or external type `{name}` in {}",
            module.file.display()
        )));
    }

    if matches!(names[0].as_str(), "std" | "core" | "alloc") {
        return render_std_type(&names, &last.arguments, module, exports, allow_self);
    }

    let def = resolve_local_type_path(tp, module, exports)?;
    ensure_no_args(last, &def.name)?;
    Ok(def.canonical())
}

fn render_std_type(
    std_path: &[String],
    args: &PathArguments,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    allow_self: bool,
) -> SurfaceResult<String> {
    let last_name = std_path
        .last()
        .map(String::as_str)
        .ok_or_else(|| SurfaceError::fallback("empty std path"))?;
    let expected_arity = match last_name {
        "String" => 0,
        "Vec" | "Option" | "Arc" | "Box" => 1,
        "Result" | "HashMap" => 2,
        other => {
            return Err(SurfaceError::fallback(format!(
                "unsupported std type `{other}` in UniFFI signature"
            )));
        }
    };
    let rendered_args =
        extract_type_args(args, expected_arity, last_name, module, exports, allow_self)?;
    if rendered_args.is_empty() {
        Ok(last_name.to_owned())
    } else {
        Ok(format!("{last_name}<{}>", rendered_args.join(", ")))
    }
}

fn extract_type_args(
    args: &PathArguments,
    expected: usize,
    name: &str,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
    allow_self: bool,
) -> SurfaceResult<Vec<String>> {
    match (args, expected) {
        (PathArguments::None, 0) => Ok(Vec::new()),
        (PathArguments::AngleBracketed(ab), n) if n > 0 && ab.args.len() == n => {
            let mut out = Vec::with_capacity(n);
            for arg in &ab.args {
                match arg {
                    GenericArgument::Type(t) => {
                        out.push(render_type(t, module, exports, allow_self)?);
                    }
                    _ => {
                        return Err(SurfaceError::fallback(format!(
                            "non-type generic argument on `{name}`"
                        )));
                    }
                }
            }
            Ok(out)
        }
        _ => Err(SurfaceError::fallback(format!(
            "unexpected generic arguments on `{name}`"
        ))),
    }
}

fn ensure_no_args(seg: &syn::PathSegment, name: &str) -> SurfaceResult<()> {
    if matches!(seg.arguments, PathArguments::None) {
        Ok(())
    } else {
        Err(SurfaceError::fallback(format!(
            "unexpected generic arguments on `{name}`"
        )))
    }
}

fn is_primitive_keyword(name: &str) -> bool {
    matches!(
        name,
        "bool"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "f32"
            | "f64"
            | "str"
    )
}

fn try_resolve_internal_name(
    name: &str,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
) -> SurfaceResult<Option<LocalDef>> {
    if let Some(def) = module.defs.get(name) {
        return Ok(Some(def.clone()));
    }
    if let Some(ImportTarget::Internal(target)) = module.imports.get(name) {
        let Some((item_name, mod_path)) = target.split_last() else {
            return Ok(None);
        };
        if let Some(def) = exports
            .get(mod_path)
            .and_then(|map| map.uniffi_defs.get(item_name))
            .cloned()
        {
            return Ok(Some(def));
        }
        return Err(SurfaceError::fallback(format!(
            "internal import `{name}` does not resolve to a local UniFFI type"
        )));
    }
    let mut found: Option<LocalDef> = None;
    for glob_mod in &module.internal_globs {
        if let Some(def) = exports
            .get(glob_mod)
            .and_then(|map| map.uniffi_defs.get(name))
        {
            if let Some(prev) = &found
                && prev.canonical() != def.canonical()
            {
                return Err(SurfaceError::fallback(format!(
                    "ambiguous internal glob import for `{name}`"
                )));
            }
            found = Some(def.clone());
        }
    }
    Ok(found)
}

fn resolve_local_type_path(
    tp: &syn::TypePath,
    module: &ModuleInfo,
    exports: &BTreeMap<Vec<String>, ModuleExports>,
) -> SurfaceResult<LocalDef> {
    if tp.qself.is_some() {
        return Err(SurfaceError::fallback("qualified path in local type"));
    }
    let names: Vec<String> = tp
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    if names.len() == 1 {
        return try_resolve_internal_name(&names[0], module, exports)?.ok_or_else(|| {
            SurfaceError::fallback(format!("unresolved local type `{}`", names[0]))
        });
    }
    let child_names: BTreeSet<String> = module.children.keys().cloned().collect();
    let resolved = if let Some(p) = resolve_internal_prefix(&names, &module.path, &child_names) {
        p
    } else if let Some(ImportTarget::Internal(base)) = module.imports.get(&names[0]) {
        let mut p = base.clone();
        p.extend_from_slice(&names[1..]);
        p
    } else {
        return Err(SurfaceError::fallback(format!(
            "external qualified type `{}` in {}",
            names.join("::"),
            module.file.display()
        )));
    };
    let Some((item_name, mod_path)) = resolved.split_last() else {
        return Err(SurfaceError::fallback("empty resolved internal path"));
    };
    exports
        .get(mod_path)
        .and_then(|map| map.uniffi_defs.get(item_name))
        .cloned()
        .ok_or_else(|| {
            SurfaceError::fallback(format!(
                "path `{}` does not resolve to a local UniFFI type",
                names.join("::")
            ))
        })
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        matches!(&attr.meta, Meta::List(list) if list.tokens.to_string().trim() == "test")
    })
}

fn has_cfg_feature_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let Meta::List(list) = &attr.meta else {
            return false;
        };
        let Ok(Meta::NameValue(nv)) = syn::parse2::<Meta>(list.tokens.clone()) else {
            return false;
        };
        nv.path.is_ident("feature")
            && matches!(
                nv.value,
                Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(_),
                    ..
                })
            )
    })
}

fn reject_non_doc_cfg(attrs: &[Attribute], context: &str) -> SurfaceResult<()> {
    for attr in attrs {
        if attr.path().is_ident("cfg") {
            return Err(SurfaceError::fallback(format!(
                "non-test #[cfg(...)] on {context}"
            )));
        }
        if attr.path().is_ident("cfg_attr") {
            let Meta::List(list) = &attr.meta else {
                return Err(SurfaceError::fallback(format!(
                    "malformed #[cfg_attr] on {context}"
                )));
            };
            let first = list.tokens.clone().into_iter().next();
            let is_doc = matches!(first, Some(TokenTree::Ident(id)) if id == "doc");
            if !is_doc {
                return Err(SurfaceError::fallback(format!(
                    "non-doc #[cfg_attr(...)] on {context}"
                )));
            }
        }
    }
    Ok(())
}

fn uniffi_struct_kind(attrs: &[Attribute]) -> SurfaceResult<Option<UniffiKind>> {
    let mut found = None;
    for attr in attrs {
        for derive in parse_derives(attr)? {
            let kind = if is_path_segments(&derive, &["uniffi", "Record"]) {
                Some(UniffiKind::Record)
            } else if is_path_segments(&derive, &["uniffi", "Object"]) {
                Some(UniffiKind::Object)
            } else if path_starts_with(&derive, "uniffi") {
                return Err(SurfaceError::fallback(format!(
                    "unsupported uniffi derive `{}` on struct",
                    path_to_string(&derive)
                )));
            } else {
                None
            };
            if let Some(k) = kind
                && found.replace(k).is_some()
            {
                return Err(SurfaceError::fallback("multiple uniffi derives on struct"));
            }
        }
    }
    Ok(found)
}

fn uniffi_enum_kind(attrs: &[Attribute]) -> SurfaceResult<Option<UniffiKind>> {
    let mut found = None;
    for attr in attrs {
        for derive in parse_derives(attr)? {
            let kind = if is_path_segments(&derive, &["uniffi", "Enum"]) {
                Some(UniffiKind::Enum)
            } else if is_path_segments(&derive, &["uniffi", "Error"]) {
                Some(UniffiKind::Error)
            } else if path_starts_with(&derive, "uniffi") {
                return Err(SurfaceError::fallback(format!(
                    "unsupported uniffi derive `{}` on enum",
                    path_to_string(&derive)
                )));
            } else {
                None
            };
            if let Some(k) = kind
                && found.replace(k).is_some()
            {
                return Err(SurfaceError::fallback("multiple uniffi derives on enum"));
            }
        }
    }
    Ok(found)
}

fn parse_derives(attr: &Attribute) -> SurfaceResult<Vec<syn::Path>> {
    if !attr.path().is_ident("derive") {
        return Ok(Vec::new());
    }
    let Meta::List(list) = &attr.meta else {
        return Err(SurfaceError::fallback("malformed #[derive]"));
    };
    let paths: syn::punctuated::Punctuated<syn::Path, syn::Token![,]> = syn::parse::Parser::parse2(
        syn::punctuated::Punctuated::parse_terminated,
        list.tokens.clone(),
    )
    .map_err(|e| SurfaceError::fallback(format!("failed to parse #[derive]: {e}")))?;
    Ok(paths.into_iter().collect())
}

fn has_uniffi_export(attrs: &[Attribute]) -> SurfaceResult<bool> {
    let mut found = false;
    for attr in attrs {
        if is_path_segments(attr.path(), &["uniffi", "export"]) {
            match &attr.meta {
                Meta::Path(_) => {}
                Meta::List(list) => {
                    let s = list.tokens.to_string();
                    if s.trim() != "with_foreign" {
                        return Err(SurfaceError::fallback(format!(
                            "unsupported #[uniffi::export({s})] argument"
                        )));
                    }
                }
                Meta::NameValue(_) => {
                    return Err(SurfaceError::fallback(
                        "unsupported #[uniffi::export = ...]",
                    ));
                }
            }
            found = true;
        }
    }
    Ok(found)
}

fn has_on_tokio_runtime(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| is_path_segments(a.path(), &["marmot_uniffi_macros", "on_tokio_runtime"]))
}

fn validate_item_attrs(attrs: &[Attribute], context: &str) -> SurfaceResult<()> {
    for attr in attrs {
        let p = attr.path();
        if p.is_ident("derive") {
            for derive in parse_derives(attr)? {
                let ds = path_to_string(&derive);
                let is_allowed_uniffi = is_path_segments(&derive, &["uniffi", "Record"])
                    || is_path_segments(&derive, &["uniffi", "Enum"])
                    || is_path_segments(&derive, &["uniffi", "Error"])
                    || is_path_segments(&derive, &["uniffi", "Object"]);
                let is_allowed_std = matches!(
                    ds.as_str(),
                    "Clone"
                        | "Copy"
                        | "Debug"
                        | "Default"
                        | "PartialEq"
                        | "Eq"
                        | "PartialOrd"
                        | "Ord"
                        | "Hash"
                        | "thiserror::Error"
                );
                if !is_allowed_uniffi && !is_allowed_std {
                    return Err(SurfaceError::fallback(format!(
                        "unsupported derive `#[derive({ds})]` on {context}"
                    )));
                }
            }
            continue;
        }
        if p.is_ident("doc")
            || p.is_ident("deprecated")
            || p.is_ident("must_use")
            || p.is_ident("allow")
            || p.is_ident("expect")
            || is_path_segments(p, &["uniffi", "export"])
            || is_path_segments(p, &["marmot_uniffi_macros", "on_tokio_runtime"])
        {
            continue;
        }
        if p.is_ident("uniffi") {
            validate_uniffi_paren_attr(attr, context)?;
            continue;
        }
        return Err(SurfaceError::fallback(format!(
            "unsupported attribute `#[{}]` on {context}",
            path_to_string(p)
        )));
    }
    Ok(())
}

fn validate_field_attrs(attrs: &[Attribute], context: &str) -> SurfaceResult<()> {
    for attr in attrs {
        let p = attr.path();
        if p.is_ident("doc")
            || p.is_ident("default")
            || p.is_ident("deprecated")
            || p.is_ident("allow")
            || p.is_ident("expect")
            || p.is_ident("error")
            || p.is_ident("from")
            || p.is_ident("source")
        {
            continue;
        }
        if p.is_ident("uniffi") {
            validate_uniffi_paren_attr(attr, context)?;
            continue;
        }
        return Err(SurfaceError::fallback(format!(
            "unsupported field/variant attribute `#[{}]` on {context}",
            path_to_string(p)
        )));
    }
    Ok(())
}

fn validate_method_attrs(attrs: &[Attribute], context: &str) -> SurfaceResult<()> {
    for attr in attrs {
        let p = attr.path();
        if p.is_ident("doc")
            || p.is_ident("deprecated")
            || p.is_ident("must_use")
            || p.is_ident("allow")
            || p.is_ident("expect")
            || is_path_segments(p, &["marmot_uniffi_macros", "receive"])
            || is_path_segments(p, &["marmot_uniffi_macros", "survives_cancellation"])
        {
            continue;
        }
        if is_path_segments(p, &["uniffi", "constructor"])
            || is_path_segments(p, &["uniffi", "method"])
        {
            validate_uniffi_method_attr(attr, context)?;
            continue;
        }
        return Err(SurfaceError::fallback(format!(
            "unsupported method attribute `#[{}]` on {context}",
            path_to_string(p)
        )));
    }
    Ok(())
}

fn validate_uniffi_paren_attr(attr: &Attribute, context: &str) -> SurfaceResult<()> {
    let Meta::List(list) = &attr.meta else {
        return Err(SurfaceError::fallback(format!(
            "unsupported #[uniffi] form on {context}"
        )));
    };
    let parsed: syn::punctuated::Punctuated<Meta, syn::Token![,]> = syn::parse::Parser::parse2(
        syn::punctuated::Punctuated::parse_terminated,
        list.tokens.clone(),
    )
    .map_err(|e| SurfaceError::fallback(format!("unparseable #[uniffi(...)] on {context}: {e}")))?;
    for meta in parsed {
        match meta {
            Meta::Path(p) if p.is_ident("flat_error") => {}
            Meta::NameValue(nv) if nv.path.is_ident("default") => {
                validate_default_expr(&nv.value, context)?;
            }
            _ => {
                return Err(SurfaceError::fallback(format!(
                    "unsupported #[uniffi(...)] option on {context}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_uniffi_method_attr(attr: &Attribute, context: &str) -> SurfaceResult<()> {
    match &attr.meta {
        Meta::Path(_) => Ok(()),
        Meta::List(list) => {
            let parsed: syn::punctuated::Punctuated<Meta, syn::Token![,]> =
                syn::parse::Parser::parse2(
                    syn::punctuated::Punctuated::parse_terminated,
                    list.tokens.clone(),
                )
                .map_err(|e| {
                    SurfaceError::fallback(format!(
                        "unparseable #[uniffi::method/constructor(...)] on {context}: {e}"
                    ))
                })?;
            for meta in parsed {
                match meta {
                    Meta::NameValue(nv)
                        if nv.path.is_ident("name")
                            && matches!(
                                nv.value,
                                Expr::Lit(syn::ExprLit {
                                    lit: Lit::Str(_),
                                    ..
                                })
                            ) => {}
                    Meta::List(inner) if inner.path.is_ident("default") => {
                        let defs: syn::punctuated::Punctuated<Meta, syn::Token![,]> =
                            syn::parse::Parser::parse2(
                                syn::punctuated::Punctuated::parse_terminated,
                                inner.tokens.clone(),
                            )
                            .map_err(|e| {
                                SurfaceError::fallback(format!(
                                    "unparseable default(...) on {context}: {e}"
                                ))
                            })?;
                        for d in defs {
                            match d {
                                Meta::NameValue(nv) => validate_default_expr(&nv.value, context)?,
                                _ => {
                                    return Err(SurfaceError::fallback(format!(
                                        "unsupported default entry on {context}"
                                    )));
                                }
                            }
                        }
                    }
                    _ => {
                        return Err(SurfaceError::fallback(format!(
                            "unsupported method/constructor option on {context}"
                        )));
                    }
                }
            }
            Ok(())
        }
        Meta::NameValue(_) => Err(SurfaceError::fallback(format!(
            "unsupported #[uniffi::method = ...] on {context}"
        ))),
    }
}

fn validate_default_expr(expr: &Expr, context: &str) -> SurfaceResult<()> {
    match expr {
        Expr::Lit(_) => Ok(()),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) && matches!(&*u.expr, Expr::Lit(_)) => {
            Ok(())
        }
        Expr::Array(a) if a.elems.is_empty() => Ok(()),
        Expr::Path(p) if p.qself.is_none() && p.path.is_ident("None") => Ok(()),
        Expr::Call(c)
            if matches!(&*c.func, Expr::Path(p) if p.qself.is_none() && p.path.is_ident("Some"))
                && c.args.len() == 1 =>
        {
            validate_default_expr(&c.args[0], context)
        }
        _ => Err(SurfaceError::fallback(format!(
            "non-literal UniFFI default expression on {context}"
        ))),
    }
}

fn emit_docs_and_uniffi_attrs(
    attrs: &[Attribute],
    out: &mut String,
    indent: &str,
) -> SurfaceResult<()> {
    for attr in attrs {
        let p = attr.path();
        if p.is_ident("doc") {
            if let Meta::NameValue(nv) = &attr.meta
                && let Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(s), ..
                }) = &nv.value
            {
                let _ = writeln!(out, "{indent}#[doc = {:?}]", s.value());
            } else {
                return Err(SurfaceError::fallback(
                    "non-literal #[doc] attribute (e.g. include_str!)",
                ));
            }
        } else if p.is_ident("uniffi")
            || is_path_segments(p, &["uniffi", "export"])
            || is_path_segments(p, &["uniffi", "constructor"])
            || is_path_segments(p, &["uniffi", "method"])
            || is_path_segments(p, &["marmot_uniffi_macros", "on_tokio_runtime"])
            || is_path_segments(p, &["marmot_uniffi_macros", "receive"])
            || is_path_segments(p, &["marmot_uniffi_macros", "survives_cancellation"])
        {
            let rendered = match &attr.meta {
                Meta::Path(path) => format!("#[{}]", path_to_string(path)),
                Meta::List(list) => format!("#[{}({})]", path_to_string(&list.path), list.tokens),
                Meta::NameValue(_) => {
                    return Err(SurfaceError::fallback("unexpected name-value uniffi attr"));
                }
            };
            let _ = writeln!(out, "{indent}{rendered}");
        }
    }
    Ok(())
}

fn is_path_segments(path: &syn::Path, expected: &[&str]) -> bool {
    path.segments.len() == expected.len()
        && path
            .segments
            .iter()
            .zip(expected)
            .all(|(seg, exp)| seg.ident == *exp)
}

fn path_starts_with(path: &syn::Path, first: &str) -> bool {
    path.segments.first().is_some_and(|seg| seg.ident == first)
}

fn path_to_string(path: &syn::Path) -> String {
    let mut s = String::new();
    if path.leading_colon.is_some() {
        s.push_str("::");
    }
    for (i, seg) in path.segments.iter().enumerate() {
        if i > 0 {
            s.push_str("::");
        }
        s.push_str(&seg.ident.to_string());
    }
    s
}
