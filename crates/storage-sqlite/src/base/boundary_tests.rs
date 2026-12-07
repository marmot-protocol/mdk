//! The boundary between the protocol and app sides of this crate.
//!
//! Every table has one owning side ([`super::table_owners`]). A production file
//! runs SQL only against its own side's tables and names only its own side's
//! modules and methods. Both sides may use `base`, which names neither. A file's
//! side is its folder; `cross/` may touch both, and `shared` is a separate
//! database.
//!
//! The crossings that remain are listed in `src/cross/allow-list.txt`, one line
//! per file and target. A crossing missing from the list fails, and so does a
//! listed one that no longer occurs, so the list only shrinks. Code compiled
//! only in test builds (`#[test]`, and a `cfg` that is false without `test`, with
//! the files such items declare) and migration bodies are not scanned; the
//! fresh-database checks cover the schema the migrations leave.
//!
//! The scan is by name. It reads string literals for table names, `crate::`
//! paths for modules, and calls through `self` or `Self` inside
//! `SqliteAccountStorage` impls for methods. A call to `app_storage()`, the
//! app handle, through any receiver counts as reaching the app side. It misses a table name assembled at
//! run time and a call through another binding of the storage.

use super::table_owners::{Side, TABLE_OWNERS, TableClass, owner};
use crate::SqliteAccountStorage;
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};

const ALLOW_LIST: &str = include_str!("../cross/allow-list.txt");
const ALLOW_LIST_PATH: &str = "src/cross/allow-list.txt";

#[test]
fn table_registry_names_every_table() {
    let tables: BTreeSet<String> = fresh_schema().tables;
    let registered: BTreeSet<String> = TABLE_OWNERS.iter().map(|(t, ..)| (*t).to_owned()).collect();
    let unowned: Vec<_> = tables.difference(&registered).collect();
    let gone: Vec<_> = registered.difference(&tables).collect();
    assert!(
        unowned.is_empty() && gone.is_empty(),
        "src/base/table_owners.rs must name every table of a fresh database exactly once.\n\
         Give these new tables an owning side: {unowned:?}\n\
         Remove these, which a fresh database no longer has: {gone:?}"
    );
    assert_eq!(
        registered.len(),
        TABLE_OWNERS.len(),
        "a table is registered twice"
    );
}

/// `Truth` is the engine's: every `Base` and `Protocol` table, and no app table.
#[test]
fn truth_follows_the_side() {
    let wrong: Vec<_> = TABLE_OWNERS
        .iter()
        .filter(|(_, side, class)| {
            matches!(side, Side::Base | Side::Protocol) != (*class == TableClass::Truth)
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "src/base/table_owners.rs must class exactly the Base and Protocol tables as Truth: {wrong:?}"
    );
}

/// A table becomes `Cache` only with a function that rebuilds every row from
/// tables that are not `Cache`. Changing this set is the reviewer's cue to
/// check that function.
#[test]
fn cache_tables_are_the_rebuilt_timeline() {
    let cache: Vec<_> = TABLE_OWNERS
        .iter()
        .filter(|(.., class)| *class == TableClass::Cache)
        .map(|(table, ..)| *table)
        .collect();
    assert_eq!(cache, ["message_timeline"]);
}

#[test]
fn storage_boundary_matches_the_allow_list() {
    let mut found = source_crossings();
    found.extend(schema_crossings());
    let listed: BTreeSet<String> = ALLOW_LIST
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let new: Vec<_> = found.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&found).collect();
    if new.is_empty() && stale.is_empty() {
        return;
    }
    let mut message = String::new();
    if !new.is_empty() {
        let _ = writeln!(
            message,
            "{} crossing(s) between the protocol and app sides are not on {ALLOW_LIST_PATH}. \
             Move them into cross/, or list them:",
            new.len()
        );
        for line in &new {
            let _ = writeln!(message, "{line}");
        }
    }
    if !stale.is_empty() {
        let _ = writeln!(
            message,
            "{} listed crossing(s) no longer occur. Delete them from {ALLOW_LIST_PATH}:",
            stale.len()
        );
        for line in &stale {
            let _ = writeln!(message, "{line}");
        }
    }
    panic!("{message}");
}

/// Every WAL truncate and `VACUUM` in production code runs through
/// `ConnectionGuard::checkpoint_truncate`, `ConnectionGuard::vacuum` or a
/// close, which note it for the group write counts (mdk#3273): SQLite moves
/// every other connection's `PRAGMA data_version` for one without a commit
/// hook, and an unnoted one reads as a writer no trigger saw.
///
/// A lint, not the boundary. It catches the spellings our source would
/// plausibly use, with a clearer message than a failing test. The runtime
/// check behind `write_count` is the enforcement. Under test, an unnoted
/// truncate or `VACUUM` panics a later `write_count` on another counted
/// connection whose check concludes with no counted commit and no hookless
/// note since that connection's last concluded check. It goes unreported
/// when no such read follows, or when a counted commit or a noted rollback,
/// truncate, `VACUUM` or close lands in the same window: one `data_version`
/// move can't be split between them. Spellings our source doesn't use, and
/// SQL assembled at run time, are out of its scope.
#[test]
fn only_the_connection_truncates_or_vacuums() {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in production_files() {
        for literal in scan(&file.ast).literals {
            if moves_data_version_without_a_commit(&literal) {
                found.entry(file.rel.clone()).or_default().push(literal);
            }
        }
    }
    let mut helpers = found.remove("base/connection.rs").unwrap_or_default();
    helpers.sort();
    assert_eq!(
        helpers,
        ["PRAGMA wal_checkpoint(TRUNCATE)", "VACUUM"],
        "base/connection.rs truncates or vacuums outside its two helpers"
    );
    assert!(
        found.is_empty(),
        "truncate the WAL with `ConnectionGuard::checkpoint_truncate` and vacuum with \
         `ConnectionGuard::vacuum`: {found:#?}"
    );
}

/// SQL that truncates the WAL or vacuums, or a pragma call that could. SQLite
/// takes the checkpoint mode by name only (`wal_checkpoint(3)` is PASSIVE),
/// as an argument or after `=`, quoted or not.
fn moves_data_version_without_a_commit(sql: &str) -> bool {
    let sql = without_comments(sql).to_ascii_lowercase();
    // SQLite's tokenizer also takes a UTF-8 byte-order mark for whitespace.
    let space = |c: char| c.is_whitespace() || c == '\u{feff}';
    let compact: String = sql
        .chars()
        .filter(|&c| !space(c) && !matches!(c, '\'' | '"' | '`' | '[' | ']'))
        .collect();
    compact == "wal_checkpoint"
        || compact.contains("wal_checkpoint(truncate)")
        || compact.contains("wal_checkpoint=truncate")
        || sql.split(';').any(|statement| {
            // The first keyword ends at any non-identifier character: SQLite
            // takes `VACUUM"main"` and `VACUUM[main]` without a space.
            let statement = statement.trim_start_matches(space);
            let keyword = statement
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(statement, |end| &statement[..end]);
            keyword == "vacuum"
        })
}

/// `sql` with each `--` and `/* */` comment outside a quoted string replaced
/// by a space.
fn without_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\'' | '"', _) => {
                out.push(c);
                for quoted in chars.by_ref() {
                    out.push(quoted);
                    if quoted == c {
                        break;
                    }
                }
            }
            ('-', Some('-')) => {
                chars.by_ref().find(|&skipped| skipped == '\n');
                out.push(' ');
            }
            ('/', Some('*')) => {
                chars.next();
                let mut previous = ' ';
                chars.by_ref().find(|&skipped| {
                    let end = previous == '*' && skipped == '/';
                    previous = skipped;
                    end
                });
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

#[test]
fn the_truncate_and_vacuum_gate_matches_every_spelling() {
    for moves in [
        "wal_checkpoint",
        "PRAGMA wal_checkpoint(TRUNCATE)",
        "PRAGMA main.wal_checkpoint( 'truncate' )",
        "PRAGMA wal_checkpoint = \"TRUNCATE\"",
        "VACUUM",
        "PRAGMA auto_vacuum=NONE; VACUUM main",
        "/* one-time */ VACUUM",
        "-- one-time\nvacuum",
        "VACUUM\tINTO 'copy.sqlite'",
        "VACUUM\"main\"",
        "VACUUM`main`",
        "VACUUM[main]",
        "\u{feff}VACUUM",
        "PRAGMA wal_checkpoint(\u{feff}TRUNCATE)",
    ] {
        assert!(moves_data_version_without_a_commit(moves), "{moves}");
    }
    for stays in [
        "PRAGMA wal_checkpoint(PASSIVE)",
        "PRAGMA wal_checkpoint(3)",
        "PRAGMA incremental_vacuum(64)",
        "PRAGMA auto_vacuum=INCREMENTAL",
        "SELECT '-- VACUUM' FROM t",
        "SELECT 1 /* VACUUM */",
        "SELECT vacuumed FROM t",
    ] {
        assert!(!moves_data_version_without_a_commit(stays), "{stays}");
    }
}

/// One production source file and the side its folder puts it on.
struct SourceFile {
    rel: String,
    side: Option<Side>,
    ast: syn::File,
}

/// Which side a file is on, or `None` when the boundary does not scan it.
fn side_of(rel: &str) -> Option<Side> {
    if rel.starts_with("base/migrations/") {
        return None; // Migration bodies: schema history.
    }
    match rel.split('/').next() {
        Some("protocol") => Some(Side::Protocol),
        Some("app") => Some(Side::App),
        Some("base") | Some("lib.rs") => Some(Side::Base),
        // `cross/`, `shared` (a separate database), and the feature-gated media
        // store benchmark, which opens whole account stores.
        _ => None,
    }
}

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Production files reachable from `lib.rs` through `mod` declarations that are
/// not test-only.
fn production_files() -> Vec<SourceFile> {
    let mut files = Vec::new();
    walk_file(&src_dir().join("lib.rs"), &mut files);
    files
}

fn walk_file(path: &Path, files: &mut Vec<SourceFile>) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let ast = syn::parse_file(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let dir = path.parent().unwrap().to_path_buf();
    let stem = path.file_stem().unwrap().to_str().unwrap();
    let child_dir = if stem == "lib" || stem == "mod" {
        dir.clone()
    } else {
        dir.join(stem)
    };
    walk_items(&ast.items, &dir, &child_dir, false, files);
    let rel = path
        .strip_prefix(src_dir())
        .unwrap()
        .to_str()
        .unwrap()
        .replace('\\', "/");
    files.push(SourceFile {
        side: side_of(&rel),
        rel,
        ast,
    });
}

/// Follows `mod x;` declarations. `file_dir` is the declaring file's directory
/// (where `#[path]` resolves outside inline modules); `child_dir` is where
/// undecorated children live.
fn walk_items(
    items: &[syn::Item],
    file_dir: &Path,
    child_dir: &Path,
    inline: bool,
    files: &mut Vec<SourceFile>,
) {
    for item in items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        if is_test_only(&module.attrs) {
            continue;
        }
        let name = module.ident.to_string();
        let explicit = module.attrs.iter().find_map(|attr| {
            let syn::Meta::NameValue(nv) = &attr.meta else {
                return None;
            };
            if !nv.path.is_ident("path") {
                return None;
            }
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            else {
                return None;
            };
            Some(s.value())
        });
        match &module.content {
            Some((_, inner)) => {
                let dir = child_dir.join(&name);
                walk_items(inner, &dir, &dir, true, files);
            }
            None => {
                let path = match explicit {
                    Some(p) if inline => child_dir.join(p),
                    Some(p) => file_dir.join(p),
                    None if child_dir.join(format!("{name}.rs")).exists() => {
                        child_dir.join(format!("{name}.rs"))
                    }
                    None => child_dir.join(&name).join("mod.rs"),
                };
                walk_file(&path, files);
            }
        }
    }
}

/// Whether these attributes compile the item only in test builds: `#[test]`,
/// or a `cfg` that is false whenever `test` is. `not(test)` ships, and so does
/// `any(target_os = "android", test)`; only a predicate that cannot hold without
/// `test` makes an item test-only.
fn is_test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Meta>()
                    .is_ok_and(|p| cfg_without_test(&p) == Some(false)))
    })
}

/// A `cfg` predicate's value in a build without `test`: `Some` when that alone
/// decides it, `None` when it depends on the target or features.
fn cfg_without_test(predicate: &syn::Meta) -> Option<bool> {
    match predicate {
        syn::Meta::Path(path) if path.is_ident("test") => Some(false),
        syn::Meta::List(list) => {
            let args = list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .ok()?;
            let values: Vec<Option<bool>> = args.iter().map(cfg_without_test).collect();
            if list.path.is_ident("not") {
                values.first().copied().flatten().map(|v| !v)
            } else if list.path.is_ident("all") {
                if values.contains(&Some(false)) {
                    Some(false)
                } else if values.iter().all(|v| *v == Some(true)) {
                    Some(true)
                } else {
                    None
                }
            } else if list.path.is_ident("any") {
                if values.contains(&Some(true)) {
                    Some(true)
                } else if values.iter().all(|v| *v == Some(false)) {
                    Some(false)
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The outer attributes at the start of an item, statement or expression.
fn leading_attrs(tokens: TokenStream) -> Vec<syn::Attribute> {
    let parser = |input: syn::parse::ParseStream| {
        let attrs = syn::Attribute::parse_outer(input)?;
        input.parse::<TokenStream>()?;
        Ok(attrs)
    };
    syn::parse::Parser::parse2(parser, tokens).unwrap_or_default()
}

/// Whether an item, statement or expression is compiled only in test builds.
fn starts_test_only(tokens: TokenStream) -> bool {
    is_test_only(&leading_attrs(tokens))
}

/// What one file names: string literals, `crate::` paths, calls through `self`
/// or `Self` inside `SqliteAccountStorage` impls, and every identifier a path,
/// `use` or macro mentions (the trait channel).
#[derive(Default)]
struct Names {
    literals: Vec<String>,
    paths: BTreeSet<Vec<String>>,
    self_calls: BTreeSet<String>,
    /// Whether the file asks for the app handle (`app_storage()`), through any
    /// receiver: that hands out every method on `SqliteAppStorage`.
    app_handle_calls: bool,
    /// Every segment of every path (including `<T as Trait>::m`), every `use`
    /// leaf and every identifier in macro arguments, whatever the root: a trait
    /// must be named before its methods can be called. A glob import from
    /// `cgka_traits` counts as naming every trait it could bring into scope.
    names_used: BTreeSet<String>,
    cgka_traits_glob: bool,
}

struct Scan<'a> {
    names: &'a mut Names,
    in_storage_impl: bool,
}

fn is_storage_impl(item: &syn::ItemImpl) -> bool {
    matches!(&*item.self_ty, syn::Type::Path(p)
        if p.path.segments.last().is_some_and(|s| s.ident == "SqliteAccountStorage"))
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {
        // Doc comments and `cfg`s are not code.
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        if starts_test_only(item.to_token_stream()) {
            return;
        }
        if let syn::Item::Mod(module) = item
            && module.content.is_none()
        {
            return; // Its file is scanned on its own.
        }
        if let syn::Item::Use(item_use) = item {
            let mut prefix = Vec::new();
            use_paths(&item_use.tree, &mut prefix, &mut self.names.paths);
            use_leaves(&item_use.tree, &mut Vec::new(), self.names);
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let outer = self.in_storage_impl;
        self.in_storage_impl = is_storage_impl(item);
        visit::visit_item_impl(self, item);
        self.in_storage_impl = outer;
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if !starts_test_only(item.to_token_stream()) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        if !starts_test_only(stmt.to_token_stream()) {
            visit::visit_stmt(self, stmt);
        }
    }

    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        self.names.literals.push(lit.value());
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        self.names.names_used.extend(segments.iter().cloned());
        if segments.last().is_some_and(|s| s == "app_storage") {
            self.names.app_handle_calls = true;
        }
        if segments.first().is_some_and(|s| s == "crate") {
            self.names.paths.insert(segments);
        } else if self.in_storage_impl && segments.len() == 2 && segments[0] == "Self" {
            self.names.self_calls.insert(segments[1].clone());
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "app_storage" {
            self.names.app_handle_calls = true;
        }
        if self.in_storage_impl
            && matches!(&*call.receiver, syn::Expr::Path(p) if p.path.is_ident("self"))
        {
            self.names.self_calls.insert(call.method.to_string());
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        scan_tokens(mac.tokens.clone(), self.in_storage_impl, self.names);
    }
}

fn use_paths(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut BTreeSet<Vec<String>>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            use_paths(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => leaf(prefix, n.ident.to_string(), out),
        syn::UseTree::Rename(r) => leaf(prefix, r.ident.to_string(), out),
        syn::UseTree::Glob(_) => {
            if prefix.first().is_some_and(|s| s == "crate") {
                out.insert(prefix.clone());
            }
        }
        syn::UseTree::Group(g) => g.items.iter().for_each(|t| use_paths(t, prefix, out)),
    }
}

fn use_leaves(tree: &syn::UseTree, prefix: &mut Vec<String>, names: &mut Names) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            use_leaves(&p.tree, prefix, names);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            names.names_used.insert(n.ident.to_string());
        }
        syn::UseTree::Rename(r) => {
            names.names_used.insert(r.ident.to_string());
        }
        syn::UseTree::Glob(_) => {
            if prefix.first().is_some_and(|s| s == "cgka_traits") {
                names.cgka_traits_glob = true;
            }
        }
        syn::UseTree::Group(g) => g.items.iter().for_each(|t| use_leaves(t, prefix, names)),
    }
}

fn leaf(prefix: &[String], name: String, out: &mut BTreeSet<Vec<String>>) {
    let mut path = prefix.to_vec();
    if name != "self" {
        path.push(name);
    }
    if path.first().is_some_and(|s| s == "crate") {
        out.insert(path);
    }
}

/// Literals, `crate::` paths, `self.x(` / `Self::x(` calls and every
/// identifier inside macro arguments, which `syn` leaves as tokens.
fn scan_tokens(tokens: TokenStream, in_storage_impl: bool, names: &mut Names) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, tree) in trees.iter().enumerate() {
        if let TokenTree::Ident(ident) = tree {
            names.names_used.insert(ident.to_string());
        }
        match tree {
            TokenTree::Literal(lit) => {
                if let Ok(s) = syn::parse_str::<syn::LitStr>(&lit.to_string()) {
                    names.literals.push(s.value());
                }
            }
            TokenTree::Group(group) => scan_tokens(group.stream(), in_storage_impl, names),
            TokenTree::Ident(ident) if ident == "app_storage" => {
                names.app_handle_calls = true;
            }
            TokenTree::Ident(ident) if ident == "crate" => {
                let mut path = vec!["crate".to_owned()];
                let mut j = i + 1;
                while let (
                    Some(TokenTree::Punct(a)),
                    Some(TokenTree::Punct(b)),
                    Some(TokenTree::Ident(next)),
                ) = (trees.get(j), trees.get(j + 1), trees.get(j + 2))
                {
                    if a.as_char() != ':' || b.as_char() != ':' {
                        break;
                    }
                    path.push(next.to_string());
                    j += 3;
                }
                if path.len() > 1 {
                    names.paths.insert(path);
                }
            }
            TokenTree::Ident(ident) if in_storage_impl && (ident == "self" || ident == "Self") => {
                let call = match (trees.get(i + 1), trees.get(i + 2), trees.get(i + 3)) {
                    (
                        Some(TokenTree::Punct(dot)),
                        Some(TokenTree::Ident(name)),
                        Some(TokenTree::Group(_)),
                    ) if ident == "self" && dot.as_char() == '.' => Some(name.to_string()),
                    (
                        Some(TokenTree::Punct(a)),
                        Some(TokenTree::Punct(b)),
                        Some(TokenTree::Ident(name)),
                    ) if ident == "Self" && a.as_char() == ':' && b.as_char() == ':' => {
                        Some(name.to_string())
                    }
                    _ => None,
                };
                names.self_calls.extend(call);
            }
            _ => {}
        }
    }
}

fn scan(file: &syn::File) -> Names {
    let mut names = Names::default();
    let mut visitor = Scan {
        names: &mut names,
        in_storage_impl: false,
    };
    for item in &file.items {
        visitor.visit_item(item);
    }
    names
}

/// The side a `crate::` path reaches, with the target recorded on the list:
/// the module for folder paths, the re-exported name for crate-root paths.
fn path_target(path: &[String], root: &BTreeMap<String, Side>) -> Option<(Side, String)> {
    let side = match path.get(1).map(String::as_str)? {
        "app" => Side::App,
        "protocol" => Side::Protocol,
        "base" => Side::Base,
        name => return root.get(name).map(|side| (*side, format!("crate::{name}"))),
    };
    // `storage` and `transport` are folders of modules; name the module inside them.
    let folder = path
        .get(2)
        .is_some_and(|s| s == "storage" || s == "transport");
    let depth = if folder { 4 } else { 3 };
    Some((side, path[..depth.min(path.len())].join("::")))
}

/// Crate-root names re-exported from a side folder, from `lib.rs`.
fn root_reexports(lib: &syn::File) -> BTreeMap<String, Side> {
    let mut map = BTreeMap::new();
    for item in &lib.items {
        let syn::Item::Use(item_use) = item else {
            continue;
        };
        let mut paths = BTreeSet::new();
        let mut prefix = vec!["crate".to_owned()];
        use_paths(&item_use.tree, &mut prefix, &mut paths);
        for path in paths {
            let side = match path.get(1).map(String::as_str) {
                Some("app") => Side::App,
                Some("protocol") => Side::Protocol,
                Some("base") => Side::Base,
                _ => continue,
            };
            map.insert(path.last().unwrap().clone(), side);
        }
    }
    map
}

fn tables_in(text: &str) -> impl Iterator<Item = (&'static str, Side)> + '_ {
    TABLE_OWNERS.iter().filter_map(move |&(table, side, _)| {
        text.match_indices(table)
            .any(|(at, _)| {
                let before = text[..at].chars().next_back();
                let after = text[at + table.len()..].chars().next();
                let word =
                    |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                !word(before) && !word(after)
            })
            .then_some((table, side))
    })
}

/// Whether naming `target` from `from` crosses the boundary.
fn crosses(from: Side, target: Side) -> bool {
    target != Side::Base && target != from
}

fn source_crossings() -> BTreeSet<String> {
    let files = production_files();
    let lib = &files.iter().find(|f| f.rel == "lib.rs").unwrap().ast;
    let root = root_reexports(lib);
    let scanned: Vec<(&SourceFile, Names)> = files
        .iter()
        .filter(|f| f.side.is_some())
        .map(|f| (f, scan(&f.ast)))
        .collect();

    // Methods on `SqliteAccountStorage`, by the side that defines them, and
    // the traits protocol code implements for it.
    let mut defined: BTreeMap<String, BTreeSet<Side>> = BTreeMap::new();
    let mut protocol_traits = BTreeSet::new();
    for (file, _) in &scanned {
        for item in &file.ast.items {
            let syn::Item::Impl(item_impl) = item else {
                continue;
            };
            if !is_storage_impl(item_impl) || starts_test_only(item_impl.to_token_stream()) {
                continue;
            }
            if let Some((_, trait_path, _)) = &item_impl.trait_ {
                if file.side == Some(Side::Protocol) {
                    protocol_traits.extend(trait_path.segments.last().map(|s| s.ident.to_string()));
                }
                continue;
            }
            for impl_item in &item_impl.items {
                if let syn::ImplItem::Fn(f) = impl_item
                    && !is_test_only(&f.attrs)
                {
                    defined
                        .entry(f.sig.ident.to_string())
                        .or_default()
                        .insert(file.side.unwrap());
                }
            }
        }
    }

    let mut found = BTreeSet::new();
    for (file, names) in &scanned {
        let side = file.side.unwrap();
        for literal in &names.literals {
            for (table, owner) in tables_in(literal) {
                if crosses(side, owner) {
                    found.insert(format!("sql {} {table}", file.rel));
                }
            }
        }
        if file.rel != "lib.rs" {
            for path in &names.paths {
                if let Some((target, name)) = path_target(path, &root)
                    && crosses(side, target)
                {
                    found.insert(format!("path {} {name}", file.rel));
                }
            }
        }
        // The app handle carries every app method, so asking for it from
        // protocol or base code is a crossing whatever is called on it next.
        if names.app_handle_calls && matches!(side, Side::Protocol | Side::Base) {
            found.insert(format!("method {} app_storage", file.rel));
        }
        // App code reaches the engine's storage only through `cross/`.
        if side == Side::App {
            for name in names.names_used.intersection(&protocol_traits) {
                found.insert(format!("trait {} {name}", file.rel));
            }
            if names.cgka_traits_glob {
                found.insert(format!("trait {} cgka_traits::*", file.rel));
            }
        }
        for method in &names.self_calls {
            let Some(sides) = defined.get(method) else {
                continue;
            };
            // A name both sides define is ambiguous; count it as same-side.
            if let [owner] = sides.iter().copied().collect::<Vec<_>>()[..]
                && crosses(side, owner)
            {
                found.insert(format!("method {} {method}", file.rel));
            }
        }
    }
    found
}

struct FreshSchema {
    tables: BTreeSet<String>,
    foreign_keys: Vec<(String, String)>,
    triggers: Vec<(String, String, String)>,
}

fn fresh_schema() -> FreshSchema {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let conn = storage.lock().unwrap();
    let tables: BTreeSet<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut foreign_keys = Vec::new();
    for table in &tables {
        let parents: Vec<String> = conn
            .prepare("SELECT \"table\" FROM pragma_foreign_key_list(?1)")
            .unwrap()
            .query_map([table], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        foreign_keys.extend(parents.into_iter().map(|parent| (table.clone(), parent)));
    }
    let triggers = conn
        .prepare("SELECT name, tbl_name, sql FROM sqlite_master WHERE type = 'trigger'")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    FreshSchema {
        tables,
        foreign_keys,
        triggers,
    }
}

fn schema_crossings() -> BTreeSet<String> {
    let schema = fresh_schema();
    let side = |table: &str| owner(table).unwrap_or_else(|| panic!("{table} has no owner"));
    let mut found = BTreeSet::new();
    for (child, parent) in &schema.foreign_keys {
        if side(child) != side(parent) {
            found.insert(format!("fk {child} {parent}"));
        }
    }
    for (name, table, sql) in &schema.triggers {
        let on = side(table);
        if tables_in(sql).any(|(_, other)| other != on && other != Side::Base) {
            found.insert(format!("trigger {table} {name}"));
        }
    }
    found
}

#[test]
fn cfg_predicates_skip_only_test_builds() {
    let skipped = |cfg: &str| {
        let item: syn::ItemFn = syn::parse_str(&format!("#[cfg({cfg})] fn f() {{}}")).unwrap();
        is_test_only(&item.attrs)
    };
    for cfg in [
        "test",
        "all(test, feature = \"x\")",
        "any(test)",
        "not(not(test))",
        "all(unix, test)",
    ] {
        assert!(skipped(cfg), "{cfg} compiles only in test builds");
    }
    for cfg in [
        "not(test)",
        "any(target_os = \"android\", test)",
        "feature = \"x\"",
        "all(not(test), unix)",
        "any(test, feature = \"test-support\")",
    ] {
        assert!(!skipped(cfg), "{cfg} can ship, so it must be scanned");
    }
    let test_fn: syn::ItemFn = syn::parse_str("#[test] fn f() {}").unwrap();
    assert!(is_test_only(&test_fn.attrs));
    let stmt: syn::Stmt =
        syn::parse_str("#[cfg(any(target_os = \"android\", test))] let x = 1;").unwrap();
    assert!(!starts_test_only(stmt.to_token_stream()));
    let stmt: syn::Stmt = syn::parse_str("#[cfg(test)] let x = 1;").unwrap();
    assert!(starts_test_only(stmt.to_token_stream()));
}

#[test]
fn trait_channel_sees_every_way_to_name_a_trait() {
    for (source, trait_name) in [
        (
            "use cgka_traits::storage::GroupStorage as _;",
            "GroupStorage",
        ),
        (
            "fn f() { cgka_traits::StorageProvider::with_transaction(s, g); }",
            "StorageProvider",
        ),
        (
            "fn f() { <S as GroupStorage>::get_group(s, id); }",
            "GroupStorage",
        ),
        (
            "fn f() { assert!(GroupStorage::get_group(s, id).is_ok()); }",
            "GroupStorage",
        ),
        ("fn f<S: MessageStorage>(s: &S) {}", "MessageStorage"),
    ] {
        let names = scan(&syn::parse_file(source).unwrap());
        assert!(
            names.names_used.contains(trait_name),
            "{source} names {trait_name}"
        );
    }
    let glob = scan(&syn::parse_file("use cgka_traits::storage::*;").unwrap());
    assert!(
        glob.cgka_traits_glob,
        "a cgka_traits glob can bring every trait into scope"
    );
    let crate_glob = scan(&syn::parse_file("use crate::app::timeline::*;").unwrap());
    assert!(!crate_glob.cgka_traits_glob);
}
