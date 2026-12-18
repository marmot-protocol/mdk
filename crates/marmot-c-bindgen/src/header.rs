//! Shared prose comes from UniFFI. Add pointer and lifetime contracts at the lowering site.
use std::fmt::Write;

fn lines(doc: Option<&str>) -> impl Iterator<Item = String> {
    doc.unwrap_or_default().trim().lines().map(|line| {
        line.trim()
            .replace("[`", "`")
            .replace("`]", "`")
            .replace("/*", "/ *")
            .replace("*/", "* /")
    })
}

pub fn docs(out: &mut String, doc: Option<&str>) {
    for line in lines(doc) {
        if line.is_empty() {
            out.push_str("///\n");
        } else {
            writeln!(out, "/// {line}").unwrap();
        }
    }
}

pub fn attrs(doc: Option<&str>) -> String {
    let mut out = String::new();
    for line in lines(doc) {
        write!(out, "#[doc = {line:?}] ").unwrap();
    }
    out
}
