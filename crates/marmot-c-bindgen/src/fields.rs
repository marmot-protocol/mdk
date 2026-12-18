//! Keep each C field, its initializer and its release in the same lowering step.
use std::fmt::Write;

#[derive(Default)]
pub(super) struct Fields {
    visibility: &'static str,
    pub fields: String,
    pub prepare: String,
    pub init: Vec<String>,
    pub owned: Vec<String>,
    pub release: Vec<String>,
}

impl Fields {
    pub fn record() -> Self {
        Self {
            visibility: "pub ",
            ..Self::default()
        }
    }

    pub fn field(&mut self, attrs: &str, name: &str, ty: &str, value: &str) {
        writeln!(
            self.fields,
            "        {attrs}{}{name}: {ty},",
            self.visibility
        )
        .unwrap();
        self.init.push(if name == value {
            name.into()
        } else {
            format!("{name}: {value}")
        });
    }

    pub fn free(&mut self, name: &str, expr: &str) {
        self.owned.push(name.into());
        self.release.push(format!(" {expr};"));
    }

    pub fn vector(&mut self, attrs: &str, name: &str, item: &str, values: &str) {
        self.owned_vector(attrs, name, item, values, "free_vec");
    }

    pub fn owned_vector(&mut self, attrs: &str, name: &str, item: &str, values: &str, free: &str) {
        let len = format!("{name}_len");
        writeln!(
            self.prepare,
            "                let (ptr_{name}, len_{name}) = crate::memory::owned_vec({values});"
        )
        .unwrap();
        self.field(attrs, name, &format!("*mut {item}"), &format!("ptr_{name}"));
        self.field("", &len, "usize", &format!("len_{name}"));
        self.free(name, &format!("crate::memory::{free}(*{name}, *{len})"));
        self.owned.push(len);
    }

    pub fn string(&mut self, attrs: &str, name: &str, value: &str) {
        self.field(attrs, name, "*mut ::std::ffi::c_char", value);
        self.free(name, &format!("crate::memory::free_c_string(*{name})"));
    }

    pub fn boxed(&mut self, attrs: &str, name: &str, ty: &str, value: &str) {
        self.field(attrs, name, &format!("*mut {ty}"), value);
        self.free(name, &format!("crate::memory::free_boxed(*{name})"));
    }

    pub fn optional_record(&mut self, attrs: &str, name: &str, ty: &str) {
        self.boxed(
            attrs,
            name,
            ty,
            &format!("crate::memory::boxed_opt(value.{name}.map({ty}::from))"),
        );
    }

    pub fn emit(&self, out: &mut String, attrs: &str, mirror: &str, ffi: &str) -> std::fmt::Result {
        writeln!(
            out,
            "{attrs}#[repr(C)]\npub struct {mirror} {{\n{}}}",
            self.fields
        )?;
        writeln!(
            out,
            "impl From<{ffi}> for {mirror} {{\n    fn from(value: {ffi}) -> Self {{"
        )?;
        out.push_str(&self.prepare);
        writeln!(
            out,
            "        Self {{\n            {},\n        }}\n    }}\n}}",
            self.init.join(",\n            ")
        )?;
        writeln!(
            out,
            "impl crate::memory::CFree for {mirror} {{\n    unsafe fn free_in_place(&mut self) {{"
        )?;
        if !self.owned.is_empty() {
            writeln!(
                out,
                "        let Self {{ {}, .. }} = self;\n        unsafe {{",
                self.owned.join(", ")
            )?;
            for call in &self.release {
                writeln!(out, "           {call}")?;
            }
            out.push_str("        }\n");
        }
        out.push_str("    }\n}\n");
        Ok(())
    }
}

pub fn root_free(out: &mut String, mirror: &str, free: &str, param: &str) -> std::fmt::Result {
    writeln!(
        out,
        r#"/// # Safety
/// Pass NULL or an unfreed result root with no outstanding borrows, never an embedded field.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn {free}({param}: *mut {mirror}) {{
    crate::memory::free_guard(|| unsafe {{ crate::memory::free_boxed({param}) }});
}}"#
    )
}

pub fn list(out: &mut String, list: &str, item: &str, ffi: &str, free: &str) -> std::fmt::Result {
    let mut fields = Fields::record();
    fields.field("", "items", &format!("*mut {item}"), "items");
    fields.field("", "len", "usize", "len");
    writeln!(
        fields.prepare,
        "        let (items, len) = crate::memory::owned_vec(value.into_iter().map({item}::from).collect());"
    )?;
    fields.free("items", "crate::memory::free_vec(*items, *len)");
    fields.owned.push("len".into());
    fields.emit(
        out,
        "/// Owned list; free the root with its `_free` function only.\n",
        list,
        &format!("Vec<{ffi}>"),
    )?;
    root_free(out, list, free, "list")
}
