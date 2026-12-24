import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from c_binding_inventory import inventory


class BindingInventory(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.crate = Path(temp.name)
        self.src = self.crate / 'src'
        self.src.mkdir()
        self.out = self.crate / "out" / "src"
        self.out.mkdir(parents=True)
        (self.crate / 'cbindgen.toml').write_text('[export]\ninclude = []\n')

    def report(self, rust, functions, types, constants=()):
        (self.src / 'lib.rs').write_text(rust)
        abi = {'constants': {c: f'#define {c} 1' for c in constants},
               'functions': {f: f'void {f}(void);' for f in functions}, 'types': types}
        (self.crate / 'abi.json').write_text(json.dumps(abi))
        return inventory(self.crate, self.out)

    def test_subscription_references_do_not_own_items_or_frees(self):
        generated = self.out / 'commands/generated.rs'
        generated.parent.mkdir()
        generated.write_text('''#[repr(C)] pub struct MarmotItem { pub text: *mut c_char }
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_item_free(ptr: *mut MarmotItem) {}
''')
        subscriptions = self.out / 'subscriptions/generated.rs'
        subscriptions.parent.mkdir()
        subscriptions.write_text('''pub struct MarmotStream { inner: Arc<Stream> }
pub type MarmotCallback = Option<unsafe extern "C" fn(item: *const MarmotItem)>;
/// Free the item with marmot_item_free.
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_next(sub: *const MarmotStream, out: *mut *mut MarmotItem) {}
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_free(sub: *mut MarmotStream) {}
''')
        report = self.report('', ['marmot_next', 'marmot_free', 'marmot_item_free'], {
            'MarmotItem': 'typedef struct MarmotItem { char *text; } MarmotItem;',
            'typedef MarmotStream': 'typedef struct MarmotStream MarmotStream;',
            'typedef MarmotCallback': 'typedef void (*MarmotCallback)(const struct MarmotItem *);',
        })
        self.assertEqual(report['errors'], [])
        rows = report['declarations']
        self.assertEqual(rows['typedef MarmotStream']['kind'], 'handle')
        self.assertEqual(rows['typedef MarmotCallback']['kind'], 'callback')
        self.assertEqual(rows['MarmotItem']['owner'], 'src/commands/generated.rs')
        self.assertEqual(rows['marmot_item_free']['owner'], 'src/commands/generated.rs')
        self.assertTrue(rows['marmot_item_free']['generated'])
        self.assertEqual(rows['marmot_free']['owner'], 'src/subscriptions/generated.rs')

    def test_reader_in_a_separate_module_marks_the_owned_record(self):
        (self.out / 'layouts.rs').write_text(
            'impl crate::types::MarmotEvent { unsafe fn to_ffi(&self) -> EventFfi { read(self) } }')
        result = self.report("""
            #[repr(C)] pub struct MarmotEvent { pub count: u32 }
            impl From<EventFfi> for MarmotEvent { fn from(v: EventFfi) -> Self { convert(v) } }
            #[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_event_free(ptr: *mut MarmotEvent) {}
        """, ['marmot_event_free'], {'MarmotEvent': 'typedef struct MarmotEvent { uint32_t count; } MarmotEvent;'})
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['declarations']['MarmotEvent']['policies'], ['input conversion'])

    def test_only_production_definitions_own_declarations(self):
        report = self.report('''// pub struct MarmotWords;
#[cfg(test)]
mod tests { #[repr(C)] pub struct MarmotWords {} }
const EXAMPLE: &str = r#"pub struct MarmotWords;"#;
macro_rules! unused { () => { #[repr(C)] pub struct MarmotWords {} } }
#[repr(C)] pub struct MarmotWords { pub words: *mut *mut c_char, pub len: usize }
impl From<WordsFfi> for MarmotWords { fn from(value: WordsFfi) -> Self { convert(value) } }
impl crate::memory::CFree for MarmotWords {
    unsafe fn free_in_place(&mut self) { unsafe { crate::memory::free_secret_c_strings(self.words, self.len) } }
}
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_words_free(ptr: *mut MarmotWords) {}
''', ['marmot_words_free'], {'MarmotWords': 'typedef struct MarmotWords { char **words; } MarmotWords;'})
        self.assertEqual(report['errors'], [])
        self.assertEqual(report['summary']['rust_lines']['tests'], 2)
        row = report['declarations']['marmot_words_free']
        self.assertEqual((row['line'], row['policies']), (11, ['secret erasure']))
        self.assertEqual(row['migration'], 'explicit_policy')

    def test_generated_command_policy_tracks_the_actual_method(self):
        generated = self.out / 'commands/generated.rs'
        generated.parent.mkdir()
        generated.write_text('''#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_send() {
    client.block_on(client.marmot.send());
}
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_client_start() {
    client.marmot
        .start();
}
''')
        report = self.report('#[repr(C)] pub struct MarmotRow { pub id: u32 }',
                             ['marmot_send', 'marmot_client_start'],
                             {'MarmotRow': 'typedef struct MarmotRow { uint32_t id; } MarmotRow;'})
        self.assertEqual(report['errors'], [])
        rows = report['declarations']
        self.assertEqual(rows['marmot_send']['migration'], 'mechanical')
        self.assertEqual(rows['marmot_client_start']['policies'], ['C name'])

    def test_reports_all_gaps_and_same_file_ambiguity(self):
        report = self.report('''#[repr(C)] pub enum MarmotEvent { Seen { count: u32 }, Idle }
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_send() { client.marmot.send(); }
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_send() {}
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_missing() { client.marmot.missing(); }
#[cfg(test)] pub struct MarmotFake;
''', ['marmot_send', 'marmot_lost'], {
            'MarmotEvent': 'typedef struct MarmotEvent { MarmotEvent_Tag tag; } MarmotEvent;',
            'MarmotEvent_Seen_Body': 'typedef struct MarmotEvent_Seen_Body { uint32_t count; } MarmotEvent_Seen_Body;',
            'MarmotEvent_Idle_Body': 'typedef struct MarmotEvent_Idle_Body {} MarmotEvent_Idle_Body;',
            'typedef MarmotFake': 'typedef struct MarmotFake MarmotFake;',
        })
        self.assertEqual(report['declarations']['MarmotEvent_Seen_Body']['kind'], 'payload')
        self.assertCountEqual(report['errors'], [
            'marmot_missing: missing from ABI inventory', 'MarmotEvent_Tag: missing from ABI inventory',
            'marmot_send: ambiguous origins: src/lib.rs:2, src/lib.rs:3', 'marmot_lost: unclassified',
            'MarmotEvent_Idle_Body: unclassified', 'typedef MarmotFake: unclassified',
        ])

    def test_fixed_enum_alias_and_exported_constant_are_separate_declarations(self):
        report = self.report('''#[repr(i32)] pub enum MarmotStatus { Ok = 0 }
pub const MARMOT_FLAG: u32 = 1;
pub const MARMOT_UNRECORDED: u32 = 2;
#[unsafe(no_mangle)] pub extern "C" fn marmot_close() {}
''', ['marmot_close'], {'enum MarmotStatus': 'enum MarmotStatus { MARMOT_STATUS_OK = 0 };'}, ['MARMOT_FLAG'])
        self.assertEqual(report['errors'], ['MARMOT_UNRECORDED: missing from ABI inventory',
                                            'typedef MarmotStatus: missing from ABI inventory'])
        self.assertEqual(report['declarations']['MARMOT_FLAG']['kind'], 'constant')
        self.assertEqual(report['declarations']['enum MarmotStatus']['policies'], ['fixed discriminants'])

    def test_embedded_record_gains_a_generated_root_free(self):
        report = self.report('''#[repr(C)] pub struct MarmotRow { pub label: *mut c_char }
#[unsafe(no_mangle)] pub unsafe extern "C" fn marmot_row_free(
    ptr: *mut crate::types::MarmotRow,
) {}
''', ['marmot_row_free'], {'MarmotRow': 'typedef struct MarmotRow { char *label; } MarmotRow;'})
        self.assertEqual(report['errors'], [])
        row = report['declarations']['marmot_row_free']
        self.assertEqual((row['line'], row['migration']), (2, 'mechanical'))

    def test_handwritten_file_at_old_generated_path_cannot_claim_generation(self):
        (self.src / 'generated.rs').write_text('#[unsafe(no_mangle)] pub extern "C" fn marmot_close() {}')
        report = self.report('#[repr(C)] pub struct MarmotRow { pub id: u32 }', ['marmot_close'],
                             {'MarmotRow': 'typedef struct MarmotRow { uint32_t id; } MarmotRow;'})
        self.assertFalse(report['declarations']['marmot_close']['generated'])

    def test_empty_abi_fails_even_without_production_sources(self):
        report = self.report('', [], {})
        self.assertCountEqual(report['errors'], ['empty or missing abi.json functions', 'empty or missing abi.json types'])
