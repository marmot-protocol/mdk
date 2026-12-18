"""Exercise the complete record surface emitted by the Cargo build."""
import unittest

import check_c_binding_parity as parity
from c_record_parity import parity_errors, record_fields


class GeneratedRecords(unittest.TestCase):
    def test_every_existing_record_rejects_an_unmapped_field(self):
        generated = parity.generated_src()
        records = record_fields(parity.UNIFFI_SRC)
        self.assertEqual(parity_errors(records, parity.C_SRC, generated), [])
        for fields in records.values():
            fields["unmirrored_field"] = "String"
        errors = "\n".join(parity_errors(records, parity.C_SRC, generated))
        for name in records:
            with self.subTest(record=name):
                self.assertIn(f"{name}.unmirrored_field", errors)


if __name__ == "__main__":
    unittest.main()
