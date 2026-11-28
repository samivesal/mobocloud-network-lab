import unittest

from lab.result_api import decode_alternate_tests


class AlternateResultApiTests(unittest.TestCase):
    def test_decodes_json_array_for_the_ui(self):
        raw = '[{"id":"librespeed_amsterdam","download_mbps":12.5}]'
        self.assertEqual(decode_alternate_tests(raw), [
            {"id": "librespeed_amsterdam", "download_mbps": 12.5}
        ])

    def test_missing_or_invalid_data_is_an_empty_list(self):
        self.assertEqual(decode_alternate_tests(None), [])
        self.assertEqual(decode_alternate_tests("not-json"), [])


if __name__ == "__main__":
    unittest.main()
