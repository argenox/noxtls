# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Regression checks for the configuration catalog generator."""
import tempfile
import unittest
from pathlib import Path

import generate_config_catalog as generator


class OverridesTest(unittest.TestCase):
    def test_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'overrides.json'
            path.write_text('{"settings": {"A": {"name": "x"}, "A": {"parent": "y"}}}',
                            encoding='utf-8')
            with self.assertRaisesRegex(ValueError, "duplicate key 'A'"):
                generator.load_overrides(path)

    def test_repository_overrides_load(self):
        data = generator.load_overrides(generator.OVERRIDES_JSON)
        self.assertEqual(data['settings']['NOXTLS_FEATURE_OCSP']['name'], 'OCSP Client')
        self.assertIn('dependencies_all', data['settings']['NOXTLS_FEATURE_OCSP'])


HEADER = """/* Feature Configuration (defaults) */
/* Mechanism. Prereq: none. */
#ifndef NOXTLS_SAMPLE_MODE
#define NOXTLS_SAMPLE_MODE (NOXTLS_SAMPLE_A ? 1 : \\
    (NOXTLS_SAMPLE_B ? 2 : \\
     3))
#endif

#ifndef NOXTLS_SAMPLE_NEXT
#define NOXTLS_SAMPLE_NEXT 7U
#endif
"""


class MultiLineDefaultTest(unittest.TestCase):
    def test_a_continued_define_is_kept_whole(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'noxtls_config.h'
            path.write_text(HEADER, encoding='utf-8')
            settings, _ = generator.parse_config_header(path)
        self.assertEqual(settings['NOXTLS_SAMPLE_MODE'].value,
                         '(NOXTLS_SAMPLE_A ? 1 : (NOXTLS_SAMPLE_B ? 2 : 3))')
        self.assertEqual(settings['NOXTLS_SAMPLE_MODE'].line, 4)
        # Line numbers still refer to the header file.
        self.assertEqual(settings['NOXTLS_SAMPLE_NEXT'].value, '7U')
        self.assertEqual(settings['NOXTLS_SAMPLE_NEXT'].line, 10)

    def test_no_default_of_the_header_is_cut(self):
        settings, _ = generator.parse_config_header(generator.CONFIG_H)
        for name, setting in settings.items():
            with self.subTest(setting=name):
                self.assertEqual(setting.value.count('('), setting.value.count(')'))


if __name__ == '__main__':
    unittest.main()
