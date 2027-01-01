# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Regression checks for Zephyr Kconfig scalar configuration generation."""
import re
import unittest
import xml.etree.ElementTree as ET
import generate_kconfig as generator


class ScalarConfigurationTest(unittest.TestCase):
    def test_initializer_lists_and_enum_constants_are_not_settings(self):
        settings = generator.collect_all_settings(ET.parse(generator.CATALOG_XML).getroot())
        ids = {item.id for item in settings}
        for name in ('NOXTLS_MEM_BUCKET_COUNTS', 'NOXTLS_MEM_BUCKET_SIZES',
                     'NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY',
                     'NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS',
                     'NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID'):
            self.assertNotIn(name, ids)

    def test_all_scalar_integer_defaults_are_valid(self):
        settings = generator.collect_all_settings(ET.parse(generator.CATALOG_XML).getroot())
        for item in settings:
            if item.type == 'integer':
                with self.subTest(setting=item.id):
                    self.assertTrue(generator.parse_int_default(item.default).isdigit())

    def test_enum_options_offer_their_constants_and_nothing_else(self):
        root = ET.parse(generator.CATALOG_XML).getroot()
        types = {item.id: item.type for item in generator.collect_all_settings(root)}
        text = generator.generate_kconfig(root, 'test')
        header = (generator.NOXTLS_ROOT / 'noxtls_config.h').read_text(encoding='utf-8')
        for name in ('NOXTLS_DRBG_DEFAULT_MECHANISM', 'NOXTLS_ECDSA_NONCE_MODE'):
            with self.subTest(setting=name):
                self.assertEqual(types.get(name), 'enum')
                enum = generator.ENUM_SETTINGS[name]
                values = []
                for constant, value in enum.constants:
                    defined = re.search(r'^#define\s+' + constant + r'\s+(\d+)U?\s*$', header, re.MULTILINE)
                    self.assertIsNotNone(defined, constant)
                    self.assertEqual(int(defined.group(1)), value, constant)
                    values.append(value)
                block = text.split('config ' + name + '\n', 1)[1].split('\thelp', 1)[0]
                self.assertIn('range %d %d' % (min(values), max(values)), block)
                defaults = re.findall(r'default (\S+)(?: if (\S+))?', block)
                self.assertEqual([int(v) for v, _ in defaults], [v for v, _ in enum.defaults])
                self.assertLessEqual({int(v) for v, _ in defaults}, set(values))
                # The last default is unconditional, so the symbol is never empty.
                self.assertEqual(defaults[-1][1], '')
                self.assertNotIn('config ' + enum.constants[0][0] + '\n', text)

    def test_static_allocator_mode_remains_configurable(self):
        text = generator.generate_kconfig(ET.parse(generator.CATALOG_XML).getroot(), 'test')
        self.assertIn('config NOXTLS_STATIC_ALLOCATOR_MODE\n', text)
        self.assertIn('range 0 2', text)
        self.assertEqual(generator.parse_int_default('NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID'), '2')

    def test_cc13xx_acceleration_controls_the_built_provider(self):
        settings = generator.collect_all_settings(ET.parse(generator.CATALOG_XML).getroot())
        text = generator.generate_cmake(settings, 'zephyr', 'test')
        for suffix in ('HW_ACCEL', 'AES_ACCEL', 'P256_ACCEL', 'X25519_ACCEL'):
            name = 'NOXTLS_FEATURE_CC13XX_' + suffix
            with self.subTest(feature=name):
                self.assertIn(name, {item.id for item in settings})
                self.assertIn('noxtls_zephyr_map_bool(CONFIG_' + name +
                              ' ' + name.replace('NOXTLS_', 'NOXTLS_CFG_', 1) + ')', text)
                self.assertNotIn('zephyr_compile_definitions(' + name + '=', text)

    def test_aes_rom_tables_defaults_for_non_thumb2_targets(self):
        root = ET.parse(generator.CATALOG_XML).getroot()
        zephyr_text = generator.generate_kconfig(root, 'test', 'zephyr')
        esp_text = generator.generate_kconfig(root, 'test', 'esp-idf')
        z_block = zephyr_text.split('config NOXTLS_AES_ROM_TABLES\n', 1)[1].split('\thelp', 1)[0]
        e_block = esp_text.split('config NOXTLS_AES_ROM_TABLES\n', 1)[1].split('\thelp', 1)[0]
        self.assertIn('default n if ARM && CPU_CORTEX_M && !CPU_CORTEX_M0 && !CPU_CORTEX_M0PLUS', z_block)
        self.assertIn('\tdefault y\n', z_block)
        self.assertNotIn('default n', e_block)
        self.assertIn('\tdefault y\n', e_block)

    def test_mldsa_sign_cache_is_integer_range_0_to_2(self):
        root = ET.parse(generator.CATALOG_XML).getroot()
        text = generator.generate_kconfig(root, 'test', 'zephyr')
        block = text.split('config NOXTLS_MLDSA_SIGN_CACHE\n', 1)[1].split('\thelp', 1)[0]
        self.assertIn('\tint "', block)
        self.assertIn('\tdefault 0\n', block)
        self.assertIn('\trange 0 2\n', block)


if __name__ == '__main__':
    unittest.main()
