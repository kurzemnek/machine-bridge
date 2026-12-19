from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('build_widget', ROOT / 'tools/build_widget.py')
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class WidgetPackageTests(unittest.TestCase):
    def test_deterministic_allowlist_without_preview_or_private_files(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / 'source'
            shutil.copytree(ROOT / 'widget', source)
            (source / 'private.env').write_text('THIS_MUST_NOT_SHIP')
            one, two = root / 'one/widget.zip', root / 'two/widget.zip'
            receipt = builder.build(one, source)
            builder.build(two, source)
            self.assertEqual(one.read_bytes(), two.read_bytes())
            self.assertEqual(receipt['sha256'], hashlib.sha256(one.read_bytes()).hexdigest())
            self.assertFalse(receipt['live_widget_accepted'])
            with zipfile.ZipFile(one) as archive:
                self.assertEqual(archive.namelist(), list(builder.FILES))
                self.assertNotIn(b'THIS_MUST_NOT_SHIP', archive.read('script.js'))
                self.assertTrue(all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in archive.infolist()))

    def test_private_material_in_shipped_code_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / 'source'
            shutil.copytree(ROOT / 'widget', source)
            with (source / 'script.js').open('a') as stream:
                stream.write('\nvar access_token = "forbidden";\n')
            target = root / 'widget.zip'
            with self.assertRaisesRegex(ValueError, 'private_material'):
                builder.build(target, source)
            self.assertFalse(target.exists())

    def test_hosted_mode_in_shipped_widget_rejected(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / 'source'
            shutil.copytree(ROOT / 'widget', source)
            with (source / 'script.js').open('a') as stream:
                stream.write('\nvar tok = "mbh_example";\n')
            target = root / 'widget.zip'
            with self.assertRaisesRegex(ValueError, 'hosted_mode_forbidden'):
                builder.build(target, source)
            self.assertFalse(target.exists())

    def test_old_widget_version_cannot_be_shipped_as_contrast_fix(self):
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch) / 'source'
            shutil.copytree(ROOT / 'widget', source)
            path = source / 'manifest.json'
            manifest = json.loads(path.read_text())
            manifest['widget']['version'] = '0.6.0-dev'
            path.write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'manifest_invalid'):
                builder.validate(source)

    def test_existing_archive_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / 'widget.zip'
            target.write_bytes(b'existing')
            with self.assertRaises(ValueError):
                builder.build(target)
            self.assertEqual(target.read_bytes(), b'existing')

    def test_symlink_image_and_bad_dimensions_are_rejected(self):
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch) / 'source'
            shutil.copytree(ROOT / 'widget', source)
            image = source / 'images/logo_min.png'
            image.unlink()
            image.symlink_to(source / 'images/logo_small.png')
            with self.assertRaisesRegex(ValueError, 'symlink'):
                builder.validate(source)
            image.unlink()
            shutil.copyfile(source / 'images/logo_small.png', image)
            with self.assertRaisesRegex(ValueError, 'dimensions'):
                builder.validate(source)

    def test_localization_mismatch_and_browser_fetch_are_rejected(self):
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch) / 'source'
            shutil.copytree(ROOT / 'widget', source)
            language = source / 'i18n/en.json'
            original = language.read_bytes()
            content = json.loads(original)
            del content['bridge']['request']
            language.write_text(json.dumps(content), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'localization_mismatch'):
                builder.validate(source)
            language.write_bytes(original)
            with (source / 'script.js').open('a') as stream:
                stream.write('\nfetch("https://example.invalid");\n')
            with self.assertRaisesRegex(ValueError, 'network_boundary'):
                builder.validate(source)

    @unittest.skipUnless(shutil.which('node'), 'Node is needed to verify actual AMD callbacks')
    def test_actual_amd_lifecycle_does_not_request_or_modify_settings_on_save(self):
        script = r'''
const fs = require('fs'), vm = require('vm');
let Constructor, calls = 0;
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), {
  define: (deps, factory) => { if (JSON.stringify(deps) !== '["jquery"]') throw Error('AMD dependencies'); Constructor = factory({}); },
  window: {clearInterval: () => {}}, document: {}, navigator: {}
});
const widget = new Constructor();
widget.$authorizedAjax = () => { calls++; throw Error('unexpected request'); };
widget.get_settings = () => { throw Error('settings read'); };
widget.set_settings = () => { throw Error('settings write'); };
for (const method of ['render', 'init', 'bind_actions', 'onSave', 'destroy']) {
  if (widget.callbacks[method]() !== true) throw Error(method);
}
if (calls) throw Error('unexpected network');
'''
        subprocess.run(['node', '-e', script, str(ROOT / 'widget/script.js')], check=True, capture_output=True)


if __name__ == '__main__':
    unittest.main()
