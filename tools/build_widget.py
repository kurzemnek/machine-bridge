#!/usr/bin/env python3
"""Validate and build the private widget pilot; never reads credentials."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import zipfile


ROOT = Path(__file__).resolve().parents[1]
FILES = (
    'manifest.json', 'script.js', 'style.css', 'i18n/ru.json', 'i18n/en.json',
    'images/logo_main.png', 'images/logo_small.png', 'images/logo.png',
    'images/logo_medium.png', 'images/logo_min.png', 'images/tour.png',
)
SIZES = {
    'images/logo_main.png': (400, 272), 'images/logo_small.png': (108, 108),
    'images/logo.png': (130, 100), 'images/logo_medium.png': (240, 84),
    'images/logo_min.png': (84, 84),
}


def _keys(value: dict, prefix: str = '') -> set[str]:
    result = set()
    for key, item in value.items():
        path = f'{prefix}.{key}' if prefix else key
        if isinstance(item, dict):
            result.update(_keys(item, path))
        elif isinstance(item, str) and item:
            result.add(path)
        else:
            raise ValueError('widget_localization_invalid')
    return result


def validate(source: Path) -> dict[str, bytes]:
    payload = {}
    for name in FILES:
        path = source / name
        if any(part.is_symlink() for part in (path, *path.parents)):
            raise ValueError('widget_source_symlink')
        if not path.is_file():
            raise ValueError(f'widget_file_missing:{name}')
        data = path.read_bytes()
        if not data or len(data) > (300_000 if name.endswith('.png') else 100_000):
            raise ValueError(f'widget_file_size_invalid:{name}')
        if name.endswith(('.json', '.js', '.css')):
            text = data.decode('utf-8')
            if text.startswith('\ufeff') or '\r' in text:
                raise ValueError('widget_text_encoding_invalid')
            if re.search(r'client_secret|access_token|refresh_token|localStorage|sessionStorage', text):
                raise ValueError('widget_private_material_forbidden')
            if re.search(r'mbh_|grant_token|hosted_token|mbw-hosted', text):
                raise ValueError('widget_hosted_mode_forbidden')
        elif name.endswith('.png'):
            if len(data) < 24 or data[:8] != b'\x89PNG\r\n\x1a\n' or data[12:16] != b'IHDR':
                raise ValueError('widget_image_invalid')
            width, height = struct.unpack('>II', data[16:24])
            if name in SIZES and (width, height) != SIZES[name]:
                raise ValueError('widget_logo_dimensions_invalid')
            if min(width, height) < 1 or max(width, height) > 4096:
                raise ValueError('widget_image_dimensions_invalid')
        payload[name] = data
    manifest = json.loads(payload['manifest.json'])
    widget = manifest['widget']
    if (widget.get('version') != '0.6.3' or widget.get('interface_version') != 2
            or widget.get('locale') != ['ru', 'en'] or widget.get('installation') is not True
            or manifest.get('locations') != ['settings']
            or manifest.get('tour', {}).get('is_tour') is not True
            or 'secret_key' in widget or 'code' in widget):
        raise ValueError('widget_manifest_invalid')
    dictionaries = [json.loads(payload[f'i18n/{lang}.json']) for lang in widget['locale']]
    keysets = [_keys(value) for value in dictionaries]
    if keysets[0] != keysets[1]:
        raise ValueError('widget_localization_mismatch')
    for key in ('name', 'description', 'short_description'):
        if widget.get(key) not in keysets[0]:
            raise ValueError('widget_manifest_localization_missing')
    tour = manifest['tour']
    if (tour.get('tour_description') not in keysets[0]
            or tour.get('tour_images') != {'ru': ['/images/tour.png'], 'en': ['/images/tour.png']}):
        raise ValueError('widget_tour_invalid')
    script = payload['script.js'].decode('utf-8')
    if "https://amo.kurzemnek.ru/widget/pairing" not in script:
        raise ValueError('widget_endpoint_invalid')
    if re.search(r'\bfetch\s*\(|\bXMLHttpRequest\b|console\.|https?://(?:localhost|127\.)', script):
        raise ValueError('widget_network_boundary_invalid')
    return payload


def build(output: Path, source: Path | None = None) -> dict:
    if output.name != 'widget.zip':
        raise ValueError('widget_archive_must_be_named_widget_zip')
    payload = validate(source or ROOT / 'widget')
    if output.exists():
        raise ValueError('widget_output_exists')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_STORED) as archive:
            for name in FILES:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, payload[name])
    data = output.read_bytes()
    return {
        'ok': True, 'artifact': str(output.resolve()), 'sha256': hashlib.sha256(data).hexdigest(),
        'bytes': len(data), 'version': '0.6.3', 'files': list(FILES),
        'acceptance': 'archive-validation-only', 'live_widget_accepted': False,
        'marketplace_submitted': False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path, help='New archive path ending in widget.zip')
    args = parser.parse_args()
    try:
        result = build(args.output)
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        reason = str(exc)
        print(json.dumps({'ok': False, 'error': 'widget_build_failed',
                          'reason': reason if reason.startswith('widget_') else 'invalid_widget_source'}))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
