"""Trusted worker pairing. Never exposed as an analyst tool.

The worker owns its claim proof. Only its hash reaches the service. A durable
attempt prevents replay of a consumed or ambiguously redeemed pairing code.
"""
import hashlib
import json
from pathlib import Path
import re
import secrets
from urllib.parse import parse_qs, urlsplit

from .amocrm import _request, _stdlib_transport
from .core import private_directory
from .errors import BridgeError
from .private_files import read_private_json, write_private_json
from .worker import _installed, _metadata

_CODE = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")


def redeem_invitation(state: Path, tenant: str, origin: str, code: str, currency: str,
                      *, transport=None) -> dict:
    from .setup_web import _auth_origin
    from .runtime import _configuration, _existing_private, _lock
    if (not isinstance(code, str) or not _CODE.fullmatch(code)
            or not isinstance(currency, str) or currency not in {'RUB', 'USD', 'EUR'}
            or _auth_origin(origin) is None):
        raise BridgeError('pairing_invalid_request')
    _existing_private(state, tenant)
    private = private_directory(state, tenant)
    with _lock(private):
        runtime = _configuration(private, tenant)
        if runtime is None or runtime['mode'] != 'live':
            raise BridgeError('setup_mode_mismatch')
        existing = _installed(private / 'worker.json') if (private / 'worker.json').exists() else None
        marker = private / 'pairing-attempt.json'
        fingerprint = hashlib.sha256(code.encode()).hexdigest()
        if marker.exists() and read_private_json(marker).get('code_sha256') == fingerprint:
            raise BridgeError('pairing_new_code_required')
        proof = secrets.token_urlsafe(32)
        write_private_json(marker, {'code_sha256': fingerprint})
        # No retry, including a failed or ambiguous HTTP response.
        try:
            status, _, raw = _request(transport or _stdlib_transport, 'POST', origin + '/pairing/redeem',
                {'Content-Type': 'application/json', 'Accept': 'application/json'},
                json.dumps({'code': code, 'challenge': hashlib.sha256(proof.encode()).hexdigest(),
                            'tenant': tenant, 'currency': currency}).encode())
            if status != 200 or len(raw) > 65536:
                raise ValueError
            def pairs(items):
                value = {}
                for k, v in items:
                    if k in value:
                        raise ValueError
                    value[k] = v
                return value
            value = json.loads(raw, object_pairs_hook=pairs)
            fields = {'version', 'installation_id', 'subdomain', 'tenant', 'currency',
                      'client_id', 'redirect_uri', 'service_origin', 'connect_url'}
            if (type(value) is not dict or set(value) != fields or type(value['version']) is not int
                    or value['version'] != 1 or value['tenant'] != tenant or value['currency'] != currency
                    or value['service_origin'] != origin or value['redirect_uri'] != origin + '/callback'
                    or not _CODE.fullmatch(value['installation_id'])):
                raise ValueError
            metadata = _metadata(value)
            if existing and any(existing[k] != metadata[k] for k in metadata):
                raise ValueError
            url = urlsplit(value['connect_url'])
            params = parse_qs(url.query, strict_parsing=True, keep_blank_values=True, max_num_fields=1)
            if (url.scheme + '://' + url.netloc != origin or url.path != '/connect' or url.fragment
                    or set(params) != {'ticket'} or len(params['ticket']) != 1
                    or not _CODE.fullmatch(params['ticket'][0])):
                raise ValueError
            write_private_json(private / 'invitation.json', {**value, 'proof': proof})
        except (BridgeError, ValueError, KeyError, TypeError, UnicodeError, RecursionError):
            raise BridgeError('pairing_new_code_required') from None
        return {'ok': True, 'account': metadata['subdomain'] + '.amocrm.ru', 'currency': currency}
