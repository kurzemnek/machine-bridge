"""Bounded amoCRM adapter. Source bodies and credentials never enter errors/logs.

The transport contract is documented in docs/AMOCRM.md. This module is POSIX-only
because refresh serialization uses flock. It does not implement a public OAuth
callback or distribute an integration's common secret.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .errors import BridgeError

TIMEOUT = 20
MAX_BODY = 8 * 1024 * 1024
MAX_PAGES = 1000
PAGE_SIZE = 250
MAX_GET_RETRIES = 2
MAX_TOTAL_BODY = 64 * 1024 * 1024
CURRENCIES = frozenset({"RUB", "USD", "EUR"})


def _origin(subdomain):
    if not isinstance(subdomain, str) or not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", subdomain
    ):
        raise BridgeError("amo_invalid_subdomain")
    return "https://" + subdomain + ".amocrm.ru"


def _credential(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 16384
            or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        raise BridgeError("amo_invalid_credentials")
    return value


def _configuration(client_id, redirect_uri):
    _credential(client_id)
    if not isinstance(redirect_uri, str) or len(redirect_uri) > 2048:
        raise BridgeError("amo_invalid_redirect_uri")
    try:
        parsed = urlsplit(redirect_uri)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.fragment
                or any(ord(c) < 33 for c in redirect_uri)):
            raise ValueError
        parsed.port
    except ValueError:
        raise BridgeError("amo_invalid_redirect_uri") from None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _stdlib_transport(method, url, headers, body, timeout, max_body):
    # Proxy environment variables are deliberately ignored to keep credentials
    # from being routed through an ambient proxy without an explicit decision.
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=body, headers=headers, method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        # OAuth and API problem bodies can contain personal data or credentials.
        # They are unnecessary for the safe public error and are never read.
        status = exc.code
        response_headers = dict(exc.headers)
        exc.close()
        return status, response_headers, b""
    with response:
        payload = response.read(max_body + 1)
        return response.status, dict(response.headers), payload


def _request(transport, method, url, headers, body=None):
    try:
        result = transport(method, url, headers, body, TIMEOUT, MAX_BODY)
        status, response_headers, payload = result
        if (type(status) is not int or not isinstance(response_headers, dict)
                or not isinstance(payload, bytes)):
            raise ValueError
        if len(payload) > MAX_BODY:
            raise BridgeError("amo_response_too_large")
        return status, response_headers, payload
    except BridgeError:
        raise
    except Exception:
        raise BridgeError("amo_network_error") from None


def _json(payload):
    try:
        value = json.loads(payload, parse_float=Decimal,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, dict):
            raise ValueError
        return value
    except (ValueError, UnicodeError, RecursionError):
        raise BridgeError("amo_invalid_response") from None


def _normalized_tokens(tokens):
    if not isinstance(tokens, dict):
        raise BridgeError("amo_invalid_tokens")
    try:
        access = _credential(tokens.get("access_token"))
        refresh = _credential(tokens.get("refresh_token"))
    except BridgeError:
        raise BridgeError("amo_invalid_tokens") from None
    normalized = {"access_token": access, "refresh_token": refresh}
    if "expires_at" in tokens:
        expiry = tokens["expires_at"]
        if type(expiry) is not int or expiry < 0:
            raise BridgeError("amo_invalid_tokens")
        normalized["expires_at"] = expiry
    elif "expires_in" in tokens:
        seconds = tokens["expires_in"]
        if type(seconds) is not int or not 1 <= seconds <= 366 * 86400:
            raise BridgeError("amo_invalid_tokens")
        normalized["expires_at"] = int(time.time()) + seconds
    if "refresh_pending" in tokens:
        if type(tokens["refresh_pending"]) is not bool:
            raise BridgeError("amo_invalid_tokens")
        if tokens["refresh_pending"]:
            normalized["refresh_pending"] = True
    return normalized


def _private_parent(path):
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink() or not path.parent.is_dir():
            raise OSError
        os.chmod(path.parent, 0o700)
    except OSError:
        raise BridgeError("amo_token_storage_error") from None


def save_tokens(path: Path, tokens: dict) -> None:
    """Atomically store a token pair; expires_in becomes local expires_at.

    This is a trusted setup operation, not an LLM tool. Refresh callers hold the
    separate lock for the complete read/exchange/write transaction.
    """
    normalized = _normalized_tokens(tokens)
    path = Path(path)
    _private_parent(path)
    temporary = None
    try:
        if path.is_symlink():
            raise OSError
        fd, temporary = tempfile.mkstemp(prefix=".tokens-", dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(normalized, stream, ensure_ascii=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        raise BridgeError("amo_token_storage_error") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _load_tokens(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                    or info.st_size > 65536):
                raise OSError
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise OSError
    except OSError:
        raise BridgeError("amo_token_storage_error") from None
    return _normalized_tokens(_json(raw))


@contextmanager
def _refresh_lock(path):
    _private_parent(path)
    lock_path = path.with_name(path.name + ".lock")
    descriptor = None
    try:
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError
        os.fchmod(descriptor, 0o600)
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise BridgeError("amo_refresh_busy")
                time.sleep(0.05)
        yield
    except OSError:
        raise BridgeError("amo_token_storage_error") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _token_exchange(origin, payload, transport):
    status, _, body = _request(
        transport, "POST", origin + "/oauth2/access_token",
        {"Content-Type": "application/json", "Accept": "application/json"},
        json.dumps(payload, separators=(",", ":")).encode("utf-8"),
    )
    if 300 <= status <= 399:
        raise BridgeError("amo_redirect_rejected")
    if status != 200:
        raise BridgeError("amo_authorization_failed")
    return _normalized_tokens(_json(body))


def exchange_code(subdomain: str, client_id: str, client_secret: str,
                  redirect_uri: str, code: str, *, transport=None) -> dict:
    """Trusted authorization-service primitive; never ship its secret to clients."""
    origin = _origin(subdomain)
    _configuration(client_id, redirect_uri)
    return _token_exchange(origin, {
        "client_id": client_id, "client_secret": _credential(client_secret),
        "grant_type": "authorization_code", "code": _credential(code),
        "redirect_uri": redirect_uri,
    }, transport or _stdlib_transport)


class AmoClient:
    def __init__(self, subdomain: str, client_id: str, redirect_uri: str,
                 token_path: Path, *, currency: str, transport=None):
        self.origin = _origin(subdomain)
        _configuration(client_id, redirect_uri)
        if not isinstance(currency, str) or currency not in CURRENCIES:
            raise BridgeError("amo_unsupported_currency")
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.token_path = Path(token_path)
        self.currency = currency
        self.transport = transport or _stdlib_transport
        self._received = 0

    def refresh(self) -> None:
        initial = _load_tokens(self.token_path)
        self._refresh(initial["access_token"], initial["refresh_token"])

    def _refresh(self, stale_access, stale_refresh=None):
        with _refresh_lock(self.token_path):
            tokens = _load_tokens(self.token_path)
            if (tokens["access_token"] != stale_access
                    or (stale_refresh is not None
                        and tokens["refresh_token"] != stale_refresh)):
                return  # A concurrent process already rotated the pair.
            if tokens.get("refresh_pending"):
                raise BridgeError("amo_reauthorization_required")
            # Persist before the one-use POST. Even a process crash leaves a
            # conservative reauthorization marker, preventing accidental replay.
            save_tokens(self.token_path, {**tokens, "refresh_pending": True})
            try:
                rotated = _token_exchange(self.origin, {
                    "client_id": self.client_id,
                    "grant_type": "refresh_token",
                    "refresh_token": tokens["refresh_token"],
                    "redirect_uri": self.redirect_uri,
                }, self.transport)
                if (rotated["refresh_token"] == tokens["refresh_token"]
                        or rotated["access_token"] == tokens["access_token"]):
                    raise BridgeError("amo_invalid_tokens")
                save_tokens(self.token_path, rotated)
            except BridgeError:
                # No source error bodies and no ambiguous POST retries. A new
                # trusted setup replaces this token file after reauthorization.
                raise BridgeError("amo_reauthorization_required") from None

    def _get(self, path):
        access = _load_tokens(self.token_path)["access_token"]
        auth_retried = False
        retries = 0
        while True:
            try:
                status, _, payload = _request(self.transport, "GET", self.origin + path,
                    {"Authorization": "Bearer " + access,
                     "Accept": "application/hal+json, application/json"})
            except BridgeError as error:
                if error.code != "amo_network_error" or retries >= MAX_GET_RETRIES:
                    raise
                time.sleep(0.25 * 2 ** retries)
                retries += 1
                continue
            if 300 <= status <= 399:
                raise BridgeError("amo_redirect_rejected")
            if status == 401:
                if auth_retried:
                    raise BridgeError("amo_authorization_failed")
                self._refresh(access)
                access = _load_tokens(self.token_path)["access_token"]
                auth_retried = True
                continue
            if status == 429 or 500 <= status <= 599:
                if retries < MAX_GET_RETRIES:
                    time.sleep(0.25 * 2 ** retries)
                    retries += 1
                    continue
                raise BridgeError("amo_temporarily_unavailable")
            if status == 204:
                return None
            if status != 200:
                raise BridgeError("amo_http_error")
            self._received += len(payload)
            if self._received > MAX_TOTAL_BODY:
                raise BridgeError("amo_snapshot_too_large")
            return _json(payload)

    def _collection(self, path, name):
        items = []
        for page in range(1, MAX_PAGES + 1):
            query = urlencode({"page": page, "limit": PAGE_SIZE})
            if name == "leads":
                query += "&order%5Bid%5D=asc"
            document = self._get(path + "?" + query)
            if document is None:
                return items
            embedded = document.get("_embedded")
            if not isinstance(embedded, dict) or not isinstance(embedded.get(name), list):
                raise BridgeError("amo_invalid_response")
            batch = embedded[name]
            if len(batch) > PAGE_SIZE or not all(isinstance(item, dict) for item in batch):
                raise BridgeError("amo_invalid_response")
            # Deduplication silently hides pagination changes; reject instead.
            page_number = document.get("_page", page)
            if type(page_number) is not int or page_number != page:
                raise BridgeError("amo_invalid_pagination")
            links = document.get("_links", {})
            if not isinstance(links, dict):
                raise BridgeError("amo_invalid_pagination")
            following = links.get("next")
            if following is not None:
                if not isinstance(following, dict) or not isinstance(following.get("href"), str):
                    raise BridgeError("amo_invalid_pagination")
                try:
                    url = urlsplit(following["href"])
                    if (url.scheme != "https" or url.netloc != urlsplit(self.origin).netloc
                            or url.path.rstrip("/") != path or url.fragment
                            or url.username or url.password
                            or parse_qs(url.query).get("page") != [str(page + 1)]):
                        raise ValueError
                except ValueError:
                    raise BridgeError("amo_invalid_pagination") from None
            items.extend(batch)
            if following is None:
                return items
            if not batch:
                raise BridgeError("amo_invalid_pagination")
        raise BridgeError("amo_page_limit")

    def fetch_snapshot(self) -> dict:
        self._received = 0
        account = self._get("/api/v4/account?with=datetime_settings")
        try:
            account_id = account["id"]
            tz = account["_embedded"]["datetime_settings"]["timezone"]
            if type(account_id) is not int or account_id <= 0:
                raise ValueError
            if not isinstance(tz, str) or len(tz) > 64:
                raise ValueError
            ZoneInfo(tz)
        except (TypeError, KeyError, ValueError, ZoneInfoNotFoundError):
            raise BridgeError("amo_invalid_account") from None
        pipelines = self._collection("/api/v4/leads/pipelines", "pipelines")
        leads = self._collection("/api/v4/leads", "leads")
        # Whitelist before handing the snapshot to the processor. The adapter
        # still temporarily receives all API fields, but keeps only required ones.
        try:
            clean_pipelines = [{"id": p["id"], "_embedded": {"statuses": [
                {key: s[key] for key in ("id", "sort")}
                for s in p["_embedded"]["statuses"]]}} for p in pipelines]
            clean_leads = [{key: lead[key] for key in (
                "id", "pipeline_id", "status_id", "created_at", "updated_at", "price")}
                | {"closed_at": lead.get("closed_at")}
                for lead in leads if lead.get("is_deleted") is not True]
        except (KeyError, TypeError):
            raise BridgeError("amo_invalid_response") from None
        return {
            "source": "amocrm", "complete": True,
            "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "account": {"id": account_id, "currency": self.currency, "timezone": tz},
            "pipelines": clean_pipelines, "leads": clean_leads,
        }
