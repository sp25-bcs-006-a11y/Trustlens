"""Download a published extension package by ID and check it is the package for that ID.

The package comes from Google's own extension update service (the same address
Chrome uses to install extensions), over HTTPS, with redirects limited to Google
hosts and a size cap. It is only ever read as a zip, never run.

Authenticity check: a Chrome extension ID is derived from the publisher's public
key (SHA-256 of the key, first 16 bytes, written with letters a-p). We confirm the
package's embedded key hashes to the ID that was asked for. This proves the
package matches the ID; it does not verify the signature itself (that needs
cryptographic libraries not bundled here) and says nothing about whether the
publisher is trustworthy: use the store reputation check for that.
"""

import hashlib
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from extension_scanner import MAX_PACKAGE_BYTES

UPDATE_HOST = "clients2.google.com"
ALLOWED_SUFFIXES = (".googleusercontent.com", ".gvt1.com")
ALLOWED_HOSTS = {UPDATE_HOST, "clients2.googleusercontent.com"}
TIMEOUT = 12
PRODVERSION = "126.0.0.0"


class FetchError(Exception):
    """Safe-to-show failure."""


def _host_ok(host):
    host = (host or "").lower()
    return host in ALLOWED_HOSTS or host.endswith(ALLOWED_SUFFIXES)


class _GoogleOnlyRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(urljoin(req.full_url, newurl))
        if target.scheme != "https" or not _host_ok(target.hostname):
            raise URLError("redirect outside Google's extension service")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_url(extension_id):
    inner = quote(f"id={extension_id}&installsource=ondemand&uc", safe="")
    return (f"https://{UPDATE_HOST}/service/update2/crx?response=redirect&acceptformat=crx2,crx3"
            f"&prodversion={PRODVERSION}&x={inner}")


def fetch_crx(extension_id):
    request = Request(download_url(extension_id), headers={"User-Agent": "ExtensionGuard/1.0"})
    try:
        with build_opener(_GoogleOnlyRedirect()).open(request, timeout=TIMEOUT) as response:
            status = response.status
            blob = response.read(MAX_PACKAGE_BYTES + 1)
    except HTTPError as exc:
        if exc.code in (204, 404):
            raise FetchError(_NOT_AVAILABLE) from exc
        raise FetchError(f"Google's extension service answered with an error ({exc.code}).") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise FetchError("Google's extension service could not be reached.") from exc
    if status == 204 or not blob:
        raise FetchError(_NOT_AVAILABLE)
    if len(blob) > MAX_PACKAGE_BYTES:
        raise FetchError("The extension package is larger than 8 MB, so it was not scanned.")
    return blob


_NOT_AVAILABLE = ("No package is published for that ID. It may be removed, unpublished, not from the Chrome Web Store "
                  "or mistyped. Upload its files instead if you have them.")


# ------------------------------------------------------------ CRX identity

def id_from_key(public_key_der):
    digest = hashlib.sha256(public_key_der).digest()[:16]
    return "".join(chr(ord("a") + int(nibble, 16)) for nibble in digest.hex())


def _varint(data, pos):
    shift = value = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            break
    raise ValueError("bad varint")


def _fields(data):
    pos, out = 0, []
    while pos < len(data):
        tag, pos = _varint(data, pos)
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            value, pos = _varint(data, pos)
        elif wire == 2:
            length, pos = _varint(data, pos)
            if pos + length > len(data):
                raise ValueError("truncated")
            value, pos = data[pos:pos + length], pos + length
        elif wire == 1:
            value, pos = data[pos:pos + 8], pos + 8
        elif wire == 5:
            value, pos = data[pos:pos + 4], pos + 4
        else:
            raise ValueError("unsupported wire type")
        out.append((number, value))
    return out


def crx_identity(blob, expected_id):
    """Return {format, key_matches_id, package_id, note}. Never raises."""
    info = {"format": "unknown", "key_matches_id": None, "package_id": None, "note": ""}
    try:
        if blob[:4] != b"Cr24":
            info["note"] = "The package is a plain zip with no signature header, so its ID could not be verified."
            info["format"] = "zip"
            return info
        version = int.from_bytes(blob[4:8], "little")
        if version == 2:
            key_len = int.from_bytes(blob[8:12], "little")
            key = blob[16:16 + key_len]
            info["format"] = "crx2"
            info["package_id"] = id_from_key(key)
            info["key_matches_id"] = info["package_id"] == expected_id
        elif version == 3:
            header = blob[12:12 + int.from_bytes(blob[8:12], "little")]
            info["format"] = "crx3"
            keys, crx_id = [], None
            for number, value in _fields(header):
                if number in (2, 3) and isinstance(value, bytes):
                    keys += [v for n, v in _fields(value) if n == 1 and isinstance(v, bytes)]
                elif number == 10000 and isinstance(value, bytes):
                    ids = [v for n, v in _fields(value) if n == 1 and isinstance(v, bytes)]
                    crx_id = ids[0] if ids else None
            if crx_id is not None:
                info["package_id"] = "".join(chr(ord("a") + int(n, 16)) for n in crx_id.hex())
            info["key_matches_id"] = bool(
                info["package_id"] == expected_id and any(id_from_key(k) == expected_id for k in keys))
        else:
            info["note"] = "Unsupported package version."
            return info
        info["note"] = ("The package's embedded key matches this extension ID." if info["key_matches_id"]
                        else "The package's embedded key does NOT match the ID you asked for.")
    except (ValueError, IndexError):
        info["note"] = "The package header could not be read."
    return info
