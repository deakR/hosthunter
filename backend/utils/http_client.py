import os
import threading
from urllib.parse import urljoin, urlparse

import requests
import urllib3.util.connection as urllib3_connection
from utils.network import ensure_public_destination

REQUEST_TIMEOUT = 5
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = int(os.getenv("HOSTHUNTER_MAX_RESPONSE_BYTES", str(2 * 1024 * 1024)))
REQUEST_HEADERS = {
    "User-Agent": "HostHunter/1.0 (+https://github.com/biren16/hosthunter)"
}

_pinned_destination = threading.local()
_current_create_connection = urllib3_connection.create_connection
_original_create_connection = getattr(
    _current_create_connection,
    "_original_create_connection",
    _current_create_connection,
)


def _pinned_create_connection(address, *args, **kwargs):
    pin = getattr(_pinned_destination, "target", None)
    if pin is not None:
        expected_hosts, pinned_ip = pin
        host, port = address
        if host.strip("[]").lower() in expected_hosts:
            address = (pinned_ip, port)
    return _original_create_connection(address, *args, **kwargs)


_pinned_create_connection._original_create_connection = _original_create_connection
urllib3_connection.create_connection = _pinned_create_connection


def _sort_ipv4_first(ips):
    return sorted(ips, key=lambda ip: (":" in ip, ip))


def _expected_hosts(hostname):
    normalized = hostname.strip("[]").lower()
    hosts = {normalized}
    try:
        hosts.add(normalized.encode("idna").decode("ascii").lower())
    except UnicodeError:
        pass
    return hosts


def _read_bounded(response, max_bytes):
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError:
            declared = None
        if declared is not None and declared > max_bytes:
            response.close()
            raise ConnectionError("Response exceeded maximum allowed size.")

    if isinstance(response._content, bytes):
        if len(response._content) > max_bytes:
            response.close()
            raise ConnectionError("Response exceeded maximum allowed size.")
        response._content_consumed = True
        return response

    chunks = []
    total = 0
    try:
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise ConnectionError("Response exceeded maximum allowed size.")
            chunks.append(chunk)
    finally:
        response.close()

    response._content = b"".join(chunks)
    response._content_consumed = True
    return response


def get_with_checked_redirects(url, initial_public_ips=None):
    # Follow redirects manually so every hop is checked, not just the first.
    # A public site must not be able to redirect the scanner to a private,
    # loopback, link-local or cloud-metadata address.
    for hop in range(MAX_REDIRECTS + 1):
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ConnectionError("Redirect target uses an unsupported URL.")

        if hop == 0 and initial_public_ips:
            public_ips = _sort_ipv4_first(initial_public_ips)
        else:
            resolved = ensure_public_destination(parsed.hostname)
            public_ips = _sort_ipv4_first(resolved) if resolved else []

        pinned_ip = public_ips[0] if public_ips else None
        if pinned_ip is not None:
            _pinned_destination.target = (_expected_hosts(parsed.hostname), pinned_ip)
        try:
            response = requests.get(
                url,
                headers=REQUEST_HEADERS,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
            )
        finally:
            _pinned_destination.target = None

        if not response.is_redirect:
            if isinstance(response, requests.Response):
                _read_bounded(response, MAX_RESPONSE_BYTES)
            return response

        url = urljoin(url, response.headers["location"])
        response.close()

    raise requests.TooManyRedirects(f"Exceeded {MAX_REDIRECTS} redirects.")


def fetch_http(domain, public_ips=None):
    if not public_ips:
        public_ips = ensure_public_destination(domain)

    for scheme in ("https", "http"):

        try:
            response = get_with_checked_redirects(
                f"{scheme}://{domain}",
                initial_public_ips=public_ips,
            )

            return {
                "response" : response,
                "requested_url" : f"{scheme}://{domain}",
            }

        # Only these errors indicate HTTPS could not be established.
        # In that case, try HTTP before giving up.
        except (
            requests.exceptions.SSLError,
            requests.ConnectionError,
            requests.Timeout,
        ):
            continue

    raise requests.ConnectionError(
        f"Unable to connect to '{domain}' using HTTP or HTTPS."
    )
