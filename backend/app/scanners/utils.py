import asyncio
import ipaddress
import logging
import os
import re
import socket
import urllib.parse

logger = logging.getLogger(__name__)


def strip_ansi(text: str) -> str:
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)


def normalize_target(raw: str) -> str:
    """Normalize a target to a bare lowercase hostname/IP — strips scheme,
    port, path, and a trailing dot — so "example.com", "EXAMPLE.com:8080",
    "example.com/path", and "example.com." all resolve to the same literal
    value across every scanner instead of being treated as different targets."""
    raw = raw.strip()
    try:
        return str(ipaddress.ip_address(raw))  # a bare IPv4/IPv6 literal such as "::1"
    except ValueError:
        pass
    parsed = urllib.parse.urlparse(raw if "//" in raw else f"http://{raw}")
    host = parsed.hostname or raw.split("/", 1)[0].split(":", 1)[0]
    return host.rstrip(".").lower()


class TargetRejected(ValueError):
    """A scan target that must not be scanned. `reason` is a stable code
    (blocked_address, unresolvable, invalid, out_of_scope) so callers can
    count rejections by cause instead of parsing the message."""

    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.reason = reason


# Everything that is not a public unicast address: RFC 1918, loopback,
# link-local (169.254.169.254 AWS/GCP/Azure metadata), CGNAT 100.64.0.0/10
# (Alibaba 100.100.100.200), 192.0.0.0/24 (Oracle 192.0.0.192), "this host"
# 0.0.0.0/8, documentation/benchmark, multicast and reserved space. IPv6: ::/8
# also covers ::, ::1 and every IPv4-mapped (::ffff:a.b.c.d) form, which is
# refused wholesale; the NAT64/6to4/Teredo transition prefixes embed IPv4
# addresses and are refused too; fc00::/7 covers AWS's fd00:ec2::254.
# Listed explicitly because ipaddress.is_global differs between Python patch
# releases (192.0.0.0/24 in particular); `not is_global` below only adds to it.
_BLOCKED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
    "::/8", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
    "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
))


def is_internal_ip(ip_str: str) -> bool:
    """True if the address is not a public unicast one (see _BLOCKED_NETWORKS).
    Unparsable input is False: this also feeds informational flags."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%")[0])  # drop an IPv6 zone id
    except ValueError:
        return False
    return not ip.is_global or any(ip in net for net in _BLOCKED_NETWORKS)


def parse_ip_literal(host: str):
    """The ip_address for a canonical IPv4/IPv6 literal, None for a name.
    Raises TargetRejected for numeric spellings that parse differently in
    different tools (127.1, 0x7f.1, 0177.0.0.1, 2130706433): getaddrinfo reads
    them as 127.0.0.1, so a check on the string would disagree with the scan."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if re.fullmatch(r"[0-9]+|0[xX][0-9a-fA-F]*", host.rsplit(".", 1)[-1]):
        raise TargetRejected(
            f"'{host}' is not a canonical IP address; use dotted-quad IPv4 or standard IPv6",
            "invalid",
        )
    return None


# One DNS label: letters, digits, hyphen and underscore, 1-63 characters, no
# leading or trailing hyphen. A name that starts with "-" would reach a
# scanner's argv as an option (audit AS-7); libc's resolver happens to refuse
# those names today, so this makes the guarantee ours instead of the libc's.
_LABEL = re.compile(r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)")


def is_valid_hostname(host: str) -> bool:
    return 0 < len(host) <= 253 and all(_LABEL.fullmatch(label) for label in host.split("."))


def blocked_address(host: str, resolve: bool = True) -> str | None:
    """The first blocked address `host` is, or resolves to; None if every one
    is public. Resolves all A and AAAA records through the system resolver and
    rejects on any single blocked record, so a name with one good and one bad
    record fails. Raises TargetRejected when it cannot give a verdict.

    resolve=False judges only what needs no DNS (an IP literal, the shape of a
    hostname) and lets a well-formed name through: the API's request model uses it,
    because getaddrinfo blocks, and the route then resolves in a worker thread (N-8)."""
    if not host.isascii():
        raise TargetRejected("hostname must be ASCII; use the punycode form", "invalid")
    ip = parse_ip_literal(host)
    if ip is not None:
        addresses = [str(ip)]
    else:
        if not is_valid_hostname(host):
            raise TargetRejected(f"'{host}' is not a valid hostname", "invalid")
        if not resolve:
            return None
        try:
            addresses = list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(host, None)))
        except (socket.gaierror, UnicodeError) as e:
            raise TargetRejected(f"Could not resolve target hostname: {host}", "unresolvable") from e
        if not addresses:
            raise TargetRejected(f"Could not resolve target hostname: {host}", "unresolvable")
    for address in addresses:
        try:
            ipaddress.ip_address(address.split("%")[0])
        except ValueError:
            return address  # an address we cannot parse is never trusted
        if is_internal_ip(address):
            return address
    return None


def parse_version_tuple(v: str):
    """Parses a leading "N", "N.N", or "N.N.N" from a version string into a
    comparable tuple. Returns None if nothing numeric could be parsed."""
    if not v:
        return None
    m = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", v)
    if not m:
        return None
    return tuple(int(g) for g in m.groups() if g is not None)


def is_outdated(version: str, min_secure_version: str) -> bool | None:
    """True/False when both versions could be parsed and compared, None when
    there's not enough information — never guessed."""
    if not version or not min_secure_version:
        return None
    observed = parse_version_tuple(version)
    floor = parse_version_tuple(min_secure_version)
    if observed is None or floor is None:
        return None
    return observed < floor


# Each of stdout and stderr keeps at most this much; the rest is read and thrown away so
# the child never blocks on a full pipe but the worker's memory stays bounded (audit N-8).
MAX_OUTPUT_BYTES = 64 * 1024 * 1024


async def _drain(stream: asyncio.StreamReader, sink: list[bytes], overflow: list[bool]) -> None:
    kept = 0
    while chunk := await stream.read(65536):
        if kept + len(chunk) <= MAX_OUTPUT_BYTES:
            sink.append(chunk)
            kept += len(chunk)
        else:
            overflow[0] = True


async def run_subprocess(command: list[str], timeout: int = 300, input_bytes: bytes | None = None):
    """Run a subprocess and classify the outcome so callers can distinguish
    binary-not-found, timeout, non-zero exit, and success as separate cases
    instead of collapsing them all into an empty result list.

    Returns (stdout: str, stderr: str, status: dict) where status is
    {"status": "success" | "failed" | "timeout" | "no_binary", "detail": str | None}.
    Output is read as it streams, so on "timeout" stdout/stderr hold whatever
    the process wrote before it was killed (callers may use it as partial).
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE if input_bytes is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        return "", "", {"status": "no_binary", "detail": f"{os.path.basename(command[0])} not found"}
    except PermissionError:
        # e.g. nmap carries a CAP_NET_RAW file capability the container was not
        # given (docker-compose.yml cap_add), so the kernel refuses to exec it.
        return "", "", {"status": "failed",
                        "detail": f"{os.path.basename(command[0])}: not permitted to run (missing container capability?)"}

    out, err, overflow = [], [], [False]
    readers = asyncio.gather(_drain(proc.stdout, out, overflow), _drain(proc.stderr, err, overflow))
    timed_out = False
    try:
        async with asyncio.timeout(timeout):
            if input_bytes is not None:
                try:
                    proc.stdin.write(input_bytes)
                    await proc.stdin.drain()
                    proc.stdin.close()
                except (BrokenPipeError, ConnectionResetError):
                    pass  # child exited without reading stdin, as communicate() tolerated
            await proc.wait()
    except TimeoutError:
        timed_out = True
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()
    # The pipes hit EOF once the process is gone; the bound only guards against
    # a grandchild that inherited them and keeps them open.
    try:
        async with asyncio.timeout(10):
            await readers
    except TimeoutError:
        readers.cancel()

    stdout = strip_ansi(b"".join(out).decode('utf-8', errors='replace'))
    stderr = strip_ansi(b"".join(err).decode('utf-8', errors='replace'))

    if timed_out:
        return stdout, stderr, {"status": "timeout", "detail": f"exceeded {timeout}s"}

    if overflow[0]:
        # What was kept is the start of the output; it may end mid-record, so it is a failure, not a success.
        logger.warning("%s wrote more than %d bytes; the rest was discarded", os.path.basename(command[0]), MAX_OUTPUT_BYTES)
        return stdout, stderr, {"status": "failed", "detail": "output exceeded the size limit"}

    if proc.returncode != 0:
        # The tool's own stderr can hold paths and fragments of what it read
        # from the target. It goes to the log, trimmed; the stage detail the API
        # serves says only that it failed.
        logger.warning("%s exited with code %s: %s", os.path.basename(command[0]), proc.returncode, stderr.strip()[:300])
        return stdout, stderr, {"status": "failed", "detail": f"exit code {proc.returncode}"}

    return stdout, stderr, {"status": "success", "detail": None}
