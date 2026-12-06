import asyncio
import ipaddress
import re
import urllib.parse

def strip_ansi(text: str) -> str:
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)


def normalize_target(raw: str) -> str:
    """Normalize a target to a bare lowercase hostname/IP — strips scheme,
    port, path, and a trailing dot — so "example.com", "EXAMPLE.com:8080",
    "example.com/path", and "example.com." all resolve to the same literal
    value across every scanner instead of being treated as different targets."""
    raw = raw.strip()
    parsed = urllib.parse.urlparse(raw if "//" in raw else f"http://{raw}")
    host = parsed.hostname or raw.split("/", 1)[0].split(":", 1)[0]
    return host.rstrip(".").lower()


def is_internal_ip(ip_str: str) -> bool:
    """True if the given IP is loopback, link-local, private, multicast,
    reserved, or unspecified — i.e. not a routable public address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip.is_loopback
        or ip.is_link_local  # covers the 169.254.169.254 cloud metadata address
        or ip.is_private
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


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


async def _drain(stream: asyncio.StreamReader, sink: list[bytes]) -> None:
    while chunk := await stream.read(65536):
        sink.append(chunk)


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
        return "", "", {"status": "no_binary", "detail": f"{command[0]} not found"}
    except PermissionError:
        # e.g. nmap carries a CAP_NET_RAW file capability the container was not
        # given (docker-compose.yml cap_add), so the kernel refuses to exec it.
        return "", "", {"status": "failed",
                        "detail": f"{command[0]}: not permitted to run (missing container capability?)"}

    out, err = [], []
    readers = asyncio.gather(_drain(proc.stdout, out), _drain(proc.stderr, err))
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

    if proc.returncode != 0:
        detail = stderr.strip()[:500] or f"exit code {proc.returncode}"
        return stdout, stderr, {"status": "failed", "detail": detail}

    return stdout, stderr, {"status": "success", "detail": None}
