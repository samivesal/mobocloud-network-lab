"""Bounded comparison tests to independent HTTPS speed-test endpoints."""
from dataclasses import dataclass
from math import ceil
from statistics import median

from .runner import Failure


MIB = 1024 * 1024
PING_SAMPLES = 3
TRANSFER_SAMPLES = 3
PING_TIMEOUT = 15
TRANSFER_TIMEOUT = 45
CONNECT_TIMEOUT = 15


@dataclass(frozen=True)
class Destination:
    id: str
    name: str
    download_url: str
    upload_url: str
    download_unit: str = "mib"


DESTINATIONS = (
    Destination(
        id="librespeed_amsterdam",
        name="LibreSpeed · Amsterdam (Clouvider)",
        download_url="https://ams.speedtest.clouvider.net/backend/garbage.php",
        upload_url="https://ams.speedtest.clouvider.net/backend/empty.php",
    ),
    Destination(
        id="librespeed_chicago",
        name="LibreSpeed · Chicago (Sharktech)",
        download_url="https://chispeed.sharktech.net/backend/garbage.php",
        upload_url="https://chispeed.sharktech.net/backend/empty.php",
    ),
)


def download_request(destination, requested_bytes):
    """Return the URL and exact byte count for a destination's download API."""
    if requested_bytes < 1:
        raise ValueError("invalid_size")
    if destination.download_unit == "mib":
        size_mib = max(4, ceil(requested_bytes / MIB))
        return f"{destination.download_url}?ckSize={size_mib}", size_mib * MIB
    if destination.download_unit == "bytes":
        return f"{destination.download_url}?bytes={requested_bytes}", requested_bytes
    raise ValueError("unsupported_download_unit")


def _call(measure, url, port, kind, size, cap, cancelled, timeout):
    if cancelled():
        raise Failure("cancelled")
    try:
        if kind == "ping":
            return measure(url, port, cancelled=cancelled, timeout=timeout,
                           connect_timeout=CONNECT_TIMEOUT)
        return measure(url, port, kind, size, cap, cancelled=cancelled,
                       timeout=timeout, connect_timeout=CONNECT_TIMEOUT)
    except Failure as exc:
        if str(exc) == "cancelled":
            raise
        return {"ok": False, "error": str(exc)}


def _speed_samples(measure, port, destination, kind, size, cap, cancelled):
    if kind == "download":
        url, expected = download_request(destination, size)
        size = cap = expected
        byte_key = "rx"
    else:
        url = destination.upload_url
        byte_key = "tx"
    rates = []
    errors = []
    for _ in range(TRANSFER_SAMPLES):
        result = _call(measure, url, port, kind, size, cap, cancelled,
                       TRANSFER_TIMEOUT)
        elapsed = result.get("transfer_ms")
        transferred = result.get(byte_key, 0)
        if result.get("ok") and elapsed and transferred:
            rates.append(transferred * 8 / (elapsed * 1000))
        else:
            errors.append(result.get("error") or "measurement_failed")
    return {
        "mbps": median(rates) if rates else None,
        "samples_ok": len(rates),
        "samples_total": TRANSFER_SAMPLES,
        "error": None if rates else errors[-1],
    }


def benchmark_destination(measure, port, destination, download_bytes, upload_bytes,
                          cancelled):
    """Measure one endpoint through the supplied existing SOCKS proxy."""
    pings = []
    ping_errors = []
    for _ in range(PING_SAMPLES):
        result = _call(measure, destination.upload_url, port, "ping", 0, 0,
                       cancelled, PING_TIMEOUT)
        if result.get("ok") and result.get("response_ms") is not None:
            pings.append(result["response_ms"])
        else:
            ping_errors.append(result.get("error") or "measurement_failed")
    download = _speed_samples(measure, port, destination, "download",
                              download_bytes, download_bytes, cancelled)
    upload = _speed_samples(measure, port, destination, "upload",
                            upload_bytes, 65536, cancelled)
    return {
        "id": destination.id,
        "name": destination.name,
        "ok": bool(pings or download["mbps"] is not None or upload["mbps"] is not None),
        "ping_ms": median(pings) if pings else None,
        "ping_samples_ok": len(pings),
        "ping_samples_total": PING_SAMPLES,
        "ping_error": None if pings else ping_errors[-1],
        "download_mbps": download["mbps"],
        "download_samples_ok": download["samples_ok"],
        "download_samples_total": download["samples_total"],
        "download_error": download["error"],
        "upload_mbps": upload["mbps"],
        "upload_samples_ok": upload["samples_ok"],
        "upload_samples_total": upload["samples_total"],
        "upload_error": upload["error"],
    }


def benchmark_destinations(measure, port, download_bytes, upload_bytes, cancelled):
    """Run each alternate endpoint sequentially over the same SOCKS proxy."""
    return [benchmark_destination(measure, port, destination, download_bytes,
                                  upload_bytes, cancelled)
            for destination in DESTINATIONS]


def attach_alternate_tests(result, measure, port, download_bytes, upload_bytes,
                           cancelled):
    """Preserve the primary result and append comparable alternate endpoints."""
    output = dict(result)
    output["alternate_tests"] = benchmark_destinations(
        measure, port, download_bytes, upload_bytes, cancelled)
    return output
