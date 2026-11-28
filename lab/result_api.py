"""Small helpers for preserving structured per-destination results in the API."""
import json


def decode_alternate_tests(value):
    if not value:
        return []
    try:
        decoded = json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError):
        return []
    if not isinstance(decoded, list) or any(not isinstance(item, dict) for item in decoded):
        return []
    return decoded
