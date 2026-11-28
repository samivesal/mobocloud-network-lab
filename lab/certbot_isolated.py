"""Pinned Certbot entrypoint with no default global/user config files.

Certbot 5.4.0's HelpfulArgumentParser reads CLI_DEFAULTS['config_files'] when
constructing ConfigArgParse (certbot/_internal/cli/helpful.py). Changing config-dir
alone does NOT change those defaults. Keep the pin and real-parser test together.
Run this file with the isolated Certbot venv Python and -I, not with PYTHONPATH.
"""
from importlib.metadata import version
import sys

PINNED_VERSION = '5.4.0'


def main(argv=None):
    if version('certbot') != PINNED_VERSION:
        raise SystemExit('The isolated entrypoint requires certbot==' + PINNED_VERSION)
    from certbot._internal import constants
    # Patch the exact versioned API BEFORE certbot.main constructs its parser.
    constants.CLI_DEFAULTS['config_files'] = []
    from certbot import main as entrypoint
    return entrypoint.main(list(sys.argv[1:] if argv is None else argv))


if __name__ == '__main__':
    raise SystemExit(main())
