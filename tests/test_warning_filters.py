"""dnsrecon hides only dnspython's import-time DSA deprecation warnings."""

import importlib.util
import subprocess
import sys
import warnings

import pytest

from dnsrecon import _hide_dnspython_dsa_warnings

DSA_MESSAGE = 'DSA is deprecated and support will be removed in a future release.'


@pytest.mark.skipif(importlib.util.find_spec('cryptography') is None, reason='needs cryptography (doq extra)')
def test_importing_dnsrecon_prints_no_dsa_warning():
    result = subprocess.run(
        [sys.executable, '-W', 'always', '-c', 'import dnsrecon.cli, dnsrecon.api'],
        capture_output=True,
        text=True,
        check=True,
    )
    assert 'DSA is deprecated' not in result.stderr


def _shown(module, message=DSA_MESSAGE, category=UserWarning):
    # pytest resets warning filters between collection and tests, so install it here
    with warnings.catch_warnings(record=True) as caught:
        _hide_dnspython_dsa_warnings()
        warnings.warn_explicit(message, category, 'x.py', 1, module=module)
    return len(caught)


def test_filter_is_limited_to_dnspython_dsa_module():
    assert _shown('dns.dnssecalgs.dsa') == 0
    # The same message from anywhere else, or other warnings from that module, still show.
    assert _shown('dnsrecon.cli') == 1
    assert _shown('dns.dnssecalgs.rsa') == 1
    assert _shown('dns.dnssecalgs.dsa', message='something else') == 1
