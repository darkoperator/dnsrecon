import warnings


def _hide_dnspython_dsa_warnings() -> None:
    """
    dnspython's dns.dnssec loads dns.dnssecalgs when cryptography is installed (only
    via the doq extra), and dns/dnssecalgs/dsa.py touches cryptography's deprecated DSA
    classes at import time, printing CryptographyDeprecationWarning twice on every start.
    dnsrecon never uses DSA, so hide exactly those warnings: matched by message and by the
    dnspython module they are attributed to. CryptographyDeprecationWarning subclasses
    UserWarning, so cryptography need not be importable for this filter.
    """
    warnings.filterwarnings(
        'ignore',
        message='DSA is deprecated',
        category=UserWarning,
        module=r'dns\.dnssecalgs\.dsa$',
    )


_hide_dnspython_dsa_warnings()
