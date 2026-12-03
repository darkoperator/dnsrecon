"""Regression tests for remaining enum bugs."""
import sqlite3
from unittest.mock import MagicMock, patch

from dnsrecon import cli


def test_se_result_process_includes_aaaa():
    with patch('dnsrecon.lib.dnshelper.DnsHelper') as mock_dns_helper:
        mock_instance = mock_dns_helper.return_value
        mock_instance.get_ip.return_value = [
            ('A', 'zonetransfer.me', '192.0.2.1'),
            ('CNAME', 'zonetransfer.me', 'some.domain.com'),
            ('AAAA', 'zonetransfer.me', '2001:db8::1'),
        ]
        results = cli.se_result_process(mock_instance, 'zonetransfer.me', ['zonetransfer.me'])
        assert len(results) == 3
        assert results[2]['type'] == 'AAAA'
        assert results[2]['address'] == '2001:db8::1'


def test_brute_tlds_uses_time_module_for_duration_estimate():
    """TLD brute force must not crash with NameError on time (missing import)."""
    res = MagicMock()
    res.get_ip.return_value = []
    fake_psl = 'com\nnet\norg\n'

    with patch('dnsrecon.cli.httpx.get') as mock_get, \
            patch('dnsrecon.cli.futures.ThreadPoolExecutor') as mock_executor:
        mock_get.return_value.text = fake_psl
        mock_executor.return_value.__enter__.return_value.submit = MagicMock()
        mock_executor.return_value.__enter__.return_value.__exit__ = MagicMock(return_value=False)
        with patch('dnsrecon.cli.futures.as_completed', return_value=[]):
            result = cli.brute_tlds(res, 'example', verbose=False, thread_num=1)

    assert result == []


def _cname_db_target(tmp_path, record):
    db_file = str(tmp_path / 'cname.db')
    cli.create_db(db_file)
    cli.write_db(db_file, [record])
    con = sqlite3.connect(db_file)
    try:
        return con.execute('select target from data').fetchone()[0]
    finally:
        con.close()


def test_cname_target_from_address_reaches_csv_and_db(tmp_path):
    """general_enum() stores CNAME targets under 'address'; reports must keep them."""
    record = {'domain': 'example.com', 'type': 'CNAME', 'name': 'example.com', 'address': 'www.example.com'}
    row = cli.make_csv([record]).splitlines()[1].split(',')
    assert row[4] == 'www.example.com'
    assert _cname_db_target(tmp_path, record) == 'www.example.com'


def test_cname_explicit_target_wins_over_address(tmp_path):
    record = {
        'domain': 'example.com',
        'type': 'CNAME',
        'name': 'alias.example.com',
        'address': 'address.example.net',
        'target': 'target.example.net',
    }
    row = cli.make_csv([record]).splitlines()[1].split(',')
    assert row[4] == 'target.example.net'
    assert _cname_db_target(tmp_path, record) == 'target.example.net'


def test_brute_srv_tags_records_with_domain():
    """Standalone -t srv results must carry 'domain' or XML output drops them."""
    res = MagicMock()
    res.get_srv.side_effect = lambda host: (
        [('SRV', host, 'ldap.example.net', '192.0.2.10', '389', '0')] if host == '_ldap._tcp.example.com' else []
    )
    records = cli.brute_srv(res, 'example.com', thread_num=1)
    assert records
    assert all(r['domain'] == 'example.com' for r in records)
