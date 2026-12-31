"""Regression tests for remaining enum bugs."""
import json
import sqlite3
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from xml.etree import ElementTree

import dns.message
import dns.name
import dns.rrset
import pytest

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


def _run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, 'argv', ['dnsrecon', *argv])
    monkeypatch.setattr(cli, 'logger', MagicMock())  # avoid writing ~/.config/dnsrecon/dnsrecon.log
    monkeypatch.setattr(cli, 'CONFIG', cli.CONFIG.copy())
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def test_reverse_lookup_runs_without_domain(monkeypatch, tmp_path):
    json_path = tmp_path / 'out.json'
    ptr = {'type': 'PTR', 'name': 'host.example.com', 'address': '192.0.2.1'}
    with patch('dnsrecon.cli.DnsHelper'), patch('dnsrecon.cli.brute_reverse', return_value=[ptr]) as mock_rvl:
        assert _run_main(monkeypatch, ['-r', '192.0.2.0/31', '--json', str(json_path)]) == 0
    assert mock_rvl.called
    rows = json.loads(json_path.read_text())
    assert rows[1]['name'] == 'host.example.com'


def test_brute_force_records_reach_xml(monkeypatch, tmp_path):
    """brute_domain() rows carry no 'domain'; main() must tag them or XML drops them."""
    xml_path = tmp_path / 'out.xml'
    found = [{'type': 'A', 'name': 'www.example.com', 'address': '192.0.2.10'}]
    with patch('dnsrecon.cli.DnsHelper'), patch('dnsrecon.cli.brute_domain', return_value=found):
        assert _run_main(monkeypatch, ['-d', 'example.com', '-t', 'brt', '--xml', str(xml_path)]) == 0
    records = ElementTree.parse(xml_path).getroot().findall("domain[@domain_name='example.com']/record")
    assert [r.get('name') for r in records] == ['www.example.com']


def test_in_cache_records_are_plain_strings(tmp_path):
    names = tmp_path / 'names.txt'
    names.write_text('www.example.com\n')
    response = dns.message.make_response(dns.message.make_query('www.example.com', 'A'))
    response.answer.append(dns.rrset.from_text('www.example.com.', 60, 'IN', 'CNAME', 'web.example.com.'))
    response.answer.append(dns.rrset.from_text('web.example.com.', 60, 'IN', 'A', '192.0.2.10'))
    res = MagicMock()
    res.query.return_value = response

    records = cli.in_cache(res, str(names), '192.0.2.53')

    assert records[0] == {'name': 'www.example.com', 'ttl': 60, 'type': 'CNAME', 'target': 'web.example.com'}
    assert records[1]['name'] == 'web.example.com'
    json.dumps(records)
    cli.make_csv(records)


def test_dns_sec_check_handles_revoked_ksk():
    """DNSKEY flags other than 256/257 (e.g. revoked KSK 385) must not leave key_type unset."""
    res = MagicMock()
    res._res.nameservers = ['192.0.2.53']
    res.resolve.return_value = [SimpleNamespace(flags=385, algorithm=13, key=b'\x01')]
    with patch('dnsrecon.cli.get_nsec_type', return_value='NSEC'):
        cli.dns_sec_check('example.com', res)


def test_lookup_next_queries_txt_for_spf_names():
    res = MagicMock()
    res.get_txt.return_value = [['TXT', '_spf.example.com', 'v=spf1 -all']]
    records = cli.lookup_next('_spf.example.com', res)
    res.get_txt.assert_called_once_with('_spf.example.com')
    assert records == [{'type': 'TXT', 'name': '_spf.example.com', 'strings': 'v=spf1 -all'}]


def test_zone_walk_follows_chain_past_deep_names():
    """NSEC chain example.com -> _sip._tcp.example.com -> mail.example.com must reach mail."""
    chain_next = {'_sip': 'mail.example.com.', 'mail': 'example.com.'}

    def fake_a_answer(res, target, ns, timeout):
        target = dns.name.from_text(str(target))
        text = target.to_text()
        key = next((k for k in chain_next if k in text), None)
        nxt = chain_next[key] if key else '_sip._tcp.example.com.'
        response = dns.message.make_response(dns.message.make_query(target, 'A'))
        response.authority.append(dns.rrset.from_text(target, 60, 'IN', 'NSEC', f'{nxt} A RRSIG NSEC'))
        return response

    res = MagicMock()
    res.get_soa.return_value = []
    res._res.nameservers = ['192.0.2.53']
    res._res.timeout = 1.0
    with patch('dnsrecon.cli.get_a_answer', side_effect=fake_a_answer), \
            patch('dnsrecon.cli.lookup_next', return_value=[]) as mock_lookup:
        cli.ds_zone_walk(res, 'example.com', 1.0)

    walked = {c.args[0] for c in mock_lookup.call_args_list}
    assert walked == {'example.com', '_sip._tcp.example.com', 'mail.example.com'}


def test_whois_ips_non_interactive_skips_prompt():
    ranges = [{'start': '192.0.2.0', 'end': '192.0.2.1', 'orgname': 'TEST'}]
    with patch('dnsrecon.cli.sys.stdin') as stdin, patch('dnsrecon.cli.brute_reverse', return_value=[]) as mock_rvl:
        stdin.isatty.return_value = True
        cli.whois_ips(MagicMock(), [], whois_ranges=ranges, interactive=False)
    stdin.readline.assert_not_called()
    assert mock_rvl.called


def _brute_with_filter(tmp_path, answers):
    """Run brute_domain() with -f over the given rows, the first one being the wildcard's."""
    wildcard, *names = answers
    res = MagicMock()
    res.get_ip.side_effect = answers.get
    res.get_a.side_effect = lambda name: [row for row in answers[name] if row[0] != 'AAAA']
    res.bulk_lookup.side_effect = lambda kind, targets, threads, on_result: [on_result(t, answers[t]) for t in targets]
    wordlist = tmp_path / 'names.txt'
    wordlist.write_text('\n'.join(name.removesuffix('.example.com') for name in names))
    with patch('dnsrecon.cli.generate_testname', return_value=wildcard):
        return cli.brute_domain(res, str(wordlist), 'example.com', filter_=True, ignore_wildcard=True)


def test_brute_domain_filters_wildcard_alias(tmp_path):
    """-f must drop names with the alias of the wildcard and keep names with another one."""
    lb = ['CNAME', 'lb.example.net', 'edge.example.org']
    found = _brute_with_filter(
        tmp_path,
        {
            'x.example.com': [['CNAME', 'x.example.com', 'lb.example.net'], lb, ['A', 'edge.example.org', '192.0.2.1']],
            # The load balancer has another address by now
            'no.example.com': [['CNAME', 'no.example.com', 'lb.example.net'], lb, ['A', 'edge.example.org', '192.0.2.7']],
            'cdn.example.com': [['CNAME', 'cdn.example.com', 'edge.example.org'], ['A', 'edge.example.org', '192.0.2.7']],
        },
    )
    assert found == [
        {'type': 'CNAME', 'name': 'cdn.example.com', 'target': 'edge.example.org'},
        {'type': 'A', 'name': 'edge.example.org', 'address': '192.0.2.7'},
    ]


def test_brute_domain_filters_wildcard_ipv6(tmp_path):
    """-f must drop the IPv6 address of the wildcard as well."""
    found = _brute_with_filter(
        tmp_path,
        {
            'x.example.com': [['A', 'x.example.com', '192.0.2.1'], ['AAAA', 'x.example.com', '2001:db8::1']],
            'no.example.com': [['A', 'no.example.com', '192.0.2.1'], ['AAAA', 'no.example.com', '2001:db8::1']],
            'mail.example.com': [['AAAA', 'mail.example.com', '2001:db8::25']],
        },
    )
    assert found == [{'type': 'AAAA', 'name': 'mail.example.com', 'address': '2001:db8::25'}]
