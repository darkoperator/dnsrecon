import time
from unittest.mock import patch, MagicMock

import httpx
import pytest

from dnsrecon import cli


def _stub_resolver_minimal():
    """MagicMock resolver with all DnsHelper methods stubbed to return empty/None."""
    res = MagicMock()
    res.get_soa.return_value = []
    res.get_ns.return_value = []
    res.get_mx.return_value = []
    res.get_ip.return_value = []
    res.get_spf.return_value = None
    res.get_txt.return_value = []
    res.zone_transfer.return_value = None
    return res


def test_parse_scan_types_accepts_valid_comma_separated_values():
    valid_types = {'std': {}, 'brt': {}, 'zonewalk': {}}

    assert set(cli.parse_scan_types('STD,brt', valid_types)) == {'std', 'brt'}


def test_parse_scan_types_rejects_unknown_values():
    valid_types = {'std': {}, 'brt': {}}

    with pytest.raises(cli.UnknownScanTypeError) as error:
        cli.parse_scan_types('std,nope', valid_types)

    assert error.value.scan_types == ['nope']


@pytest.mark.parametrize('type_arg', ['std,,brt', 'std,', ',std', 'std, brt', 'std!'])
def test_parse_scan_types_rejects_malformed_values(type_arg):
    valid_types = {'std': {}, 'brt': {}}

    with pytest.raises(cli.ScanTypeSyntaxError):
        cli.parse_scan_types(type_arg, valid_types)


def test_parse_scan_types_rejects_long_malformed_values_quickly():
    valid_types = {'std': {}, 'brt': {}}
    type_arg = ('a' * 50_000) + '!'

    start = time.perf_counter()
    with pytest.raises(cli.ScanTypeSyntaxError):
        cli.parse_scan_types(type_arg, valid_types)
    elapsed = time.perf_counter() - start

    assert elapsed < 0.1


def test_general_enum_yandex_branch_calls_scrape_yandex():
    """Yandex enumeration must call scrape_yandex(), not scrape_bing() (issue #505)."""
    res = _stub_resolver_minimal()
    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check'), \
            patch('dnsrecon.cli.brute_srv', return_value=[]), \
            patch('dnsrecon.cli.scrape_yandex', return_value=[]) as mock_yandex, \
            patch('dnsrecon.cli.scrape_bing') as mock_bing:
        cli.general_enum(
            res=res, domain='example.com',
            do_axfr=False, do_bing=False, do_yandex=True, do_spf=False,
            do_whois=False, do_crt=False, zw=False, request_timeout=3.0,
        )

    mock_yandex.assert_called_once_with('example.com')
    mock_bing.assert_not_called()


def test_general_enum_bing_addresses_feed_whois(monkeypatch):
    """Addresses discovered via Bing must be forwarded to WHOIS (issue #506)."""
    res = _stub_resolver_minimal()
    bing_records = [
        {'type': 'A', 'name': 'a.example.com', 'address': '192.0.2.1', 'domain': 'example.com'},
        {'type': 'CNAME', 'name': 'b.example.com', 'target': 'a.example.com', 'domain': 'example.com'},
    ]
    seen_ips = []

    def fake_whois_ips(res_arg, ip_list, whois_ranges=None, **kwargs):
        seen_ips.extend(ip_list)
        return None

    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check'), \
            patch('dnsrecon.cli.brute_srv', return_value=[]), \
            patch('dnsrecon.cli.scrape_bing', return_value=['a.example.com', 'b.example.com']), \
            patch('dnsrecon.cli.se_result_process', return_value=bing_records), \
            patch('dnsrecon.cli.whois_ips', side_effect=fake_whois_ips):
        cli.general_enum(
            res=res, domain='example.com',
            do_axfr=False, do_bing=True, do_yandex=False, do_spf=False,
            do_whois=True, do_crt=False, zw=False, request_timeout=3.0,
        )

    assert '192.0.2.1' in seen_ips, f'Bing address not propagated to WHOIS: {seen_ips!r}'


def test_general_enum_survives_crtsh_http_error():
    """A persistent crt.sh 502 must not abort the scan. Reproduces issue #503."""
    res = _stub_resolver_minimal()
    error = httpx.HTTPStatusError(
        message='502',
        request=httpx.Request(url='https://crt.sh', method='GET'),
        response=httpx.Response(status_code=502),
    )
    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check'), \
            patch('dnsrecon.cli.brute_srv', return_value=[]), \
            patch('dnsrecon.cli.scrape_crtsh', side_effect=error) as mock_crt:
        result = cli.general_enum(
            res=res,
            domain='example.com',
            do_axfr=False,
            do_bing=False,
            do_yandex=False,
            do_spf=False,
            do_whois=False,
            do_crt=True,
            zw=False,
            request_timeout=3.0,
        )

    assert isinstance(result, list)  # did not raise
    mock_crt.assert_called_once_with('example.com')


def test_general_enum_survives_bing_http_error():
    """A persistent Bing timeout must not abort the scan."""
    res = _stub_resolver_minimal()
    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check'), \
            patch('dnsrecon.cli.brute_srv', return_value=[]), \
            patch('dnsrecon.cli.scrape_bing', side_effect=httpx.TimeoutException('timeout')) as mock_bing:
        result = cli.general_enum(
            res=res,
            domain='example.com',
            do_axfr=False,
            do_bing=True,
            do_yandex=False,
            do_spf=False,
            do_whois=False,
            do_crt=False,
            zw=False,
            request_timeout=3.0,
        )

    assert isinstance(result, list)
    mock_bing.assert_called_once_with('example.com')


def test_general_enum_survives_yandex_http_error():
    """A persistent Yandex failure must not abort the scan."""
    res = _stub_resolver_minimal()
    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check'), \
            patch('dnsrecon.cli.brute_srv', return_value=[]), \
            patch('dnsrecon.cli.scrape_yandex', side_effect=httpx.TimeoutException('timeout')) as mock_yandex:
        result = cli.general_enum(
            res=res,
            domain='example.com',
            do_axfr=False,
            do_bing=False,
            do_yandex=True,
            do_spf=False,
            do_whois=False,
            do_crt=False,
            zw=False,
            request_timeout=3.0,
        )

    assert isinstance(result, list)
    mock_yandex.assert_called_once_with('example.com')


def test_general_enum_survives_whois_failure():
    """A WHOIS socket error must not abort the scan."""
    res = _stub_resolver_minimal()
    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check'), \
            patch('dnsrecon.cli.brute_srv', return_value=[]), \
            patch('dnsrecon.cli.whois_ips', side_effect=TimeoutError('whois timeout')) as mock_whois:
        result = cli.general_enum(
            res=res,
            domain='example.com',
            do_axfr=False,
            do_bing=False,
            do_yandex=False,
            do_spf=False,
            do_whois=True,
            do_crt=False,
            zw=False,
            request_timeout=3.0,
        )

    assert isinstance(result, list)
    mock_whois.assert_called_once()


def test_general_enum_axfr_success_calls_zone_transfer_once_and_skips_fallback():
    res = _stub_resolver_minimal()
    axfr_records = [{'type': 'info', 'zone_transfer': 'success', 'ns_server': '192.0.2.53'}]
    res.zone_transfer.return_value = axfr_records

    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check') as mock_dns_sec_check, \
            patch('dnsrecon.cli.brute_srv', return_value=[]) as mock_brute_srv:
        result = cli.general_enum(
            res=res,
            domain='example.com',
            do_axfr=True,
            do_bing=False,
            do_yandex=False,
            do_spf=False,
            do_whois=False,
            do_crt=False,
            zw=False,
            request_timeout=3.0,
        )

    assert result == axfr_records
    res.zone_transfer.assert_called_once()
    res.get_soa.assert_not_called()
    res.get_ns.assert_not_called()
    res.get_mx.assert_not_called()
    mock_dns_sec_check.assert_not_called()
    mock_brute_srv.assert_not_called()


def test_general_enum_axfr_failure_falls_back_to_normal_enum():
    res = _stub_resolver_minimal()
    axfr_records = [{'type': 'info', 'zone_transfer': 'failed', 'ns_server': '192.0.2.53'}]
    res.zone_transfer.return_value = axfr_records

    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch('dnsrecon.cli.dns_sec_check'), \
            patch('dnsrecon.cli.brute_srv', return_value=[]):
        result = cli.general_enum(
            res=res,
            domain='example.com',
            do_axfr=True,
            do_bing=False,
            do_yandex=False,
            do_spf=False,
            do_whois=False,
            do_crt=False,
            zw=False,
            request_timeout=3.0,
        )

    assert result == axfr_records
    res.zone_transfer.assert_called_once()
    res.get_soa.assert_called_once()
    res.get_ns.assert_called_once()
    res.get_mx.assert_called_once()


def test_check_wildcard():
    with patch('dnsrecon.lib.dnshelper.DnsHelper') as mock_dns_helper:
        mock_instance = mock_dns_helper.return_value
        mock_instance.check_wildcard.return_value = (True, ["192.0.2.1"])
        result = cli.check_wildcard(mock_instance, "zonetransfer.me")
        assert result == set()  # The function returns an empty set


def test_expand_range():
    input_range = "192.0.2.0"
    end_ip = "192.0.2.3"
    result = cli.expand_range(input_range, end_ip)
    assert len(result) == 4
    assert "192.0.2.0" in result
    assert "192.0.2.3" in result


def test_brute_domain():
    with patch('dnsrecon.lib.dnshelper.DnsHelper') as mock_dns_helper, \
            patch('builtins.input', return_value='y'):  # Mock user input
        mock_instance = mock_dns_helper.return_value
        mock_instance.get_a.return_value = ["192.0.2.1"]
        mock_instance.get_aaaa.return_value = ["2001:db8::1"]
        mock_instance.check_wildcard.return_value = (False, [])

        # Mock the generate_testname function to return a valid string
        with patch('dnsrecon.cli.generate_testname', return_value='testname.zonetransfer.me'):
            result = cli.brute_domain(mock_instance, "zonetransfer.me", ["subdomain"])

    assert isinstance(result, list)


def test_brute_domain_uses_provided_dictionary_path(tmp_path):
    dict_file = tmp_path / "my_wordlist.txt"
    dict_file.write_text("www\n")

    mock_resolver = MagicMock()
    mock_resolver.get_ip.return_value = []

    with patch('dnsrecon.cli.check_wildcard', return_value=set()):
        result = cli.brute_domain(mock_resolver, str(dict_file), "example.com", thread_num=1)

    assert result == []
    mock_resolver.bulk_lookup.assert_called_once()
    kind, targets = mock_resolver.bulk_lookup.call_args.args[:2]
    assert (kind, list(targets)) == ('ip', ["www.example.com"])


def test_brute_domain_logs_missing_dictionary_file(tmp_path):
    missing_dict = tmp_path / "missing.txt"
    mock_resolver = MagicMock()

    with patch('dnsrecon.cli.check_wildcard', return_value=set()), \
            patch.object(cli.logger, 'error') as mock_logger_error:
        result = cli.brute_domain(mock_resolver, str(missing_dict), "example.com", thread_num=1)

    assert result == []
    mock_resolver.get_ip.assert_not_called()
    assert any("Dictionary file not found:" in str(call.args[0]) for call in mock_logger_error.call_args_list)


def test_general_enum():
    with patch('dnsrecon.lib.dnshelper.DnsHelper') as mock_dns_helper:
        mock_instance = mock_dns_helper.return_value
        mock_instance.get_a.return_value = ["192.0.2.1"]
        mock_instance.get_aaaa.return_value = ["2001:db8::1"]
        mock_instance.get_mx.return_value = ["mail.zonetransfer.me"]
        mock_instance.get_txt.return_value = ["txt.zonetransfer.me"]
        mock_instance.get_ns.return_value = ["ns.zonetransfer.me"]
        mock_instance.get_soa.return_value = ["soa.zonetransfer.me"]
        mock_instance.get_srv.return_value = ["srv.zonetransfer.me"]
        mock_instance.get_spf.return_value = ["spf.zonetransfer.me"]
        mock_instance.get_nsec.return_value = ["nsec.zonetransfer.me"]
        mock_instance.get_nsec3.return_value = ["nsec3.zonetransfer.me"]
        mock_instance.get_nsec3param.return_value = ["nsec3param.zonetransfer.me"]
        mock_instance.get_ds.return_value = ["ds.zonetransfer.me"]
        mock_instance.get_dnskey.return_value = ["dnskey.zonetransfer.me"]
        mock_instance.get_rrsig.return_value = ["rrsig.zonetransfer.me"]
        mock_instance.zone_transfer.return_value = [{'type': 'info', 'zone_transfer': 'success'}]
        result = cli.general_enum(mock_instance, "zonetransfer.me", True, True, True, True, True, True, True, 5.0)
        assert result == [{'type': 'info', 'zone_transfer': 'success'}]


def test_get_nsec_type():
    with patch('dnsrecon.lib.dnshelper.DnsHelper') as mock_dns_helper:
        mock_instance = mock_dns_helper.return_value
        mock_instance._res = MagicMock()
        mock_instance._res.nameservers = ["8.8.8.8"]
        mock_instance._res.timeout = 2.0

        mock_answer = MagicMock()
        mock_answer.authority = []

        with patch('dnsrecon.cli.get_a_answer', return_value=mock_answer):
            result = cli.get_nsec_type("zonetransfer.me", mock_instance)

        assert result is None

def test_se_result_process():
    with patch('dnsrecon.lib.dnshelper.DnsHelper') as mock_dns_helper:
        mock_instance = mock_dns_helper.return_value
        mock_instance.get_ip.return_value = [
            ("A", "zonetransfer.me", "192.0.2.1"),
            ("CNAME", "zonetransfer.me", "some.domain.com"),
            ("AAAA", "zonetransfer.me", "2001:db8::1"),
        ]
        results = cli.se_result_process(mock_instance, "zonetransfer.me", ["zonetransfer.me"])
        assert len(results) == 3
        assert results[0]['type'] == 'A'
        assert results[0]['name'] == 'zonetransfer.me'
        assert results[0]['domain'] == 'zonetransfer.me'
        assert results[0]['address'] == '192.0.2.1'
        assert results[1]['type'] == 'CNAME'
        assert results[1]['name'] == 'zonetransfer.me'
        assert results[1]['domain'] == 'zonetransfer.me'
        assert results[1]['target'] == 'some.domain.com'
        assert results[2]['type'] == 'AAAA'
        assert results[2]['name'] == 'zonetransfer.me'
        assert results[2]['domain'] == 'zonetransfer.me'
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


def test_get_spf_networks_recurses_includes_and_dedupes():
    mock_resolver = MagicMock()
    mock_resolver.get_txt.side_effect = [
        [('TXT', 'spf1.example.com', 'v=spf1 ip4:198.51.100.0/24 ip4:198.51.100.0/24 -all')],
        [('TXT', 'spf2.example.com', 'v=spf1 ip6:2001:db8::/32 -all')],
    ]

    data = 'v=spf1 ip4:192.0.2.0/24 include:spf1.example.com include:spf2.example.com -all'
    networks = cli.get_spf_networks(mock_resolver, data)

    assert networks == ['192.0.2.0/24', '198.51.100.0/24', '2001:db8::/32']


def test_process_spf_data_skips_cyclic_includes():
    mock_resolver = MagicMock()
    mock_resolver.get_txt.return_value = [
        ('TXT', 'loop.example', 'v=spf1 include:loop.example ip4:192.0.2.1/32 -all')
    ]

    records = cli.process_spf_data(mock_resolver, 'v=spf1 include:loop.example -all')

    assert records == ['192.0.2.1']
    mock_resolver.get_txt.assert_called_once_with('loop.example')


def test_process_spf_data_respects_max_addresses():
    records = cli.process_spf_data(MagicMock(), 'v=spf1 ip4:192.0.2.0/24 -all', max_addresses=3)

    assert records == ['192.0.2.0', '192.0.2.1', '192.0.2.2']


def test_whois_netranges_to_cidrs_converts_ranges():
    cidrs = cli.whois_netranges_to_cidrs([{'start': '192.0.2.0', 'end': '192.0.2.3', 'orgname': 'Example'}])
    assert cidrs == ['192.0.2.0/30']


def test_shodan_expand_netranges_passive_and_active_filtering():
    mock_resolver = MagicMock()
    mock_resolver.get_ip.side_effect = [
        [('A', 'app.example.com', '192.0.2.10')],  # active validation success
        [('A', 'stale.example.com', '203.0.113.44')],  # active validation fails
    ]

    shodan_matches = [
        {
            'ip_str': '192.0.2.10',
            'hostnames': ['app.example.com', 'ignored.other.tld'],
            'domains': ['example.com'],
            'org': 'Example Org',
        },
        {
            'ip_str': '192.0.2.20',
            'hostnames': ['stale.example.com'],
            'domains': [],
            'org': 'Example Org',
        },
    ]

    with patch('dnsrecon.cli.shodan_search_net', return_value=shodan_matches):
        passive_records = cli.shodan_expand_netranges(
            mock_resolver, 'example.com', ['192.0.2.0/24'], 'test-key', active_check=False
        )
        active_records = cli.shodan_expand_netranges(
            mock_resolver, 'example.com', ['192.0.2.0/24'], 'test-key', active_check=True
        )

    passive_names = {(record['name'], record['address']) for record in passive_records}
    active_names = {(record['name'], record['address']) for record in active_records}

    assert ('app.example.com', '192.0.2.10') in passive_names
    assert ('example.com', '192.0.2.10') in passive_names
    assert all(name.endswith('example.com') for name, _ in passive_names)
    assert ('app.example.com', '192.0.2.10') in active_names
    assert ('stale.example.com', '192.0.2.20') not in active_names


def test_write_db():
    with patch('sqlite3.connect') as mock_sqlite3_connect:
        cursor = MagicMock()
        cursor.return_value.execute.return_value = None
        mock_sqlite3_connect.return_value = MagicMock()
        mock_sqlite3_connect.return_value.cursor.return_value = cursor
        result = cli.write_db("test.db", [
            {"domain": "zonetransfer.me", "type": "A", "name": "zonetransfer.me", "address": "192.0.2.1"},
            {"domain": "zonetransfer.me", "type": "CAA", "name": "zonetransfer.me", "address": "192.0.2.1", "target": "example.com"},
            {"domain": "zonetransfer.me", "type": "CNAME", "name": "zonetransfer.me", "target": "some.domain.com"},
            {"domain": "zonetransfer.me", "type": "AAAA", "name": "zonetransfer.me", "address": "2001:db8::1"},
            {"domain": "zonetransfer.me", "type": "MX", "name": "zonetransfer.me", "exchange": "mail.zonetransfer.me", "address": "192.0.2.1"},
            {"domain": "zonetransfer.me", "type": "TXT", "name": "zonetransfer.me", "text": "txt.zonetransfer.me", "strings": "txt.zonetransfer.me"},
            {"domain": "zonetransfer.me", "type": "NS", "name": "zonetransfer.me", "target": "ns.zonetransfer.me", "address": "192.0.2.1"},
            {"domain": "zonetransfer.me", "type": "SOA", "name": "zonetransfer.me", "mname": "soa.zonetransfer.me", "address": "192.0.2.1"},
            {"domain": "zonetransfer.me", "type": "SRV", "name": "zonetransfer.me", "target": "srv.zonetransfer.me", "address": "192.0.2.1", "port": "80"},
            {"domain": "zonetransfer.me", "type": "SPF", "name": "zonetransfer.me", "strings": "spf.zonetransfer.me"},
            {"domain": "zonetransfer.me", "type": "PTR", "name": "zonetransfer.me", "address": "192.0.2.1"},
            {"domain": "zonetransfer.me", "type": "OTHER", "name": "zonetransfer.me", "strings": "spf.zonetransfer.me"},
        ])
        assert cursor.execute.call_count == 12
        assert cursor.execute.call_args_list[0][0] == (
            'insert into data( domain, type, name, address ) values( ?, ?, ?, ? )',
            ('zonetransfer.me', 'A', 'zonetransfer.me', '192.0.2.1'),
        )
        assert cursor.execute.call_args_list[1][0] == (
            'insert into data( domain, type, name, target, address, text ) values (?, ?, ?, ?, ?, ?)',
            (
                'zonetransfer.me',
                'CAA',
                'zonetransfer.me',
                'example.com',
                '192.0.2.1',
                'domain=zonetransfer.me,name=zonetransfer.me,address=192.0.2.1,target=example.com',
            ),
        )
        assert cursor.execute.call_args_list[11][0] == (
            'insert into data( domain, type, text ) values (?, ?, ?)',
            ('zonetransfer.me', 'OTHER', 'domain=zonetransfer.me,name=zonetransfer.me,strings=spf.zonetransfer.me,'),
        )


def test_write_db_parameterizes_dns_controlled_values():
    malicious_text = '"; drop table data; --'
    record = {'domain': 'example.com', 'type': 'TXT', 'strings': malicious_text}

    with patch('sqlite3.connect') as mock_sqlite3_connect:
        cursor = MagicMock()
        mock_sqlite3_connect.return_value = MagicMock()
        mock_sqlite3_connect.return_value.cursor.return_value = cursor

        cli.write_db('test.db', [record])

    assert cursor.execute.call_args[0] == (
        'insert into data( domain, type, name, text) values( ?, ?, ?, ? )',
        ('example.com', 'TXT', '', malicious_text),
    )
    assert record == {'domain': 'example.com', 'type': 'TXT', 'strings': malicious_text}


def test_brute_reverse_empty_ip_list_returns_empty():
    mock_resolver = MagicMock()
    assert cli.brute_reverse(mock_resolver, []) == []
    mock_resolver.get_ptr.assert_not_called()


def _sample_whois_ranges():
    return [
        {'start': '192.0.2.0', 'end': '192.0.2.3', 'orgname': 'TEST-NET-1'},
        {'start': '198.51.100.0', 'end': '198.51.100.3', 'orgname': 'TEST-NET-2'},
    ]


def test_whois_ips_non_interactive_stdin_defaults_to_all():
    mock_resolver = MagicMock()
    whois_ranges = _sample_whois_ranges()

    with patch('dnsrecon.cli.sys.stdin') as mock_stdin, \
            patch('dnsrecon.cli.brute_reverse', return_value=['record']) as mock_reverse, \
            patch.object(cli.logger, 'warning') as mock_warning:
        mock_stdin.isatty.return_value = False
        result = cli.whois_ips(mock_resolver, ['192.0.2.1'], whois_ranges=whois_ranges)

    assert mock_reverse.call_count == len(whois_ranges)
    assert result == [['record'], ['record']]
    mock_stdin.readline.assert_not_called()
    assert any('Non-interactive stdin detected' in str(call.args[0]) for call in mock_warning.call_args_list)


def test_whois_ips_interactive_stdin_reads_selection():
    mock_resolver = MagicMock()
    whois_ranges = _sample_whois_ranges()

    with patch('dnsrecon.cli.sys.stdin') as mock_stdin, \
            patch('dnsrecon.cli.brute_reverse') as mock_reverse:
        mock_stdin.isatty.return_value = True
        mock_stdin.readline.return_value = 'n\n'
        result = cli.whois_ips(mock_resolver, ['192.0.2.1'], whois_ranges=whois_ranges)

    mock_reverse.assert_not_called()
    assert result == []
    mock_stdin.readline.assert_called_once()


def test_whois_ips_empty_ranges_returns_empty():
    mock_resolver = MagicMock()

    with patch('dnsrecon.cli.sys.stdin') as mock_stdin, \
            patch('dnsrecon.cli.brute_reverse') as mock_reverse:
        mock_stdin.isatty.return_value = False
        result = cli.whois_ips(mock_resolver, [], whois_ranges=[])

    assert result == []
    mock_reverse.assert_not_called()
    mock_stdin.isatty.assert_not_called()
