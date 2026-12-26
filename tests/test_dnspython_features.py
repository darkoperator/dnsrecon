"""Tests for features built on newer dnspython APIs: zone transfer via dns.xfr.Inbound
(all record types, IXFR fallback, size limit, EDE refusal reasons), encrypted name
servers, persistent TCP, NSID, Extended DNS Errors, NSEC3 enumeration and async bulk
lookups. No test touches the network: transports are replaced at the dnspython boundary.
"""

import asyncio
import sys
from unittest.mock import MagicMock, patch

import dns.dnssec
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.nameserver
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset
import dns.xfr
import dns.zone
import pytest

from dnsrecon import cli
from dnsrecon.lib import dnshelper
from dnsrecon.lib.dnshelper import (
    DnsHelper,
    NameserverSpecError,
    extended_errors_from_exception,
    format_extended_errors,
    parse_nameserver,
)

NS_IP = '192.0.2.53'

ZONE_TEXT = (
    'example.org. 3600 IN SOA ns1.example.org. hostmaster.example.org. (1 7200 3600 1209600 3600)\n'
    'example.org. 3600 IN NS ns1.example.org.\n'
    'example.org. 3600 IN CAA 0 issue "letsencrypt.org"\n'
    'ns1.example.org. 3600 IN A 192.0.2.53\n'
    '_443._tcp.www.example.org. 3600 IN TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n'
)


def _axfr_stream(zone_text=ZONE_TEXT, origin_text='example.org.'):
    origin = dns.name.from_text(origin_text)
    zone = dns.zone.from_text(zone_text, origin=origin, relativize=False)
    soa, rrsets = None, []
    for name, rdataset in zone.iterate_rdatasets():
        rrset = dns.rrset.RRset(name, rdataset.rdclass, rdataset.rdtype)
        rrset.update(rdataset)
        if rdataset.rdtype == dns.rdatatype.SOA:
            soa = rrset
        else:
            rrsets.append(rrset)
    message = dns.message.Message(id=0)
    message.answer = [soa, *rrsets, soa]
    return [dns.message.from_wire(message.to_wire(), xfr=True, origin=origin)]


@pytest.fixture
def xfr_env(monkeypatch):
    """Resolver helpers stubbed; tests set `calls`/`behaviour` to drive dns.query.xfr."""
    env = MagicMock()
    env.calls = []
    env.behaviour = {}

    def fake_xfr(where, zone, rdtype=dns.rdatatype.AXFR, **kwargs):
        env.calls.append(dns.rdatatype.to_text(rdtype))
        outcome = env.behaviour.get(dns.rdatatype.to_text(rdtype), 'ok')
        if isinstance(outcome, Exception):
            raise outcome
        return iter(_axfr_stream())

    monkeypatch.setattr(dns.query, 'xfr', fake_xfr)
    monkeypatch.setattr(DnsHelper, 'check_tcp_dns', lambda self, address: True)
    monkeypatch.setattr(DnsHelper, 'get_soa', lambda self: [['SOA', 'ns1.example.org', NS_IP]])
    monkeypatch.setattr(DnsHelper, 'get_ns', lambda self: [])
    monkeypatch.setattr(DnsHelper, 'get_ip', lambda self, hostname: [['A', hostname, NS_IP]])
    return env


def _ede_response(code, text):
    response = dns.message.make_response(dns.message.make_query('example.org', 'AXFR', use_edns=0))
    response.set_rcode(dns.rcode.REFUSED)
    response.use_edns(0, options=[dns.edns.EDEOption(code, text)])
    return response


def test_axfr_reports_record_types_without_dedicated_parser(xfr_env):
    rows = DnsHelper('example.org', NS_IP, 3.0, 'tcp').zone_transfer()
    success = [r for r in rows if r.get('zone_transfer') == 'success']
    assert success[0]['method'] == 'AXFR'
    generic = {r['type']: r for r in rows if 'rdata' in r}
    assert generic['CAA']['name'] == 'example.org'
    assert generic['CAA']['rdata'] == '0 issue "letsencrypt.org"'
    assert generic['TLSA']['name'] == '_443._tcp.www.example.org'


def test_ixfr_is_tried_when_axfr_is_refused(xfr_env, monkeypatch):
    xfr_env.behaviour['AXFR'] = dns.xfr.TransferError(dns.rcode.REFUSED)
    monkeypatch.setattr(dns.query, 'tcp', lambda *args, **kwargs: _ede_response(18, 'AXFR not allowed'))

    rows = DnsHelper('example.org', NS_IP, 3.0, 'tcp').zone_transfer()

    assert xfr_env.calls == ['AXFR', 'IXFR']
    success = [r for r in rows if r.get('zone_transfer') == 'success']
    assert success
    assert success[0]['method'] == 'IXFR'


def test_failed_transfer_reports_extended_dns_error(xfr_env, monkeypatch):
    xfr_env.behaviour['AXFR'] = dns.xfr.TransferError(dns.rcode.REFUSED)
    xfr_env.behaviour['IXFR'] = dns.xfr.TransferError(dns.rcode.REFUSED)
    monkeypatch.setattr(dns.query, 'tcp', lambda *args, **kwargs: _ede_response(18, 'AXFR not allowed'))

    rows = DnsHelper('example.org', NS_IP, 3.0, 'tcp').zone_transfer()

    assert [r['zone_transfer'] for r in rows] == ['failed']
    assert 'EDE 18 (PROHIBITED): AXFR not allowed' in rows[0]['reason']


def test_oversized_transfer_is_discarded(xfr_env, monkeypatch):
    monkeypatch.setattr(dnshelper, 'XFR_MAX_CHANGES', 2)
    rows = DnsHelper('example.org', NS_IP, 3.0, 'tcp').zone_transfer()
    assert [r['zone_transfer'] for r in rows] == ['failed']
    assert 'limit' in rows[0]['reason']
    assert xfr_env.calls == ['AXFR']  # no IXFR retry for a zone that is simply too big


def test_parse_nameserver_specs():
    assert parse_nameserver('192.0.2.1') == '192.0.2.1'
    dot = parse_nameserver('tls://192.0.2.1')
    assert isinstance(dot, dns.nameserver.DoTNameserver)
    assert dot.port == 853
    dot6 = parse_nameserver('tls://[2001:db8::1]:8853')
    assert (dot6.address, dot6.port) == ('2001:db8::1', 8853)
    with pytest.raises(NameserverSpecError):
        parse_nameserver('ftp://192.0.2.1')
    with pytest.raises(NameserverSpecError):
        parse_nameserver('tls://')


def test_parse_nameserver_doh_requires_extra(monkeypatch):
    monkeypatch.setattr(dns.query, 'have_doh', False)
    with pytest.raises(NameserverSpecError, match='dnsrecon\\[doh\\]'):
        parse_nameserver('https://dns.example/dns-query')


def test_query_uses_nameserver_object_transport():
    nameserver = MagicMock(spec=dns.nameserver.DoTNameserver)
    nameserver.query.return_value = 'response'
    helper = DnsHelper('example.org', '192.0.2.1')
    request = dns.message.make_query('example.org', 'SOA')
    assert helper.query(request, nameserver, timeout=2.0) == 'response'
    assert nameserver.query.call_args.args[:2] == (request, 2.0)


def test_tcp_queries_reuse_one_connection(monkeypatch):
    sockets = []

    def fake_make_socket(af, kind, source=None):
        sock = MagicMock()
        sockets.append(sock)
        return sock

    used = []

    def fake_tcp(q, where, timeout, port, one_rr_per_rrset=False, sock=None, **kwargs):
        used.append(sock)
        if len(used) == 2:
            raise EOFError  # server closed the idle connection: reconnect once
        return 'response'

    monkeypatch.setattr(dns.query, 'make_socket', fake_make_socket)
    monkeypatch.setattr(dns.query, 'tcp', fake_tcp)
    helper = DnsHelper('example.org', NS_IP, 3.0, 'tcp')
    request = dns.message.make_query('example.org', 'SOA')

    assert helper.query(request, NS_IP) == 'response'
    assert helper.query(request, NS_IP) == 'response'
    assert helper.query(request, NS_IP) == 'response'

    assert len(sockets) == 2
    assert used == [sockets[0], sockets[0], sockets[1], sockets[1]]
    sockets[0].close.assert_called_once()
    helper.close()
    sockets[1].close.assert_called_once()


def test_resolve_at_specific_server_keeps_helper_settings(monkeypatch):
    target_resolver = MagicMock()
    make_resolver_at = MagicMock(return_value=target_resolver)
    monkeypatch.setattr(dns.resolver, 'make_resolver_at', make_resolver_at)
    helper = DnsHelper('example.org', '192.0.2.1', request_timeout=7.0, proto='udp', recursion_desired=False)

    helper.resolve('example.org', 'DNSKEY', '192.0.2.99')

    make_resolver_at.assert_called_once_with('192.0.2.99')
    assert (target_resolver.flags, target_resolver.timeout, target_resolver.lifetime) == (0, 7.0, 7.0)
    target_resolver.resolve.assert_called_once_with('example.org', 'DNSKEY', tcp=False)


def test_helper_resolver_sends_edns():
    helper = DnsHelper('example.org', '192.0.2.1')
    assert helper._res.edns == 0
    assert helper._res.payload == dnshelper.EDNS_PAYLOAD


def test_extended_errors_formatting_and_from_exceptions():
    response = _ede_response(15, 'blocked by policy')
    assert format_extended_errors(response) == 'EDE 15 (BLOCKED): blocked by policy'
    assert format_extended_errors(None) == ''

    qname = dns.name.from_text('bad.example.org.')
    nxdomain = dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: response})
    assert extended_errors_from_exception(nxdomain) == 'EDE 15 (BLOCKED): blocked by policy'

    request = dns.message.make_query('example.org', 'DNSKEY')
    no_ns = dns.resolver.NoNameservers(request=request, errors=[('192.0.2.1', False, 53, 'SERVFAIL', _ede_response(6, ''))])
    assert extended_errors_from_exception(no_ns) == 'EDE 6 (DNSSEC_BOGUS)'


@pytest.mark.parametrize(('nsid', 'expected'), [(b'fra1.ns.example', 'fra1.ns.example'), (b'\x01\xff', '01ff')])
def test_check_nsid(nsid, expected):
    res = MagicMock()
    res._recursion_desired = True
    res._domain = 'example.org'

    def fake_query(request, where, timeout):
        assert any(option.otype == dns.edns.OptionType.NSID for option in request.options)
        response = dns.message.make_response(request)
        response.use_edns(0, options=[dns.edns.NSIDOption(nsid)])
        return response

    res.query.side_effect = fake_query
    with patch.dict(cli.CONFIG, {'disable_check_bindversion': False}):
        assert cli.check_nsid(res, NS_IP, 1.0) == expected


@pytest.mark.parametrize('version', ['"9.18.1"', '"unbound 1.19.2"'])
def test_check_bindversion(version):
    res = MagicMock()
    res._recursion_desired = True

    def fake_query(request, where, timeout, one_rr_per_rrset):
        response = dns.message.make_response(request)
        response.answer.append(dns.rrset.from_text('version.bind.', 0, 'CH', 'TXT', version))
        return response

    res.query.side_effect = fake_query
    with patch.dict(cli.CONFIG, {'disable_check_bindversion': False}):
        assert cli.check_bindversion(res, NS_IP, 1.0) == version


# --- NSEC3 enumeration -------------------------------------------------------------

SALT = bytes.fromhex('ab')
ITERATIONS = 1
ZONE_NAMES = ['example.org', 'www.example.org', 'mail.example.org', 'vpn.example.org']


def _hash(name):
    return dns.dnssec.nsec3_hash(name, SALT, ITERATIONS, 1)


class FakeNsec3Zone:
    """Answers like an NSEC3-signed authoritative server for ZONE_NAMES."""

    def __init__(self):
        self.ring = sorted(_hash(name) for name in ZONE_NAMES)
        self.queries = 0

    def covering(self, hashed):
        for index, owner in enumerate(self.ring):
            nxt = self.ring[(index + 1) % len(self.ring)]
            if (owner < nxt and owner <= hashed < nxt) or (owner >= nxt and (hashed >= owner or hashed < nxt)):
                return owner, nxt
        raise AssertionError('ring does not cover hash')

    def a_answer(self, res, target, ns, timeout):
        self.queries += 1
        owner, nxt = self.covering(_hash(str(target)))
        response = dns.message.make_response(dns.message.make_query(str(target), 'A'))
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.authority.append(
            dns.rrset.from_text(f'{owner.lower()}.example.org.', 60, 'IN', 'NSEC3', f'1 0 {ITERATIONS} ab {nxt} A RRSIG')
        )
        return response


def test_nsec3_chain_covers_and_completes():
    chain = cli.Nsec3Chain()
    chain.add('AAAA', 'MMMM', SALT, 1, 1)
    assert chain.covers('BBBB')
    assert not chain.covers('NNNN')
    assert not chain.complete()
    chain.add('MMMM', 'AAAA', SALT, 1, 1)  # wrap-around interval closes the ring
    assert chain.covers('ZZZZ')
    assert chain.covers('0000')
    assert chain.complete()


def test_nsec3_enum_collects_chain_and_cracks_dictionary(tmp_path):
    words = tmp_path / 'words.txt'
    words.write_text('www\nmail\nftp\n')
    zone = FakeNsec3Zone()
    res = MagicMock()
    res.get_soa.return_value = []
    res._res.timeout = 1.0
    res.get_ip.side_effect = lambda name: [['A', name, '192.0.2.10']]

    with patch('dnsrecon.cli.get_a_answer', side_effect=zone.a_answer):
        records = cli.nsec3_enum(res, 'example.org', str(words), 1.0)

    found = sorted(r['name'] for r in records if r['type'] == 'A')
    assert found == ['example.org', 'mail.example.org', 'www.example.org']
    uncracked = [r for r in records if r['type'] == 'NSEC3']
    assert [r['hash'] for r in uncracked] == [_hash('vpn.example.org')]
    assert uncracked[0]['salt'] == 'ab'
    assert uncracked[0]['iterations'] == str(ITERATIONS)
    # Names that hash into known intervals are never sent, so the ring closes quickly.
    assert zone.queries < 60


def test_nsec3_enum_stops_when_zone_has_no_nsec3(tmp_path):
    words = tmp_path / 'words.txt'
    words.write_text('www\n')
    res = MagicMock()
    res.get_soa.return_value = []
    empty = dns.message.make_response(dns.message.make_query('x.example.org', 'A'))
    with patch('dnsrecon.cli.get_a_answer', return_value=empty) as mock_answer:
        assert cli.nsec3_enum(res, 'example.org', str(words), 1.0) == []
    assert mock_answer.call_count == 1


# --- async bulk lookups ------------------------------------------------------------


def test_bulk_lookup_resolves_concurrently_and_streams_results(monkeypatch):
    in_flight = 0
    peak = 0

    async def fake_aget_ip(self, ares, hostname):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return [['A', hostname, '192.0.2.1']] if hostname.startswith('www') else []

    monkeypatch.setattr(DnsHelper, '_aget_ip', fake_aget_ip)
    helper = DnsHelper('example.org', '192.0.2.1')
    names = [f'{label}.example.org' for label in ('www', 'mail', 'ftp', 'vpn', 'www2')]
    streamed = []

    results = helper.bulk_lookup('ip', names, concurrency=3, on_result=lambda t, rows: streamed.append(t))

    assert sorted(streamed) == sorted(names)
    assert dict(results)['www.example.org'] == [['A', 'www.example.org', '192.0.2.1']]
    assert peak == 3


def test_bulk_lookup_works_inside_a_running_event_loop(monkeypatch):
    async def fake_aget_ptr(self, ares, address):
        return [['PTR', 'host.example.org', address]]

    monkeypatch.setattr(DnsHelper, '_aget_ptr', fake_aget_ptr)
    helper = DnsHelper('example.org', '192.0.2.1')

    async def caller():
        return helper.bulk_lookup('ptr', ['192.0.2.7'])

    assert asyncio.run(caller()) == [('192.0.2.7', [['PTR', 'host.example.org', '192.0.2.7']])]


def test_async_resolver_mirrors_helper_configuration():
    helper = DnsHelper('example.org', ['192.0.2.1', 'tls://192.0.2.2'], request_timeout=5.0, recursion_desired=False)
    ares = helper._async_resolver()
    assert ares.nameservers == helper._res.nameservers
    assert (ares.flags, ares.timeout, ares.lifetime, ares.edns) == (0, 5.0, 5.0, 0)


# --- CLI wiring --------------------------------------------------------------------


def _run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, 'argv', ['dnsrecon', *argv])
    monkeypatch.setattr(cli, 'logger', MagicMock())
    monkeypatch.setattr(cli, 'CONFIG', cli.CONFIG.copy())
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def test_invalid_name_server_scheme_exits(monkeypatch):
    assert _run_main(monkeypatch, ['-d', 'example.org', '-n', 'ftp://192.0.2.1']) == 1


def test_ddr_upgrades_system_resolvers(monkeypatch):
    with patch('dnsrecon.cli.DnsHelper') as helper_cls, patch('dnsrecon.cli.brute_srv', return_value=[]):
        helper_cls.return_value.try_ddr.return_value = False
        assert _run_main(monkeypatch, ['-d', 'example.org', '-t', 'srv', '--ddr']) == 0
    helper_cls.return_value.try_ddr.assert_called_once()


def test_nsec3_scan_type_is_wired(monkeypatch, tmp_path):
    words = tmp_path / 'words.txt'
    words.write_text('www\n')
    with patch('dnsrecon.cli.DnsHelper'), patch('dnsrecon.cli.nsec3_enum', return_value=[]) as mock_enum:
        assert _run_main(monkeypatch, ['-d', 'example.org', '-t', 'nsec3', '-D', str(words)]) == 0
    assert mock_enum.call_args.args[1:3] == ('example.org', str(words))


# --- final review fixes --------------------------------------------------------------


def test_truncated_udp_response_is_retried_over_tcp(monkeypatch):
    request = dns.message.make_query('example.org', 'A', want_dnssec=True)
    truncated = dns.message.make_response(request)
    truncated.flags |= dns.flags.TC
    full = dns.message.make_response(request)
    tcp_calls = []
    monkeypatch.setattr(dns.query, 'udp', lambda *args, **kwargs: truncated)
    monkeypatch.setattr(dns.query, 'tcp', lambda q, where, *args, **kwargs: tcp_calls.append(where) or full)

    helper = DnsHelper('example.org', NS_IP, 3.0, 'udp')
    assert helper.query(request, NS_IP) is full
    assert tcp_calls == [NS_IP]


def test_query_accepts_name_server_hostname(monkeypatch):
    sent_to = []
    response = dns.message.make_response(dns.message.make_query('example.org', 'SOA'))
    monkeypatch.setattr(dnshelper, '_host_and_address', lambda host: ('192.0.2.77', host))
    monkeypatch.setattr(dns.query, 'udp', lambda q, where, *args, **kwargs: sent_to.append(where) or response)

    DnsHelper('example.org', NS_IP, 3.0, 'udp').query(dns.message.make_query('example.org', 'SOA'), 'ns1.example.org')
    assert sent_to == ['192.0.2.77']


def test_fresh_tcp_connection_failure_is_not_retried(monkeypatch):
    sockets = []
    monkeypatch.setattr(dns.query, 'make_socket', lambda af, kind, source=None: sockets.append(MagicMock()) or sockets[-1])

    def timing_out_tcp(*args, **kwargs):
        raise dns.exception.Timeout

    monkeypatch.setattr(dns.query, 'tcp', timing_out_tcp)
    helper = DnsHelper('example.org', NS_IP, 3.0, 'tcp')
    with pytest.raises(dns.exception.Timeout):
        helper.query(dns.message.make_query('example.org', 'SOA'), NS_IP)
    assert len(sockets) == 1  # one attempt, not a second full timeout


def test_resolve_at_specific_server_sends_edns(monkeypatch):
    target_resolver = MagicMock()
    monkeypatch.setattr(dns.resolver, 'make_resolver_at', MagicMock(return_value=target_resolver))
    DnsHelper('example.org', '192.0.2.1').resolve('example.org', 'DNSKEY', '192.0.2.99')
    target_resolver.use_edns.assert_called_once_with(0, 0, dnshelper.EDNS_PAYLOAD)


def test_zone_transfer_has_no_overall_lifetime_cap(monkeypatch):
    seen_kwargs = {}

    def fake_xfr(where, zone, **kwargs):
        seen_kwargs.update(kwargs)
        return iter(_axfr_stream())

    monkeypatch.setattr(dns.query, 'xfr', fake_xfr)
    DnsHelper('example.org', NS_IP, 3.0, 'tcp').receive_zone(NS_IP)
    assert seen_kwargs.get('lifetime') is None
    assert seen_kwargs['timeout'] == dnshelper.DNS_QUERY_TIMEOUT


def test_ixfr_from_zero_reports_high_serial(xfr_env, monkeypatch):
    xfr_env.behaviour['AXFR'] = dns.xfr.TransferError(dns.rcode.REFUSED)
    xfr_env.behaviour['IXFR'] = dns.xfr.SerialWentBackwards()
    monkeypatch.setattr(dns.query, 'tcp', lambda *args, **kwargs: _ede_response(18, ''))

    rows = DnsHelper('example.org', NS_IP, 3.0, 'tcp').zone_transfer()
    assert 'zone serial is too high for an IXFR from serial 0' in rows[0]['reason']


def test_ddr_runs_once_for_an_input_list(monkeypatch, tmp_path):
    domains = tmp_path / 'domains.txt'
    domains.write_text('example.org\nexample.net\n')
    with patch('dnsrecon.cli.DnsHelper') as helper_cls, patch('dnsrecon.cli.brute_srv', return_value=[]):
        helper_cls.return_value.try_ddr.return_value = True
        helper_cls.return_value._res.nameservers = ['tls-upgraded']
        assert _run_main(monkeypatch, ['-iL', str(domains), '-t', 'srv', '--ddr']) == 0
    helper_cls.return_value.try_ddr.assert_called_once()
    # Every per-domain helper is built with the discovered name servers
    assert all(call.args[1] == ['tls-upgraded'] for call in helper_cls.call_args_list[1:])
    assert len(helper_cls.call_args_list) == 3
