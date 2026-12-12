"""Regression tests for range, wordlist, input list and CSV handling."""

import csv
import io
from unittest.mock import MagicMock

import dns.exception

from dnsrecon import cli


def test_process_range_tolerates_spaces_and_keeps_order():
    ips = cli.process_range('10.0.0.1-10.0.0.2, 10.0.1.0/31 ,')
    assert [str(ip) for ip in ips] == ['10.0.0.1', '10.0.0.2', '10.0.1.0', '10.0.1.1']


def test_process_range_drops_overlapping_addresses():
    ips = cli.process_range('10.0.0.0/30,10.0.0.2-10.0.0.5')
    assert [str(ip) for ip in ips] == [f'10.0.0.{i}' for i in range(6)]


def test_process_range_rejects_reversed_range():
    assert cli.process_range('10.0.0.5-10.0.0.1') == []


def test_make_csv_accepts_integer_srv_port():
    out = cli.make_csv(
        [{'type': 'SRV', 'domain': 'a.com', 'name': '_s._tcp.a.com', 'address': '192.0.2.1', 'target': 't.a.com', 'port': 443}]
    )
    assert out.splitlines()[1] == 'a.com,SRV,_s._tcp.a.com,192.0.2.1,t.a.com,443,'


def test_make_csv_quotes_fields_with_commas_and_line_breaks():
    out = cli.make_csv([{'type': 'TXT', 'domain': 'a.com', 'name': 'a.com', 'strings': 'v=spf1, "x"\nmore'}])
    rows = list(csv.reader(io.StringIO(out)))
    assert len(rows) == 2
    assert len(rows[1]) == 7
    assert rows[1][:3] == ['a.com', 'TXT', 'a.com']
    assert rows[1][6] == '\'v=spf1, "x"\nmore\''


def test_make_csv_plain_rows_unchanged():
    out = cli.make_csv([{'type': 'A', 'domain': 'a.com', 'name': 'www.a.com', 'address': '192.0.2.1'}])
    assert out.splitlines()[1] == 'a.com,A,www.a.com,192.0.2.1,,,'


def _brute(tmp_path, monkeypatch, text, dom='example.com.'):
    wordlist = tmp_path / 'words.txt'
    wordlist.write_text(text)
    res = MagicMock()
    res.bulk_lookup.return_value = None
    monkeypatch.setattr(cli, 'check_wildcard', lambda *_: set())
    cli.brute_domain(res, str(wordlist), dom, ignore_wildcard=True)
    return res.bulk_lookup.call_args[0][1]


def test_brute_domain_skips_blank_and_comment_lines_and_duplicates(tmp_path, monkeypatch):
    targets = _brute(tmp_path, monkeypatch, 'www\n\n# comment\nwww\n  mail  \n')
    assert targets == ['www.example.com', 'mail.example.com']


def test_in_cache_skips_blank_lines_and_survives_query_errors(tmp_path):
    zones = tmp_path / 'zones.txt'
    zones.write_text('\n# note\nbad.example.com\ngood.example.com\n')
    res = MagicMock()

    def query(q, ns):
        if str(q.question[0].name) == 'bad.example.com.':
            raise dns.exception.Timeout
        return MagicMock(answer=[])

    res.query.side_effect = query
    assert cli.in_cache(res, str(zones), '192.0.2.53') == []
    assert res.query.call_count == 2
