"""Fail-first tests for input handling and output writers in dnsrecon."""

import csv
import io
import json
import sqlite3

import pytest

from dnsrecon.cli import make_csv, process_range, write_db, write_json
from dnsrecon.lib.dnshelper import NameserverSpecError, parse_nameserver


class TestParseNameserver:
    def test_invalid_port_raises_nameserver_spec_error(self):
        with pytest.raises(NameserverSpecError):
            parse_nameserver('tls://8.8.8.8:notaport')

    def test_out_of_range_port_raises_nameserver_spec_error(self):
        with pytest.raises(NameserverSpecError):
            parse_nameserver('quic://8.8.8.8:99999')

    def test_valid_tls_spec_still_works(self):
        ns = parse_nameserver('tls://8.8.8.8')
        assert getattr(ns, 'port', None) == 853


class TestWriteDb:
    def test_txt_rows_keep_their_name(self, tmp_path):
        db = str(tmp_path / 'data.db')
        from dnsrecon.cli import create_db

        create_db(db)
        write_db(db, [
            {'domain': 'example.com', 'type': 'TXT', 'name': 'example.com', 'strings': 'v=spf1 -all'},
            {'domain': 'example.com', 'type': 'TXT', 'name': '_dmarc.example.com', 'strings': 'v=DMARC1'},
        ])
        con = sqlite3.connect(db)
        rows = con.execute('SELECT name, text FROM data ORDER BY text').fetchall()
        con.close()
        assert ('_dmarc.example.com', 'v=DMARC1') in rows
        assert ('example.com', 'v=spf1 -all') in rows


class TestWriteJson:
    def test_does_not_mutate_the_record_list(self, tmp_path):
        data = [{'domain': 'example.com', 'type': 'A', 'name': 'example.com', 'address': '192.0.2.1'}]
        before = list(data)
        write_json(str(tmp_path / 'out.json'), data, ('-d example.com', 'now'))
        assert data == before

    def test_json_still_has_scaninfo_first(self, tmp_path):
        data = [{'domain': 'example.com', 'type': 'A', 'name': 'example.com', 'address': '192.0.2.1'}]
        out = tmp_path / 'out.json'
        write_json(str(out), data, ('-d example.com', 'now'))
        parsed = json.loads(out.read_text())
        assert parsed[0]['type'] == 'ScanInfo'
        assert parsed[1]['type'] == 'A'


class TestMakeCsv:
    def test_comma_in_txt_string_does_not_shift_columns(self):
        record = {'domain': 'example.com', 'type': 'TXT', 'name': 'example.com', 'strings': 'a, b, c'}
        csv_data = make_csv([record])
        rows = list(csv.reader(io.StringIO(csv_data)))
        assert rows[0] == ['Domain', 'Type', 'Name', 'Address', 'Target', 'Port', 'String']
        assert len(rows[1]) == 7
        assert 'a, b, c' in rows[1][-1]

    def test_plain_records_keep_their_shape(self):
        record = {'domain': 'example.com', 'type': 'A', 'name': 'example.com', 'address': '192.0.2.1'}
        rows = list(csv.reader(io.StringIO(make_csv([record]))))
        assert rows[1] == ['example.com', 'A', 'example.com', '192.0.2.1', '', '', '']

    def test_caa_fallback_row_unchanged(self):
        record = {
            'type': 'CAA',
            'name': 'example.com',
            'address': 'issue-wild',
            'target': 'example.com',
            'domain': 'example.com',
        }
        csv_data = make_csv([record])
        assert "example.com,CAA,,,,,'name=example.com; address=issue-wild; target=example.com; domain=example.com'\n" in csv_data


class TestProcessRange:
    def test_keeps_the_user_order_when_deduping(self):
        ips = process_range('10.0.0.9/32,10.0.0.1/32,10.0.0.5/32,10.0.0.3/32,10.0.0.9/32')
        assert [str(ip) for ip in ips] == ['10.0.0.9', '10.0.0.1', '10.0.0.5', '10.0.0.3']
