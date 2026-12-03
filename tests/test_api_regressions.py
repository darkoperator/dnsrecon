"""Regression tests for REST API endpoints that crashed or prompted on the server."""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from dnsrecon.api import app


@pytest.fixture
def client():
    app.state.limiter.reset()
    return TestClient(app)


@patch('dnsrecon.api.DnsHelper')
@patch('dnsrecon.api.check_wildcard', return_value={'192.0.2.2', '192.0.2.1'})
def test_wildcard_check_serializes_set(mock_check_wildcard, mock_dns_helper, client):
    """check_wildcard() returns a set, which JSON cannot encode."""
    response = client.get('/wildcard_check?domain=example.com')
    assert response.status_code == 200
    assert response.json()['wildcard_ips'] == ['192.0.2.1', '192.0.2.2']


@patch('dnsrecon.api.DnsHelper')
@patch('dnsrecon.api.brute_domain', return_value=[])
def test_brute_domain_filters_without_prompting(mock_brute_domain, mock_dns_helper, client):
    client.get('/brute_domain?domain=example.com')
    kwargs = mock_brute_domain.call_args.kwargs
    assert kwargs['filter_'] is True
    assert kwargs['ignore_wildcard'] is True

    client.get('/brute_domain?domain=example.com&filter_wildcards=false')
    assert mock_brute_domain.call_args.kwargs['filter_'] is False
    assert mock_brute_domain.call_args.kwargs['ignore_wildcard'] is True


@patch('dnsrecon.api.DnsHelper')
@patch('dnsrecon.api.general_enum', return_value=[])
def test_general_enum_never_prompts(mock_general_enum, mock_dns_helper, client):
    client.get('/general_enum?domain=example.com&do_whois=true')
    assert mock_general_enum.call_args.kwargs['interactive'] is False


@patch('dnsrecon.api.DnsHelper')
@patch('dnsrecon.api.check_nsid', return_value='fra1.ns.example')
@patch('dnsrecon.api.check_bindversion', return_value='9.18.1')
def test_bind_version_reports_nsid(mock_bindversion, mock_nsid, mock_dns_helper, client):
    response = client.get('/bind_version?nameserver=192.0.2.53')
    assert response.status_code == 200
    assert response.json() == {
        'nameserver': '192.0.2.53',
        'bind_version': '9.18.1',
        'version_detected': True,
        'nsid': 'fra1.ns.example',
    }
