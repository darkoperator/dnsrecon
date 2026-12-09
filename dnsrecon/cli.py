#!/usr/bin/env python3
#    DNSRecon
#
#    Copyright (C) 2023 Carlos Perez
#
#    This program is free software; you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation; Applies version 2 of the License.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
#    See the GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program; if not, write to the Free Software
#    Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
import base64
import bisect
import csv
import datetime
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import time
from argparse import ArgumentError, ArgumentParser, RawTextHelpFormatter
from concurrent import futures
from pathlib import Path
from random import SystemRandom
from string import ascii_letters, digits
from typing import Any
from xml.dom import minidom
from xml.etree import ElementTree
from xml.etree.ElementTree import Element

import dns.dnssec
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.zone
import httpx
import netaddr
from dns.dnssec import algorithm_to_text
from loguru import logger

from dnsrecon.lib.bingenum import *
from dnsrecon.lib.crtenum import scrape_crtsh
from dnsrecon.lib.dnshelper import (
    DnsHelper,
    NameserverSpecError,
    extended_errors_from_exception,
    format_extended_errors,
    parse_nameserver,
)
from dnsrecon.lib.shodan import ShodanClientError, make_shodan_client
from dnsrecon.lib.whois import *
from dnsrecon.lib.yandexenum import *

__version__ = '1.7.0'
__author__ = 'Carlos Perez, Carlos_Perez@darkoperator.com'
__name__ = 'cli'

__doc__ = """
DNSRecon https://www.darkoperator.com

 by Carlos Perez, Darkoperator
"""


# Global Variables for Brute force Threads
brtdata = []

CONFIG = {'disable_check_recursion': False, 'disable_check_bindversion': False}
DATA_DIR = Path(__file__).parent / 'data'


class ScanTypeSyntaxError(ValueError):
    pass


class UnknownScanTypeError(ValueError):
    def __init__(self, scan_types):
        self.scan_types = scan_types
        super().__init__(','.join(scan_types))


def parse_scan_types(type_arg, valid_types):
    if not type_arg:
        return []

    scan_types = type_arg.lower().strip().split(',')
    if any(not scan_type or not (scan_type.isascii() and scan_type.isalnum()) for scan_type in scan_types):
        raise ScanTypeSyntaxError

    incorrect_types = [scan_type for scan_type in scan_types if scan_type not in valid_types]
    if incorrect_types:
        raise UnknownScanTypeError(incorrect_types)

    return list(set(scan_types))


def process_range(arg):
    """
    This function will take a string representation of a range for IPv4 or IPv6 in
    CIDR or Range format and return a list of individual IP addresses.
    """
    ip_list = []

    # Tolerate spaces around the commas and drop blanks and repeated entries, keeping the order given
    ranges_raw_list = list(dict.fromkeys(entry.strip() for entry in arg.split(',') if entry.strip()))
    for entry in ranges_raw_list:
        try:
            if '/' in entry:
                # If CIDR, expand to individual IPs
                ip_list.extend(list(netaddr.IPNetwork(entry)))

            elif '-' in entry:
                # If range, expand to individual IPs
                start, end = (part.strip() for part in entry.split('-'))
                if netaddr.IPAddress(start) > netaddr.IPAddress(end):
                    raise ValueError('the range ends before it starts')
                ip_list.extend(list(netaddr.iter_iprange(start, end)))
            else:
                logger.error(f'Range: {entry} provided is not valid')
        except Exception as e:
            logger.error(f'Error processing range: {entry} - {e}')

    # Overlapping entries would otherwise be looked up more than once
    return list(dict.fromkeys(ip_list))


def process_spf_data(res, data, processed_includes=None, max_addresses=65536):
    """
    This function will take the text info of a TXT or SPF record, extract the
    IPv4, IPv6 addresses and ranges, a request process includes records and returns
    a list of IP Addresses for the records specified in the SPF Record.
    """
    if processed_includes is None:
        processed_includes = set()

    # Declare lists that will be used in the function.
    ipv4 = []
    ipv6 = []
    includes = []
    ip_list = []

    # check first if it is a sfp record
    if not re.search(r'v=spf', data):
        return

    # Parse the record for IPv4 Ranges, individual IPs and include TXT Records.
    ipv4.extend(re.findall(r'ip4:(\S*)', ''.join(data)))
    ipv6.extend(re.findall(r'ip6:(\S*)', ''.join(data)))

    def append_network_addresses(networks):
        for network in networks:
            try:
                for ip in netaddr.IPNetwork(network):
                    if len(ip_list) >= max_addresses:
                        logger.error(f'SPF address expansion reached the maximum of {max_addresses} addresses')
                        return
                    ip_list.append(str(ip))
            except (netaddr.AddrFormatError, TypeError, ValueError) as e:
                logger.error(f'Could not process SPF network {network}: {e!s}')

    # Create a list of IP addresses from SPF network objects.
    append_network_addresses(ipv4)
    append_network_addresses(ipv6)

    # Extract and process include values.
    includes.extend(re.findall(r'include:(\S*)', ''.join(data)))
    for inc_ranges in includes:
        if len(ip_list) >= max_addresses:
            break
        if inc_ranges in processed_includes:
            continue
        processed_includes.add(inc_ranges)
        for spr_rec in res.get_txt(inc_ranges):
            if len(spr_rec) < 3:
                continue
            remaining_addresses = max_addresses - len(ip_list)
            spf_data = process_spf_data(
                res,
                spr_rec[2],
                processed_includes=processed_includes,
                max_addresses=remaining_addresses,
            )
            if spf_data is not None:
                ip_list.extend(spf_data)
            if len(ip_list) >= max_addresses:
                break

    # Return a list of IP Addresses
    return ip_list


def get_spf_networks(res, data, processed_includes=None):
    """
    Extract ip4/ip6 netblocks from SPF/TXT data (including nested include values)
    without expanding them to individual IP addresses. Returns unique networks.
    """
    if processed_includes is None:
        processed_includes = set()

    if not re.search(r'v=spf', data):
        return []

    networks = []
    seen_networks = set()
    record_data = ''.join(data)

    for network in re.findall(r'ip[46]:(\S+)', record_data):
        if network not in seen_networks:
            seen_networks.add(network)
            networks.append(network)

    for include_name in re.findall(r'include:(\S+)', record_data):
        if include_name in processed_includes:
            continue

        processed_includes.add(include_name)
        for txt_record in res.get_txt(include_name):
            if len(txt_record) < 3:
                continue

            for network in get_spf_networks(res, txt_record[2], processed_includes):
                if network not in seen_networks:
                    seen_networks.add(network)
                    networks.append(network)

    return networks


def whois_netranges_to_cidrs(netranges):
    """
    Convert Whois start/end net ranges into a de-duplicated list of CIDR strings.
    """
    cidrs = []
    seen_cidrs = set()

    for netrange in netranges:
        start = netrange.get('start')
        end = netrange.get('end')
        if not start or not end:
            continue

        try:
            for cidr in netaddr.iprange_to_cidrs(start, end):
                cidr_str = str(cidr)
                if cidr_str not in seen_cidrs:
                    seen_cidrs.add(cidr_str)
                    cidrs.append(cidr_str)
        except (netaddr.AddrFormatError, TypeError, ValueError) as e:
            logger.error(f'Could not convert Whois range {start}-{end} to CIDR: {e!s}')

    return cidrs


def shodan_search_net(api_key: str, cidr: str, timeout: float = 5.0) -> list[dict[str, Any]]:
    """
    Perform a Shodan host search for a single netblock and return match entries.
    """
    try:
        return make_shodan_client(api_key, backend='httpx').search_net(cidr, timeout=timeout)
    except ShodanClientError as e:
        logger.error(f'{e!s}')
        return []


def shodan_active_record_matches(res, hostname: str, shodan_ip: str, cidr: str) -> bool:
    """
    Actively validate a Shodan-discovered hostname by resolving it and ensuring the
    returned address still matches the Shodan IP (or at least remains in the same net).
    """
    try:
        expected_ip = ipaddress.ip_address(shodan_ip)
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False

    try:
        resolved_records = res.get_ip(hostname)
    except Exception:
        return False

    resolved_ips = []
    for record in resolved_records:
        if len(record) < 3:
            continue
        if record[0] not in ['A', 'AAAA']:
            continue
        try:
            resolved_ips.append(ipaddress.ip_address(record[2]))
        except ValueError:
            continue

    if not resolved_ips:
        return False

    if expected_ip in resolved_ips:
        return True

    return any(ip in network for ip in resolved_ips)


def shodan_expand_netranges(
    res,
    domain: str,
    cidrs: list[str],
    api_key: str,
    active_check: bool = False,
    timeout: float = 5.0,
):
    """
    Query Shodan for hostnames/domains in the supplied netblocks and return records
    that fit dnsrecon's output format. Results are constrained to the target domain
    and its subdomains to keep the output aligned with dnsrecon's domain-centric flow.
    """
    found_records = []
    seen_records = set()

    for cidr in cidrs:
        logger.info(f'Querying Shodan for net:{cidr}')
        matches = shodan_search_net(api_key, cidr, timeout=timeout)
        for match in matches:
            shodan_ip = str(match.get('ip_str', '')).strip()
            if not shodan_ip:
                continue

            match_org = str(match.get('org', '')).strip()
            candidates = []
            for key in ['hostnames', 'domains']:
                values = match.get(key, [])
                if not isinstance(values, list):
                    continue
                for value in values:
                    if isinstance(value, str):
                        hostname = value.strip().rstrip('.')
                        if hostname:
                            candidates.append(hostname)

            for hostname in candidates:
                if hostname != domain and not hostname.endswith(f'.{domain}'):
                    continue

                if active_check and not shodan_active_record_matches(res, hostname, shodan_ip, cidr):
                    continue

                dedupe_key = (hostname, shodan_ip, cidr)
                if dedupe_key in seen_records:
                    continue
                seen_records.add(dedupe_key)

                found_record = {
                    'domain': domain,
                    'type': 'A',
                    'name': hostname,
                    'address': shodan_ip,
                    'source': 'shodan',
                    'source_mode': 'active' if active_check else 'passive',
                    'netblock': cidr,
                }
                if match_org:
                    found_record['org'] = match_org

                logger.info(f'\t SHODAN {hostname} {shodan_ip} ({cidr})')
                found_records.append(found_record)

    return found_records


def expand_cidr(cidr_to_expand):
    """
    Function to expand a given CIDR and return an Array of IP Addresses that
    form the range covered by the CIDR.
    """
    return netaddr.IPNetwork(cidr_to_expand)


def expand_range(startip, endip):
    """
    Function to expand a given range and return an Array of IP Addresses that
    form the range.
    """
    return netaddr.IPRange(startip, endip)


def range2cidr(ip1, ip2):
    """
    Function to return the maximum CIDR given a range of IP's
    """
    r1 = netaddr.IPRange(ip1, ip2)
    return str(r1.cidrs()[-1])


def write_to_file(data, target_file):
    """
    Function for writing returned data to a file
    """
    with open(target_file, 'w') as fd:
        fd.write(data)


def generate_testname(name_len, name_suffix):
    """
    This function easily allows generating a testname
    to be used within the wildcard resolution and
    the NXDOMAIN hijacking checks
    """
    testname = SystemRandom().sample(ascii_letters + digits, name_len)
    return ''.join(testname) + '.' + name_suffix


def check_wildcard(res, domain_trg):
    """
    Function for checking if Wildcard resolution is configured for a Domain
    """
    testname = generate_testname(12, domain_trg)

    ips = res.get_a(testname)
    if not ips:
        return None

    wildcard_set = set()
    logger.debug('Wildcard resolution is enabled on this domain')
    for ip in ips:
        logger.debug(f'It is resolving to {ip[2]}')
        wildcard_set.add(ip[2])
    logger.debug('All queries will resolve to this list of addresses!!')
    return wildcard_set


def check_nxdomain_hijack(nameserver):
    """
    Function for checking if a name server performs NXDOMAIN hijacking
    """
    testname = generate_testname(20, 'com')

    res = dns.resolver.Resolver(configure=False)
    res.nameservers = [nameserver]
    res.timeout = 5.0
    res.use_edns(0, 0, 1232)

    address = []

    for record_type in ('A', 'AAAA'):
        try:
            answers = res.resolve(testname, record_type, tcp=True)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers) as e:
            # Filtering resolvers mark rewritten answers with EDE 15-17 (Blocked,
            # Censored, Filtered) even when they return a plain NXDOMAIN.
            ede = extended_errors_from_exception(e)
            if ede:
                logger.warning(f'Nameserver {nameserver} reported {ede} for {testname}')
            continue
        except (
            OSError,
            dns.exception.Timeout,
            dns.resolver.NoAnswer,
            dns.query.BadResponse,
        ):
            continue

        if answers:
            for ardata in answers.response.answer:
                for rdata in ardata:
                    if rdata.rdtype == 5:
                        target_ = rdata.target.to_text()
                        if target_.endswith('.'):
                            target_ = target_[:-1]
                        address.append(target_)
                    else:
                        address.append(rdata.address)

    if not address:
        return False

    addresses = ', '.join(address)
    logger.error(f'Nameserver {nameserver} performs NXDOMAIN hijacking')
    logger.error(f'It resolves nonexistent domains to {addresses}')
    ede = format_extended_errors(answers.response)
    if ede:
        logger.error(f'The answer carried {ede}')
    logger.error('This server has been removed from the name server list!')
    return True


def brute_tlds(res, domain, verbose=False, thread_num=None):
    """
    This function performs a check of a given domain for known TLD values.
    Prints and returns a dictionary of the results.
    """

    total_tlds = []
    try:
        tlds_list = httpx.get(
            'https://raw.githubusercontent.com/publicsuffix/list/master/public_suffix_list.dat', timeout=30.0
        ).text
    except Exception as e:
        tlds_list = ''
        logger.error(f'Error {e} retrieving TLDs list')

    for tld in tlds_list.split('\n'):
        if '/' not in tld.strip() and tld.strip() != '':
            total_tlds.append(tld.strip().lower().replace('*.', ''))

    # Let the user know how long it could take
    total_combinations = len(total_tlds)
    duration = time.strftime('%H:%M:%S', time.gmtime(total_combinations / 3))
    logger.info(f'The operation could take up to: {duration}')

    found_tlds = []

    targets = [f'{domain}.{tld}' for tld in total_tlds]
    if verbose:
        for full_domain in targets:
            logger.info(f'Queuing: {full_domain}')

    def on_result(full_domain, rows):
        # Display results as soon as each lookup completes
        for type_, name_, addr_ in rows:
            if type_ in ['A', 'AAAA']:
                logger.info(f'\t {type_} {name_} {addr_}')
                found_tlds.append({'type': type_, 'name': name_, 'address': addr_})

    try:
        res.bulk_lookup('ip', targets, thread_num, on_result)
    except Exception as e:
        logger.error(f'Error during brute force: {e}')

    logger.info(f'{len(found_tlds)} Records Found')
    return found_tlds


def brute_srv(res, domain, verbose=False, thread_num=None):
    """
    Brute-force most common SRV records for a given Domain. Returns an Array with
    records found.
    """
    global brtdata
    brtdata = []
    returned_records = []
    srvrcd = [
        '_gc._tcp.',
        '_kerberos._tcp.',
        '_kerberos._udp.',
        '_ldap._tcp.',
        '_test._tcp.',
        '_sips._tcp.',
        '_sip._udp.',
        '_sip._tcp.',
        '_aix._tcp.',
        '_aix._tcp.',
        '_finger._tcp.',
        '_ftp._tcp.',
        '_http._tcp.',
        '_nntp._tcp.',
        '_telnet._tcp.',
        '_whois._tcp.',
        '_h323cs._tcp.',
        '_h323cs._udp.',
        '_h323be._tcp.',
        '_h323be._udp.',
        '_h323ls._tcp.',
        '_https._tcp.',
        '_h323ls._udp.',
        '_sipinternal._tcp.',
        '_sipinternaltls._tcp.',
        '_sip._tls.',
        '_sipfederationtls._tcp.',
        '_jabber._tcp.',
        '_xmpp-server._tcp.',
        '_xmpp-client._tcp.',
        '_imap.tcp.',
        '_certificates._tcp.',
        '_crls._tcp.',
        '_pgpkeys._tcp.',
        '_pgprevokations._tcp.',
        '_cmp._tcp.',
        '_svcp._tcp.',
        '_crl._tcp.',
        '_ocsp._tcp.',
        '_PKIXREP._tcp.',
        '_smtp._tcp.',
        '_hkp._tcp.',
        '_hkps._tcp.',
        '_jabber._udp.',
        '_xmpp-server._udp.',
        '_xmpp-client._udp.',
        '_jabber-client._tcp.',
        '_jabber-client._udp.',
        '_kerberos.tcp.dc._msdcs.',
        '_ldap._tcp.ForestDNSZones.',
        '_ldap._tcp.dc._msdcs.',
        '_ldap._tcp.pdc._msdcs.',
        '_ldap._tcp.gc._msdcs.',
        '_kerberos._tcp.dc._msdcs.',
        '_kpasswd._tcp.',
        '_kpasswd._udp.',
        '_imap._tcp.',
        '_imaps._tcp.',
        '_submission._tcp.',
        '_pop3._tcp.',
        '_pop3s._tcp.',
        '_caldav._tcp.',
        '_caldavs._tcp.',
        '_carddav._tcp.',
        '_carddavs._tcp.',
        '_x-puppet._tcp.',
        '_x-puppet-ca._tcp.',
        '_autodiscover._tcp.',
    ]

    try:
        with futures.ThreadPoolExecutor(max_workers=thread_num) as executor:
            if verbose:
                for srvtype in srvrcd:
                    srvtype_domain = srvtype + domain
                    logger.info(f'Trying {srvtype_domain}...')
            future_results = {executor.submit(res.get_srv, srvtype + domain): srvtype for srvtype in srvrcd}
            # Display logs as soon as a thread is finished
            for future in futures.as_completed(future_results):
                result = future.result()
                for type_, name_, target_, addr_, port_, priority_ in result:
                    returned_records.append(
                        {
                            'type': type_,
                            'domain': domain,
                            'name': name_,
                            'target': target_,
                            'address': addr_,
                            'port': port_,
                        }
                    )
                    logger.info(f'\t {type_} {name_} {target_} {addr_} {port_}')
    except Exception as e:
        logger.error(e)

    if len(returned_records) > 0:
        logger.info(f'{len(returned_records)} Records Found')
    else:
        logger.error(f'No SRV Records Found for {domain}')

    return returned_records


def brute_reverse(res, ip_list, verbose=False, thread_num=None):
    """
    Reverse look-up brute force for given CIDR example 192.168.1.1/24. Returns an
    Array of found records.
    """
    global brtdata
    brtdata = []
    returned_records = []

    # Ensure that ip_list contains individual IPs instead of IPNetwork or IPRange objects.
    expanded_ips = []
    for entry in ip_list:
        if isinstance(entry, netaddr.IPNetwork) or isinstance(entry, netaddr.IPRange):
            expanded_ips.extend(list(entry))
        else:
            expanded_ips.append(entry)

    if not expanded_ips:
        logger.error('No IP addresses provided for reverse lookup')
        return []

    start_ip = expanded_ips[0]
    end_ip = expanded_ips[-1]
    logger.info(f'Performing Reverse Lookup from {start_ip} to {end_ip}')

    if verbose:
        for ip in expanded_ips:
            logger.info(f'Trying {ip}')

    def on_result(ip_address, rows):
        # Display logs as soon as each lookup completes
        for type_, name_, addr_ in rows:
            returned_records.append({'type': type_, 'name': name_, 'address': addr_})
            logger.info(f'\t {type_} {name_} {addr_}')

    try:
        res.bulk_lookup('ptr', (str(ip) for ip in expanded_ips), thread_num, on_result)
    except Exception as e:
        logger.error(f'Error during reverse lookup: {e}')

    logger.info(f'{len(returned_records)} Records Found')
    return returned_records


def brute_domain(
    res,
    dictfile,
    dom,
    filter_=None,
    verbose=False,
    ignore_wildcard=False,
    thread_num=None,
):
    """
    Main Function for domain brute forcing
    """
    global brtdata
    brtdata = []

    # Check if wildcard resolution is enabled
    wildcard_set = check_wildcard(res, dom)
    if wildcard_set and not ignore_wildcard:
        logger.info('Do you wish to continue? [Y/n]')
        i = input().lower().strip()
        if i not in ['y', 'yes']:
            logger.error('Domain bruteforcing aborted.')
            return None

    found_hosts = []

    dictfile = os.path.abspath(os.path.expanduser(dictfile))

    # Check if the Dictionary file exists
    if not os.path.isfile(dictfile):
        logger.error(f'Dictionary file not found: {dictfile}')
        return []

    try:
        with open(dictfile) as fd:
            suffix = dom.strip().rstrip('.')
            words = (line.strip() for line in fd)
            targets = list(dict.fromkeys(f'{word}.{suffix}' for word in words if word and not word.startswith('#')))
            if verbose:
                for target in targets:
                    logger.info(f'Trying {target}')
    except OSError as e:
        logger.error(f'Failed to read dictionary file {dictfile}: {e}')
        return []

    def on_result(target, result):
        # Display logs as soon as each lookup completes
        for type_, name_, address_or_target_ in result:
            print_and_append = False
            found_dict = {'type': type_, 'name': name_}
            if type_ in ['A', 'AAAA']:
                # Filter Records if filtering was enabled
                if filter_:
                    if not wildcard_set or address_or_target_ not in wildcard_set:
                        print_and_append = True
                        found_dict['address'] = address_or_target_
                else:
                    print_and_append = True
                    found_dict['address'] = address_or_target_
            elif type_ == 'CNAME':
                print_and_append = True
                found_dict['target'] = address_or_target_

            if print_and_append:
                logger.info(f'\t {type_} {name_} {address_or_target_}')
                found_hosts.append(found_dict)

        brtdata.append(res)

    res.bulk_lookup('ip', targets, thread_num, on_result)

    logger.info(f'{len(found_hosts)} Records Found')
    return found_hosts


def in_cache(res, dict_file, ns):
    """
    Function for Cache Snooping, it will check a given NS server for a specific
    type of records for a given domain are in its cache.
    """
    found_records = []
    with open(dict_file) as f:
        for zone in f:
            dom_to_query = zone.strip()
            if not dom_to_query or dom_to_query.startswith('#'):
                continue
            try:
                query = dns.message.make_query(dom_to_query, dns.rdatatype.A, dns.rdataclass.IN)
                query.flags ^= dns.flags.RD
                answer = res.query(query, ns)
            except (dns.exception.DNSException, OSError) as e:
                logger.error(f'Cache snooping query for {dom_to_query} failed: {e}')
                continue

            for an in answer.answer:
                for rcd in an:
                    if rcd.rdtype not in [1, 5]:
                        continue

                    name_ = an.name.to_text().rstrip('.')
                    found_record = {'name': name_, 'ttl': an.ttl}
                    status = f'\tName: {name_} TTL: {an.ttl} '

                    if rcd.rdtype == 1:
                        found_record['type'] = 'A'
                        found_record['address'] = rcd.address
                        status += f'Address: {rcd.address} Type: A'
                    elif rcd.rdtype == 5:
                        found_record['type'] = 'CNAME'
                        found_record['target'] = rcd.target.to_text().rstrip('.')
                        status += f'Target: {found_record["target"]} Type: CNAME'

                    logger.info(status)
                    found_records.append(found_record)

    return found_records


def se_result_process(res, domain, se_entries):
    """
    This function processes the results returned from a Search Engine and does
    an A and AAAA query for the IP of the found host. Prints and returns a dictionary
    with all the results found.
    """
    if not se_entries:
        return None

    resolved_se_entries = []
    for se_entry in se_entries:
        for type_, name_, address_or_target_ in res.get_ip(se_entry):
            if type_ not in ['A', 'AAAA', 'CNAME']:
                continue

            logger.info(f'\t {type_} {name_} {address_or_target_}')
            resolved_se_entry = {'type': type_, 'name': name_, 'domain': domain}

            if type_ in ['A', 'AAAA']:
                resolved_se_entry['address'] = address_or_target_
            elif type_ == 'CNAME':
                resolved_se_entry['target'] = address_or_target_

            resolved_se_entries.append(resolved_se_entry)

    logger.info(f'{len(resolved_se_entries)} Records Found')
    return resolved_se_entries


def get_whois_nets_iplist(ip_list):
    """
    This function will perform whois queries against a list of IP's and extract
    the net ranges and if available the organization list of each and remover any
    duplicate entries.
    """
    seen = {}
    idfun = repr
    found_nets = []
    for ip in ip_list:
        if ip != 'no_ip':
            # Find appropriate Whois Server for the IP
            whois_server = get_whois(ip)
            # If we get a Whois server Process get the whois and process.
            if whois_server:
                whois_data = whois(ip, whois_server)
                arin_style = re.search('NetRange', whois_data)
                ripe_apic_style = re.search('netname', whois_data)
                if arin_style or ripe_apic_style:
                    net = get_whois_nets(whois_data)
                    if net:
                        for network in net:
                            org = get_whois_orgname(whois_data)
                            found_nets.append(
                                {
                                    'start': network[0],
                                    'end': network[1],
                                    'orgname': ''.join(org),
                                }
                            )
                else:
                    for line in whois_data.splitlines():
                        recordentrie = re.match(r'^(.*)\s\S*-\w*\s\S*\s(\S*\s-\s\S*)', line)
                        if recordentrie:
                            org = recordentrie.group(1)
                            net = get_whois_nets(recordentrie.group(2))
                            for network in net:
                                found_nets.append(
                                    {
                                        'start': network[0],
                                        'end': network[1],
                                        'orgname': ''.join(org),
                                    }
                                )
    # Remove Duplicates
    return [seen.setdefault(idfun(e), e) for e in found_nets if idfun(e) not in seen]


def whois_ips(res, ip_list, whois_ranges=None, interactive=None):
    """
    This function will process the results of the whois lookups and present the
    user with the list of net ranges found and ask the user if he wishes to perform
    a reverse lookup on any of the ranges or all the ranges. When stdin is not
    attached to a TTY (pipelines, CI, REST API, containers without -it), the
    prompt is skipped and all discovered ranges are reverse-looked-up by default.
    Pass interactive=False to skip the prompt regardless of stdin (e.g. from the API).
    """
    found_records = []
    logger.info('Performing Whois lookup against records found.')
    list_whois = whois_ranges if whois_ranges is not None else get_whois_nets_iplist(unique(ip_list))
    if len(list_whois) > 0:
        logger.info('The following IP Ranges were found:')
        for i in range(len(list_whois)):
            logger.info(
                '\t {} {}-{} {}'.format(
                    str(i) + ')',
                    list_whois[i]['start'],
                    list_whois[i]['end'],
                    list_whois[i]['orgname'],
                )
            )
        if interactive is None:
            interactive = sys.stdin.isatty()
        if interactive:
            logger.info('What Range do you wish to do a Reverse Lookup for?')
            logger.info('number, comma separated list, a for all or n for none')
            val = sys.stdin.readline()[:-1]
            answer = str(val).split(',')
        else:
            logger.warning('Non-interactive stdin detected; defaulting to reverse lookup of all discovered ranges.')
            answer = ['a']

        if 'a' in answer:
            for i in range(len(list_whois)):
                logger.info('Performing Reverse Lookup of range {}-{}'.format(list_whois[i]['start'], list_whois[i]['end']))
                found_records.append(brute_reverse(res, expand_range(list_whois[i]['start'], list_whois[i]['end'])))

        elif 'n' in answer:
            logger.info('No Reverse Lookups will be performed.')
        else:
            for a in answer:
                net_selected = list_whois[int(a)]
                logger.info(net_selected['orgname'])
                logger.info('Performing Reverse Lookup of range {}-{}'.format(net_selected['start'], net_selected['end']))
                found_records.append(brute_reverse(res, expand_range(net_selected['start'], net_selected['end'])))
    else:
        logger.error('No IP Ranges were found in the Whois query results')

    return found_records


def prettify(elem):
    """
    Return a pretty-printed XML string for the Element.
    """
    rough_string = ElementTree.tostring(elem, 'utf-8')
    reparsed = minidom.parseString(rough_string)
    return reparsed.toprettyxml(indent='    ')


def dns_record_from_dict(record_dict_list, scan_info, domains):
    """
    Saves DNS Records to XML Given a list of dictionaries, each representing
    a record to be saved, returns the XML Document formatted.
    """
    xml_doc = Element('dnsrecon')

    # Add scan information
    scanelem = Element('scaninfo')
    scanelem.attrib['arguments'] = scan_info[0]
    scanelem.attrib['time'] = scan_info[1]
    xml_doc.append(scanelem)

    for domain in domains:
        domelem = Element('domain')
        domelem.attrib['domain_name'] = domain
        xml_doc.append(domelem)

        # Filter records for the current domain
        domain_records = [r for r in record_dict_list if r.get('domain') == domain]

        for r in domain_records:
            elem = Element('record')
            for k, v in r.items():
                if k != 'domain':  # Domain already represented by domelem
                    elem.attrib[k] = str(v)
            domelem.append(elem)

    return prettify(xml_doc)


def create_db(db):
    """
    This function will create the specified database if not present, and it will create
    the table needed for storing the data returned by the modules.
    """

    # Connect to the DB
    con = sqlite3.connect(db)

    # Create SQL Queries to be used in the script
    make_table = """CREATE TABLE data (
    serial integer  Primary Key Autoincrement,
    domain TEXT(256),
    type TEXT(8),
    name TEXT(32),
    address TEXT(32),
    target TEXT(32),
    port TEXT(8),
    text TEXT(256),
    zt_dns TEXT(32)
    )"""

    # Set the cursor for connection
    con.isolation_level = None
    cur = con.cursor()

    # Connect and create table
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='data';")
    if cur.fetchone() is None:
        cur.execute(make_table)
        con.commit()
    else:
        pass


def make_csv(data):
    """
    Build CSV output with the csv module so commas, quotes and newlines inside
    record values (TXT strings especially) cannot shift or split columns.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator='\n')
    writer.writerow(['Domain', 'Type', 'Name', 'Address', 'Target', 'Port', 'String'])

    for record_tmp in data:
        record = record_tmp
        # make sure that we are working with a dictionary.
        if not isinstance(record, dict):
            # the representation of data[i] is a list of one dictionary
            # we want to exploit this dictionary
            record = record_tmp[0]

        domain = record.get('domain', '')
        type_ = record['type'].upper()

        if type_ in ['PTR', 'A', 'AAAA', 'NS', 'SOA', 'MX']:
            if type_ in ['PTR', 'A', 'AAAA']:
                name = record.get('name', '')
            elif type_ == 'NS':
                name = record.get('target', '')
            elif type_ == 'SOA':
                name = record.get('mname', '')
            elif type_ == 'MX':
                name = record.get('exchange', '')

            writer.writerow([domain, type_, name, record.get('address', ''), '', '', ''])

        elif type_ in ['TXT', 'SPF']:
            name = ''
            if 'zone_server' not in record:
                if type_ == 'SPF':
                    name = record.get('domain', '')
                else:
                    name = record.get('name', '')

            writer.writerow([domain, type_, name, '', '', '', f"'{record.get('strings', '')}'"])

        elif type_ == 'SRV':
            writer.writerow([
                domain,
                type_,
                record.get('name', ''),
                record.get('address', ''),
                record.get('target', ''),
                record.get('port', ''),
                '',
            ])

        elif type_ == 'CNAME':
            writer.writerow([
                domain,
                type_,
                record.get('name', ''),
                '',
                record.get('target', record.get('address', '')),
                '',
                '',
            ])

        else:
            # Handle not common records
            s = '; '.join([f'{k}={v}' for k, v in record.items() if k != 'type'])
            writer.writerow([domain, type_, '', '', '', '', f"'{s}'"])

    return buffer.getvalue()


def write_json(jsonfile, data, scan_info):
    """
    Function to write DNS Records SOA, PTR, NS, A, AAAA, MX, TXT, SPF and SRV to
    JSON file.
    """
    scaninfo = {'type': 'ScanInfo', 'arguments': scan_info[0], 'date': scan_info[1]}
    # Do not mutate the caller's list: the other writers share it
    json_data = json.dumps([scaninfo, *data], sort_keys=True, indent=4, separators=(',', ': '))
    write_to_file(json_data, jsonfile)


def write_db(db, data):
    """
    Function to write DNS Records SOA, PTR, NS, A, AAAA, MX, TXT, SPF and SRV to
    DB.
    """

    con = sqlite3.connect(db)
    # Set the cursor for connection
    con.isolation_level = None
    cur = con.cursor()

    # Normalize the dictionary data
    for n in data:
        record_type = n['type']
        domain = n.get('domain', '')

        if re.match(r'PTR|^[A]$|AAAA', record_type):
            query = 'insert into data( domain, type, name, address ) values( ?, ?, ?, ? )'
            params = (domain, record_type, n.get('name', ''), n.get('address', ''))

        elif re.match(r'NS$', record_type):
            query = 'insert into data( domain, type, name, address ) values( ?, ?, ?, ? )'
            params = (domain, record_type, n.get('target', ''), n.get('address', ''))

        elif re.match(r'SOA', record_type):
            query = 'insert into data( domain, type, name, address ) values( ?, ?, ?, ? )'
            params = (domain, record_type, n.get('mname', ''), n.get('address', ''))

        elif re.match(r'MX', record_type):
            query = 'insert into data( domain, type, name, address ) values( ?, ?, ?, ? )'
            params = (domain, record_type, n.get('exchange', ''), n.get('address', ''))

        elif re.match(r'TXT', record_type):
            # Keep the name: _dmarc/_domainkey rows are useless without it
            query = 'insert into data( domain, type, name, text) values( ?, ?, ?, ? )'
            params = (domain, record_type, n.get('name', ''), n.get('strings', ''))

        elif re.match(r'SPF', record_type):
            query = 'insert into data( domain, type, text) values( ?, ?, ? )'
            params = (domain, record_type, n.get('strings', ''))

        elif re.match(r'SRV', record_type):
            query = 'insert into data( domain, type, name, target, address, port ) values( ?, ?, ?, ?, ?, ? )'
            params = (domain, record_type, n.get('name', ''), n.get('target', ''), n.get('address', ''), n.get('port', ''))

        elif re.match(r'CNAME', record_type):
            query = 'insert into data( domain, type, name, target ) values( ?, ?, ?, ? )'
            params = (domain, record_type, n.get('name', ''), n.get('target', n.get('address', '')))
        elif re.match(r'CAA', record_type):
            # Preserve some of the previous behavior when writing CAA records to the database would fall into the else clause
            text = ','.join([f'{key}={value}' for key, value in n.items() if key != 'type'])
            query = 'insert into data( domain, type, name, target, address, text ) values (?, ?, ?, ?, ?, ?)'
            params = (domain, record_type, n.get('name', ''), n.get('target', ''), n.get('address', ''), text)

        else:
            # Handle not common records
            record_data = ''.join([f'{key}={value},' for key, value in n.items() if key != 'type'])
            query = 'insert into data( domain, type, text ) values (?, ?, ?)'
            params = (domain, record_type, record_data)

        # Execute Query and commit
        cur.execute(query, params)
        con.commit()


def get_nsec_type(domain, res):
    target = '0.' + domain

    answer = get_a_answer(res, target, res.primary_nameserver, res._res.timeout)
    for a in answer.authority:
        if a.rdtype == 50:
            return 'NSEC3'
        elif a.rdtype == 47:
            return 'NSEC'


def dns_sec_check(domain, res):
    """
    Check if a zone is configured for DNSSEC and if so is NSEC or NSEC3 is used.
    """
    try:
        answer = res.resolve(domain, 'DNSKEY', res.primary_nameserver)
        logger.info(f'DNSSEC is configured for {domain}')
        nsectype = get_nsec_type(domain, res)
        logger.info('DNSKEYs:')
        for rdata in answer:
            # The SEP bit (flags & 1) marks key-signing keys, e.g. 257 or revoked 385
            key_type = 'KSK' if rdata.flags & 1 else 'ZSK'
            logger.info(f'\t{nsectype} {key_type} {algorithm_to_text(rdata.algorithm)} {dns.rdata._hexify(rdata.key)}')
    # NXDOMAIN and Timeout propagate so callers decide (main() logs and moves on)
    except dns.resolver.NoNameservers as e:
        # e.g. 'EDE 6 (DNSSEC Bogus)' when the zone's signatures do not validate
        ede = extended_errors_from_exception(e)
        logger.error(f'All nameservers failed to answer the DNSSEC query for {domain}' + (f' ({ede})' if ede else ''))
    except dns.resolver.NoAnswer:
        logger.error(f'No answer for DNSSEC query for {domain}')


def check_bindversion(res, ns_server, timeout):
    """
    Check if the version of Bind can be queried for.
    """
    version = ''

    if not CONFIG or not CONFIG.get('disable_check_bindversion', False):
        flags = dns.flags.RD if res._recursion_desired else 0
        request = dns.message.make_query('version.bind', 'txt', 'ch', flags=flags)
        try:
            response = res.query(request, ns_server, timeout=timeout, one_rr_per_rrset=True)
            if len(response.answer) > 0:
                version = response.answer[0].to_text().split(' ')[-1]
                logger.info(f'\t Bind Version for {ns_server} {version}')

        except OSError, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoAnswer, dns.query.BadResponse:
            pass

    return version


def nsid_to_text(nsid: bytes) -> str:
    """Show an NSID as text when it is printable ASCII, otherwise as hex."""
    try:
        text = nsid.decode('ascii')
        if text.isprintable():
            return text
    except UnicodeDecodeError:
        pass
    return nsid.hex()


def check_nsid(res, ns_server, timeout):
    """
    Ask a name server for its Name Server Identifier (RFC 5001). Anycast operators
    use it to say which instance answered, e.g. 'fra1.ns.example'. Returns '' if
    the server does not supply one.
    """
    if CONFIG and CONFIG.get('disable_check_bindversion', False):
        return ''

    flags = dns.flags.RD if res._recursion_desired else 0
    request = dns.message.make_query(
        res._domain or '.', dns.rdatatype.SOA, flags=flags, use_edns=0, options=[dns.edns.NSIDOption(b'')]
    )
    try:
        response = res.query(request, ns_server, timeout=timeout)
    except OSError, EOFError, dns.exception.DNSException:
        return ''

    for option in response.options:
        if option.otype == dns.edns.OptionType.NSID and option.nsid:
            nsid = nsid_to_text(option.nsid)
            logger.info(f'\t NSID for {ns_server} {nsid}')
            return nsid
    return ''


def check_recursive(res, ns_server, timeout):
    """
    Check if an NS Server is recursive.
    """
    is_recursive = False

    if not CONFIG or not CONFIG.get('disable_check_recursion', False):
        query = dns.message.make_query('www.google.com.', dns.rdatatype.NS)
        try:
            response = res.query(query, ns_server, timeout)
            recursion_flag_pattern = r'\.*RA\.*'
            flags = dns.flags.to_text(response.flags)
            result = re.findall(recursion_flag_pattern, flags)
            if result:
                logger.error(f'\t Recursion enabled on NS Server {ns_server}')
                is_recursive = True
        except OSError, dns.exception.Timeout:
            pass

    return is_recursive


def general_enum(
    res,
    domain,
    do_axfr,
    do_bing,
    do_yandex,
    do_spf,
    do_whois,
    do_crt,
    zw,
    request_timeout,
    thread_num=None,
    do_shodan=False,
    shodan_api_key=None,
    shodan_active=False,
    interactive=None,
):
    """
    Function for performing general enumeration of a domain. It gets SOA, NS, MX
    A, AAAA and SRV records for a given domain. It will first try a Zone Transfer
    if not successful, it will try individual record type enumeration.
    """
    returned_records = []

    # Var for SPF Record Range Reverse Look-up
    found_spf_ranges = []

    # Var to hold the IP Addresses that will be queried in Whois
    ip_for_whois = []
    shodan_cidrs = []
    whois_ranges = None

    # Check if wildcards are enabled on the target domain
    check_wildcard(res, domain)

    # To identify when the records come from a Zone Transfer
    from_zt = False

    # Perform test for Zone Transfer against all NS servers of a Domain
    if do_axfr:
        zonerecs = res.zone_transfer()
        if zonerecs:
            returned_records.extend(zonerecs)
            from_zt = any(isinstance(record, dict) and record.get('zone_transfer') == 'success' for record in zonerecs)

    if from_zt:
        return returned_records

    # If a Zone Transfer was possible there is no need to enumerate the rest
    if not from_zt:
        # Check if DNSSEC is configured
        dns_sec_check(domain, res)

        # Enumerate SOA Record
        try:
            found_soa_records = res.get_soa()
            for found_soa_record in found_soa_records:
                logger.info(f'\t {found_soa_record[0]} {found_soa_record[1]} {found_soa_record[2]}')

                # Save dictionary of returned record
                returned_records.extend(
                    [
                        {
                            'domain': domain,
                            'type': found_soa_record[0],
                            'mname': found_soa_record[1],
                            'address': found_soa_record[2],
                        }
                    ]
                )

                ip_for_whois.append(found_soa_record[2])

        except Exception:
            logger.info(found_soa_records)
            if found_soa_records == []:
                logger.error(f'No SOA records found for {domain}')
            else:
                logger.error(f'Could not Resolve SOA Record for {domain}')

        # Enumerate Name Servers
        try:
            for ns_rcrd in res.get_ns():
                logger.info(f'\t {ns_rcrd[0]} {ns_rcrd[1]} {ns_rcrd[2]}')

                # Save dictionary of returned record
                recursive = check_recursive(res, ns_rcrd[2], res._res.timeout)
                bind_ver = check_bindversion(res, ns_rcrd[2], res._res.timeout)
                ns_record = {
                    'domain': domain,
                    'type': ns_rcrd[0],
                    'target': ns_rcrd[1],
                    'address': ns_rcrd[2],
                    'recursive': str(recursive),
                    'Version': bind_ver,
                }
                nsid = check_nsid(res, ns_rcrd[2], res._res.timeout)
                if nsid:
                    ns_record['nsid'] = nsid
                returned_records.append(ns_record)
                ip_for_whois.append(ns_rcrd[2])

        except dns.resolver.NoAnswer:
            logger.error(f'Could not Resolve NS Records for {domain}')
        except dns.resolver.NoNameservers as e:
            ede = extended_errors_from_exception(e)
            logger.error(f'All nameservers failed to answer the NS query for {domain}' + (f' ({ede})' if ede else ''))
            return returned_records

        # Enumerate MX Records
        try:
            for mx_rcrd in res.get_mx():
                logger.info(f'\t {mx_rcrd[0]} {mx_rcrd[1]} {mx_rcrd[2]}')

                # Save dictionary of returned record
                returned_records.extend(
                    [
                        {
                            'domain': domain,
                            'type': mx_rcrd[0],
                            'exchange': mx_rcrd[1],
                            'address': mx_rcrd[2],
                        }
                    ]
                )

                ip_for_whois.append(mx_rcrd[2])

        except dns.resolver.NoAnswer:
            logger.error(f'Could not Resolve MX Records for {domain}')
        except dns.resolver.NoNameservers:
            logger.error(f'All nameservers failed to answer the MX query for {domain}')

        # Enumerate A Record for the targeted Domain
        for a_rcrd in res.get_ip(domain):
            logger.info(f'\t {a_rcrd[0]} {a_rcrd[1]} {a_rcrd[2]}')

            # Save dictionary of returned record
            returned_records.extend(
                [
                    {
                        'domain': domain,
                        'type': a_rcrd[0],
                        'name': a_rcrd[1],
                        'address': a_rcrd[2],
                    }
                ]
            )

            ip_for_whois.append(a_rcrd[2])

        # Enumerate SFP and TXT Records for the target domain
        text_data = ''
        spf_text_data = res.get_spf()

        # Save dictionary of returned record
        if spf_text_data is not None:
            for s in spf_text_data:
                logger.info(f'\t {s[0]} {s[1]}')
                text_data = s[1]
                returned_records.extend([{'domain': domain, 'type': s[0], 'strings': s[1]}])

        txt_text_data = res.get_txt()

        # Save dictionary of returned record
        if txt_text_data is not None:
            for t in txt_text_data:
                logger.info(f'\t {t[0]} {t[1]} {t[2]}')
                text_data += t[2]
                returned_records.extend([{'domain': domain, 'type': t[0], 'name': t[1], 'strings': t[2]}])

        domainkey_text_data = res.get_txt('_domainkey.' + domain)

        # Save dictionary of returned record
        if domainkey_text_data is not None:
            for t in domainkey_text_data:
                logger.info(f'\t {t[0]} {t[1]} {t[2]}')
                text_data += t[2]
                returned_records.extend([{'domain': domain, 'type': t[0], 'name': t[1], 'strings': t[2]}])

        # Process SPF records if selected
        if do_spf and len(text_data) > 0:
            logger.info('Expanding IP ranges found in DNS and TXT records for Reverse Look-up')
            processed_spf_data = process_spf_data(res, text_data)
            if processed_spf_data is not None:
                found_spf_ranges.extend(processed_spf_data)
            if do_shodan:
                shodan_cidrs.extend(get_spf_networks(res, text_data))
            if len(found_spf_ranges) > 0:
                logger.info('Performing Reverse Look-up of SPF Ranges')
                returned_records.extend(brute_reverse(res, unique(found_spf_ranges)))
            else:
                logger.info('No IP Ranges were found in SPF and TXT Records')

        # Enumerate SRV Records for the targeted Domain
        logger.info('Enumerating SRV Records')
        srv_rcd = brute_srv(res, domain, thread_num=thread_num)
        if srv_rcd:
            for r in srv_rcd:
                ip_for_whois.append(r['address'])
                returned_records.extend(
                    [
                        {
                            'domain': domain,
                            'type': r['type'],
                            'name': r['name'],
                            'target': r['target'],
                            'address': r['address'],
                            'port': r['port'],
                        }
                    ]
                )

        # Do Bing Search enumeration if selected
        if do_bing:
            logger.info('Performing Bing Search Enumeration')
            try:
                bing_names = scrape_bing(domain)
            except httpx.HTTPError as e:
                logger.error(f'Bing enumeration failed: {e!s} — skipping')
                bing_names = []
            bing_rcd = se_result_process(res, domain, bing_names) if bing_names else []
            if bing_rcd:
                for r in bing_rcd:
                    if 'address' in r:
                        ip_for_whois.append(r['address'])
                returned_records.extend(bing_rcd)

        # Do Yandex Search enumeration if selected
        if do_yandex:
            logger.info('Performing Yandex Search Enumeration')
            try:
                yandex_names = scrape_yandex(domain)
            except httpx.HTTPError as e:
                logger.error(f'Yandex enumeration failed: {e!s} — skipping')
                yandex_names = []
            yandex_rcd = se_result_process(res, domain, yandex_names) if yandex_names else []
            if yandex_rcd:
                for r in yandex_rcd:
                    if 'address' in r:
                        ip_for_whois.append(r['address'])
                returned_records.extend(yandex_rcd)

        if do_crt:
            logger.info('Performing Crt.sh Search Enumeration')
            try:
                crt_names = scrape_crtsh(domain)
            except httpx.HTTPError as e:
                logger.error(f'crt.sh enumeration failed after retries: {e!s} — skipping')
                crt_names = []
            crt_rcd = se_result_process(res, domain, crt_names) if crt_names else []
            if crt_rcd:
                for r in crt_rcd:
                    if 'address' in r:
                        ip_for_whois.append(r['address'])
                returned_records.extend(crt_rcd)

        if do_shodan and do_whois:
            whois_ranges = get_whois_nets_iplist(unique(ip_for_whois))
            shodan_cidrs.extend(whois_netranges_to_cidrs(whois_ranges))

        if do_shodan:
            if shodan_api_key:
                shodan_nets = unique(shodan_cidrs)
                if shodan_nets:
                    mode = 'active' if shodan_active else 'passive'
                    logger.info(f'Performing Shodan {mode} netblock search against {len(shodan_nets)} discovered networks')
                    returned_records.extend(
                        shodan_expand_netranges(
                            res=res,
                            domain=domain,
                            cidrs=shodan_nets,
                            api_key=shodan_api_key,
                            active_check=shodan_active,
                            timeout=request_timeout,
                        )
                    )
                else:
                    logger.info('No SPF/Whois netblocks available for Shodan expansion')
            else:
                logger.error('Shodan expansion requested but no API key was provided. Use --shodan-key or SHODAN_API_KEY.')

        if do_whois:
            try:
                whois_rcd = whois_ips(res, ip_for_whois, whois_ranges=whois_ranges, interactive=interactive)
            except Exception as e:
                logger.error(f'WHOIS enumeration failed: {e!s} — skipping')
                whois_rcd = None
            if whois_rcd:
                for r in whois_rcd:
                    returned_records.extend(r)

        if zw:
            zone_info = ds_zone_walk(res, domain, request_timeout)
            if zone_info:
                returned_records.extend(zone_info)

        return returned_records


def query_ds(res, target, ns, timeout=5.0):
    """
    Function for performing DS Record queries. Returns answer object. Since a
    timeout will break the DS NSEC chain of a zone walk, it will exit if a timeout
    happens.
    """
    try:
        flags = dns.flags.RD if res._recursion_desired else 0
        query = dns.message.make_query(target, dns.rdatatype.DS, dns.rdataclass.IN, flags=flags)
        query.flags += dns.flags.CD
        query.use_edns(edns=True, payload=4096)
        query.want_dnssec(True)
        answer = res.query(query, ns, timeout)
    except dns.exception.Timeout:
        logger.error('A timeout error occurred please make sure you can reach the target DNS Servers')
        logger.error(f'directly and requests are not being filtered. Increase the timeout from {timeout} second')
        logger.error('to a higher number with --lifetime <time> option.')
        sys.exit(1)
    except Exception:
        logger.error(f'Unexpected error: {sys.exc_info()[0]}')
        raise
    return answer


def get_constants(prefix):
    """
    Create a dictionary mapping socket module constants to their names.
    """
    return {getattr(socket, n): n for n in dir(socket) if n.startswith(prefix)}


def socket_resolv(target):
    """
    Resolve IPv4 and IPv6 .
    """
    found_recs = []
    families = get_constants('AF_')
    types = get_constants('SOCK_')
    try:
        for response in socket.getaddrinfo(target, 0):
            # Unpack the response tuple
            family, socktype, proto, canonname, sockaddr = response
            if families[family] == 'AF_INET' and types[socktype] == 'SOCK_DGRAM':
                found_recs.append(['A', target, sockaddr[0]])
            elif families[family] == 'AF_INET6' and types[socktype] == 'SOCK_DGRAM':
                found_recs.append(['AAAA', target, sockaddr[0]])
    except Exception:
        return found_recs
    return found_recs


def lookup_next(target, res):
    """
    Try to get the most accurate information for the record found.
    """
    returned_records = []

    if re.search(r'^_[A-Za-z0-9_-]*\._[A-Za-z0-9_-]*\.', target, re.I):
        srv_answer = res.get_srv(target)
        if len(srv_answer) > 0:
            for r in srv_answer:
                logger.info('\t {}'.format(' '.join(r)))
                returned_records.append(
                    {
                        'type': r[0],
                        'name': r[1],
                        'target': r[2],
                        'address': r[3],
                        'port': r[4],
                    }
                )

    elif re.search(r'(_autodiscover\.|_spf\.|_domainkey\.)', target, re.I):
        txt_answer = res.get_txt(target)
        if len(txt_answer) > 0:
            for r in txt_answer:
                logger.info('\t {}'.format(' '.join(r)))
                returned_records.append({'type': r[0], 'name': r[1], 'strings': r[2]})
        else:
            txt_answer = res.get_txt(target)
            if len(txt_answer) > 0:
                for r in txt_answer:
                    logger.info('\t {}'.format(' '.join(r)))
                    returned_records.append({'type': r[0], 'name': r[1], 'strings': r[2]})
            else:
                logger.info(f'\t A {target} no_ip')
                returned_records.append({'type': 'A', 'name': target, 'address': 'no_ip'})

    else:
        a_answer = res.get_ip(target)
        if len(a_answer) > 0:
            for r in a_answer:
                logger.info(f'\t {r[0]} {r[1]} {r[2]}')
                if r[0] == 'CNAME':
                    returned_records.append({'type': r[0], 'name': r[1], 'target': r[2]})
                else:
                    returned_records.append({'type': r[0], 'name': r[1], 'address': r[2]})
        else:
            a_answer = socket_resolv(target)
            if len(a_answer) > 0:
                for r in a_answer:
                    logger.info(f'\t {r[0]} {r[1]} {r[2]}')
                    returned_records.append({'type': r[0], 'name': r[1], 'address': r[2]})
            else:
                logger.info(f'\t A {target} no_ip')
                returned_records.append({'type': 'A', 'name': target, 'address': 'no_ip'})

    return returned_records


def get_a_answer(res, target, ns, timeout):
    flags = dns.flags.RD if res._recursion_desired else 0
    query = dns.message.make_query(target, dns.rdatatype.A, dns.rdataclass.IN, flags=flags)
    query.flags += dns.flags.CD
    query.use_edns(edns=True, payload=4096)
    query.want_dnssec(True)
    answer = res.query(query, ns, timeout)
    return answer


def get_next(res, target, ns, timeout):
    next_host = None
    response = get_a_answer(res, target, ns, timeout)
    for a in response.authority:
        if a.rdtype == 47:
            for r in a:
                next_host = r.next.to_text()[:-1]
    return next_host


def ds_zone_walk(res, domain, request_timeout):
    """
    Perform DNSSEC Zone Walk using NSEC records found in the error an additional
    records section of the message to find the next host to query in the zone.
    """
    logger.info(f'Performing NSEC Zone Walk for {domain}')
    res, nameserver = authoritative_helper(res, domain, request_timeout)
    timeout = res._res.timeout
    origin = dns.name.from_text(domain)

    records = []

    def walk_targets(hostname):
        """
        Names whose NSEC answers reveal what follows hostname: the name itself, its
        immediate successor including children ('\\000.www') and, below the apex, its
        next sibling skipping children ('www\\000'), per RFC 4471.
        """
        name = dns.name.from_text(hostname)
        targets = [name]
        for prefix_ok in (True, False):
            if not prefix_ok and name == origin:
                continue
            try:
                targets.append(name.successor(origin, prefix_ok=prefix_ok))
            except ValueError, dns.name.NameTooLong:
                continue
        return targets

    pending = {domain}
    finished = set()

    # Only follow NSEC names inside the zone being walked
    walk_filter = '.' + domain.rstrip('.').lower()

    try:
        while pending:
            # Get the next pending hostname
            hostname = pending.pop()
            finished.add(hostname)

            # Get all the records we can for the hostname
            records.extend(lookup_next(hostname, res))

            for target in walk_targets(hostname):
                # Perform a DNS query for the target and process the response
                if not nameserver:
                    response = get_a_answer(res, target, res.primary_nameserver, timeout)
                else:
                    response = get_a_answer(res, target, nameserver, timeout)
                for a in response.authority:
                    if a.rdtype != 47:
                        continue

                    # NSEC records give two results:
                    #   1) The previous existing hostname that is signed
                    #   2) The subsequent existing hostname that is signed
                    # Add the latter to our list of pending hostnames
                    for r in a:
                        # As an optimization Cloudflare (and perhaps others)
                        # return '\000.' instead of NODATA when a record doesn't
                        # exist. Detect this and avoid becoming tarpitted while
                        # permuting the namespace.
                        if r.next.to_text()[:5] == '\\000.':
                            continue

                        # Avoid walking outside of the target domain. This
                        # happens with certain misconfigured domains.
                        next_name = r.next.to_text()[:-1]
                        if next_name.lower().endswith(walk_filter):
                            pending.add(next_name)

            # Ensure nothing pending has already been queried
            pending -= finished

    except KeyboardInterrupt:
        logger.error('You have pressed Ctrl + C. Saving found records.')

    except dns.exception.Timeout:
        logger.error('A timeout error occurred while performing the zone walk please make ')
        logger.error('sure you can reach the target DNS Servers directly and requests')
        logger.error('are not being filtered. Increase the timeout to a higher number')
        logger.error('with --lifetime <time> option.')

    except EOFError:
        logger.error(f'SoA nameserver {nameserver} failed to answer the DNSSEC query for {target}')

    except OSError:
        logger.error(f'SoA nameserver {nameserver} failed to answer the DNSSEC query for {domain}')

    # Give a summary of the walk
    if len(records) > 0:
        logger.info(f'{len(records)} records found')
    else:
        logger.error('Zone could not be walked')
        try:
            if get_nsec_type(domain, res) == 'NSEC3':
                logger.info('The zone uses NSEC3; use -t nsec3 to collect and crack its hashed names.')
        except Exception:
            pass

    return records


def authoritative_helper(res, domain, request_timeout):
    """
    Return (helper, nameserver) for querying the zone's primary name server from
    its SOA, falling back to res when the SOA cannot be resolved.
    """
    logger.info(f'Getting SOA record for {domain}')
    nameserver = ''
    try:
        target_soas = res.get_soa()
        if target_soas and target_soas[0]:
            nameserver = target_soas[0][2]
            if nameserver:
                logger.info(f'Name Server {nameserver} will be used')
                res = DnsHelper(domain, nameserver, request_timeout, res._proto, recursion_desired=res._recursion_desired)
        if not nameserver:
            logger.error('This zone appears to be misconfigured, no SOA record found.')
    except Exception as err:
        logger.error(f'Exception while trying to determine the SOA records for domain {domain}: {err}')
    return res, nameserver


NSEC3_MAX_QUERIES = 5000
NSEC3_MAX_CANDIDATES_PER_QUERY = 100_000


class Nsec3Chain:
    """
    The NSEC3 hashed-owner chain of a zone as it is discovered: owner hash -> next
    hash, in base32hex upper case (whose sort order matches the hash order).
    """

    def __init__(self):
        self.next_of: dict[str, str] = {}
        self.params: tuple[bytes, int, int] | None = None  # (salt, iterations, algorithm)
        self._owners = []
        self._dirty = False

    def add(self, owner_hash, next_hash, salt, iterations, algorithm):
        owner_hash, next_hash = owner_hash.upper(), next_hash.upper()
        if self.params is None:
            self.params = (salt, iterations, algorithm)
        if self.next_of.get(owner_hash) != next_hash:
            self.next_of[owner_hash] = next_hash
            self._dirty = True

    def hash(self, name):
        if self.params is None:
            raise ValueError('NSEC3 parameters are not known until a first NSEC3 record is seen')
        salt, iterations, algorithm = self.params
        return dns.dnssec.nsec3_hash(name, salt, iterations, algorithm)

    def covers(self, hashed):
        """True if hashed falls in (or on the owner of) an interval already known."""
        if not self.next_of:
            return False
        if self._dirty:
            self._owners = sorted(self.next_of)
            self._dirty = False
        index = bisect.bisect_right(self._owners, hashed) - 1
        owner = self._owners[index]  # index -1 is the last owner: the wrap-around interval
        nxt = self.next_of[owner]
        if owner < nxt:
            return owner <= hashed < nxt
        return hashed >= owner or hashed < nxt

    def complete(self):
        """True once following next pointers walks a single loop through every owner."""
        if not self.next_of or any(nxt not in self.next_of for nxt in self.next_of.values()):
            return False
        start = next(iter(self.next_of))
        current, steps = start, 0
        while True:
            current = self.next_of[current]
            steps += 1
            if current == start:
                return steps == len(self.next_of)
            if steps > len(self.next_of):
                return False


def nsec3_enum(res, domain, dictfile, request_timeout, max_queries=NSEC3_MAX_QUERIES):
    """
    Enumerate an NSEC3-signed zone: query random names that hash into gaps of the
    chain known so far (hashing locally with dnspython's nsec3_hash, so already covered
    names are never sent) until the chain closes or max_queries is reached, then hash
    every word of dictfile under the zone and report the names whose hashes exist.
    Hashes left uncracked are returned as NSEC3 records for offline cracking.
    """
    logger.info(f'Performing NSEC3 enumeration for {domain}')
    res, nameserver = authoritative_helper(res, domain, request_timeout)
    ns = nameserver or res.primary_nameserver
    timeout = res._res.timeout
    domain = domain.rstrip('.')
    chain = Nsec3Chain()
    queries = 0

    try:
        while queries < max_queries and not chain.complete():
            candidate = None
            for _ in range(NSEC3_MAX_CANDIDATES_PER_QUERY):
                name = generate_testname(12, domain).lower()
                if chain.params is None or not chain.covers(chain.hash(name)):
                    candidate = name
                    break
            if candidate is None:
                logger.info('Could not find an uncovered hash range; stopping collection')
                break

            response = get_a_answer(res, candidate, ns, timeout)
            queries += 1
            found_nsec3 = False
            for rrset in response.authority:
                if rrset.rdtype != dns.rdatatype.NSEC3:
                    continue
                found_nsec3 = True
                owner_hash = rrset.name.labels[0].decode()
                for rdata in rrset:
                    next_hash = base64.b32hexencode(rdata.next).decode()
                    chain.add(owner_hash, next_hash, rdata.salt, rdata.iterations, rdata.algorithm)
            if queries == 1 and not found_nsec3:
                logger.error(f'No NSEC3 records were returned for {domain}; the zone may not use NSEC3')
                return []
            if queries % 100 == 0:
                logger.info(f'{queries} queries sent, {len(chain.next_of)} hashes collected')
    except KeyboardInterrupt:
        logger.error('You have pressed Ctrl + C. Cracking the hashes collected so far.')
    except (dns.exception.Timeout, OSError, EOFError) as e:
        logger.error(f'NSEC3 collection stopped: {e!s}')

    if not chain.next_of or chain.params is None:
        logger.error('No NSEC3 hashes were collected')
        return []

    state = 'complete' if chain.complete() else 'incomplete'
    salt, iterations, algorithm = chain.params
    logger.info(f'Collected {len(chain.next_of)} NSEC3 hashes ({state} chain) with {queries} queries')
    logger.info(f'NSEC3 parameters: algorithm {algorithm}, iterations {iterations}, salt {salt.hex() or "-"}')

    cracked = {}
    candidates = [domain]
    try:
        with open(dictfile) as fd:
            candidates.extend(f'{line.strip()}.{domain}' for line in fd if line.strip())
    except OSError as e:
        logger.error(f'Failed to read dictionary file {dictfile}: {e}')
    for name in candidates:
        try:
            hashed = chain.hash(name)
        except ValueError, dns.exception.DNSException:
            continue
        if hashed in chain.next_of and hashed not in cracked:
            cracked[hashed] = name

    logger.info(f'Cracked {len(cracked)} of {len(chain.next_of)} hashes')
    records = []
    for hashed, name in sorted(cracked.items(), key=lambda item: item[1]):
        resolved = res.get_ip(name)
        if not resolved:
            logger.info(f'\t NSEC3 {name} (no address records)')
            records.append({'type': 'NSEC3', 'name': name, 'hash': hashed})
        for type_, name_, value in resolved:
            logger.info(f'\t {type_} {name_} {value}')
            records.append({'type': type_, 'name': name_, 'target' if type_ == 'CNAME' else 'address': value})

    for hashed in sorted(set(chain.next_of) - set(cracked)):
        records.append(
            {
                'type': 'NSEC3',
                'name': f'{hashed.lower()}.{domain}',
                'hash': hashed,
                'salt': salt.hex() or '-',
                'iterations': str(iterations),
                'algorithm': str(algorithm),
            }
        )
    return records


def build_parser() -> ArgumentParser:
    """Build the dnsrecon command line parser.

    Also used by tools/generate_manpage.py to keep man/dnsrecon.1 in sync with the CLI.
    """
    parser = ArgumentParser(formatter_class=RawTextHelpFormatter)
    parser.add_argument('-d', '--domain', type=str, dest='domain', help='Target domain.')
    parser.add_argument(
        '-iL',
        '--input-list',
        type=str,
        dest='input_list',
        help='File containing a list of domains to perform DNS enumeration on, one per line.',
    )
    parser.add_argument(
        '-n',
        '--name_server',
        type=str,
        dest='ns_server',
        help='Domain server to use. If none is given, the SOA of the target will be used. Multiple servers can be specified using a comma separated list.\n'
        'Encrypted transports: https://host/dns-query (DoH), tls://host[:port] (DoT), quic://host[:port] (DoQ).',
    )
    parser.add_argument(
        '-r',
        '--range',
        type=str,
        dest='range',
        help='IP range for reverse lookup brute force in formats (first-last) or in (range/bitmask).',
    )
    parser.add_argument(
        '-D',
        '--dictionary',
        type=str,
        dest='dictionary',
        help='Dictionary file of subdomain and hostnames to use for brute force.',
    )
    parser.add_argument(
        '-f',
        help='Filter out of brute force domain lookup, records that resolve to the wildcard defined IP address when saving records.',
        action='store_true',
    )
    parser.add_argument('-a', help='Perform AXFR with standard enumeration.', action='store_true')
    parser.add_argument(
        '-s',
        help='Perform a reverse lookup of IPv4 ranges in the SPF record with standard enumeration.',
        action='store_true',
    )
    parser.add_argument(
        '-b',
        help='Perform Bing enumeration with standard enumeration.',
        action='store_true',
    )
    parser.add_argument(
        '-y',
        help='Perform Yandex enumeration with standard enumeration.',
        action='store_true',
    )
    parser.add_argument(
        '-k',
        help='Perform crt.sh enumeration with standard enumeration.',
        action='store_true',
    )
    parser.add_argument(
        '-w',
        help='Perform deep whois record analysis and reverse lookup of IP ranges found through Whois when doing a standard enumeration.',
        action='store_true',
    )
    parser.add_argument(
        '--shodan',
        help='Use Shodan to query netblocks discovered via SPF (-s) and/or Whois (-w) during standard enumeration.',
        action='store_true',
    )
    parser.add_argument(
        '--shodan-active',
        help='Actively validate Shodan-discovered names by resolving them and confirming they still match the queried netblock.',
        action='store_true',
    )
    parser.add_argument(
        '--shodan-key',
        type=str,
        dest='shodan_key',
        help='Shodan API key. If omitted, SHODAN_API_KEY environment variable is used.',
    )
    parser.add_argument(
        '-z',
        help='Performs a DNSSEC zone walk with standard enumeration.',
        action='store_true',
    )
    parser.add_argument(
        '--threads',
        type=int,
        dest='threads',
        help='Number of concurrent lookups for reverse lookups, forward lookups, brute force, TLD and SRV record enumeration (default 32).',
    )
    parser.add_argument(
        '--lifetime',
        type=float,
        dest='lifetime',
        default=3.0,
        help='Time to wait for a server to respond to a query. default is 3.0',
    )

    parser.add_argument(
        '--loglevel',
        type=str,
        choices=['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'],
        default='INFO',
        help='Log level to use. default is INFO',
    )

    parser.add_argument(
        '--tcp',
        dest='tcp',
        help='Use TCP protocol to make queries.',
        action='store_true',
    )
    parser.add_argument('--db', type=str, dest='db', help='SQLite 3 file to save found records.')
    parser.add_argument('-x', '--xml', type=str, dest='xml', help='XML file to save found records.')
    parser.add_argument(
        '-c',
        '--csv',
        type=str,
        dest='csv',
        help='Save output to a comma separated value file.',
    )
    parser.add_argument('-j', '--json', type=str, dest='json', help='save output to a JSON file.')
    parser.add_argument(
        '--iw',
        help='Continue brute forcing a domain even if a wildcard record is discovered.',
        action='store_true',
    )
    parser.add_argument(
        '--disable_check_nxdomain', help='Disables check for NXDOMAIN hijacking on name servers.', action='store_true'
    )
    parser.add_argument(
        '--disable_check_recursion',
        help='Disables check for recursion on name servers',
        action='store_true',
    )
    parser.add_argument(
        '--disable_recurs',
        help='Disable recursion desired flag in queries.',
        action='store_true',
    )
    parser.add_argument(
        '--disable_check_bindversion',
        help='Disables check for BIND version and NSID on name servers',
        action='store_true',
    )
    parser.add_argument(
        '--ddr',
        help="Discover the system resolvers' Designated Resolvers (RFC 9462) and use their encrypted endpoints. Ignored with -n.",
        action='store_true',
    )
    parser.add_argument('-V', '--version', help='DNSrecon version', action='store_true')
    parser.add_argument('-v', '--verbose', help='Enable verbosity', action='store_true')
    parser.add_argument(
        '-t',
        '--type',
        type=str,
        dest='type',
        help="""Type of enumeration to perform.
Possible types:
    std:      SOA, NS, A, AAAA, MX and SRV.
    rvl:      Reverse lookup of a given CIDR or IP range.
    brt:      Brute force domains and hosts using a given dictionary.
    srv:      SRV records.
    axfr:     Test all NS servers for a zone transfer.
    bing:     Perform Bing search for subdomains and hosts.
    yand:     Perform Yandex search for subdomains and hosts.
    crt:      Perform crt.sh search for subdomains and hosts.
    caa:      CAA records.
    snoop:    Perform cache snooping against all NS servers for a given domain, testing
              all with file containing the domains, file given with -D option.

    tld:      Remove the TLD of given domain and test against all TLDs registered in IANA.
    zonewalk: Perform a DNSSEC zone walk using NSEC records.
    nsec3:    Collect a zone's NSEC3 hashes and crack them with the dictionary given with -D.""",
    )
    return parser


def main():
    #
    # Option Variables
    #

    output_file = None
    xfr = None
    bing = False
    yandex = False
    spf_enum = False
    do_whois = False
    do_crt = False
    do_shodan = False
    shodan_active = False
    shodan_api_key = None

    # By default, thread_num will be None
    thread_num = None

    results_db = None
    zonewalk = False
    csv_file = None
    json_file = None
    wildcard_filter = False
    verbose = False
    ignore_wildcardrr = False

    # Initialize ns_server as an empty list
    ns_server = []

    #
    # Define options
    #
    parser = build_parser()
    try:
        arguments = parser.parse_args()
        logger.remove()
        logger.add(sys.stderr, format='{time} {level} {message}', level=arguments.loglevel)
        logger.add(Path(Path.home(), '.config/dnsrecon/dnsrecon.log'), rotation='100 MB', compression='tar.gz')

    except SystemExit:
        # Handle exit() from passing --help
        raise
    except ArgumentError as e:
        logger.error(f'Wrong Option Provided!: {e}')
        parser.print_help()
        sys.exit(1)

    # Ensure that both --domain and --input-list are not used simultaneously
    if arguments.domain and arguments.input_list:
        logger.error('Cannot specify both --domain and --input-list options simultaneously.')
        sys.exit(1)

    # if no arguments have been provided,
    # we exit and print program usage
    if not len(sys.argv) > 1:
        parser.print_usage()
        sys.exit(0)

    # a "map" that specifies if a type of scan needs
    # the domain and the dictionary
    type_map = {
        'axfr': {'domain': True, 'dictionary': False},
        'std': {'domain': True, 'dictionary': False},
        'srv': {'domain': True, 'dictionary': False},
        'tld': {'domain': True, 'dictionary': False},
        'bing': {'domain': True, 'dictionary': False},
        'yand': {'domain': True, 'dictionary': False},
        'crt': {'domain': True, 'dictionary': False},
        'caa': {'domain': True, 'dictionary': False},
        'rvl': {'domain': False, 'dictionary': False},
        'zonewalk': {'domain': True, 'dictionary': False},
        'nsec3': {'domain': True, 'dictionary': True},
        'brt': {'domain': True, 'dictionary': True},
        'snoop': {'domain': False, 'dictionary': True},
    }
    valid_types = type_map.keys()

    #
    # Parse options
    #

    # if user requests tool version, we print it and exit
    if arguments.version:
        logger.info(f'DNSRecon version {__version__} https://www.darkoperator.com')
        sys.exit(0)

    try:
        types = parse_scan_types(arguments.type, valid_types)
    except ScanTypeSyntaxError:
        logger.error('This type of scan is not valid')
        sys.exit(1)
    except UnknownScanTypeError as e:
        logger.error(f'This type of scan is not in the list: {e!s}')
        sys.exit(1)

    # validating range
    rvl_ip_list = []
    if arguments.range:
        rvl_ip_list = process_range(arguments.range)
        # if the provided range is not valid, we exit
        if not rvl_ip_list:
            logger.error('Invalid Address/CIDR or Address Range provided.')
            sys.exit(1)

        # otherwise, we update a type list
        if 'rvl' not in types:
            types.append('rvl')

    # Read list of domains if input_list is provided
    domain_list = []
    if arguments.input_list:
        if not os.path.isfile(arguments.input_list):
            logger.error(f"Input list file '{arguments.input_list}' does not exist.")
            sys.exit(1)
        with open(arguments.input_list, encoding='utf-8-sig') as f:
            domain_list = [line.strip() for line in f if line.strip() and not line.strip().startswith('#')]
        if not domain_list:
            logger.error(f"No domains found in the input list file '{arguments.input_list}'.")
            sys.exit(1)
    elif arguments.domain:
        domain_list = [arguments.domain]
    elif types and not any(type_map[t]['domain'] for t in types):
        # Reverse lookups and cache snooping do not target a domain
        domain_list = ['']
    else:
        # If no domain or input list is provided, exit
        logger.error('A domain name or an input list of domains is required.')
        sys.exit(1)

    # if types are empty but domain_list is not, default to 'std'
    if not types and domain_list:
        types = ['std']

    # Check if the Dictionary file exists
    dictionary_required = []
    if types:
        # combining the types and the type_map, we obtain
        # dictionary_required, which is a list of bool
        # where True means that a dictionary file is required
        dictionary_required = [type_map[t]['dictionary'] for t in types]
    else:
        # Handle cases where types might not be defined
        dictionary_required = [False]

    dictionary = ''
    if any(dictionary_required):
        # we generate a list of possible dictionary files
        dictionaries = ['/etc/dnsrecon/namelist.txt', str(DATA_DIR / 'namelist.txt')]

        # if the user has provided a custom dictionary file,
        # we insert it as the first entry of the list
        if arguments.dictionary:
            arguments.dictionary = arguments.dictionary.strip()
            dictionaries.insert(0, arguments.dictionary)
        else:
            logger.info('No dictionary file has been specified.')

        # we individuate the first valid dictionary file,
        # among those in the list
        for dict_ in dictionaries:
            if os.path.isfile(dict_):
                dictionary = dict_
                break

        # if we don't have a valid dictionary file, we exit
        if not dictionary:
            logger.error('No valid dictionary files have been specified or found within the tool')
            sys.exit(1)

        dict_type = 'user' if arguments.dictionary == dictionary else 'tool'
        logger.info(f'Using the dictionary file: {dictionary} (provided by {dict_type})')

    if arguments.threads:
        thread_num = int(arguments.threads)

    request_timeout = float(arguments.lifetime)

    output_file = arguments.xml
    results_db = arguments.db
    csv_file = arguments.csv
    json_file = arguments.json

    # this flag summarizes if the program has to output
    do_output = bool(output_file or results_db or csv_file or json_file)

    verbose = arguments.verbose
    ignore_wildcardrr = arguments.iw
    CONFIG['disable_check_recursion'] = arguments.disable_check_recursion
    CONFIG['disable_check_bindversion'] = arguments.disable_check_bindversion

    xfr = arguments.a
    bing = arguments.b
    yandex = arguments.y
    do_crt = arguments.k
    do_whois = arguments.w
    do_shodan = arguments.shodan
    shodan_active = arguments.shodan_active
    shodan_api_key = arguments.shodan_key or os.getenv('SHODAN_API_KEY')
    zonewalk = arguments.z
    spf_enum = arguments.s
    wildcard_filter = arguments.f
    proto = 'tcp' if arguments.tcp else 'udp'
    ns_server = []
    if arguments.ns_server:
        try:
            ns_server = [parse_nameserver(ns) for ns in arguments.ns_server.split(',') if ns.strip()]
        except NameserverSpecError as e:
            logger.error(f'Invalid name server: {e}')
            sys.exit(1)
    if arguments.ddr and ns_server:
        logger.warning('--ddr only upgrades the system resolvers; it is ignored when -n is given.')
    elif arguments.ddr:
        # Designated resolvers depend on the system resolvers, not the target: discover once
        ddr_helper = DnsHelper(domain_list[0], None, request_timeout, proto, recursion_desired=not arguments.disable_recurs)
        if ddr_helper.try_ddr(request_timeout):
            ns_server = list(ddr_helper._res.nameservers)
            logger.info('DDR: using designated resolvers ' + ', '.join(str(ns) for ns in ns_server))
        else:
            logger.info('DDR: no verifiable designated resolvers found; using the system resolvers')

    if shodan_active and not do_shodan:
        logger.info('--shodan-active was provided without --shodan; active validation will not run.')

    if do_shodan and not (spf_enum or do_whois):
        logger.info('--shodan was provided but neither -s nor -w is enabled; no netblocks may be available for Shodan expansion.')

    # Initialize an empty list to hold all records
    all_returned_records = []

    # Iterate over each domain and perform enumeration
    for domain in domain_list:
        logger.info(f'Starting enumeration for domain: {domain}')

        # Initialize the resolver for the current domain
        res = DnsHelper(domain, ns_server, request_timeout, proto, recursion_desired=not arguments.disable_recurs)

        scan_info = [' '.join(sys.argv), str(datetime.datetime.now())]
        domain_records_start = len(all_returned_records)

        for type_ in types:
            # Check if the scan type requires a domain
            if type_map[type_]['domain'] and not domain:
                logger.error(f'{type_}: No Domain to target specified!')
                sys.exit(1)

            try:
                # Perform the scan based on type_
                if type_ == 'axfr':
                    zonercds = res.zone_transfer()
                    if not zonercds:
                        logger.error(f'{type_}: No records were returned.')
                        continue
                    all_returned_records.extend(zonercds)

                elif type_ == 'std':
                    logger.info(f'{type_}: Performing General Enumeration against: {domain}...')
                    std_enum_records = general_enum(
                        res,
                        domain,
                        xfr,
                        bing,
                        yandex,
                        spf_enum,
                        do_whois,
                        do_crt,
                        zonewalk,
                        request_timeout,
                        thread_num=thread_num,
                        do_shodan=do_shodan,
                        shodan_api_key=shodan_api_key,
                        shodan_active=shodan_active,
                    )
                    if do_output and std_enum_records:
                        all_returned_records.extend(std_enum_records)

                elif type_ == 'rvl':
                    if not rvl_ip_list:
                        logger.error(f'{type_}: Invalid Address/CIDR or Address Range provided.')
                        continue
                    rvl_enum_records = brute_reverse(res, rvl_ip_list, verbose, thread_num=thread_num)
                    if do_output:
                        all_returned_records.extend(rvl_enum_records)

                elif type_ == 'brt':
                    logger.info(f'{type_}: Performing host and subdomain brute force against {domain}...')
                    brt_enum_records = brute_domain(
                        res,
                        dictionary,
                        domain,
                        wildcard_filter,
                        verbose,
                        ignore_wildcardrr,
                        thread_num=thread_num,
                    )
                    if do_output and brt_enum_records:
                        all_returned_records.extend(brt_enum_records)

                elif type_ == 'srv':
                    logger.info(f'{type_}: Enumerating Common SRV Records against {domain}...')
                    srv_enum_records = brute_srv(res, domain, verbose, thread_num=thread_num)
                    if do_output:
                        all_returned_records.extend(srv_enum_records)

                elif type_ == 'tld':
                    logger.info(f'{type_}: Performing TLD Brute force Enumeration against {domain}...')
                    tld_enum_records = brute_tlds(res, domain, verbose, thread_num=thread_num)
                    if do_output:
                        all_returned_records.extend(tld_enum_records)

                elif type_ == 'bing':
                    logger.info(f'{type_}: Performing Bing Search Enumeration against {domain}...')
                    bing_enum_records = se_result_process(res, domain, scrape_bing(domain))
                    if bing_enum_records is not None and do_output:
                        all_returned_records.extend(bing_enum_records)

                elif type_ == 'yand':
                    logger.info(f'{type_}: Performing Yandex Search Enumeration against {domain}...')
                    yandex_enum_records = se_result_process(res, domain, scrape_yandex(domain))
                    if yandex_enum_records is not None and do_output:
                        all_returned_records.extend(yandex_enum_records)

                elif type_ == 'crt':
                    logger.info(f'{type_}: Performing Crt.sh Search Enumeration against {domain}...')
                    crt_enum_records = se_result_process(res, domain, scrape_crtsh(domain))
                    if crt_enum_records is not None and do_output:
                        all_returned_records.extend(crt_enum_records)
                    else:
                        logger.info('[-] No records returned from crt.sh enumeration')

                elif type_ == 'caa':
                    logger.info(f'{type_}: Performing CAA Record Enumeration against {domain}...')
                    caa_records = res.get_caa()
                    if caa_records:
                        for record in caa_records:
                            record_type, name, value = record[:3]
                            logger.info(f'     {record_type} {name} {value}')
                        if do_output:
                            # Convert to the format expected by output functions
                            caa_enum_records = []
                            for record in caa_records:
                                record_type, name, value = record[:3]
                                caa_enum_records.append(
                                    {'type': record_type, 'name': name, 'address': value, 'target': name, 'domain': domain}
                                )
                            all_returned_records.extend(caa_enum_records)
                    else:
                        logger.info(f'{type_}: No CAA records found for {domain}')

                elif type_ == 'snoop':
                    if not (dictionary and ns_server):
                        logger.error(f'{type_}: A dictionary file and at least one Name Server have to be specified!')
                        continue
                    logger.info(f'{type_}: Performing Cache Snooping against NS Server: {ns_server[0]}...')
                    cache_enum_records = in_cache(res, dictionary, ns_server[0])
                    if do_output:
                        all_returned_records.extend(cache_enum_records)

                elif type_ == 'zonewalk':
                    zonewalk_result = ds_zone_walk(res, domain, request_timeout)
                    if do_output:
                        all_returned_records.extend(zonewalk_result)

                elif type_ == 'nsec3':
                    nsec3_records = nsec3_enum(res, domain, dictionary, request_timeout)
                    if do_output:
                        all_returned_records.extend(nsec3_records)

                else:
                    logger.error(f'{type_}: This type of scan is not in the list.')

            except dns.resolver.NXDOMAIN:
                logger.error(f'Could not resolve domain: {domain}')
                continue  # Continue with the next domain

            except dns.exception.Timeout:
                logger.error(
                    f"""A timeout error occurred.
Please make sure you can reach the target DNS Servers directly and requests are not being filtered.
Increase the timeout from {request_timeout} seconds to a higher number with --lifetime <time> option."""
                )
                continue  # Continue with the next domain

            except httpx.HTTPError as e:
                logger.error(f'{type_}: external source request failed: {e!s} — continuing to next scan type')
                continue  # Continue with the next scan type

        # Tag records with the scanned domain so XML/CSV/DB output keeps them
        for record in all_returned_records[domain_records_start:]:
            if isinstance(record, dict):
                record.setdefault('domain', domain)

        logger.info(f'Completed enumeration for domain: {domain}\n')

    # After processing all domains, handle output
    if do_output:
        # XML Output
        if output_file:
            logger.info(f'Saving records to XML file: {output_file}')
            xml_enum_doc = dns_record_from_dict(all_returned_records, scan_info, domain_list)
            write_to_file(xml_enum_doc, output_file)

        # SQLite DB Output
        if results_db:
            logger.info(f'Saving records to SQLite3 file: {results_db}')
            create_db(results_db)
            write_db(results_db, all_returned_records)

        # CSV Output
        if csv_file:
            logger.info(f'Saving records to CSV file: {csv_file}')
            write_to_file(make_csv(all_returned_records), csv_file)

        # JSON Output
        if json_file:
            logger.info(f'Saving records to JSON file: {json_file}')
            write_json(json_file, all_returned_records, scan_info)

    sys.exit(0)
