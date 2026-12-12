#!/usr/bin/env python3

#    Copyright (C) 2020  Carlos Perez
#
#    This program is free software; you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation; Applies version 2 of the License.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program; if not, write to the Free Software
#    Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA


import asyncio
import concurrent.futures
import importlib.util
import ipaddress
import random
import socket
import threading
import urllib.parse
from typing import TYPE_CHECKING

import dns.asyncresolver
import dns.edns
import dns.exception
import dns.flags
import dns.inet
import dns.message
import dns.name
import dns.nameserver
import dns.query
import dns.rdata
import dns.rdatatype
import dns.rdtypes
import dns.rdtypes.ANY
import dns.rdtypes.ANY.SOA
import dns.resolver
import dns.reversename
import dns.transaction
import dns.xfr
import dns.zone
from dns.dnssec import algorithm_to_text
from loguru import logger

if TYPE_CHECKING:
    from dns.resolver import Answer

DNS_PORT_NUMBER = 53
DNS_QUERY_TIMEOUT = 4.0
# Upper bound on rdatasets written while receiving a zone transfer, so a hostile or
# runaway server cannot make dnsrecon build an unbounded zone in memory.
XFR_MAX_CHANGES = 1_000_000
# EDNS0 UDP payload size recommended by DNS Flag Day 2020
EDNS_PAYLOAD = 1232
# Concurrent lookups for bulk (brute force / reverse / TLD) scans when --threads is not given
DEFAULT_CONCURRENCY = 32
# Resolution failures that just mean "no data" for a lookup
LOOKUP_ERRORS = (
    OSError,
    dns.exception.Timeout,
    dns.resolver.NXDOMAIN,
    dns.resolver.YXDOMAIN,
    dns.resolver.NoAnswer,
    dns.resolver.NoNameservers,
    dns.name.EmptyLabel,
)

# Record types zone_transfer() reports with dedicated fields; anything else in a
# transferred zone is reported generically with its presentation-format data.
XFR_DEDICATED_TYPES = {
    dns.rdatatype.SOA,
    dns.rdatatype.NS,
    dns.rdatatype.TXT,
    dns.rdatatype.SPF,
    dns.rdatatype.PTR,
    dns.rdatatype.MX,
    dns.rdatatype.AAAA,
    dns.rdatatype.A,
    dns.rdatatype.CNAME,
    dns.rdatatype.SRV,
    dns.rdatatype.HINFO,
    dns.rdatatype.WKS,
    dns.rdatatype.RP,
    dns.rdatatype.AFSDB,
    dns.rdatatype.LOC,
    dns.rdatatype.X25,
    dns.rdatatype.ISDN,
    dns.rdatatype.RT,
    dns.rdatatype.NSAP,
    dns.rdatatype.NAPTR,
    dns.rdatatype.CERT,
    dns.rdatatype.SIG,
    dns.rdatatype.RRSIG,
    dns.rdatatype.DNSKEY,
    dns.rdatatype.DS,
    dns.rdatatype.NSEC,
    dns.rdatatype.NSEC3,
    dns.rdatatype.NSEC3PARAM,
    dns.rdatatype.IPSECKEY,
}


def format_extended_errors(message) -> str:
    """
    Render the Extended DNS Errors (RFC 8914) carried by a response as text, e.g.
    'EDE 18 (Prohibited): AXFR not allowed'. Returns '' when there are none.
    """
    if message is None:
        return ''
    try:
        errors = message.extended_errors()
    except Exception:
        return ''
    parts = []
    for ede in errors:
        try:
            code_name = dns.edns.EDECode.to_text(ede.code)
        except Exception:
            code_name = str(ede.code)
        text = f'EDE {int(ede.code)} ({code_name})'
        if ede.text:
            text += f': {ede.text}'
        parts.append(text)
    return '; '.join(parts)


def extended_errors_from_exception(exc) -> str:
    """
    Collect Extended DNS Errors from the responses carried by a resolver exception
    (NXDOMAIN keeps its responses, NoNameservers keeps each server's last response).
    """
    messages = []
    if isinstance(exc, dns.resolver.NXDOMAIN):
        try:
            messages = list(exc.responses().values())
        except Exception:
            messages = []
    elif isinstance(exc, dns.resolver.NoNameservers):
        messages = [error[4] for error in exc.kwargs.get('errors', []) if len(error) > 4]
    texts = []
    for message in messages:
        text = format_extended_errors(message)
        if text and text not in texts:
            texts.append(text)
    return '; '.join(texts)


class NameserverSpecError(ValueError):
    """Raised for a -n/--name_server entry dnsrecon cannot use."""


def _host_and_address(host):
    """Return (address, hostname) for an IP literal or a hostname (resolved via the OS)."""
    try:
        ipaddress.ip_address(host)
        return host, None
    except ValueError:
        pass
    try:
        address = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    except OSError as e:
        raise NameserverSpecError(f'could not resolve name server {host}: {e}') from e
    return address, host


def parse_nameserver(spec):
    """
    Turn a name server given on the command line into what dnspython's resolver takes:
    a plain IP stays a string (classic DNS over UDP/TCP port 53), while
      https://host/dns-query  -> DNS over HTTPS (needs the dnsrecon[doh] extra)
      tls://host[:port]       -> DNS over TLS (port 853 by default)
      quic://host[:port]      -> DNS over QUIC (needs the dnsrecon[doq] extra)
    become dns.nameserver.Nameserver objects. Hostnames are resolved for the address
    and kept for certificate verification.
    """
    if isinstance(spec, dns.nameserver.Nameserver):
        return spec
    spec = spec.strip()
    if '://' not in spec:
        return spec

    parts = urllib.parse.urlsplit(spec)
    scheme = parts.scheme.lower()
    if scheme == 'https':
        if not dns.query.have_doh:
            raise NameserverSpecError('DNS over HTTPS needs the optional dependencies: pip install "dnsrecon[doh]"')
        return dns.nameserver.DoHNameserver(spec)
    if scheme in ('tls', 'quic'):
        if not parts.hostname:
            raise NameserverSpecError(f'missing host in name server {spec}')
        address, hostname = _host_and_address(parts.hostname)
        try:
            port = parts.port or 853
        except ValueError as e:
            raise NameserverSpecError(f'invalid port in name server {spec}: {e}') from e
        if scheme == 'tls':
            return dns.nameserver.DoTNameserver(address, port, hostname=hostname)
        if importlib.util.find_spec('aioquic') is None:
            raise NameserverSpecError('DNS over QUIC needs the optional dependencies: pip install "dnsrecon[doq]"')
        return dns.nameserver.DoQNameserver(address, port, server_hostname=hostname)
    raise NameserverSpecError(f'unsupported name server scheme {scheme!r} in {spec} (use https://, tls:// or quic://)')


def strip_last_dot(addr_: str):
    """
    Util function that strips the last dot from an address (if any)
    """
    return addr_[:-1] if addr_.endswith('.') else addr_


class DnsHelper:
    def __init__(
        self, domain, ns_server=None, request_timeout: float = 3.0, proto: str = 'tcp', recursion_desired: bool = True
    ) -> None:
        self._domain = domain
        self._proto = proto
        self._is_tcp = proto == 'tcp'
        self._recursion_desired = recursion_desired

        configure = not ns_server
        self._res = dns.resolver.Resolver(configure=configure)

        if not recursion_desired:
            self._res.flags = 0

        # EDNS0 lets servers attach Extended DNS Errors (RFC 8914) to their answers
        self._res.use_edns(0, 0, EDNS_PAYLOAD)

        if ns_server:
            if isinstance(ns_server, (str, dns.nameserver.Nameserver)):
                ns_server = [ns_server]
            self._res.nameservers = [parse_nameserver(ns) for ns in ns_server]
            if len(ns_server) > 1:
                self._res.rotate = True

        # Set timing
        self._res.timeout = request_timeout
        self._res.lifetime = request_timeout

        # Persistent TCP connections reused by query(), one set per thread
        self._tcp_sockets = threading.local()

    @property
    def primary_nameserver(self):
        """The first configured name server: an IP string or a dns.nameserver.Nameserver."""
        return self._res.nameservers[0]

    def try_ddr(self, lifetime: float = 5.0) -> bool:
        """
        Discover the resolvers' Designated Resolvers (RFC 9462) and switch to their
        encrypted endpoints when they can be verified. Returns True if any upgrade happened.
        """
        before = list(self._res.nameservers)
        self._res.try_ddr(lifetime)
        return list(self._res.nameservers) != before

    def close(self):
        """Close the persistent TCP connections opened by this thread."""
        sockets = getattr(self._tcp_sockets, 'by_server', {})
        for sock in sockets.values():
            sock.close()
        sockets.clear()

    def _persistent_tcp_socket(self, server, port, timeout):
        sockets = self._tcp_sockets.__dict__.setdefault('by_server', {})
        sock = sockets.get((server, port))
        if sock is None:
            sock = dns.query.make_socket(dns.inet.af_for_address(server), socket.SOCK_STREAM)
            try:
                sock.settimeout(timeout)
                sock.connect((server, port))
                sock.setblocking(False)
            except Exception:
                sock.close()
                raise
            sockets[(server, port)] = sock
        return sock

    def _drop_persistent_tcp_socket(self, server, port):
        sock = getattr(self._tcp_sockets, 'by_server', {}).pop((server, port), None)
        if sock is not None:
            sock.close()

    def check_tcp_dns(self, address) -> bool:
        """
        Function to check if a server is listening at port 53 TCP. This will aid
        in IDS/IPS detection since a AXFR will not be tried if port 53 is found to
        be closed.
        """
        try:
            with socket.create_connection((address, DNS_PORT_NUMBER), timeout=DNS_QUERY_TIMEOUT):
                return True
        except Exception:
            return False

    def get_answers(self, type_, addr_):
        """
        Function that wraps the resolve() function with all the specific
        exceptions it could raise and the socket.error exception
        https://dnspython.readthedocs.io/en/latest/resolver-class.html#dns.resolver.Resolver.resolve
        """
        try:
            return self._res.resolve(addr_, type_, tcp=self._is_tcp)
        except dns.resolver.NoNameservers as e:
            ede = extended_errors_from_exception(e)
            if ede:
                logger.debug(f'{type_} {addr_}: all name servers failed ({ede})')
            return None
        except (
            OSError,
            dns.exception.Timeout,
            dns.resolver.NXDOMAIN,
            dns.resolver.YXDOMAIN,
            dns.resolver.NoAnswer,
            dns.name.EmptyLabel,
        ):
            return None

    def resolve(self, target, type_, ns=None) -> Answer:
        """
        Resolve target/type_ through this helper's resolver, or through ns (an IP,
        a hostname, or a dns.nameserver.Nameserver) when given, keeping this helper's
        recursion flag and timeouts.
        """
        if not ns:
            res = self._res
        else:
            if isinstance(ns, dns.nameserver.Nameserver):
                res = dns.resolver.Resolver(configure=False)
                res.nameservers = [ns]
            else:
                res = dns.resolver.make_resolver_at(ns)
            res.flags = self._res.flags
            res.timeout = self._res.timeout
            res.lifetime = self._res.lifetime
            res.use_edns(self._res.edns, self._res.ednsflags, self._res.payload)

        return res.resolve(target, type_, tcp=self._is_tcp)

    def query(
        self,
        q,
        where,
        timeout: float = DNS_QUERY_TIMEOUT,
        port: int = 53,
        source=None,
        source_port=0,
        one_rr_per_rrset=False,
    ):
        if isinstance(where, list):
            target_server = random.choice(where)
        else:
            target_server = where

        if isinstance(target_server, dns.nameserver.Nameserver):
            # DoH/DoT/DoQ (or Do53) name server objects know their own transport
            return target_server.query(q, timeout, source, source_port, max_size=False, one_rr_per_rrset=one_rr_per_rrset)

        # dns.query needs an address; accept a name server given by hostname too
        target_server, _ = _host_and_address(target_server)

        if self._is_tcp:
            if source is None and not source_port:
                return self._tcp_query_persistent(q, target_server, timeout, port, one_rr_per_rrset)
            return dns.query.tcp(
                q,
                target_server,
                timeout,
                port,
                source=source,
                source_port=source_port,
                one_rr_per_rrset=one_rr_per_rrset,
            )

        response = dns.query.udp(
            q,
            target_server,
            timeout,
            port,
            source=source,
            source_port=source_port,
            ignore_errors=False,
            one_rr_per_rrset=one_rr_per_rrset,
        )
        if response.flags & dns.flags.TC:
            # Truncated (e.g. large DNSSEC answers): the full response needs TCP
            response = dns.query.tcp(
                q,
                target_server,
                timeout,
                port,
                source=source,
                source_port=source_port,
                one_rr_per_rrset=one_rr_per_rrset,
            )
        return response

    def _tcp_query_persistent(self, q, server, timeout, port, one_rr_per_rrset):
        """
        Send q over this thread's open TCP connection to server, so the many sequential
        queries of a zone walk or cache snoop share one connection. A reused connection
        the server has since closed is replaced once; a fresh one that fails raises.
        """
        reused = (server, port) in getattr(self._tcp_sockets, 'by_server', {})
        try:
            sock = self._persistent_tcp_socket(server, port, timeout)
            return dns.query.tcp(q, server, timeout, port, one_rr_per_rrset=one_rr_per_rrset, sock=sock)
        except OSError, EOFError, dns.exception.Timeout:
            self._drop_persistent_tcp_socket(server, port)
            if not reused:
                raise
        sock = self._persistent_tcp_socket(server, port, timeout)
        try:
            return dns.query.tcp(q, server, timeout, port, one_rr_per_rrset=one_rr_per_rrset, sock=sock)
        except OSError, EOFError, dns.exception.Timeout:
            self._drop_persistent_tcp_socket(server, port)
            raise

    def get_a(self, host_trg):
        """
        Function for resolving the A Record for a given host. Returns an Array of
        the IP Address it resolves to. It will also return CNAME data.
        """
        return self._address_rows(self.get_answers('A', host_trg), 'A')

    @staticmethod
    def _address_rows(answers, type_):
        """[type, owner, address] rows (and CNAME rows) from an A or AAAA answer."""
        if not answers:
            return []

        result = []
        for answer in answers.response.answer:
            name_ = strip_last_dot(answer.name.to_text())
            for rdata in answer:
                if rdata.rdtype == 5:
                    target_ = strip_last_dot(rdata.target.to_text())
                    result.append(['CNAME', name_, target_])

                else:
                    result.append([type_, name_, rdata.address])

        return result

    @staticmethod
    def _ptr_rows(answers, ipaddress_):
        if not answers:
            return []
        return [['PTR', strip_last_dot(answer.target.to_text()), ipaddress_] for answer in answers]

    def get_aaaa(self, host_trg):
        """
        Function for resolving the AAAA Record for a given host. Returns an Array of
        the IP Address it resolves to. It will also return CNAME data.
        """
        return self._address_rows(self.get_answers('AAAA', host_trg), 'AAAA')

    def get_ip(self, hostname):
        """
        Function resolves a host name to its given A and/or AAAA record.
        Returns Array of found hosts and IPv4 or IPv6 Address.
        """
        found_ip_add = []
        found_ip_add.extend(self.get_a(hostname))
        found_ip_add.extend(self.get_aaaa(hostname))
        return found_ip_add

    def get_mx(self):
        """
        Function for MX Record resolving. Returns all MX records. Returns also the IP
        address of the host both in IPv4 and IPv6. Returns an Array
        """
        answers = self.get_answers('MX', self._domain)
        if not answers:
            return []

        answer_types = ['A', 'AAAA']
        result = []
        for answer_type in answer_types:
            for answer in answers:
                exchange_ = strip_last_dot(answer.exchange.to_text())

                a_or_aaaa_answers = self.get_answers(answer_type, exchange_)
                if not a_or_aaaa_answers:
                    continue

                for a_or_aaaa_answer in a_or_aaaa_answers:
                    result.append(['MX', exchange_, a_or_aaaa_answer.address, answer.preference])

        return result

    def get_ns(self):
        """
        Function for NS Record resolving. Returns all NS records. Returns also the IP
        address of the host both in IPv4 and IPv6. Returns an Array.
        """
        answers = self.get_answers('NS', self._domain)
        if not answers:
            return []

        result = []
        for answer in answers:
            target_ = strip_last_dot(answer.target.to_text())
            addresses = self.get_ip(target_)
            for type_, name_, addr_ in addresses:
                if type_ in ['A', 'AAAA']:
                    result.append(['NS', target_, addr_])

        return result

    def get_soa(self):
        """
        Function for SOA Record resolving. Returns all SOA records. Returns also the IP
        address of the host both in IPv4 and IPv6. Returns an Array.
        """
        try:
            flags = dns.flags.RD if self._recursion_desired else 0
            querymsg = dns.message.make_query(self._domain, dns.rdatatype.SOA, flags=flags)
            response = self.query(querymsg, self.primary_nameserver, self._res.timeout)
        except (
            OSError,
            dns.exception.Timeout,
            dns.resolver.NXDOMAIN,
            dns.resolver.YXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.query.BadResponse,
        ) as e:
            logger.error(f'Exception "{e}" while resolving SOA record.')
            logger.error(f'Error while resolving SOA while using {self._res.nameservers[0]} as nameserver.')
            return []

        # ~ we consider both response sections
        sections = []
        if len(response.authority) > 0:
            sections.append(response.authority)
        if len(response.answer) > 0:
            sections.append(response.answer)
        else:
            return []

        result = []
        record_types = ['A', 'AAAA']
        for section in sections:
            for record in section:
                if not isinstance(record[0], dns.rdtypes.ANY.SOA.SOA):
                    continue

                mname_ = strip_last_dot(record[0].mname.to_text())

                for record_type in record_types:
                    a_or_aaaa_answers = self.get_answers(record_type, mname_)

                    if not a_or_aaaa_answers:
                        continue

                    for a_or_aaaa_answer in a_or_aaaa_answers:
                        result.append(['SOA', mname_, a_or_aaaa_answer.address])

        return result

    def get_spf(self):
        """
        Function for SPF Record resolving returns the string with the SPF definition.
        Prints the string for the SPF Record and Returns the string
        """
        answers = self.get_answers('SPF', self._domain)
        if not answers:
            return []

        result = []
        for answer in answers:
            strings_ = bytes.join(b'', answer.strings).decode('utf-8', errors='ignore')
            result.append(['SPF', strings_])

        return result

    def get_txt(self, target=None):
        """
        Function for TXT Record resolving returns the string.
        """
        if target is None:
            target = self._domain

        targets = [target, '_dmarc.' + target]
        result = []
        for target_ in targets:
            answers = self.get_answers('TXT', target_)
            if not answers:
                continue

            for answer in answers:
                strings_ = bytes.join(b'', answer.strings).decode('utf-8', errors='ignore')
                result.append(['TXT', target_, strings_])

        return result

    def get_ptr(self, ipaddress):
        """
        Function for resolving PTR Record given it's IPv4 or IPv6 Address.
        """
        reversename_ = dns.reversename.from_address(ipaddress)
        return self._ptr_rows(self.get_answers('PTR', reversename_), ipaddress)

    def _async_resolver(self):
        """A dns.asyncresolver.Resolver configured like this helper's resolver."""
        ares = dns.asyncresolver.Resolver(configure=False)
        ares.nameservers = list(self._res.nameservers)
        ares.flags = self._res.flags
        ares.timeout = self._res.timeout
        ares.lifetime = self._res.lifetime
        ares.rotate = self._res.rotate
        ares.use_edns(self._res.edns, self._res.ednsflags, self._res.payload)
        return ares

    async def _aget_answers(self, ares, type_, name):
        try:
            return await ares.resolve(name, type_, tcp=self._is_tcp)
        except LOOKUP_ERRORS:
            return None

    async def _aget_ip(self, ares, hostname):
        rows = self._address_rows(await self._aget_answers(ares, 'A', hostname), 'A')
        rows.extend(self._address_rows(await self._aget_answers(ares, 'AAAA', hostname), 'AAAA'))
        return rows

    async def _aget_ptr(self, ares, ipaddress_):
        reversename_ = dns.reversename.from_address(ipaddress_)
        return self._ptr_rows(await self._aget_answers(ares, 'PTR', reversename_), ipaddress_)

    async def _bulk(self, kind, targets, concurrency, on_result):
        ares = self._async_resolver()
        lookup = self._aget_ip if kind == 'ip' else self._aget_ptr
        pending = iter(targets)
        results = []

        async def worker():
            # Workers share one iterator, so at most `concurrency` lookups are in flight
            for target in pending:
                try:
                    rows = await lookup(ares, target)
                except Exception as e:
                    logger.error(f'Error resolving {target}: {e}')
                    rows = []
                if on_result is not None:
                    on_result(target, rows)
                results.append((target, rows))

        await asyncio.gather(*(worker() for _ in range(max(1, concurrency))))
        return results

    def bulk_lookup(self, kind, targets, concurrency=None, on_result=None):
        """
        Resolve many names ('ip': A + AAAA rows like get_ip) or addresses ('ptr': rows
        like get_ptr) concurrently with dnspython's asyncio resolver. on_result(target,
        rows) is called as each lookup finishes; returns [(target, rows), ...].
        """
        coro = self._bulk(kind, list(targets), concurrency or DEFAULT_CONCURRENCY, on_result)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        # Called from inside an event loop (e.g. a web handler): run on a fresh loop elsewhere
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            return executor.submit(asyncio.run, coro).result()

    def get_srv(self, host):
        """
        Function for resolving SRV Records.
        """
        answers = self.get_answers('SRV', host)
        if not answers:
            return []

        result = []
        for answer in answers:
            target_ = strip_last_dot(answer.target.to_text())
            a_or_aaaa_answers = self.get_ip(target_)
            for type_, hostname_, addr_ in a_or_aaaa_answers:
                if type_ in ['A', 'AAAA']:
                    result.append(
                        [
                            'SRV',
                            host,
                            target_,
                            addr_,
                            str(answer.port),
                            str(answer.weight),
                        ]
                    )

        return result

    def get_caa(self, target=None):
        """
        Function for CAA Record resolving. Returns all CAA records for the domain.
        CAA records specify which certificate authorities are allowed to issue certificates for a domain.
        """
        if target is None:
            target = self._domain

        answers = self.get_answers('CAA', target)
        if not answers:
            return []

        result = []
        for answer in answers.response.answer:
            for rdata in answer:
                if rdata.rdtype == 5:  # CNAME
                    target_ = strip_last_dot(rdata.target.to_text())
                    result.append(['CNAME', target, target_])
                    target = target_
                else:
                    # CAA record format: flags tag value
                    flags = rdata.flags
                    tag = rdata.tag.decode('utf-8') if isinstance(rdata.tag, bytes) else rdata.tag
                    value = rdata.value.decode('utf-8') if isinstance(rdata.value, bytes) else rdata.value
                    result.append(['CAA', target, f'{flags} {tag} "{value}"'])

        return result

    def get_nsec(self, host) -> Answer | None:
        """
        Function for querying for a NSEC record and retrieving the rdata object.
        This function is used mostly for performing a Zone Walk against a zone.
        """
        return self.get_answers('NSEC', host)

    def receive_zone(self, ns_srv, rdtype=dns.rdatatype.AXFR):
        """
        Transfer the zone from ns_srv and return it as a dns.zone.Zone (names relative
        to the origin). rdtype is AXFR, or IXFR to request an incremental transfer from
        serial 0, which servers without history for that serial answer with the whole
        zone. dnspython's dns.xfr.Inbound validates the stream (SOA at origin, matching
        question, out-of-zone glue dropped) and a TransactionLimiter caps the size.
        """
        zone = dns.zone.Zone(self._domain)
        serial = 0 if rdtype == dns.rdatatype.IXFR else None
        messages = dns.query.xfr(
            ns_srv,
            self._domain,
            rdtype=rdtype,
            serial=serial or 0,
            # Per-message timeout only: a large zone may legitimately take minutes
            timeout=DNS_QUERY_TIMEOUT,
        )
        limiter = dns.transaction.TransactionLimiter(XFR_MAX_CHANGES)
        with dns.xfr.Inbound(zone, rdtype, serial, transaction_setup=limiter) as inbound:
            for message in messages:
                if inbound.process_message(message):
                    break
            else:
                raise dns.exception.FormError('zone transfer ended before the final SOA')
        return zone

    def xfr_refusal_reason(self, ns_srv, rdtype=dns.rdatatype.AXFR):
        """
        Ask ns_srv for a transfer once more, with EDNS so it can attach Extended DNS
        Errors, and return the reason it gives for refusing ('' if none).
        """
        try:
            query = dns.message.make_query(self._domain, rdtype, use_edns=0)
            response = dns.query.tcp(query, ns_srv, timeout=DNS_QUERY_TIMEOUT)
        except Exception:
            return ''
        return format_extended_errors(response)

    def transfer_zone(self, ns_srv):
        """
        Try AXFR, then IXFR from serial 0, against ns_srv. Returns (zone, method) on
        success, or (None, reason) when both are refused or fail.
        """
        reasons = []
        for rdtype in (dns.rdatatype.AXFR, dns.rdatatype.IXFR):
            method = dns.rdatatype.to_text(rdtype)
            try:
                return self.receive_zone(ns_srv, rdtype), method
            except dns.transaction.TooManyChanges:
                logger.error(f'{method} from {ns_srv} exceeded {XFR_MAX_CHANGES} rdatasets; zone discarded')
                return None, f'{method} exceeded the {XFR_MAX_CHANGES} rdataset limit'
            except dns.xfr.SerialWentBackwards:
                # RFC 1982: a zone serial of 2^31 or more counts as older than 0
                reason = f'{method}: zone serial is too high for an IXFR from serial 0'
                logger.error(f'{method} failed against {ns_srv} ({reason})')
                reasons.append(reason)
            except Exception as e:
                reason = f'{method}: {e}'
                if isinstance(e, dns.xfr.TransferError):
                    ede = self.xfr_refusal_reason(ns_srv, rdtype)
                    if ede:
                        reason += f' [{ede}]'
                logger.error(f'{method} failed against {ns_srv} ({reason})')
                reasons.append(reason)
        return None, '; '.join(reasons)

    def zone_transfer(self):
        """
        Function for testing for zone transfers for a given Domain, it will parse the
        output by record type.
        """
        # if anyone reports a record not parsed, I will add it; the list is long
        # I tried to include those I thought where the most common.

        zone_records = []
        ns_records = []
        logger.info(f'Checking for Zone Transfer for {self._domain} name servers')

        # Find SOA for Domain
        logger.info('Resolving SOA Record')
        try:
            soa_srvs = self.get_soa()
            for type_, name_, addr_ in soa_srvs:
                logger.info(f'\t {type_} {name_} {addr_}')
                ns_records.append(addr_)
        except Exception:
            logger.error('Could not obtain the domains SOA Record.')

        # Find NS for Domain
        logger.info('Resolving NS Records')
        try:
            ns_srvs = self.get_ns()
            logger.info('NS Servers found:')
            for type_, name_, addr_ in ns_srvs:
                logger.info(f'\t {type_} {name_} {addr_}')
                ns_records.append(addr_)
        except Exception as e:
            logger.error(f'Could not Resolve NS Records: {e}')

        # Remove duplicates
        logger.info('Removing any duplicate NS server IP Addresses...')
        ns_records = list(set(ns_records))

        # Test each NS Server
        for ns_srv in ns_records:
            logger.info(' ')
            logger.info(f'Trying NS server {ns_srv}')

            if not self.check_tcp_dns(ns_srv):
                logger.error(f'Zone Transfer Failed for {ns_srv}!')
                logger.error('Port 53 TCP is being filtered')
                zone_records.append({'type': 'info', 'zone_transfer': 'failed', 'ns_server': ns_srv})
                continue

            logger.info(f'{ns_srv} Has port 53 TCP Open')
            zone, method_or_reason = self.transfer_zone(ns_srv)
            if zone is None:
                logger.error(f'Zone Transfer Failed for {ns_srv}!')
                failed = {'type': 'info', 'zone_transfer': 'failed', 'ns_server': ns_srv}
                if method_or_reason:
                    failed['reason'] = method_or_reason
                zone_records.append(failed)
                continue

            try:
                logger.info(f'Zone Transfer was successful using {method_or_reason}!!')
                zone_records.append({'type': 'info', 'zone_transfer': 'success', 'ns_server': ns_srv, 'method': method_or_reason})

                # Zone names are relative to the origin, so in-zone owners and targets come
                # back as '@', 'www' or 'mail'. Turn them back into absolute names before use.
                def absolute(name_obj, origin=zone.origin):
                    return strip_last_dot(name_obj.derelativize(origin).to_text())

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.SOA):
                    for rdata in rdataset:
                        mname = absolute(rdata.mname)

                        for type_, name_, addr_ in self.get_ip(mname):
                            if type_ in ['A', 'AAAA']:
                                logger.info(f'\t SOA {mname} {addr_}')
                                zone_records.append(
                                    {
                                        'zone_server': ns_srv,
                                        'type': 'SOA',
                                        'mname': mname,
                                        'address': addr_,
                                    }
                                )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.NS):
                    for rdata in rdataset:
                        target = absolute(rdata.target)

                        for type_, name_, addr_ in self.get_ip(target):
                            if type_ in ['A', 'AAAA']:
                                logger.info(f'\t NS {target} {addr_}')
                                zone_records.append(
                                    {
                                        'zone_server': ns_srv,
                                        'type': 'NS',
                                        'target': target,
                                        'address': addr_,
                                    }
                                )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.TXT):
                    for rdata in rdataset:
                        s = '; '.join([string.decode() for string in rdata.strings])
                        logger.info(f'\t TXT {s}')
                        zone_records.append({'zone_server': ns_srv, 'type': 'TXT', 'strings': s})

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.SPF):
                    for rdata in rdataset:
                        s = '; '.join([string.decode() for string in rdata.strings])
                        logger.info(f'\t SPF {s}')
                        zone_records.append({'zone_server': ns_srv, 'type': 'SPF', 'strings': s})

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.PTR):
                    for rdata in rdataset:
                        target = absolute(rdata.target)
                        for type_, name_, addr_ in self.get_ip(target):
                            if type_ in ['A', 'AAAA']:
                                logger.info(f'\t PTR {target} {addr_}')
                                zone_records.append(
                                    {
                                        'zone_server': ns_srv,
                                        'type': 'PTR',
                                        'name': target,
                                        'address': addr_,
                                    }
                                )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.MX):
                    for rdata in rdataset:
                        exchange = absolute(rdata.exchange)

                        for type_, name_, addr_ in self.get_ip(exchange):
                            fqdn_ = absolute(name)
                            if type_ in ['A', 'AAAA']:
                                logger.info(f'\t MX {fqdn_} {exchange} {addr_}')
                                zone_records.append(
                                    {
                                        'zone_server': ns_srv,
                                        'type': 'MX',
                                        'name': fqdn_,
                                        'exchange': exchange,
                                        'address': addr_,
                                    }
                                )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.AAAA):
                    fqdn_ = absolute(name)
                    for rdata in rdataset:
                        logger.info(f'\t AAAA {fqdn_} {rdata.address}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'AAAA',
                                'name': fqdn_,
                                'address': rdata.address,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.A):
                    fqdn_ = absolute(name)
                    for rdata in rdataset:
                        logger.info(f'\t A {fqdn_} {rdata.address}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'A',
                                'name': fqdn_,
                                'address': rdata.address,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.CNAME):
                    fqdn_ = absolute(name)
                    for rdata in rdataset:
                        target = absolute(rdata.target)

                        for type_, name_, addr_ in self.get_ip(target):
                            if type_ in ['A', 'AAAA']:
                                logger.info(f'\t CNAME {fqdn_} {target} {addr_}')
                                zone_records.append(
                                    {
                                        'zone_server': ns_srv,
                                        'type': 'CNAME',
                                        'name': fqdn_,
                                        'target': target,
                                        'address': addr_,
                                    }
                                )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.SRV):
                    fqdn_ = absolute(name)

                    for rdata in rdataset:
                        target = absolute(rdata.target)
                        weight_ = str(rdata.weight)
                        port_ = str(rdata.port)

                        ip_list = self.get_ip(target)
                        if not ip_list:
                            logger.info(f'\t SRV {fqdn_} {target} {port_} {weight_} no_ip')
                            zone_records.append(
                                {
                                    'zone_server': ns_srv,
                                    'type': 'SRV',
                                    'name': fqdn_,
                                    'target': target,
                                    'address': 'no_ip',
                                    'port': port_,
                                    'weight': weight_,
                                }
                            )
                            continue

                        for type_, name_, addr_ in ip_list:
                            if type_ in ['A', 'AAAA']:
                                logger.info(f'\t SRV {fqdn_} {target} {port_} {weight_} {addr_}')
                                zone_records.append(
                                    {
                                        'zone_server': ns_srv,
                                        'type': 'SRV',
                                        'name': fqdn_,
                                        'target': target,
                                        'address': addr_,
                                        'port': port_,
                                        'weight': weight_,
                                    }
                                )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.HINFO):
                    for rdata in rdataset:
                        cpu_ = rdata.cpu.decode()
                        os_ = rdata.os.decode()
                        logger.info(f'\t HINFO {cpu_} {os_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'HINFO',
                                'cpu': cpu_,
                                'os': os_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.WKS):
                    for rdata in rdataset:
                        addr_ = rdata.address
                        bitmap_ = dns.rdata._hexify(rdata.bitmap)
                        proto_ = rdata.protocol
                        logger.info(f'\t WKS {addr_} {bitmap_} {proto_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'WKS',
                                'address': addr_,
                                'bitmap': bitmap_,
                                'protocol': proto_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.RP):
                    for rdata in rdataset:
                        mbox_ = rdata.mbox.to_text()
                        txt_ = rdata.txt.to_text()
                        logger.info(f'\t RP {mbox_} {txt_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'RP',
                                'mbox': mbox_,
                                'txt': txt_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.AFSDB):
                    for rdata in rdataset:
                        subtype_ = str(rdata.subtype)
                        hostname_ = rdata.hostname.to_text()
                        logger.info(f'\t AFSDB {subtype_} {hostname_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'AFSDB',
                                'subtype': subtype_,
                                'hostname': hostname_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.LOC):
                    for rdata in rdataset:
                        coordinates_ = rdata.to_text()
                        logger.info(f'\t LOC {coordinates_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'LOC',
                                'coordinates': coordinates_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.X25):
                    for rdata in rdataset:
                        addr_ = rdata.address.decode()
                        logger.info(f'\t X25 {addr_}')
                        zone_records.append({'zone_server': ns_srv, 'type': 'X25', 'address': addr_})

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.ISDN):
                    for rdata in rdataset:
                        addr_ = rdata.address.decode()
                        logger.info(f'\t ISDN {addr_}')
                        zone_records.append({'zone_server': ns_srv, 'type': 'ISDN', 'address': addr_})

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.RT):
                    for rdata in rdataset:
                        exchange = strip_last_dot(rdata.exchange.to_text())
                        pref_ = str(rdata.preference)

                        logger.info(f'\t RT {exchange} {pref_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'RT',
                                'address': exchange,
                                'preference': pref_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.NSAP):
                    for rdata in rdataset:
                        addr_ = dns.rdata._hexify(rdata.address)
                        logger.info(f'\t NSAP {addr_}')
                        zone_records.append({'zone_server': ns_srv, 'type': 'NSAP', 'address': addr_})

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.NAPTR):
                    for rdata in rdataset:
                        flags_ = rdata.flags.decode()
                        order_ = str(rdata.order)
                        pref_ = str(rdata.preference)
                        regexp_ = rdata.regexp.decode()
                        replacement_ = rdata.replacement.to_text()
                        service_ = rdata.service.decode()

                        logger.info(f'\t NAPTR {flags_} {order_} {pref_} {regexp_} {replacement_} {service_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'NAPTR',
                                'order': order_,
                                'preference': pref_,
                                'regex': regexp_,
                                'replacement': replacement_,
                                'service': service_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.CERT):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        cert_ = dns.rdata._hexify(rdata.certificate)
                        cert_type_ = rdata.certificate_type
                        key_tag_ = rdata.key_tag

                        logger.info(f'\t CERT {rdata.to_text()}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'CERT',
                                'algorithm': algo_,
                                'certificate': cert_,
                                'certificate_type': cert_type_,
                                'key_tag': key_tag_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.SIG):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        expiration_ = rdata.expiration
                        inception_ = (rdata.inception,)
                        key_tag_ = rdata.key_tag
                        labels_ = rdata.labels
                        original_ttl_ = rdata.original_ttl
                        signature_ = dns.rdata._hexify(rdata.signature)
                        signer_ = str(rdata.signer)
                        type_covered_ = rdata.type_covered

                        logger.info(
                            f'\t SIG {algo_} {expiration_} {inception_} {key_tag_} {labels_} {original_ttl_} {signature_} {signer_} {type_covered_}'
                        )
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'SIG',
                                'algorithm': algo_,
                                'expiration': expiration_,
                                'inception': inception_,
                                'key_tag': key_tag_,
                                'labels': labels_,
                                'original_ttl': original_ttl_,
                                'signature': signature_,
                                'signer': signer_,
                                'type_covered': type_covered_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.RRSIG):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        expiration_ = rdata.expiration
                        inception_ = (rdata.inception,)
                        key_tag_ = rdata.key_tag
                        labels_ = rdata.labels
                        original_ttl_ = rdata.original_ttl
                        signature_ = dns.rdata._hexify(rdata.signature)
                        signer_ = str(rdata.signer)
                        type_covered_ = rdata.type_covered

                        logger.info(
                            f'\t RRSIG {algo_} {expiration_} {inception_} {key_tag_} {labels_} {original_ttl_} {signature_} {signer_} {type_covered_}'
                        )
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'RRSIG',
                                'algorithm': algo_,
                                'expiration': expiration_,
                                'inception': inception_,
                                'key_tag': key_tag_,
                                'labels': labels_,
                                'original_ttl': original_ttl_,
                                'signature': signature_,
                                'signer': signer_,
                                'type_covered': type_covered_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.DNSKEY):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        flags_ = rdata.flags
                        key_ = dns.rdata._hexify(rdata.key)
                        proto_ = rdata.protocol

                        logger.info(f'\t DNSKEY {algo_} {flags_} {key_} {proto_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'DNSKEY',
                                'algorithm': algo_,
                                'flags': flags_,
                                'key': key_,
                                'protocol': proto_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.DS):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        digest_ = dns.rdata._hexify(rdata.digest)
                        digest_type_ = rdata.digest_type
                        key_tag_ = rdata.key_tag

                        logger.info(f'\t DS {algo_} {digest_} {digest_type_} {key_tag_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'DS',
                                'algorithm': algo_,
                                'digest': digest_,
                                'digest_type': digest_type_,
                                'key_tag': key_tag_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.NSEC):
                    for rdata in rdataset:
                        next_ = rdata.next.to_text()
                        logger.info(f'\t NSEC {next_}')
                        zone_records.append({'zone_server': ns_srv, 'type': 'NSEC', 'next': next_})

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.NSEC3):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        flags_ = rdata.flags
                        iterations_ = rdata.iterations
                        salt_ = dns.rdata._hexify(rdata.salt)

                        logger.info(f'\t NSEC3 {algo_} {flags_} {iterations_} {salt_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'NSEC3',
                                'algorithm': algo_,
                                'flags': flags_,
                                'iterations': iterations_,
                                'salt': salt_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.NSEC3PARAM):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        flags_ = rdata.flags
                        iterations_ = rdata.iterations
                        salt_ = dns.rdata._hexify(rdata.salt)

                        logger.info(f'\t NSEC3PARAM {algo_} {flags_} {iterations_} {salt_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'NSEC3PARAM',
                                'algorithm': algo_,
                                'flags': flags_,
                                'iterations': iterations_,
                                'salt': salt_,
                            }
                        )

                for name, rdataset in zone.iterate_rdatasets(dns.rdatatype.IPSECKEY):
                    for rdata in rdataset:
                        algo_ = algorithm_to_text(rdata.algorithm)
                        key_ = dns.rdata._hexify(rdata.key)
                        gw_ = rdata.gateway
                        gw_type_ = rdata.gateway_type
                        prec_ = rdata.precedence

                        logger.info(f'\t IPSECKEY {algo_} {gw_} {gw_type_} {key_} {prec_}')
                        zone_records.append(
                            {
                                'zone_server': ns_srv,
                                'type': 'IPSECKEY',
                                'algorithm': algo_,
                                'gateway': gw_,
                                'gateway_type': gw_type_,
                                'key': key_,
                                'precedence': prec_,
                            }
                        )
                # Report every record type without a dedicated parser above (CAA, TLSA,
                # SSHFP, HTTPS, SVCB, DNAME, URI, CDS, ZONEMD, ...) in presentation format.
                for name, rdataset in zone.iterate_rdatasets():
                    if rdataset.rdtype in XFR_DEDICATED_TYPES:
                        continue
                    type_text = dns.rdatatype.to_text(rdataset.rdtype)
                    fqdn_ = absolute(name)
                    for rdata in rdataset:
                        rdata_text = rdata.to_text(origin=zone.origin, relativize=False)
                        logger.info(f'\t {type_text} {fqdn_} {rdata_text}')
                        zone_records.append({'zone_server': ns_srv, 'type': type_text, 'name': fqdn_, 'rdata': rdata_text})
            except Exception as e:
                logger.error(f'Zone Transfer Failed ({e})')
                zone_records.append({'type': 'info', 'zone_transfer': 'failed', 'ns_server': ns_srv})

        # Tag rows with the zone so XML/CSV/DB output can group them by domain
        for record in zone_records:
            record['domain'] = self._domain

        return zone_records
