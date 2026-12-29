"""Authorize an inventoried host before opening any connection to it."""

import socket
from dataclasses import dataclass
from ipaddress import ip_address, ip_network


def _normalize(address):
    ip = ip_address(address)
    return getattr(ip, "ipv4_mapped", None) or ip


@dataclass(frozen=True)
class NetworkPolicy:
    hosts: frozenset = frozenset()
    private_cidrs: tuple = ()

    @classmethod
    def parse(cls, hosts, private_cidrs):
        names = (host.strip().lower() for host in hosts.split(","))
        networks = (value.strip() for value in private_cidrs.split(","))
        return cls(frozenset(filter(None, names)),
                   tuple(ip_network(cidr, strict=True) for cidr in networks if cidr))

    def _permits(self, ip):
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast or (ip.is_reserved and not ip.is_loopback):
            return False
        # Azure's special-purpose address is globally numbered, but belongs to platform infrastructure.
        if (ip in (ip_address("168.63.129.16"), ip_address("100.100.100.200"), ip_address("fd00:ec2::254"))
                or getattr(ip, "sixtofour", None) or getattr(ip, "teredo", None)):
            return False
        if ip.is_global:
            return True
        return any(ip.version == network.version and ip in network for network in self.private_cidrs)

    def resolve(self, host, port):
        if host.lower() not in self.hosts:
            raise PermissionError("Host ausente da lista de destinos autorizados.")
        try:
            addresses = [_normalize(host)]
        except ValueError:
            info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = []
            for family, _, _, _, address in info:
                if family not in {socket.AF_INET, socket.AF_INET6} or (len(address) == 4 and address[3]):
                    raise PermissionError("A resolução retornou um endereço com escopo não permitido.")
                addresses.append(_normalize(address[0]))
        if not addresses or not all(self._permits(address) for address in addresses):
            raise PermissionError("A resolução inclui endereço fora do alcance autorizado.")
        return str(addresses[0])
