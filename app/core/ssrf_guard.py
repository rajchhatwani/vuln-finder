import ipaddress
import socket
from typing import List

from app.core.exceptions import SSRFBlockedError

def is_safe_host(hostname: str) -> bool:
    try:
        addrinfo = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
        
    ips: List[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in addrinfo:
        ip_str = info[4][0]
        try:
            ips.append(ipaddress.ip_address(ip_str))
        except ValueError:
            continue
            
    if not ips:
        return False
        
    for ip in ips:
        if (ip.is_private or ip.is_loopback or ip.is_link_local or
            ip.is_multicast or ip.is_unspecified or ip.is_reserved):
            return False
            
        if isinstance(ip, ipaddress.IPv4Address):
            shared_network = ipaddress.ip_network('100.64.0.0/10')
            if ip in shared_network:
                return False
                
    return True

def assert_safe_host(hostname: str) -> None:
    if not is_safe_host(hostname):
        raise SSRFBlockedError(hostname)
