"""
CIDR merging and IP-network utilities.
Uses `netaddr` to merge overlapping/adjacent CIDR blocks.
"""
from typing import List

from netaddr import IPNetwork, cidr_merge


def merge_cidr_blocks(cidr_list: List[str]) -> List[str]:
    """
    Merge a list of CIDR strings into the minimal set of
    non-overlapping supernets.

    Example:
        ["192.168.1.0/25", "192.168.1.128/25"] → ["192.168.1.0/24"]
    """
    networks = []
    for cidr in cidr_list:
        try:
            networks.append(IPNetwork(cidr.strip()))
        except Exception:
            continue  # skip malformed entries

    merged = cidr_merge(networks)
    return [str(net) for net in merged]


def is_ip_in_cidrs(ip: str, cidr_list: List[str]) -> bool:
    """Check whether a single IP falls within any of the given CIDRs."""
    from netaddr import IPAddress
    try:
        addr = IPAddress(ip)
    except Exception:
        return False

    for cidr in cidr_list:
        try:
            if addr in IPNetwork(cidr):
                return True
        except Exception:
            continue
    return False


def normalize_cidr(value: str) -> str:
    """
    Normalize a CIDR string to its network address form.
    E.g. "192.168.1.5/24" → "192.168.1.0/24"
    """
    try:
        net = IPNetwork(value.strip())
        return str(net.cidr)
    except Exception:
        return value.strip()
