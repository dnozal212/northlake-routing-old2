"""
generate_configs.py - write 6 synthetic Cisco IOS-style router configs into configs/.

One config per Northlake Fiber site. Each config has:
  - a management section (SSH-only vty lines, HTTP server off)
  - Loopback0, one TRANSIT uplink, and 10 customer-facing interfaces
  - router bgp 64500 with the transit, iBGP, and customer neighbors

Customers are the same 60 as in generate_data.py (AS65001-AS65060, one /24 each
from 198.18.64.0/18, customer 60 has 198.18.124.0/22 plus 198.18.125.0/24).
Customers 1-10 are at site 1, 11-20 at site 2, and so on.

Addressing:
  10.<site>.0.0/24   point-to-point customer links (/30 each)
  10.<site>.255.0/30 transit link
  192.0.2.<site>/32  Loopback0 (Northlake's own documentation /24)

Normal security posture:
  CUSTOMER-SINGLE: strict uRPF  (ip verify unicast source reachable-via rx)
  CUSTOMER-MULTI:  inbound ACL permitting only that customer's prefixes
                   (strict uRPF would drop their asymmetric traffic)
  Every customer BGP neighbor: inbound prefix-list of that customer's prefixes

PLANTED problems (see PLANTED below) break that posture on purpose so a
config checker has something to find.
"""

import ipaddress
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "configs"
NORTHLAKE_AS = 64500
SITES = ["harbor", "ridge", "mill", "cedar", "pine", "quarry"]
CUSTOMERS_PER_SITE = 10

# site number -> what is deliberately wrong there.
# Empty = all configs follow the normal posture. The problems that were planted
# (and fixed) originally were:
#   2: {"no_urpf_customer": 11}         CUSTOMER-SINGLE without strict uRPF
#   3: {"telnet": True}                 vty lines accept telnet
#   4: {"no_acl_customer": 32}          CUSTOMER-MULTI without inbound ACL
#   5: {"http_server": True}            ip http server enabled
#   6: {"no_prefix_list_customer": 51}  BGP neighbor without inbound prefix-list
# Put any of them back to give lint_configs.py something to find.
PLANTED = {}


def customer_prefixes(n):
    """Same plan as generate_data.py: customer n gets 198.18.(63+n).0/24."""
    if n == 60:
        return [ipaddress.ip_network("198.18.124.0/22"),
                ipaddress.ip_network("198.18.125.0/24")]
    return [ipaddress.ip_network(f"198.18.{63 + n}.0/24")]


def is_multihomed(n):
    return n % 4 == 0 or n == 60


def site_config(site_num, site_name):
    plant = PLANTED.get(site_num, {})
    hostname = f"nlk-{site_name}-pe1"
    loopback = f"192.0.2.{site_num}"
    first = (site_num - 1) * CUSTOMERS_PER_SITE + 1
    customers = list(range(first, first + CUSTOMERS_PER_SITE))
    out = []
    add = out.append

    # ---- Header and management ----
    add(f"! {hostname} - Northlake Fiber site {site_num} ({site_name})")
    add("! SYNTHETIC CONFIG FOR TESTING - not for use on real equipment")
    add("!")
    add(f"hostname {hostname}")
    add("!")
    add("service password-encryption")
    add("no ip source-route")
    add("ip domain name lab.example")
    add("ip ssh version 2")
    add("!")
    add("ip http server" if plant.get("http_server") else "no ip http server")
    add("no ip http secure-server")
    add("!")
    add("ip access-list standard MGMT-ACL")
    add(" permit 192.0.2.0 0.0.0.255")
    add(" deny any log")
    add("!")

    # ---- Interfaces ----
    add("interface Loopback0")
    add(" description ROUTER-ID")
    add(f" ip address {loopback} 255.255.255.255")
    add("!")
    add("interface TenGigabitEthernet0/0/0")
    add(f" description TRANSIT: Upstream AS{64600 + site_num}")
    add(f" ip address 10.{site_num}.255.1 255.255.255.252")
    add(" no ip redirects")
    add(" no ip proxy-arp")
    add("!")

    for k, n in enumerate(customers):
        asn = 65000 + n
        ours = f"10.{site_num}.0.{4 * k + 1}"
        theirs = f"10.{site_num}.0.{4 * k + 2}"
        tag = "CUSTOMER-MULTI" if is_multihomed(n) else "CUSTOMER-SINGLE"
        add(f"interface GigabitEthernet0/1/{k}")
        add(f" description {tag}: Customer {n} AS{asn}")
        add(f" ip address {ours} 255.255.255.252")
        if tag == "CUSTOMER-SINGLE":
            if plant.get("no_urpf_customer") != n:
                add(" ip verify unicast source reachable-via rx")
        else:
            if plant.get("no_acl_customer") != n:
                add(f" ip access-group CUST-AS{asn}-IN in")
        add(" no ip redirects")
        add(" no ip proxy-arp")
        add("!")

    # ---- Customer ACLs (multi-homed only) ----
    for k, n in enumerate(customers):
        if not is_multihomed(n):
            continue
        asn = 65000 + n
        ours = f"10.{site_num}.0.{4 * k + 1}"
        theirs = f"10.{site_num}.0.{4 * k + 2}"
        add(f"ip access-list extended CUST-AS{asn}-IN")
        add(f" remark Customer {n}: only their own source addresses")
        add(f" permit ip host {theirs} host {ours}")   # BGP session on the link
        for p in customer_prefixes(n):
            add(f" permit ip {p.network_address} {p.hostmask} any")
        add(" deny ip any any log")
        add("!")

    # ---- Prefix lists ----
    add("ip prefix-list NORTHLAKE-OUT seq 5 permit 192.0.2.0/24")
    add("ip prefix-list NORTHLAKE-OUT seq 10 permit 198.18.0.0/18 le 24")
    seq = 15
    for n in range(1, 61):
        for p in customer_prefixes(n):
            add(f"ip prefix-list NORTHLAKE-OUT seq {seq} permit {p}")
            seq += 5
    add("!")
    for n in customers:
        asn = 65000 + n
        for i, p in enumerate(customer_prefixes(n), start=1):
            add(f"ip prefix-list CUST-AS{asn}-IN seq {5 * i} permit {p}")
    add("!")

    # ---- BGP ----
    add(f"router bgp {NORTHLAKE_AS}")
    add(f" bgp router-id {loopback}")
    add(" bgp log-neighbor-changes")
    transit = f"10.{site_num}.255.2"
    add(f" neighbor {transit} remote-as {64600 + site_num}")
    add(f" neighbor {transit} description TRANSIT")
    add(f" neighbor {transit} prefix-list NORTHLAKE-OUT out")
    for other in range(1, len(SITES) + 1):
        if other == site_num:
            continue
        peer = f"192.0.2.{other}"
        add(f" neighbor {peer} remote-as {NORTHLAKE_AS}")
        add(f" neighbor {peer} description IBGP nlk-{SITES[other - 1]}-pe1")
        add(f" neighbor {peer} update-source Loopback0")
    for k, n in enumerate(customers):
        asn = 65000 + n
        theirs = f"10.{site_num}.0.{4 * k + 2}"
        add(f" neighbor {theirs} remote-as {asn}")
        add(f" neighbor {theirs} description CUSTOMER AS{asn}")
        if plant.get("no_prefix_list_customer") != n:
            add(f" neighbor {theirs} prefix-list CUST-AS{asn}-IN in")
        add(f" neighbor {theirs} maximum-prefix {len(customer_prefixes(n)) + 5}")
    add("!")

    # ---- vty lines ----
    add("line con 0")
    add(" exec-timeout 10 0")
    add("line vty 0 4")
    add(" access-class MGMT-ACL in")
    add(" exec-timeout 10 0")
    add(" login local")
    add(" transport input telnet ssh" if plant.get("telnet") else " transport input ssh")
    add("!")
    add("end")
    return "\n".join(out) + "\n"


def main():
    OUT_DIR.mkdir(exist_ok=True)
    for num, name in enumerate(SITES, start=1):
        path = OUT_DIR / f"nlk-{name}-pe1.cfg"
        path.write_text(site_config(num, name))
        print(f"wrote {path.relative_to(OUT_DIR.parent)}")


if __name__ == "__main__":
    main()
