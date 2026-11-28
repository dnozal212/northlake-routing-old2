"""
lint_configs.py - check the Cisco IOS-style configs in configs/ against Northlake rules.

Usage:  python lint_configs.py [config_folder]      (default: configs next to this script)

Rules:
  R1  Every CUSTOMER-SINGLE interface has strict uRPF (reachable-via rx).
  R2  Every CUSTOMER-MULTI interface has an inbound access-group. Loose uRPF
      alone does not count, and strict uRPF is not allowed there.
  R3  No telnet (or "all") in transport input, and no "ip http server".
  R4  The vty lines have an access-class restricting management access.
  R5  Every customer BGP neighbor has an inbound prefix-list, and that list
      does not permit anything in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
      or the default route 0.0.0.0/0.

The config is split into sections: a line that starts in column 1 begins a
section, and the indented lines under it belong to it. Each rule only looks at
the lines inside the section it is checking.

Exit codes: 0 = no failures, 1 = at least one failure, 2 = could not read configs.
"""

import ipaddress
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

BOGONS = [ipaddress.ip_network(p) for p in
          ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
DEFAULT_ROUTE = ipaddress.ip_network("0.0.0.0/0")


@dataclass
class Section:
    header: str            # the column-1 line, e.g. "interface Gi0/1/0"
    line_no: int           # line number of the header
    body: list = field(default_factory=list)   # (line_no, text) of indented lines

    def find(self, pattern):
        """All (line_no, match) in this section's body for a regex."""
        rx = re.compile(pattern)
        return [(n, m) for n, text in self.body if (m := rx.search(text))]


@dataclass
class PrefixEntry:
    seq: int
    action: str            # permit / deny
    prefix: ipaddress.IPv4Network
    lo: int                # shortest length matched
    hi: int                # longest length matched
    line_no: int

    def matches(self, route):
        return (route.subnet_of(self.prefix)
                and self.lo <= route.prefixlen <= self.hi)


def parse_sections(lines):
    sections = []
    for n, raw in enumerate(lines, start=1):
        text = raw.rstrip()
        if not text or text.startswith("!"):
            continue
        if text[0].isspace():
            if sections:
                sections[-1].body.append((n, text))
        else:
            sections.append(Section(text, n))
    return sections


def parse_prefix_lists(sections):
    rx = re.compile(r"^ip prefix-list (\S+)(?: seq (\d+))? (permit|deny) "
                    r"(\S+)(?: ge (\d+))?(?: le (\d+))?\s*$")
    lists = {}
    for s in sections:
        m = rx.match(s.header)
        if not m:
            continue
        name, seq, action, pfx, ge, le = m.groups()
        prefix = ipaddress.ip_network(pfx, strict=False)
        entries = lists.setdefault(name, [])
        seq = int(seq) if seq else (entries[-1].seq + 5 if entries else 5)
        lo = int(ge) if ge else prefix.prefixlen
        hi = int(le) if le else (32 if ge else prefix.prefixlen)
        entries.append(PrefixEntry(seq, action, prefix, lo, hi, s.line_no))
    for entries in lists.values():
        entries.sort(key=lambda e: e.seq)
    return lists


def prefix_list_permits(entries, route):
    """IOS first-match: the first entry that matches decides; no match = deny."""
    for e in entries:
        if e.matches(route):
            return e.action == "permit", e
    return False, None


def bogon_leaks(entries):
    """Yield (bogon, entry) for each bogon some route inside it gets permitted.

    For every permit entry that overlaps a bogon, build the most general route
    that is inside both and allowed by the entry's length range, then run it
    through the whole list so earlier deny entries are respected.
    """
    for bogon in BOGONS + [DEFAULT_ROUTE]:
        for e in entries:
            if e.action != "permit" or not e.prefix.overlaps(bogon):
                continue
            if bogon == DEFAULT_ROUTE:
                if e.prefix.prefixlen != 0 or e.lo != 0:
                    continue            # only the exact default route counts
                probe = DEFAULT_ROUTE
            else:
                length = max(e.lo, bogon.prefixlen)
                if length > e.hi:
                    continue
                inner = e.prefix if e.prefix.subnet_of(bogon) else bogon
                probe = ipaddress.ip_network(
                    f"{inner.network_address}/{length}", strict=False)
            permitted, by = prefix_list_permits(entries, probe)
            if permitted:
                yield bogon, by
                break


def acl_names(sections):
    names = set()
    for s in sections:
        m = re.match(r"^ip access-list (?:standard|extended) (\S+)", s.header)
        if m:
            names.add(m.group(1))
        m = re.match(r"^access-list (\S+) ", s.header)
        if m:
            names.add(m.group(1))
    return names


def lint_file(path):
    lines = path.read_text().splitlines()
    sections = parse_sections(lines)
    acls = acl_names(sections)
    prefix_lists = parse_prefix_lists(sections)
    failures = []

    def fail(line_no, rule, msg):
        failures.append((line_no, rule, msg))

    customer_subnets = []   # (network, interface name) for R5

    # ---- R1 / R2: customer interfaces ----
    for s in sections:
        if not s.header.startswith("interface "):
            continue
        ifname = s.header.split(None, 1)[1]
        descr = " ".join(m.group(1) for _, m in s.find(r"^\s+description (.*)$"))
        single = "CUSTOMER-SINGLE" in descr
        multi = "CUSTOMER-MULTI" in descr
        if not (single or multi):
            continue
        for _, m in s.find(r"^\s+ip address (\S+) (\S+)\s*$"):
            customer_subnets.append(
                (ipaddress.ip_interface(f"{m.group(1)}/{m.group(2)}").network, ifname))

        strict = s.find(r"^\s+ip verify unicast source reachable-via rx\b")
        if single and not strict:
            fail(s.line_no, "R1", f"{ifname} is CUSTOMER-SINGLE but has no strict "
                                  "uRPF (ip verify unicast source reachable-via rx)")
        if multi:
            for n, _ in strict:
                fail(n, "R2", f"{ifname} is CUSTOMER-MULTI but uses strict uRPF, "
                              "which drops asymmetric multihomed traffic")
            acl_in = s.find(r"^\s+ip access-group (\S+) in\b")
            if not acl_in:
                loose = s.find(r"^\s+ip verify unicast source reachable-via any\b")
                extra = " (loose uRPF alone does not count)" if loose else ""
                fail(s.line_no, "R2", f"{ifname} is CUSTOMER-MULTI but has no "
                                      f"inbound access-group{extra}")
            for n, m in acl_in:
                if m.group(1) not in acls:
                    fail(n, "R2", f"{ifname} applies ACL {m.group(1)}, "
                                  "which is not defined (IOS would permit everything)")

    # ---- R3: http server; R3/R4: line sections ----
    for s in sections:
        if re.match(r"^ip http server\s*$", s.header):
            fail(s.line_no, "R3", "ip http server is enabled")
        if not s.header.startswith("line "):
            continue
        is_vty = s.header.startswith("line vty")
        transports = s.find(r"^\s+transport input (.*)$")
        for n, m in transports:
            words = m.group(1).split()
            if "telnet" in words or "all" in words:
                fail(n, "R3", f"{s.header}: transport input allows telnet "
                              f"('{m.group(1).strip()}')")
        if is_vty and not transports:
            fail(s.line_no, "R3", f"{s.header} has no transport input line; "
                                  "the IOS default can allow telnet")
        if is_vty:
            classes = s.find(r"^\s+access-class (\S+) in\b")
            if not classes:
                fail(s.line_no, "R4", f"{s.header} has no access-class restricting "
                                      "management access")
            for n, m in classes:
                if m.group(1) not in acls:
                    fail(n, "R4", f"{s.header}: access-class {m.group(1)} "
                                  "is not defined")

    # ---- R5: customer BGP neighbors ----
    for s in sections:
        if not s.header.startswith("router bgp "):
            continue
        neighbors = {}   # name -> dict
        for n, text in s.body:
            m = re.match(r"^\s+neighbor (\S+) (.*)$", text)
            if not m:
                continue
            name, rest = m.groups()
            nb = neighbors.setdefault(name, {"line": n, "descr": "", "pl_in": None,
                                             "group": None})
            if rest.startswith("description "):
                nb["descr"] = rest
            elif mm := re.match(r"prefix-list (\S+) in\b", rest):
                nb["pl_in"] = (mm.group(1), n)
            elif mm := re.match(r"peer-group (\S+)\s*$", rest):
                nb["group"] = mm.group(1)

        for name, nb in neighbors.items():
            try:
                addr = ipaddress.ip_address(name)
            except ValueError:
                continue    # a peer-group's own settings, not a neighbor
            on_customer_link = any(addr in net for net, _ in customer_subnets)
            if not (on_customer_link or re.search(r"\bCUSTOMER\b", nb["descr"])):
                continue
            pl = nb["pl_in"]
            if not pl and nb["group"] in neighbors:
                pl = neighbors[nb["group"]]["pl_in"]
            if not pl:
                fail(nb["line"], "R5", f"customer neighbor {name} has no inbound "
                                       "prefix-list")
                continue
            pl_name, pl_line = pl
            if pl_name not in prefix_lists:
                fail(pl_line, "R5", f"neighbor {name} uses prefix-list {pl_name}, "
                                    "which is not defined (BGP would accept everything)")
                continue
            for bogon, entry in bogon_leaks(prefix_lists[pl_name]):
                what = "the default route" if bogon == DEFAULT_ROUTE else str(bogon)
                fail(entry.line_no, "R5", f"prefix-list {pl_name} (inbound from "
                                          f"{name}) permits {what}")
    return failures


def main():
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        Path(__file__).resolve().parent / "configs"
    files = sorted(folder.glob("*.cfg")) if folder.is_dir() else []
    if not files:
        print(f"ERROR: no .cfg files found in {folder}", file=sys.stderr)
        return 2

    total = 0
    for path in files:
        try:
            failures = lint_file(path)
        except (OSError, ValueError) as e:
            print(f"ERROR: could not check {path.name}: {e}", file=sys.stderr)
            return 2
        for line_no, rule, msg in sorted(failures):
            print(f"{path.name}:{line_no}: [{rule}] {msg}")
        total += len(failures)

    print(f"\n{len(files)} file(s) checked, {total} failure(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
