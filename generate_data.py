"""
generate_data.py - make sample RPKI test data for the Northlake Fiber prototype.

Writes two CSV files next to this script:
  roas.csv          - Route Origin Authorizations: which AS may originate which prefix
  announcements.csv - BGP announcements we "see": prefix, origin AS, and where it came from

Everything uses reserved, non-routable space so it can never be mistaken for real data:
  Prefixes: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (documentation, RFC 5737)
            198.18.0.0/15 (benchmarking, RFC 2544)
  AS numbers: Northlake is AS64500 (documentation range, RFC 5398);
              everyone else uses the private range 64512-65534 (RFC 6996).

Address plan:
  198.18.0.0/18      Northlake infrastructure (plus 192.0.2.0/24)
  198.18.64.0/18     Customer blocks (one /24 each; one customer has a /22
                     plus a separately authorized /24 inside it)
  198.19.0.0/16      "The rest of the internet" (plus 198.51.100.0/24, 203.0.113.0/24)
"""

import csv
import ipaddress
import random
from pathlib import Path

SEED = 42                 # fixed seed -> same output every run
NORTHLAKE_AS = 64500
NUM_CUSTOMERS = 60
NUM_INTERNET = 134        # 5 northlake + 61 customer + 134 internet = 200 total

OUT_DIR = Path(__file__).resolve().parent


def net(text):
    return ipaddress.ip_network(text)


def build_data(rng):
    roas = []           # list of (prefix, max_length, origin_as)
    announcements = []  # list of (prefix, origin_as, source)

    # ---- Northlake's own space (all correct) ----
    roas.append((net("198.18.0.0/18"), 24, NORTHLAKE_AS))
    roas.append((net("192.0.2.0/24"), 24, NORTHLAKE_AS))
    for p in ["198.18.0.0/18", "198.18.1.0/24", "198.18.2.0/24",
              "198.18.3.0/24", "192.0.2.0/24"]:
        announcements.append((net(p), NORTHLAKE_AS, "northlake"))

    # ---- Customers: AS65001-AS65060 ----
    customer_base = net("198.18.64.0/18")
    customer_24s = list(customer_base.subnets(new_prefix=24))
    for i in range(NUM_CUSTOMERS - 1):          # customers 1-59: one /24 each, correct
        asn = 65001 + i
        prefix = customer_24s[i]
        roas.append((prefix, 24, asn))
        announcements.append((prefix, asn, "customer"))

    # Customer 60: announces a /22 plus one more-specific /24 inside it.
    # This used to be the deliberate problem: the /22 ROA has max_length 22,
    # so on its own it makes the /24 Invalid (too long).
    # Fix, following RFC 9319: keep the /22 at max_length 22 (don't widen it,
    # which would authorize every /23 and /24 inside) and add a separate ROA
    # for exactly the /24 that is announced.
    asn = 65000 + NUM_CUSTOMERS
    block22 = net("198.18.124.0/22")
    more_specific = net("198.18.125.0/24")
    roas.append((block22, 22, asn))
    roas.append((more_specific, 24, asn))   # RFC 9319 fix
    announcements.append((block22, asn, "customer"))
    announcements.append((more_specific, asn, "customer"))

    # ---- Internet announcements ----
    pool = list(net("198.19.0.0/16").subnets(new_prefix=24))
    pool += [net("198.51.100.0/24"), net("203.0.113.0/24")]
    chosen = rng.sample(pool, NUM_INTERNET)

    n_wrong_origin = round(NUM_INTERNET * 0.10)
    n_too_long = round(NUM_INTERNET * 0.10)
    n_no_roa = 14
    kinds = (["wrong_origin"] * n_wrong_origin + ["too_long"] * n_too_long
             + ["no_roa"] * n_no_roa)
    kinds += ["valid"] * (NUM_INTERNET - len(kinds))
    rng.shuffle(kinds)

    internet_rows = []
    for prefix, kind in zip(chosen, kinds):
        asn = rng.randint(64512, 64999)
        if kind == "valid":
            roas.append((prefix, 24, asn))
            internet_rows.append((prefix, asn, "internet"))
        elif kind == "wrong_origin":
            roas.append((prefix, 24, asn))
            other = asn
            while other == asn:
                other = rng.randint(64512, 64999)
            internet_rows.append((prefix, other, "internet"))
        elif kind == "too_long":
            roas.append((prefix, 24, asn))
            half = rng.choice(list(prefix.subnets(new_prefix=25)))
            internet_rows.append((half, asn, "internet"))
        else:  # no_roa: announce it, but write no ROA
            internet_rows.append((prefix, asn, "internet"))

    announcements += internet_rows
    return roas, announcements


def rpki_state(prefix, origin_as, roas):
    """Standard route origin validation (RFC 6811): valid / invalid / not-found."""
    covering = [r for r in roas if prefix.subnet_of(r[0])]
    if not covering:
        return "not-found"
    for roa_prefix, max_len, roa_as in covering:
        if roa_as == origin_as and prefix.prefixlen <= max_len:
            return "valid"
    return "invalid"


def main():
    rng = random.Random(SEED)
    roas, announcements = build_data(rng)

    with open(OUT_DIR / "roas.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["prefix", "max_length", "origin_as"])
        for prefix, max_len, asn in roas:
            w.writerow([str(prefix), max_len, asn])

    with open(OUT_DIR / "announcements.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["prefix", "origin_as", "source"])
        for prefix, asn, source in announcements:
            w.writerow([str(prefix), asn, source])

    # Quick self-check so you can see the data has the mix we asked for.
    print(f"Wrote {len(roas)} ROAs to roas.csv")
    print(f"Wrote {len(announcements)} announcements to announcements.csv\n")
    tally = {}
    problems = []
    for prefix, asn, source in announcements:
        state = rpki_state(prefix, asn, roas)
        tally[(source, state)] = tally.get((source, state), 0) + 1
        if source != "internet" and state != "valid":
            problems.append((prefix, asn, source, state))
    print(f"{'source':<10} {'state':<10} count")
    for (source, state), count in sorted(tally.items()):
        print(f"{source:<10} {state:<10} {count}")
    print("\nNon-valid Northlake/customer announcements:")
    for prefix, asn, source, state in problems:
        print(f"  {prefix} AS{asn} ({source}) -> {state}")


if __name__ == "__main__":
    main()
