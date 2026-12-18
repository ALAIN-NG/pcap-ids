"""Mesure la vitesse de lecture de Scapy, pour fixer la cible ENF-01.

Usage : python scripts/bench_scapy.py [--count 100000]

Le script :
1. génère une capture synthétique (TCP, DNS, ARP) dans un dossier temporaire ;
2. la relit avec PcapReader, dissection complète ;
3. la relit sans dissection (RawPcapReader), pour mesurer le coût de Scapy.
"""

import argparse
import random
import tempfile
import time
from pathlib import Path

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    IP,
    TCP,
    UDP,
    Ether,
    PcapReader,
    PcapWriter,
    RawPcapReader,
)

MAC_A = "02:00:00:00:00:01"
MAC_B = "02:00:00:00:00:02"


def make_packet(i: int, rng: random.Random):
    """Un paquet parmi trois types, avec des adresses RFC 5737."""
    kind = i % 3
    src = f"192.0.2.{rng.randint(1, 254)}"
    dst = f"198.51.100.{rng.randint(1, 254)}"
    eth = Ether(src=MAC_A, dst=MAC_B)
    if kind == 0:
        pkt = (
            eth
            / IP(src=src, dst=dst)
            / TCP(sport=rng.randint(1024, 65535), dport=rng.randint(1, 1024), flags="S")
        )
    elif kind == 1:
        name = f"host{rng.randint(1, 9999)}.example.com"
        pkt = (
            eth
            / IP(src=src, dst="192.0.2.53")
            / UDP(sport=rng.randint(1024, 65535), dport=53)
            / DNS(qd=DNSQR(qname=name))
        )
    else:
        pkt = eth / ARP(op=2, psrc=src, hwsrc=MAC_A, pdst=dst)
    pkt.time = 1_766_000_000 + i * 0.001  # horodatage fixe : reproductible
    return pkt


def generate(path: Path, count: int) -> None:
    rng = random.Random(42)
    with PcapWriter(str(path), sync=False) as writer:
        for i in range(count):
            writer.write(make_packet(i, rng))


def read_all(path: Path, reader_cls=PcapReader) -> tuple[int, float]:
    start = time.perf_counter()
    n = 0
    with reader_cls(str(path)) as reader:
        for _ in reader:
            n += 1
    return n, time.perf_counter() - start


def fmt(x: float) -> str:
    """12345.6 -> '12 346' (séparateur de milliers à la française)."""
    return f"{x:_.0f}".replace("_", " ")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--count", type=int, default=100_000)
    args = p.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bench.pcap"
        t0 = time.perf_counter()
        generate(path, args.count)
        size = path.stat().st_size / 1e6
        print(
            f"génération : {fmt(args.count)} paquets en {time.perf_counter() - t0:.1f} s"
            f" ({size:.1f} Mo)"
        )

        n, dt = read_all(path, RawPcapReader)
        print(f"lecture brute (sans dissection) : {dt:5.1f} s -> {fmt(n / dt)} paquets/s")

        n, dt = read_all(path)
        print(f"lecture Scapy (dissection)      : {dt:5.1f} s -> {fmt(n / dt)} paquets/s")
        print(f"estimation pour 100 000 paquets : {100_000 / (n / dt):.0f} s")


if __name__ == "__main__":
    main()
