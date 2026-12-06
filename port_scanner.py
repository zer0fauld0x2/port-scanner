#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zer0FaulT — Gelişmiş Port Tarama Aracı (İnteraktif)
Gereksinimler: sudo apt install nmap  |  pip install rich (opsiyonel)
Kullanım: sudo python3 scanner.py
"""

import concurrent.futures
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
from datetime import datetime

try:
    from rich.console import Console
    from rich.table import Table
    from rich import box
    console = Console()
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

# ------------------ Sabitler ------------------
COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
}

BANNER_GRAB_PORTS = {21, 22, 25, 80, 110, 143, 443, 445, 3306, 5432, 6379, 8080}

# --- Banner: Zer0FaulT (klasik ASCII, her terminalde düzgün görünür) ---
Z  = [" _____ ", "|__  / ", "  / /  ", " / /_  ", "/____| "]
E  = ["      ", "  ___ ", " / _ \\", "|  __/ ", " \\___|"]
R  = ["      ", " _ __ ", "| '__|", "| |   ", "|_|   "]
O  = ["  ___ ", " / _ \\", "| | | |", "| |_| |", " \\___/"]
F  = [" _____ ", "|  ___|", "| |_   ", "|  _|  ", "|_|    "]
A  = ["       ", "  __ _ ", " / _` |", "| (_| |", " \\__,_|"]
U  = ["       ", " _   _ ", "| | | |", "| |_| |", " \\__,_|"]
L  = [" _ ", "| |", "| |", "| |", "|_|"]
T  = [" _____ ", "|_   _|", "  | |  ", "  | |  ", "  |_|  "]

def build_logo():
    rows = ["", "", "", "", ""]
    for letter in (Z, E, R, O, F, A, U, L, T):
        for i in range(5):
            rows[i] += letter[i]
    return "\n".join("    " + r for r in rows)

LOGO = build_logo()


def banner():
    os.system("clear")
    print(LOGO)
    print("    " + "~" * 66)
    print("    Zer0FaulT — Gelişmiş Port Tarama Aracı  |  Author: Zer0FaulT")
    print("    Sadece taramaya yetkili olduğunuz hedeflerde kullanın!")
    print("    " + "~" * 66 + "\n")


def menu():
    print("""
    [1]  Hızlı Tarama          (multithread TCP + banner grab)
    [2]  Servis / Versiyon     (nmap -sS -sV)
    [3]  İşletim Sistemi       (nmap -O)
    [4]  Agresif Tarama        (nmap -A : OS+versiyon+script+traceroute)
    [5]  Tam Port Taraması     (nmap -p- : 65535 port)
    [6]  Canlı Host Keşfi      (nmap -sn : subnet ping sweep)
    [7]  Zafiyet Taraması      (nmap --script vuln)
    [8]  UDP Port Taraması     (nmap -sU : top 100 UDP)
    [9]  Traceroute            (nmap --traceroute)

    [0]  Çıkış
""")


# ------------------ Yardımcılar ------------------

def is_valid_target(target):
    """IP, hostname veya CIDR doğrulaması + komut enjeksiyonu koruması."""
    if not re.fullmatch(r"[A-Za-z0-9\.\-/:_]+", target):
        return False
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        pass
    try:
        socket.gethostbyname(target)
        return True
    except socket.gaierror:
        return False


def ask_target():
    while True:
        target = input("Hedef (IP / hostname / CIDR): ").strip()
        if is_valid_target(target):
            return target
        print("[!] Geçersiz hedef, tekrar deneyin.")


def parse_ports(spec):
    """'22,80,443' veya '1-1024' veya 'all' destekler."""
    if spec == "all":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def tcp_scan_worker(host, port, timeout=1.5):
    """Tek port için connect taraması; açık ise banner döndürür."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) != 0:
                return None
            banner_text = ""
            if port in BANNER_GRAB_PORTS:
                try:
                    s.settimeout(2)
                    if port in (80, 8080):
                        s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
                    banner_text = s.recv(512).decode(errors="ignore").strip().split("\n")[0]
                except Exception:
                    banner_text = "-"
            return (port, banner_text)
    except Exception:
        return None


def print_results(rows):
    if HAS_RICH:
        table = Table(title="Tarama Sonuçları", box=box.SIMPLE_HEAVY)
        table.add_column("Port", justify="right", style="cyan")
        table.add_column("Durum", style="green")
        table.add_column("Servis", style="magenta")
        table.add_column("Banner")
        for r in rows:
            table.add_row(str(r[0]), r[1], r[2], r[3][:60])
        console.print(table)
    else:
        print(f"\n{'PORT':<8}{'DURUM':<8}{'SERVIS':<15}BANNER")
        print("-" * 70)
        for r in rows:
            print(f"{r[0]:<8}{r[1]:<8}{r[2]:<15}{r[3][:60]}")


def save_report(content, target, prefix):
    fname = f"{prefix}_{target.replace('/', '_')}_{datetime.now():%Y%m%d_%H%M%S}.txt"
    with open(fname, "w") as f:
        if isinstance(content, str):
            f.write(content)
        else:
            f.write(f"Zer0FaulT Tarama Raporu - {datetime.now()}\nHedef: {target}\n\n")
            for r in content:
                f.write(f"Port {r[0]}\t{r[1]}\t{r[2]}\t{r[3]}\n")
    print(f"[+] Rapor kaydedildi: {fname}")


# ------------------ Tarama Modları ------------------

def fast_scan(target):
    spec = input("Port aralığı [örn: 1-1024 veya 22,80,443 veya all] (Enter=1-1024): ").strip() or "1-1024"
    ports = parse_ports(spec)

    try:
        host = str(ipaddress.ip_network(target, strict=False).network_address)
    except ValueError:
        host = target

    print(f"\n[*] Hedef: {host}  |  Taranan port sayısı: {len(ports)}  (Ctrl+C ile durdur)\n")
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=300) as pool:
        futures = {pool.submit(tcp_scan_worker, host, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                port, b = res
                print(f"  [+] Açık: {port}/tcp  {COMMON_SERVICES.get(port, '')}  {b}")
                open_ports.append((port, b))

    if not open_ports:
        print("\n[-] Açık port bulunamadı.")
        return

    open_ports.sort()
    rows = [(p, "open", COMMON_SERVICES.get(p, "bilinmiyor"), b or "-") for p, b in open_ports]
    print_results(rows)
    if input("\nRapor kaydet? (e/h): ").strip().lower() == "e":
        save_report(rows, target, "tarama")


def nmap_scan(target, args, title):
    if shutil.which("nmap") is None:
        print("[!] nmap bulunamadı: sudo apt install nmap")
        return
    cmd = ["nmap"] + args + [target]
    print(f"\n[*] Çalıştırılıyor: {' '.join(cmd)}\n")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
        print(proc.stdout)
        if proc.returncode != 0:
            print(f"[!] Hata: {proc.stderr}")
        if input("\nÇıktıyı dosyaya kaydet? (e/h): ").strip().lower() == "e":
            save_report(proc.stdout, target, f"nmap_{title}")
    except subprocess.TimeoutExpired:
        print("[!] Tarama zaman aşımına uğradı.")
    except Exception as e:
        print(f"[!] Hata: {e}")


def ping_sweep(target):
    """Subnet içindeki canlı hostları bulur (nmap -sn)."""
    if shutil.which("nmap") is None:
        print("[!] nmap bulunamadı: sudo apt install nmap")
        return
    print(f"\n[*] Ping sweep: {target}\n")
    try:
        proc = subprocess.run(
            ["nmap", "-sn", "--resolve-all", target],
            capture_output=True, text=True, timeout=1800,
        )
        hosts = re.findall(r"Nmap scan report for ([\w\.\-]+) \(([\d\.]+)\)|Nmap scan report for ([\d\.]+)", proc.stdout)
        live = []
        for h1, ip1, h2 in hosts:
            live.append((h1 or h2, ip1 or h2))

        if not live:
            print("[-] Canlı host bulunamadı.")
            return

        if HAS_RICH:
            table = Table(title="Canlı Hostlar", box=box.SIMPLE_HEAVY)
            table.add_column("Host", style="cyan")
            table.add_column("IP", style="green")
            for h, ip in live:
                table.add_row(h, ip)
            console.print(table)
        else:
            print(f"\n{'HOST':<30}IP")
            print("-" * 45)
            for h, ip in live:
                print(f"{h:<30}{ip}")

        if input("\nBulunan hostları dosyaya kaydet? (e/h): ").strip().lower() == "e":
            out = "\n".join(f"{h}\t{ip}" for h, ip in live)
            save_report(out, target, "hostlar")
    except Exception as e:
        print(f"[!] Hata: {e}")


# ------------------ Ana Döngü ------------------

def main():
    if os.geteuid() != 0:
        print("[!] Uyarı: Mod 2,3,4,5,7,8,9 için root yetkisi gerekir (sudo python3 scanner.py).\n")

    while True:
        banner()
        menu()
        secim = input("İşlem numarası: ").strip()

        if secim == "1":
            fast_scan(ask_target())
        elif secim == "2":
            nmap_scan(ask_target(), ["-sS", "-sV"], "servis_versiyon")
        elif secim == "3":
            nmap_scan(ask_target(), ["-O", "-sV"], "os_tespit")
        elif secim == "4":
            nmap_scan(ask_target(), ["-A", "-T4"], "agresif")
        elif secim == "5":
            nmap_scan(ask_target(), ["-p-", "-T4"], "tam_port")
        elif secim == "6":
            net = input("Ağ (CIDR, örn: 192.168.1.0/24): ").strip()
            if is_valid_target(net):
                ping_sweep(net)
            else:
                print("[!] Geçersiz ağ aralığı.")
        elif secim == "7":
            nmap_scan(ask_target(), ["-sS", "-sV", "--script", "vuln"], "zafiyet")
        elif secim == "8":
            nmap_scan(ask_target(), ["-sU", "--top-ports", "100"], "udp")
        elif secim == "9":
            nmap_scan(ask_target(), ["--traceroute", "-T4"], "traceroute")
        elif secim == "0":
            print("\n--- Author Zer0FaulT --- Çıkılıyor...\n")
            sys.exit(0)
        else:
            print("[!] Geçersiz seçim!")

        input("\nMenüye dönmek için Enter'a basın...")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n--- Author Zer0FaulT --- Çıkılıyor...")
        sys.exit(0)
