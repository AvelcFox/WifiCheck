#!/usr/bin/env python3
import sys
import time
import argparse
import csv
import os
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import print as rprint

from core.scanner import WifiScanner
from core.storage import StorageManager

console = Console()

RISK_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "bold orange3",
    "MEDIUM": "bold yellow",
    "LOW": "bold green"
}

def render_ap_table(aps, title="Wi-Fi Pentest Scan Results"):
    table = Table(title=title, header_style="bold cyan", border_style="dim")
    table.add_column("BSSID (MAC)", style="dim")
    table.add_column("SSID", style="bold white")
    table.add_column("Vendor", style="blue")
    table.add_column("Signal (RSSI)", justify="center")
    table.add_column("Ch", justify="right")
    table.add_column("Security", style="magenta")
    table.add_column("Risk Level", justify="center")

    for ap in aps:
        sec = ap.get("security_analysis", {})
        risk_level = sec.get("risk_level", "LOW")
        risk_score = sec.get("risk_score", 0)
        risk_style = RISK_COLORS.get(risk_level, "white")

        ssid = ap.get("ssid", "<Hidden>")
        if ap.get("is_hidden", False):
            ssid_text = f"[italic dim]{ssid}[/italic dim]"
        else:
            ssid_text = f"[bold]{ssid}[/bold]"

        rssi = ap.get("rssi", 0)
        signal_bar = ap.get("signal_bar", "")
        signal_display = f"{rssi} dBm\n[dim]{signal_bar}[/dim]"

        table.add_row(
            ap.get("bssid", ""),
            ssid_text,
            ap.get("vendor", "Unknown"),
            signal_display,
            str(ap.get("channel", 0)),
            sec.get("summary", "UNKNOWN"),
            f"[{risk_style}]{risk_level} ({risk_score})[/{risk_style}]"
        )

    return table

def print_banner():
    banner_text = """
 [bold cyan]╔═════════════════════════════════════════════════════════════╗[/bold cyan]
 [bold cyan]║[/bold cyan]  [bold yellow]📡 TERMUX WI-FI PENTEST SCANNER & INTELLIGENCE TOOL[/bold yellow]       [bold cyan]║[/bold cyan]
 [bold cyan]║[/bold cyan]  [dim]Scan, identify vendors, evaluate risks & save metadata[/dim]    [bold cyan]║[/bold cyan]
 [bold cyan]╚═════════════════════════════════════════════════════════════╝[/bold cyan]
    """
    console.print(banner_text)

def run_single_scan(scanner: WifiScanner, storage: StorageManager):
    console.print("\n[bold yellow][*] Initiating Wi-Fi Scan...[/bold yellow]")
    aps = scanner.scan()

    if not aps:
        console.print("[bold red][!] No access points found or scan failed.[/bold red]")
        return

    saved_file = storage.save_scan(aps)
    table = render_ap_table(aps)
    console.print(table)
    console.print(f"[bold green][+] Scan complete! Identified {len(aps)} AP(s).[/bold green]")
    console.print(f"[bold blue][+] Saved JSON dump to:[/bold blue] {saved_file}")
    console.print(f"[bold blue][+] Database updated:[/bold blue] {storage.db_path}\n")

    # Display vulnerability highlights
    vulnerable_aps = [ap for ap in aps if ap["security_analysis"]["vulnerabilities"]]
    if vulnerable_aps:
        console.print(Panel("[bold red]⚠️ Security Vulnerabilities Detected[/bold red]", expand=False))
        for ap in vulnerable_aps:
            vulns = ap["security_analysis"]["vulnerabilities"]
            bssid = ap["bssid"]
            ssid = ap["ssid"]
            console.print(f" • [bold yellow]{ssid}[/bold yellow] ({bssid}):")
            for v in vulns:
                console.print(f"   [red]- {v}[/red]")
        console.print()

def run_continuous_scan(scanner: WifiScanner, storage: StorageManager, interval: int):
    console.print(f"\n[bold green][+] Starting Continuous Scanning Mode (Interval: {interval}s). Press Ctrl+C to stop.[/bold green]\n")
    scan_count = 0
    seen_bssids = set()

    try:
        while True:
            scan_count += 1
            now_str = datetime.now().strftime("%H:%M:%S")
            console.print(f"[bold cyan]--- Scan #{scan_count} at {now_str} ---[/bold cyan]")

            aps = scanner.scan()
            saved_file = storage.save_scan(aps)

            current_bssids = {ap["bssid"] for ap in aps}
            new_bssids = current_bssids - seen_bssids
            seen_bssids.update(current_bssids)

            table = render_ap_table(aps, title=f"Live Scan #{scan_count} ({len(aps)} APs)")
            console.print(table)

            if new_bssids:
                console.print(f"[bold green]✨ [NEW] Discovered {len(new_bssids)} new AP(s) in this scan![/bold green]")
                for bssid in new_bssids:
                    ap = next((a for a in aps if a["bssid"] == bssid), None)
                    if ap:
                        console.print(f"   ➕ {ap['ssid']} ({bssid}) - Vendor: {ap['vendor']}")

            console.print(f"[dim]Saved JSON to {saved_file}. Waiting {interval} seconds...[/dim]\n")
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[bold yellow][!] Continuous scan stopped by user.[/bold yellow]")

def show_history(storage: StorageManager):
    aps = storage.get_all_stored_aps()
    if not aps:
        console.print("[bold yellow][!] Database is empty. No historical AP data found.[/bold yellow]")
        return

    table = Table(title=f"Stored Access Points History ({len(aps)} Unique BSSIDs)", header_style="bold cyan")
    table.add_column("BSSID", style="dim")
    table.add_column("SSID", style="bold white")
    table.add_column("Vendor", style="blue")
    table.add_column("Security", style="magenta")
    table.add_column("Risk", justify="center")
    table.add_column("Scans", justify="right")
    table.add_column("First Seen", style="dim")
    table.add_column("Last Seen", style="dim")

    for ap in aps:
        risk_level = ap.get("risk_level", "LOW")
        risk_score = ap.get("risk_score", 0)
        risk_style = RISK_COLORS.get(risk_level, "white")

        table.add_row(
            ap["bssid"],
            ap["ssid"] if ap["ssid"] else "<Hidden>",
            ap["vendor"],
            ap["security_summary"],
            f"[{risk_style}]{risk_level} ({risk_score})[/{risk_style}]",
            str(ap["scan_count"]),
            ap["first_seen"].replace("T", " ")[:19],
            ap["last_seen"].replace("T", " ")[:19]
        )

    console.print(table)

def export_to_csv(storage: StorageManager, output_file: str = "scans/export_networks.csv"):
    aps = storage.get_all_stored_aps()
    if not aps:
        console.print("[bold red][!] No data to export.[/bold red]")
        return

    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "BSSID", "SSID", "Vendor", "Security", "Risk Level", "Risk Score",
            "Last RSSI", "Frequency MHz", "First Seen", "Last Seen", "Scan Count"
        ])
        for ap in aps:
            writer.writerow([
                ap["bssid"],
                ap["ssid"],
                ap["vendor"],
                ap["security_summary"],
                ap["risk_level"],
                ap["risk_score"],
                ap["last_rssi"],
                ap["frequency"],
                ap["first_seen"],
                ap["last_seen"],
                ap["scan_count"]
            ])

    console.print(f"[bold green][+] Exported {len(aps)} records to CSV:[/bold green] {output_file}")

def main():
    parser = argparse.ArgumentParser(description="Termux Wi-Fi Pentest Scanner")
    parser.add_argument("--loop", action="store_true", help="Run continuous scan mode")
    parser.add_argument("--interval", type=int, default=5, help="Scan interval in seconds (default: 5)")
    parser.add_argument("--mock", action="store_true", help="Force mock data mode (useful for testing)")
    parser.add_argument("--history", action="store_true", help="Display all unique APs stored in SQLite database")
    parser.add_argument("--export-csv", action="store_true", help="Export stored APs database to CSV file")

    args = parser.parse_args()

    scanner = WifiScanner(use_mock=args.mock)
    storage = StorageManager()

    print_banner()

    if not scanner.is_termux_api_available() and not args.mock:
        console.print("[bold red][!] Warning: 'termux-wifi-scaninfo' command not found.[/bold red]")
        console.print("[dim]Running in automatic fallback mock mode. Run 'bash install.sh' and install Termux:API app for live scanning.[/dim]\n")

    if args.history:
        show_history(storage)
        return

    if args.export_csv:
        export_to_csv(storage)
        return

    if args.loop:
        run_continuous_scan(scanner, storage, args.interval)
        return

    # If no flags passed, run single scan
    run_single_scan(scanner, storage)

if __name__ == "__main__":
    main()
