"""
Wi-Fi Network Scanner (cross-platform)
Outputs: SSID, BSSID (MAC), Signal, Channel/Freq, Encryption
Works by invoking platform-specific commands and parsing results.
"""

import sys, platform, subprocess, re
from tabulate import tabulate
from datetime import datetime

OS = platform.system().lower()

def run_cmd(cmd):
    try:
        out = subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL)
        return out.decode(errors="ignore")
    except subprocess.CalledProcessError:
        return ""

# --- Parsers for each OS ---

def parse_windows(output):
    # netsh wlan show networks mode=bssid
    networks = []
    ssid = None
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("SSID "):
            # "SSID 1 : MyNetwork"
            parts = line.split(":", 1)
            if len(parts) == 2:
                ssid = parts[1].strip()
        elif line.startswith("Network type"):
            pass
        elif line.startswith("Authentication"):
            auth = line.split(":",1)[1].strip()
        elif line.startswith("Encryption"):
            enc = line.split(":",1)[1].strip()
        elif line.startswith("BSSID"):
            # BSSID 1 : xx:xx:xx:xx:xx:xx
            bssid = line.split(":",1)[1].strip()
        elif line.startswith("Signal"):
            # "Signal : 69%"
            signal_str = line.split(":",1)[1].strip()
            try:
                signal_percent = int(signal_str.rstrip('%'))
            except:
                signal_percent = None
            # finalize record
            networks.append({
                "SSID": ssid or "<Hidden>",
                "BSSID": bssid,
                "Signal": f"{signal_percent}%" if signal_percent is not None else signal_str,
                "Auth": auth if 'auth' in locals() else "",
                "Encryption": enc if 'enc' in locals() else ""
            })
    return networks

def parse_linux(output):
    # using iwlist scan format
    cells = re.split(r"Cell \d+ - ", output)
    networks = []
    for cell in cells[1:]:
        # BSSID (Address:)
        mac_m = re.search(r"Address: ([0-9A-Fa-f:]{17})", cell)
        bssid = mac_m.group(1) if mac_m else ""
        ssid_m = re.search(r'ESSID:"(.*?)"', cell)
        ssid = ssid_m.group(1) if ssid_m else "<Hidden>"
        # Signal level
        sig_m = re.search(r"Signal level=(-?\d+) dBm", cell)
        if not sig_m:
            # alternate format
            sig_m = re.search(r"Quality=\d+/\d+\s+Signal level=(-?\d+) dBm", cell)
        signal = f"{sig_m.group(1)} dBm" if sig_m else ""
        # Channel
        ch_m = re.search(r"Channel:(\d+)", cell)
        channel = ch_m.group(1) if ch_m else ""
        # Encryption (WPA / WEP / Open)
        enc = "Open"
        if "WPA2" in cell or "WPA2" in cell.upper() or "RSN:" in cell:
            enc = "WPA2"
        elif "WPA" in cell:
            enc = "WPA"
        elif "Encryption key:on" in cell and "WEP" in cell.upper():
            enc = "WEP"
        elif "Encryption key:on" in cell:
            # on but unknown -> likely WEP or WPA
            enc = "Encrypted"
        networks.append({
            "SSID": ssid,
            "BSSID": bssid,
            "Signal": signal,
            "Channel": channel,
            "Encryption": enc
        })
    return networks

def parse_mac(output):
    # airport -s gives: SSID BSSID RSSI CHANNEL HT CC SECURITY (columns)
    networks = []
    lines = output.splitlines()
    if len(lines) <= 1:
        return networks
    header = lines[0]
    for line in lines[1:]:
        if not line.strip():
            continue
        # split respecting spaces; SSID may contain spaces -> use fixed-width slices
        ssid = line[0:32].strip()
        bssid = line[32:49].strip()
        rest = line[49:].split()
        # rssi is first token in rest
        try:
            rssi = rest[0]
        except:
            rssi = ""
        # last token(s) are SECURITY (could be multiple tokens)
        security = " ".join(rest[4:]) if len(rest) > 4 else (rest[-1] if rest else "")
        networks.append({
            "SSID": ssid or "<Hidden>",
            "BSSID": bssid,
            "Signal": f"{rssi} dBm",
            "Security": security
        })
    return networks

# --- Main logic to call appropriate command and parse ---

def scan_once():
    if OS.startswith("windows"):
        out = run_cmd("netsh wlan show networks mode=bssid")
        return parse_windows(out)
    elif OS.startswith("linux"):
        # try iwlist first
        out = run_cmd("sudo iwlist scan")
        if out.strip():
            return parse_linux(out)
        # fallback: use nmcli (NetworkManager) if available
        out2 = run_cmd("nmcli -f SSID,BSSID,SIGNAL,CHAN,SECURITY dev wifi list")
        if out2.strip():
            # simple parse fallback
            nets = []
            for line in out2.splitlines()[1:]:
                parts = [p.strip() for p in re.split(r"\s{2,}", line) if p.strip()]
                if len(parts) >= 4:
                    ssid = parts[0] or "<Hidden>"
                    bssid = parts[1] if len(parts) > 1 else ""
                    signal = parts[2] + "%" if parts[2].isdigit() else parts[2]
                    chan = parts[3] if len(parts) > 3 else ""
                    sec = parts[4] if len(parts) > 4 else ""
                    nets.append({"SSID": ssid, "BSSID": bssid, "Signal": signal, "Channel": chan, "Encryption": sec})
            return nets
        return []
    elif OS.startswith("darwin"):
        out = run_cmd("/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport -s")
        return parse_mac(out)
    else:
        return []

def pretty_print(networks):
    if not networks:
        print("No networks found or scanning failed. Make sure Wi-Fi is enabled and you have necessary permissions.")
        return
    # Normalize keys for table
    headers = ["SSID", "BSSID", "Signal", "Channel/Freq", "Encryption/Security"]
    rows = []
    for n in networks:
        rows.append([
            n.get("SSID",""),
            n.get("BSSID",""),
            n.get("Signal",""),
            n.get("Channel", n.get("Channel","")),
            n.get("Encryption", n.get("Security",""))
        ])
    print(tabulate(rows, headers=headers, tablefmt="github"))

if __name__ == "__main__":

    print("Wi-Fi Scanner —", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    nets = scan_once()

    # --- Sort by Signal Strength ---
    def signal_to_int(signal_str):
        """Convert signal string like '100%' or '85%' to integer"""
        if signal_str is None:
            return 0
        signal_str = signal_str.replace("%","").strip()
        try:
            return int(signal_str)
        except:
            return 0

    nets.sort(key=lambda x: signal_to_int(x.get("Signal","0")), reverse=True)

    # --- Highlight your hotspot ---
    my_ssid = "Redmi Note 7 Pro"  # <-- replace with your hotspot SSID
    for n in nets:
        if n.get("SSID","") == my_ssid:
            n["SSID"] = f"{n['SSID']}"  # bold in table

    pretty_print(nets)

    # --- Save results to CSV file ---
    import csv
    if nets:
        with open("wifi_results.csv", "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["SSID", "BSSID", "Signal", "Channel/Freq", "Encryption/Security"])
            for n in nets:
                writer.writerow([
                    n.get("SSID",""),
                    n.get("BSSID",""),
                    n.get("Signal",""),
                    n.get("Channel",""),
                    n.get("Encryption", n.get("Security",""))
                ])
        print("\n📁 Scan results saved to wifi_results.csv successfully!")
    else:
        print("\n⚠ No networks found, nothing saved.")