"""
=====================================================================================
TRAPWIRE — Raspberry Pi Physical Honeypot Sensor & Network Tap Node
=====================================================================================
Runs on a physical Raspberry Pi 4 / Zero 2 W connected to the office/lab switch.
Simulates bait services (SSH port 2222, Telnet port 2323, Industrial Modbus 502)
and captures physical intruder network scans, forwarding live telemetry directly
to the TrapWire Central Defender Server.

Usage:
    python hardware/raspberry_pi_node.py --server http://127.0.0.1:8080 --node-id PI-HONEYPOT-01
=====================================================================================
"""

import argparse
import os
import socket
import sys
import threading
import time
import requests

DEFAULT_SERVER = "http://127.0.0.1:8080"
NODE_ID = "PI-HONEYPOT-01"
LOCATION = "Optional Edge Node"
START_TIME = time.time()


def _ingest_headers() -> dict:
    tok = os.getenv("TRAPWIRE_HW_INGEST_TOKEN", "").strip()
    return {"X-Hardware-Token": tok} if tok else {}


def report_threat(server_url: str, port: int, service_name: str, client_ip: str, raw_payload: str = ""):
    """Sends physical sensor capture event to TrapWire Defender Backend."""
    url = f"{server_url}/api/hardware/telemetry"
    payload = {
        "node_id": NODE_ID,
        "location": LOCATION,
        "service": service_name,
        "port": port,
        "attacker_ip": client_ip,
        "raw_payload": raw_payload[:100],
        "level": "critical" if port in (2222, 2323) else "warning"
    }
    
    print(f"\n[🚨 PHYSICAL HONEYPOT HIT] Service: {service_name} (Port {port}) | Attacker: {client_ip}")
    try:
        resp = requests.post(url, json=payload, headers=_ingest_headers(), timeout=2)
        if resp.ok:
            print(f"  └── Telemetry dispatched to TrapWire SOC: HTTP {resp.status_code}")
    except Exception as e:
        print(f"  └── [WARN] Failed to send telemetry to server: {e}")


def start_bait_listener(server_url: str, port: int, service_name: str, banner: str):
    """Binds a TCP socket to listen for intruder connections."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(("0.0.0.0", port))
        server.listen(5)
        print(f"[*] Physical Honeypot Service [{service_name}] listening on 0.0.0.0:{port}")
    except Exception as e:
        print(f"[!] Could not bind port {port}: {e}")
        return

    while True:
        try:
            client, addr = server.accept()
            attacker_ip = addr[0]
            
            # Send fake service banner
            if banner:
                client.sendall(banner.encode("utf-8"))
            
            # Read first payload line
            client.settimeout(3.0)
            try:
                data = client.recv(1024).decode("utf-8", errors="ignore").strip()
            except Exception:
                data = "PORT_SCAN_CONNECTION"

            report_threat(server_url, port, service_name, attacker_ip, data)
            client.close()
        except Exception as e:
            time.sleep(0.5)


def send_heartbeat(server_url: str):
    """Sends real runtime health status from the Raspberry Pi host."""
    while True:
        try:
            url = f"{server_url}/api/hardware/heartbeat"
            elapsed = int(time.time() - START_TIME)
            payload = {
                "node_id": NODE_ID,
                "hostname": socket.gethostname(),
                "status": "ONLINE",
                "uptime_seconds": elapsed,
                "services": ["Bait-SSH:2222", "Bait-Telnet:2323", "Bait-Modbus:5020"]
            }
            requests.post(url, json=payload, headers=_ingest_headers(), timeout=2)
        except Exception:
            pass
        time.sleep(10)


def main():
    parser = argparse.ArgumentParser(description="TRAPWIRE Raspberry Pi Edge Honeypot Sensor")
    parser.add_argument("--server", type=str, default=DEFAULT_SERVER, help="TrapWire Defender URL")
    parser.add_argument("--node-id", type=str, default=NODE_ID, help="Unique identifier for this Pi node")
    args = parser.parse_args()

    print("=" * 70)
    print(f" TRAPWIRE Edge Honeypot Sensor — Node: {args.node_id}")
    print(f" Connecting to Defender SOC: {args.server}")
    print("=" * 70)

    # Launch bait listeners on background threads
    services = [
        (2222, "SSH-Bait", "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u1\r\n"),
        (2323, "Telnet-Bait", "TrapWire Edge Gateway v1.0\r\nLogin: "),
        (5020, "Modbus-SCADA", "MODBUS-TCP-EMULATOR\r\n"),
        (8088, "Internal-Web-Cam", "HTTP/1.1 200 OK\r\nServer: IP-Camera-Stream/2.0\r\n\r\n"),
    ]

    for port, name, banner in services:
        t = threading.Thread(target=start_bait_listener, args=(args.server, port, name, banner), daemon=True)
        t.start()

    # Heartbeat thread
    hb = threading.Thread(target=send_heartbeat, args=(args.server,), daemon=True)
    hb.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping Raspberry Pi Honeypot Sensor...")


if __name__ == "__main__":
    main()
