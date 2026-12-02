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
import secrets
import socket
import sys
import threading
import time
import requests

DEFAULT_SERVER = "http://127.0.0.1:8080"
NODE_ID = os.getenv("TRAPWIRE_HW_DEVICE_ID", "PI-HONEYPOT-01")
BIND_HOST = os.getenv("TRAPWIRE_PI_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"
LOCATION = "Optional Edge Node"
START_TIME = time.time()


def _ingest_headers(device_id: str = NODE_ID) -> dict:
    dev_tok = os.getenv("TRAPWIRE_HW_DEVICE_TOKEN", "").strip()
    shared_tok = os.getenv("TRAPWIRE_HW_INGEST_TOKEN", "").strip()
    if dev_tok:
        return {
            "X-Hardware-Device": device_id,
            "X-Hardware-Token": dev_tok,
            "X-Hardware-Timestamp": str(int(time.time())),
            "X-Hardware-Nonce": secrets.token_hex(16),
        }
    return {"X-Hardware-Token": shared_tok} if shared_tok else {}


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
    for attempt in range(3):
        try:
            resp = requests.post(url, json=payload, headers=_ingest_headers(), timeout=2)
            if resp.ok:
                print(f"  └── Telemetry dispatched to TrapWire SOC: HTTP {resp.status_code}")
                return
            if resp.status_code in (401, 403):
                print(f"  └── [AUTH ERROR] Hardware telemetry rejected: HTTP {resp.status_code}")
                return
        except Exception as e:
            print(f"  └── [WARN] Attempt {attempt + 1} failed sending telemetry: {e}")
        time.sleep(0.5 * (attempt + 1))


def start_bait_listener(server_url: str, port: int, service_name: str, banner: str, bind_host: str = BIND_HOST):
    """Binds a TCP socket to listen for intruder connections."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((bind_host, port))
        server.listen(5)
        print(f"[*] Physical Honeypot Service [{service_name}] listening on {bind_host}:{port}")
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
    global NODE_ID
    parser = argparse.ArgumentParser(description="TRAPWIRE Raspberry Pi Edge Honeypot Sensor")
    parser.add_argument("--server", type=str, default=DEFAULT_SERVER, help="TrapWire Defender URL")
    parser.add_argument("--node-id", type=str, default=NODE_ID, help="Unique identifier for this Pi node")
    parser.add_argument("--bind-host", type=str, default=BIND_HOST, help="Interface IP to bind bait listeners (default 127.0.0.1)")
    args = parser.parse_args()
    NODE_ID = args.node_id

    print("=" * 70)
    print(f" TRAPWIRE Edge Honeypot Sensor — Node: {args.node_id}")
    print(f" Connecting to Defender SOC: {args.server} (bind={args.bind_host})")
    print("=" * 70)

    # Launch bait listeners on background threads
    services = [
        (2222, "SSH-Bait", "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u1\r\n"),
        (2323, "Telnet-Bait", "TrapWire Edge Gateway v1.0\r\nLogin: "),
        (5020, "Modbus-SCADA", "MODBUS-TCP-EMULATOR\r\n"),
        (8088, "Internal-Web-Cam", "HTTP/1.1 200 OK\r\nServer: IP-Camera-Stream/2.0\r\n\r\n"),
    ]

    for port, name, banner in services:
        t = threading.Thread(target=start_bait_listener, args=(args.server, port, name, banner, args.bind_host), daemon=True)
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
