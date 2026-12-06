#!/usr/bin/env python
"""Quick interface mapping check for hotspot Wi-Fi."""
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from services.feature_extractor.live_capture import get_available_interfaces

interfaces = get_available_interfaces()

print("\n=== Available Network Interfaces ===\n")
for idx, iface in enumerate(interfaces):
    print(f"[{idx}] ID: {iface.get('id', 'N/A')}")
    print(f"    Name: {iface.get('name', 'N/A')}")
    print(f"    Description: {iface.get('description', 'N/A')}")
    print(f"    IP: {iface.get('ip', 'N/A')}")
    print(f"    MAC: {iface.get('mac', 'N/A')}")
    print(f"    Loopback: {iface.get('is_loopback', False)}")
    print()

# Find the Wi-Fi hotspot interface
target_ip = "172.20.10.2"
hotspot_iface = None
for iface in interfaces:
    if iface.get('ip') == target_ip:
        hotspot_iface = iface
        break

if hotspot_iface:
    print(f"\n✓ HOTSPOT Wi-Fi DETECTED:")
    print(f"  Interface ID for AegisNIDS: {hotspot_iface['id']}")
    print(f"  Description: {hotspot_iface.get('description', 'N/A')}")
    print(f"  IP: {hotspot_iface['ip']}")
else:
    print(f"\n✗ No interface found with IP {target_ip}")
    print("  Available IPs:", [i.get('ip') for i in interfaces if not i.get('is_loopback')])
