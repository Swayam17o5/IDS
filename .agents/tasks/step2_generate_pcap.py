#!/usr/bin/env python3
"""STEP 2: Generate DoS Hulk PCAP using the production generator."""
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Import the generator
from services.demo.dos_hulk_demo import generate_dos_hulk_pcap

# Generate the PCAP
output_path = os.path.join(PROJECT_ROOT, 'scratch', 'dos_hulk_demo_validation.pcap')
print(f"Generating DoS Hulk PCAP to: {output_path}")

try:
    actual_path = generate_dos_hulk_pcap(output_path)
    print(f"✓ PCAP generated: {actual_path}")
    
    # Verify file exists and get size
    if os.path.exists(actual_path):
        size_bytes = os.path.getsize(actual_path)
        print(f"✓ File size: {size_bytes} bytes")
        
        # Try to read packet count using scapy
        try:
            from scapy.all import PcapReader
            reader = PcapReader(actual_path)
            packet_count = 0
            for pkt in reader:
                packet_count += 1
            print(f"✓ Total packets: {packet_count}")
        except Exception as e:
            print(f"✗ Could not read packet count: {e}")
    else:
        print(f"✗ File does not exist after generation!")
        sys.exit(1)
        
except Exception as e:
    print(f"✗ PCAP generation failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
