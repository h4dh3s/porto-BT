#!/usr/bin/env python3
import sys
import os
import json
import base64
import zipfile
from scapy.all import rdpcap, TCP, Raw
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def decrypt_payload(ct_hex, key, iv):
    ct = bytes.fromhex(ct_hex)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size)

def main():
    pcap_path = 'packets.pcapng'
    if not os.path.exists(pcap_path):
        print(f"Error: {pcap_path} not found.")
        sys.exit(1)

    print("[*] Loading packets from packets.pcapng...")
    packets = rdpcap(pcap_path)

    # Cryptographic keys for AES-256-CBC session states:
    # Key 0: XOR(SHA256(b'peanut06'), SHA256(b'TheBoss@THUNDERNODE'))
    # Key 1: Derived upon Command 6 rekey (dt: 20, np: "TheBoss@THUNDERNODE")
    # Key 2: Derived upon Command 6 rekey (dt: 25, np: "miami")
    k0 = bytes.fromhex('95af8b095b7465f9059d0358bacc2238504059a0bd79b49b6790a6620add6d96')
    k1 = bytes.fromhex('848A5E071203CC8E8F476C25A3D1825FD5582AE7AAADD39BBA70C994F9757CD9')
    k2 = bytes.fromhex('CF923BE8DA52631113752D5B32CEF80B9D2BDADAC85130811BEE86868FE97204')
    keys = [k0, k1, k2]
    iv = bytes(range(16))

    print("[*] Reassembling exfiltrated rocknroll.zip TCP stream (Packets 209-221)...")
    stream_data = b''
    for idx in range(208, 222):
        pkt = packets[idx]
        if Raw in pkt and pkt[TCP].sport == 52699:
            stream_data += pkt[Raw].load

    header_end = stream_data.find(b'\r\n\r\n')
    if header_end == -1:
        print("[-] Failed to find HTTP header delimiter.")
        sys.exit(1)

    body = stream_data[header_end+4:]
    body_json = json.loads(body.decode('latin1'))
    decrypted_body = decrypt_payload(body_json['d'], k1, iv)
    zip_b64 = json.loads(decrypted_body.decode('utf-8'))['fc']
    zip_bytes = base64.b64decode(zip_b64)

    zip_file_path = 'rocknroll.zip'
    with open(zip_file_path, 'wb') as f:
        f.write(zip_bytes)
    print(f"[+] Saved {zip_file_path} ({len(zip_bytes)} bytes)")

    print("[*] Decrypting passwords.txt from Packet 250 (Key 2)...")
    pkt250_data = packets[249][Raw].load
    pkt250_body = pkt250_data.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in pkt250_data else pkt250_data
    pkt250_json = json.loads(pkt250_body.decode('latin1'))
    decrypted_p250 = decrypt_payload(pkt250_json['d'], k2, iv)
    p250_obj = json.loads(decrypted_p250.decode('utf-8'))
    passwords_txt = base64.b64decode(p250_obj['fc']).decode('utf-8')
    print("[+] Recovered passwords.txt:")
    for line in passwords_txt.strip().splitlines():
        print(f"    {line}")

    # Extract password from "Other: TheBigM@n1942!"
    zip_password = None
    for line in passwords_txt.splitlines():
        if line.startswith("Other:"):
            zip_password = line.split(":", 1)[1].strip().encode('utf-8')
            break

    if not zip_password:
        zip_password = b'TheBigM@n1942!'

    print(f"[*] Unzipping {zip_file_path} using password: {zip_password.decode()}...")
    with zipfile.ZipFile(zip_file_path, 'r') as zf:
        zf.setpassword(zip_password)
        zf.extractall('.')
    
    flag_img = 'guitar_sax_flag.jpg'
    if os.path.exists(flag_img):
        with open(flag_img, 'rb') as f:
            img_data = f.read()
        import re
        flag_match = re.search(rb'[a-zA-Z0-9_\$]+@flare-on\.com', img_data)
        if flag_match:
            flag = flag_match.group(0).decode('utf-8')
            print(f"[+] FLAG: {flag}")
            return flag

    return None

if __name__ == '__main__':
    main()
