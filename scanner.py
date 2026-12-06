import socket
import struct
import threading
import time
import ipaddress
import os
from datetime import datetime

# --- CONFIGURATION ---
INTERFACE = "eno1"
SOURCE_ADDR = "192.168.0.111"  # Your local IP address
SOURCE_PORT = 7331

# Global variables to be defined via user input
DESTIN_PORT = 21             
TARGET_RANGE = ""
RESULTS_FILE = ""

def checksum(source_string):
    sum = 0
    count_to = (len(source_string) // 2) * 2
    count = 0
    while count < count_to:
        this_val = source_string[count + 1] * 256 + source_string[count]
        sum = sum + this_val
        sum = sum & 0xffffffff
        count = count + 2
    if count_to < len(source_string):
        sum = sum + source_string[len(source_string) - 1]
        sum = sum & 0xffffffff
    sum = (sum >> 16) + (sum & 0xffff)
    sum = sum + (sum >> 16)
    answer = ~sum
    answer = answer & 0xffff
    answer = answer >> 8 | (answer << 8 & 0xff00)
    return answer

def save_result(content):
    """Appends open port findings to the results text file."""
    try:
        with open(RESULTS_FILE, "a") as f:
            f.write(content + "\n")
    except Exception as e:
        print(f"[-] Error saving result to file: {e}")

def packet_listener():
    """Continuously listens on the network interface for incoming SYN-ACK packets."""
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((INTERFACE, 0))
    except PermissionError:
        print("[-] Root privileges (sudo) are required for raw packet capturing.")
        return
    except Exception as e:
        print(f"[-] Error starting listener socket: {e}")
        return

    print(f"[*] Listening on interface {INTERFACE} for SYN-ACK packets targeting port {SOURCE_PORT}...")

    while True:
        try:
            packet, _ = sock.recvfrom(65535)
            
            # 1. Parse Ethernet Header (first 14 bytes)
            if len(packet) < 14:
                continue
            eth_type = struct.unpack("!6s6sH", packet[:14])[2]
            if eth_type != 0x0800: # IPv4 only
                continue
            
            # 2. Parse IP Header
            ip_header_raw = packet[14:34]
            ip_fields = struct.unpack("!BBHHHBBH4s4s", ip_header_raw)
            ihl = ip_fields[0] & 0x0F
            ip_header_length = ihl * 4
            protocol = ip_fields[6]
            src_ip = socket.inet_ntoa(ip_fields[8])
            
            if protocol != socket.IPPROTO_TCP:
                continue
            
            # 3. Parse TCP Header
            tcp_start = 14 + ip_header_length
            tcp_header_raw = packet[tcp_start:tcp_start + 20]
            if len(tcp_header_raw) < 20:
                continue
                
            tcp_fields = struct.unpack("!HHLLHHHH", tcp_header_raw)
            src_port = tcp_fields[0]
            dst_port = tcp_fields[1]
            seq_num = tcp_fields[2]
            ack_num = tcp_fields[3]
            offset_and_flags = tcp_fields[4]
            
            # Extract TCP Flags
            flags = offset_and_flags & 0x01FF
            SYN_FLAG = 0x02
            ACK_FLAG = 0x10
            
            # If SYN-ACK received on our source port, the target port is OPEN
            if dst_port == SOURCE_PORT and (flags & SYN_FLAG) and (flags & ACK_FLAG):
                output_msg = f"[+] OPEN PORT detected at {src_ip}:{DESTIN_PORT} | Seq: {seq_num} | Ack: {ack_num}"
                print(f"\n{output_msg}")
                save_result(output_msg)

        except Exception:
            continue

def send_syn_to_ip(dest_ip_str):
    """Crafts and sends a single TCP SYN packet to a specific IP."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    except PermissionError:
        return

    bytes_source_addr = socket.inet_aton(SOURCE_ADDR)
    bytes_destin_addr = socket.inet_aton(dest_ip_str)
    PROTO = socket.IPPROTO_TCP

    # Build TCP Header
    sequence_num = 1000
    ack_seq_num = 0
    data_offset = 5
    offset_and_flag = (data_offset << 12) + 0x02 # SYN Flag
    window = socket.htons(5840)
    urg_pointer = 0
    tcp_checksum = 0
    placeholder = 0

    tcp_header = struct.pack('!HHLLHHHH', SOURCE_PORT, DESTIN_PORT, sequence_num, ack_seq_num, offset_and_flag, window, tcp_checksum, urg_pointer)
    tcp_length = len(tcp_header)

    # Pseudo-header for TCP Checksum
    psh = struct.pack('!4s4sBBH', bytes_source_addr, bytes_destin_addr, placeholder, PROTO, tcp_length)
    tcp_chk = checksum(psh + tcp_header)

    tcp_header_checksum = struct.pack('!HHLLHHHH', SOURCE_PORT, DESTIN_PORT, sequence_num, ack_seq_num, offset_and_flag, window, tcp_chk, urg_pointer)

    # Build IP Header
    ver = 4
    ihl = 5
    tos = 0
    len_val = 20 + len(tcp_header_checksum)
    idt = 8449
    frg_flag = 0
    frg_offset = 0
    ttl = 60
    chk_sum = 0
    
    ihl_and_version = (ver << 4) + ihl
    fragment_flag_and_offset = (frg_flag << 13) + frg_offset

    ip_header = struct.pack("!BBHHHBBH4s4s", ihl_and_version, tos, len_val, idt, fragment_flag_and_offset, ttl, PROTO, chk_sum, bytes_source_addr, bytes_destin_addr)
    ip_header_checksum = struct.pack("!BBHHHBBH4s4s", ihl_and_version, tos, len_val, idt, fragment_flag_and_offset, ttl, PROTO, checksum(ip_header), bytes_source_addr, bytes_destin_addr)

    datagram = ip_header_checksum + tcp_header_checksum

    try:
        sock.sendto(datagram, (dest_ip_str, DESTIN_PORT))
    except Exception:
        pass
    finally:
        sock.close()

def scan_range(target_range : str):
    """Iterates through the specified IP range and sends SYN packets."""
    time.sleep(1) # Allow listener thread to initialize
    print(f"[*] Starting scan for range: {target_range} on port {DESTIN_PORT}...")

    argumentsSliced = target_range.split("/")

    if len(argumentsSliced) != 2:
        print("[*] Invalid target range")
        raise SystemExit

    start_ip_str = argumentsSliced[0]
    block_range = int(argumentsSliced[1])

    base_ip_int = int(ipaddress.ip_address(start_ip_str))
    total_hosts = (2 ** (32 - block_range)) - 2

    for offset in range(1, total_hosts + 1):
        ip_to_use = str(ipaddress.ip_address(base_ip_int + offset))
        send_syn_to_ip(ip_to_use)
        time.sleep(0.01)

    
    # try:
    #     network = ipaddress.ip_network(target_range, strict=False)
    #     for ip in network.hosts():
    #         ip_str = str(ip)
    #         send_syn_to_ip(ip_str)
    #         time.sleep(0.01)
    # except Exception as e:
    #     print(f"[-] Error generating IP range: {e}")
        
    print("[*] SYN packet transmission completed. Waiting for responses...")

def main():
    global DESTIN_PORT, TARGET_RANGE, RESULTS_FILE

    # Prompt user for port and network range at startup
    try:
        port_input = input("Enter target port to scan (e.g., 21, 80, 443): ").strip()
        DESTIN_PORT = int(port_input)
    except ValueError:
        print("[-] Invalid port number entered.")
        return

    user_input = input("Enter base IP address or network (e.g., 192.168.0.0 or 192.168.0.111): ").strip()
    
    if not user_input:
        print("[-] No address provided.")
        return

    # Handle automatic subnet assignment if mask is missing
    if "/" not in user_input:
        try:
            parts = user_input.split('.')
            if len(parts) == 4:
                TARGET_RANGE = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            else:
                TARGET_RANGE = f"{user_input}/24"
        except Exception:
            TARGET_RANGE = f"{user_input}/24"
    else:
        TARGET_RANGE = user_input

    print(f"[*] Target range set to: {TARGET_RANGE}")
    print(f"[*] Target port set to: {DESTIN_PORT}")

    # Setup results directory and file with current date and time
    if not os.path.exists("results"):
        os.makedirs("results")
    
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    RESULTS_FILE = os.path.join("results", f"scan_port_{DESTIN_PORT}_{timestamp}.txt")
    print(f"[*] Results will be saved to: {RESULTS_FILE}")

    # Start the packet listener thread
    listener_thread = threading.Thread(target=packet_listener, daemon=True)
    listener_thread.start()

    # Start the scanner thread
    scanner_thread = threading.Thread(target=scan_range, args=(TARGET_RANGE,))
    scanner_thread.start()

    try:
        scanner_thread.join()
        time.sleep(5)
    except KeyboardInterrupt:
        print("\n[*] Scan interrupted by user.")

if __name__ == "__main__":
    main()