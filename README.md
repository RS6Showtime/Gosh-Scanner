# Gosh-Scanner
A gosh scanner like back in the day when people were scanning for SSH ports.
> It use SYN-ACK TCP to check if an port is open and accessible by the outside.

# Requirements
Nothing much, just python3.X installed and root access on Linux.
Windows won't work due to the limitation of the RAW socket.

# Usage
To run the script you will execute the bellow command:
```
sudo python3 scanner.py
```
# Arguments
You will have to specify only two arguments and you are ready to go.
## Port
The port you want to check if it's open
## IP Range
The range IP block you want to use to scan.
# Outputs
An output of the program will look like that
```
Enter target port to scan (e.g., 21, 80, 443): 21
Enter base IP address or network (e.g., 192.168.0.0 or 192.168.0.111): 192.168.0.0/24
[*] Target range set to: 192.168.0.0/24
[*] Target port set to: 21
[*] Results will be saved to: results/scan_port_21_2026-12-07_00-05-50.txt
[*] Listening on interface eno1 for SYN-ACK packets targeting port 7331...
[*] Starting scan for range: 192.168.0.0/24 on port 21...
[*] SYN packet transmission completed. Waiting for responses...
```
