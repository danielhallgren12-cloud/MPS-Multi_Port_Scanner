# MPS - Multi Port Scanner
<img width="717" height="308" alt="MPS" src="https://github.com/user-attachments/assets/0be669c6-2c82-4c87-9c44-4084dcce8cae" />


## Group Members
- Björn
- Daniel
- Mattias.K
- Lukas.S
- Vien

## Description
In October 2025, we decided to make one of the most advanced and secure portscanners in the whole class. We sat many hours programming under very dramatic circumstances, personal struggles and bad weather. Finally, when we thought we couldn’t be done before the first week, we managed to finish our task.

We can now proudly present to the world our port scanner.

## Installation
```bash
# Install dependencies (if needed)
pip install -r requirements.txt
```

## Usage
```bash
# How to run your scanner
python multi_port_scanner.py
1. Run the script
2. Enter an IP-adress or URL
3. Enter the starting port in the range
4. Enter the last port in the range
5. Enter the timeout between ports
6. Take a snack and a drink and enjoy the loading bar
```

## Features(Group)
- [x] Single port check
- [x] Multi-port scanning
- [x] Service identification
- [x] Saves to file
- [X] Loading bar
- [x] OS detection of the target
- [x] Beutiful colorama lines
- [x] User friendly CLI arguments and installation package through requirements.txt
- [x] User friendly URL inputs
- [x] Timeout function on ports

## New Features(Daniel Hallgren)
- [x] Timestamp och Time duration added for scan reporting.
- [x] Enhanced visual output for better readability
- [x] Colorful ASCII Banner -  utilizing Colorama features like (Fore and Style).
- [x] Visiual Risk Profiler - Calculates the targets exposure based on open high risk ports. Provides a color coded indicator directly in the terminal.

## Testing
Tested through scanme.nmap.org sites ports(1-100) and on home router. Testing was succesful!

## Known Limitations
No threading function(yet)
Could have been faster.

## What We Learned
Basic port scanning abilities
To work in a team
Troubleshooting
Testing...and testing again
Better Python and Github abilities

2025, Daniel Hallgren, danielhallgren12@gmail.com
