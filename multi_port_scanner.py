#!/usr/bin/env python3
"""
Network Scanner Project
Students: Björn, Daniel, Mattias.K, Lukas.S, Vien
Date: 251021
"""
# Importing modules
import re 
import socket
import sys
from tqdm import tqdm
from colorama import init, Fore, Style
from datetime import datetime

# Init colors
init()
# Background colors constants
B_STYLE = Style.BRIGHT
S_RESET = Style.RESET_ALL
# Foreground colors constants
GRAY = Fore.LIGHTBLACK_EX
RED = Fore.RED
YELLOW = Fore.YELLOW
CYAN = Fore.CYAN
GREEN = Fore.GREEN
MAGENTA =Fore.MAGENTA
BLUE = Fore.BLUE
RESET = Fore.RESET

# ASCII Banner with color coding
def banner():
    font = fr"""{MAGENTA}{B_STYLE} 
 .----------------.  .----------------.  .----------------. 
| .--------------. || .--------------. || .--------------. |
| | ____    ____ | || |   ______     | || |    _______   | |
| ||_   \  /   _|| || |  |_   __ \   | || |   /  ___  |  | |
| |  |   \/   |  | || |    | |__) |  | || |  |  (__ \_|  | |
| |  | |\  /| |  | || |    |  ___/   | || |   '.___`-.   | |
| | _| |_\/_| |_ | || |   _| |_      | || |  |`\____) |  | |
| ||_____||_____|| || |  |_____|     | || |  |_______.'  | |
| |              | || |              | || |              | |
| '--------------' || '--------------' || '--------------' |
 '----------------'  '----------------'  '----------------' {RESET}{GREEN}        
    ╔╦╗┬ ┬┬ ┌┬┐┬  ╔═╗┌─┐┬─┐┌┬┐  ╔═╗┌─┐┌─┐┌┐┌┌┐┌┌─┐┬─┐™
    ║║║│ ││  │ │  ╠═╝│ │├┬┘ │   ╚═╗│  ├─┤││││││├┤ ├┬┘
    ╩ ╩└─┘┴─┘┴ ┴  ╩  └─┘┴└─ ┴   ╚═╝└─┘┴ ┴┘└┘┘└┘└─┘┴└─                                     
                                     {RESET}{S_RESET}"""
    print(font)

# Function for removing ANSI color codes from save file.
def strip_ansi_codes(text):
    # Regex that matches most ANSI escape sequences.
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)

# Visual Risk Profile
def display_risk_profile(port_list):
    # Analyzing list of open ports. 
    # Risk Score starts at 0.
    risk_score = 0
    #Crit Risk, Telnet, SMB, NFS
    critical_ports = [23, 445, 2049]
    #High Risk, FTP, SNMP, MSSQL, RDP
    high_risk_ports = [21, 161, 162, 1433, 1434, 3389,]
    #Medium Risk, HTTP, POP3, IMAP
    medium_risk_ports = [80, 110, 143]
    # For loop, itereate through the lists and adding score.
    for port in port_list:
        if port in critical_ports:
            risk_score += 3
        elif port in high_risk_ports:
            risk_score += 2
        elif port in medium_risk_ports:
            risk_score += 1

    # Max points Risk Level
    max_level = 10

    # Determening Risk level
    if risk_score >= 6:
        risk_color = RED
        level_text = "CRITICAL"
    elif risk_score >= 3:
        risk_color = YELLOW
        level_text = "HIGH"
    else:
        risk_color = GREEN
        level_text = "LOW"
    # Number of blocks to be filled based on Risk Scale. Never over max(6). int rounds down.
    num_blocks = min(6, int(risk_score / max_level * 6))
    # How many blocks colored in number of blocks. 
    blocks = f"{CYAN}{"█" * num_blocks}{GRAY}{"░" * (6 - num_blocks)}"
    #Prints results.
    print(f"")
    print(f"\n{CYAN}--- SECURITY ANALYSIS ---")
    print(f"Total of {len(port_list)} ports open.{RESET}")
    print(f"")
    print(f"{risk_color} ❯ {GRAY}RISK STATUS:{RESET} {risk_color}{level_text} {GRAY}({risk_score} Points){RESET}")
    print(f"{risk_color} ❯ {GRAY}INDICATOR:      [{blocks}]{RESET}")
    print(f"")
    print(f"{CYAN}--- ANALYSIS ENDED ---{RESET}")

# Set range ports, including the max port
def start_multiscan(target, start_port, max_port, timeout=1.0):
    # Starts the logging of the scan time
    start_time = datetime.now()
    # List for all port info(banner, port)
    open_ports = []
    # List for only port numbers(Risk Profile)
    open_port_numbers = []
    # Calculation for progress bar
    total_ports = max_port - start_port + 1
    with tqdm(total=total_ports, desc=f"{BLUE}Scanning {B_STYLE}{target}{S_RESET} {BLUE}from [{start_port}] to [{max_port}]", unit="port") as progress_bar:

        # Set range ports, including the max port
        for port in range(start_port, max_port + 1):
            #AF_INET = IPv4, SOCK_STREAM = constant, create a TCP socket
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # Try to connect port with time out
            try:
                s.settimeout(timeout)
                # Returns to 0 if a port is open
                result = s.connect_ex((target, port))
                # If a port is open, add the open port to the open_ports list
                if result == 0:
                    # Add port nr. to Risk Profile func
                    open_port_numbers.append(port)
                    # Try to identify the port service
                    try:
                        # For HTTP-ports
                        if port in (80, 8080):
                            # Sends an HTTP HEAD request to the connected server, asking for only HTTP headers without a body
                            s.sendall(b"HEAD / HTTP/1.0\r\nHost: %b\r\n\r\n" % target.encode())
                        # Read max 1024 bytes from the opened socket
                        data = s.recv(1024)
                        # Convert the data and do split and strip empy spaces, and get the first part
                        banner = data.decode(errors="ignore").splitlines()[0].strip()
                        
                        # If the banner exists
                        if banner:
                            # Add open port to the open_ports list
                            open_ports.append(f"{GRAY}Port{RESET} {GREEN}{port}{RESET} {GRAY}: Banner {banner}{RESET}")
                            progress_bar.write(f"\n{GREEN}Banner for {target}:{port} -> {banner}{RESET}")
                        else:
                            open_ports.append(f"{GRAY}Port{RESET} {GREEN}{port}{RESET} : {RED}No banner received{RESET}")
                            progress_bar.write(f"\n{RED}No banner received for {target}:{port}{RESET}")

                    # Socket timed out error
                    except socket.timeout:
                        open_ports.append(f"{GRAY}Port{RESET} {GREEN}{port}{RESET} : {RED}No banner (timeout){RESET}")
                        progress_bar.write(f"\n{GRAY}No banner (timeout) for{RESET} {RED}{target}:{port}{RESET}")
                    # Catch other errors
                    except Exception as e:
                        open_ports.append(f"{GRAY}Port{RESET} {GREEN}{port}{RESET} : {RED}Error reading banner {e}{RESET}")
                        progress_bar.write(f"\n{GRAY}Error reading banner for{RESET} {RED}{target}:{port}: {e}{RESET}")
            # DNS lookup failed error
            except socket.gaierror as e:
                progress_bar.write(f"\n{RED}Hostname could not be resolved. {e}{RESET}")
                return open_ports
            # Socket error
            except socket.error as e:
                progress_bar.write(f"\n{RED}Could not connect to server. {e}{RESET}")
                return open_ports
            # Close socket
            finally:
                s.close()
                progress_bar.update(1)
        # Calling the function and adding ports to list
        if open_ports:
            display_risk_profile(open_port_numbers)
        else:
            print(f"{GRAY}\nNo ports was found open!{RESET} {GREEN}{B_STYLE}LOW RISK{RESET}{S_RESET}")  

        # End time for the scan
        end_time = datetime.now()
        # Total time being calculated.
        total_time = end_time - start_time
        # Print results
        print(f"\n{CYAN}-----------------------------------------")
        print(f"Scanning ended: {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Total scan time: {total_time}")
        print(f"-----------------------------------------{RESET}")
        # Save port to file
        save_ports_to_file(target, open_ports)

# Save the ports to file, default file name port_results.txt
def save_ports_to_file(target, port_list, file_name="port_results.txt"):

    # Saves only open ports
    if port_list:
        print(f"{YELLOW}\nOpen ports saved to file: {RESET}") 
        # Print open port(s)
        for port in port_list:
            print(port)    
        
        # Try to save to file
        try:
            with open(file_name, "w") as f:
                f.write(f"Open ports for target IP {target}\n")
                # Separate each line with \n at the end
                for port_line in port_list:
                    clean_line = strip_ansi_codes(port_line)
                    f.write(f"{clean_line}\n")
                # Print out the result of the saved file 
                print(f"{GRAY}The results have been saved to the file:{RESET} {file_name}")

        # File not found error
        except FileNotFoundError:
            print("File not found.")
        # Writing to file errors
        except IOError:
            print("An I/O error occurred.")
        # Other errors
        except:
            print("Something went wrong...")
        # Close file
        f.close()
    else:
        print(GREEN + "\nNo ports are open." + RESET)

# Run the program
if __name__ == "__main__":
    # Initiate/Runs the ASCII banner function
    banner()
    # Set default timeout to 1s
    timeout = 1

    # Optional CLI arguments, i.e multi_port_scanner.py scanme.nmap.org 1 30 2
    # len(sys.argv) checks are optional CLI arguments.
    # Assume an argument format of <domain name or IP>, <start_port>, <end_port>, <timeout>
    if len(sys.argv) == 5:
        target = socket.gethostbyname(sys.argv[1])
        start_port = int(sys.argv[2])
        max_port = int(sys.argv[3])
        timeout = float(sys.argv[4])

    # Optional CLI arguments, i.e multi_port_scanner.py scanme.nmap.org 1 30
    # len(sys.argv) checks are optional CLI arguments.
    # Assume an argument format of <domain name or IP>, <start_port>, <end_port>.
    elif len(sys.argv) == 4:
        target = socket.gethostbyname(sys.argv[1])
        start_port = int(sys.argv[2])
        max_port = int(sys.argv[3])   
        
    # I.e multi_port_scanner.py scanme.nmap.org
    # With only 2 arguments, it will ask the user to input <start_port> and <end_port>.
    elif len(sys.argv) == 2:
    # Translate hostname to IPv4. It will also accept just the IP.
        target = socket.gethostbyname(sys.argv[1])
        start_port = int(input('starting port: '))
        max_port = int(input('ending port: '))

    # Else inputs from console
    # As last resort, it will ask the user to input IP or domain.
    else: # It will convert <domain name> to IPv4, before asking for <start_port> and <end_port>.
        domain_name = str(input(GRAY + 'Enter target IP or domain: ' + RESET))
        # Spit url and get the domain name
        if "http" in domain_name:
            target = domain_name.split("://")
            domain_name = target[1]

        target = socket.gethostbyname(domain_name)
        start_port = int(input(GRAY + 'Starting port: ' + RESET))
        max_port = int(input(GRAY + 'Ending port: ' + RESET))
        timeout = float(input(GRAY + "Set timout for each port: " + RESET))
        
    # Scan the give url with start and end ports
    start_multiscan(target, start_port, max_port, timeout)