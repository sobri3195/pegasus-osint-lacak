import socket
import whois
import dns.resolver
import requests
import ssl
import OpenSSL
from datetime import datetime
from utils.ui import console, print_info, print_success, print_error, print_audit_result

# --- ORIGINAL FEATURES (1-5) ---

def get_ip_info(target):
    """ 1. IP Geolocation (Public Endpoint) """
    print_info(f"Resolving IP and Geolocation for: {target}")
    try:
        try:
            ip_address = socket.gethostbyname(target)
            print_audit_result("IP Address", ip_address)
        except socket.gaierror:
            ip_address = target
        
        url = f"http://ip-api.com/json/{ip_address}"
        response = requests.get(url, timeout=10)
        data = response.json()
        
        if data['status'] == 'success':
            print_audit_result("Country", data.get('country', 'N/A'))
            print_audit_result("City", data.get('city', 'N/A'))
            print_audit_result("ISP", data.get('isp', 'N/A'))
            print_audit_result("Lat/Lon", f"{data.get('lat')}, {data.get('lon')}")
            print_audit_result("Timezone", data.get('timezone', 'N/A'))
            print_success("Geolocation complete.")
        else:
            print_error("Could not fetch geolocation data.")
    except Exception as e:
        print_error(f"Error executing IP Info: {str(e)}")

def perform_whois(target):
    """ 2. Whois Lookup """
    print_info(f"Performing Whois Lookup for: {target}")
    try:
        w = whois.whois(target)
        domain = w.domain_name
        if isinstance(domain, list): domain = domain[0]
        print_audit_result("Domain Name", domain)
        print_audit_result("Registrar", w.registrar)
        print_audit_result("Creation Date", w.creation_date)
        print_audit_result("Expiration Date", w.expiration_date)
        print_audit_result("Emails", w.emails)
        print_success("Whois lookup complete.")
    except Exception as e:
        print_error(f"Whois lookup failed: {str(e)}")

def dns_enumeration(target):
    """ 3. DNS Records Enumeration """
    print_info(f"Enumerating DNS Records for {target}")
    record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME']
    found = False
    for r_type in record_types:
        try:
            answers = dns.resolver.resolve(target, r_type)
            for rdata in answers:
                print_audit_result(f"{r_type} Record", rdata.to_text())
                found = True
        except: continue
    if found: print_success("DNS Enumeration complete.")
    else: print_error("No DNS records found.")

def port_scanner(target):
    """ 4. Simple Port Scanner """
    print_info(f"Scanning Top Ports on {target}")
    ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 8080]
    try:
        ip = socket.gethostbyname(target)
        print_audit_result("Target IP", ip)
    except:
        print_error("Could not resolve hostname.")
        return

    open_ports = 0
    socket.setdefaulttimeout(0.5)
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            result = s.connect_ex((ip, port))
            if result == 0:
                print_audit_result(f"Port {port}", "OPEN")
                open_ports += 1
            s.close()
        except: pass
    print_success(f"Scan complete. Found {open_ports} open ports.")

def check_subdomains(target):
    """ 5. Subdomain Availability """
    print_info(f"Checking for common subdomains on: {target}")
    subdomains = ['www', 'mail', 'ftp', 'admin', 'blog', 'dev', 'api', 'shop', 'test', 'portal', 'secure', 'vpn', 'm']
    found = 0
    for sub in subdomains:
        sub_target = f"{sub}.{target}"
        try:
            ip = socket.gethostbyname(sub_target)
            print_audit_result(sub_target, f"FOUND (IP: {ip})")
            found += 1
        except: pass
    print_success(f"Subdomain check complete. Found {found}/{len(subdomains)} candidates.")

# --- NEW FEATURES (11-15) ---

def reverse_dns_lookup(ip_address):
    """ 11. Reverse DNS Lookup """
    print_info(f"Performing Reverse DNS for {ip_address}")
    try:
        hostname, alias, iplist = socket.gethostbyaddr(ip_address)
        print_audit_result("Hostname", hostname)
        if alias:
            print_audit_result("Aliases", ", ".join(alias))
        print_success("Reverse DNS complete.")
    except Exception as e:
        print_error(f"Reverse DNS failed: {e}")

def ssl_certificate_info(hostname):
    """ 12. SSL Certificate Inspector """
    print_info(f"Fetching SSL Certificate for {hostname}")
    port = 443
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port)) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
                subject = dict(x[0] for x in cert['subject'])
                issuer = dict(x[0] for x in cert['issuer'])
                
                print_audit_result("Issued To", subject.get('commonName', 'N/A'))
                print_audit_result("Issued By", issuer.get('commonName', 'N/A'))
                print_audit_result("Valid From", cert.get('notBefore'))
                print_audit_result("Valid Until", cert.get('notAfter'))
                print_audit_result("Serial Number", cert.get('serialNumber'))
                
                print_success("SSL Inspection complete.")
    except Exception as e:
        print_error(f"SSL Inspection failed: {e}")

def banner_grabbing(target, port=80):
    """ 13. Service Banner Grabbing """
    print_info(f"Attempting Banner Grab on {target}:{port}")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((target, int(port)))
        # Send a basic byte to trigger response
        s.send(b'HEAD / HTTP/1.0\r\n\r\n')
        banner = s.recv(1024)
        print_audit_result("Banner", banner.decode('utf-8', errors='ignore').strip())
        s.close()
        print_success("Banner grab complete.")
    except Exception as e:
        print_error(f"Banner grab failed: {e}")

def mac_vendor_lookup(mac_address):
    """ 14. MAC Address Vendor Lookup """
    print_info(f"Looking up Vendor for MAC: {mac_address}")
    try:
        url = f"https://api.macvendors.com/{mac_address}"
        response = requests.get(url)
        if response.status_code == 200:
            print_audit_result("Vendor", response.text.strip())
            print_success("MAC Vendor found.")
        else:
            print_error("MAC Vendor not found or API limit reached.")
    except Exception as e:
        print_error(f"Lookup failed: {e}")

def ip_obfuscator(ip_address):
    """ 15. IP Obfuscator (Format Converter) """
    print_info(f"Calculating formatted variations for IP: {ip_address}")
    try:
        # Check if valid IP
        parts = ip_address.split('.')
        if len(parts) != 4:
            print_error("Invalid IP format.")
            return

        # Dword
        dword = (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])
        
        # Hex
        hex_ip = "0x" + "".join([f"{int(x):02X}" for x in parts])
        
        # Octal
        octal_ip = "0" + ".".join([f"{int(x):03o}" for x in parts])

        print_audit_result("Decimal (Dword)", dword)
        print_audit_result("Hexadecimal", hex_ip)
        print_audit_result("Octal", octal_ip)
        print_audit_result("Hyperlink dword", f"http://{dword}")
        
        print_success("Obfuscation calculation complete.")
    except Exception as e:
        print_error(f"Calculation failed: {e}")
