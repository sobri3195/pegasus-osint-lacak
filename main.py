import sys
import os
from rich.console import Console
from rich.prompt import Prompt
from utils.ui import print_banner, print_header, console

# Import ALL Modules
from core.network import (
    get_ip_info, perform_whois, dns_enumeration, port_scanner, check_subdomains, 
    reverse_dns_lookup, ssl_certificate_info, banner_grabbing, mac_vendor_lookup, ip_obfuscator
)
from core.web import (
    analyze_headers, crawl_page, robots_txt_audit, sitemap_extractor, 
    cookie_analyzer, redirect_chain_tracer, wayback_machine_check
)
from core.analysis import (
    analyze_phone, extract_exif, check_username, pdf_metadata_analysis, 
    file_hash_calculator, string_extractor, email_mx_validator, gravatar_check,
    crypto_address_check, hash_identifier, password_entropy_check, google_dork_helper,
    text_analysis
)

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def main_menu():
    while True:
        # clear_screen()
        print_banner()
        
        # COLUMN 1: Network & Infrastructure
        console.print("[bold yellow]--- NETWORK & INFRA (1-5, 11-15) ---[/bold yellow]")
        console.print("  [1] IP Geolocation         [11] Reverse DNS Lookup")
        console.print("  [2] Whois Lookup           [12] SSL Cert Inspector")
        console.print("  [3] DNS Enumeration        [13] Service Banner Grab")
        console.print("  [4] Port Scanner           [14] MAC Vendor Lookup")
        console.print("  [5] Subdomain Scanner      [15] IP Obfuscator")
        
        # COLUMN 2: Web & Intelligence
        console.print("\n[bold yellow]--- WEB & INTELLIGENCE (6-7, 16-20) ---[/bold yellow]")
        console.print("  [6] HTTP Header Audit      [16] Robots.txt Analyzer")
        console.print("  [7] Deep Web Crawler       [17] Sitemap Extractor")
        console.print("  [16] (See Right Column)    [18] Cookie Inspector")
        console.print("                             [19] Redirect Chain Trace")
        console.print("                             [20] Wayback Machine Check")

        # COLUMN 3: Forensics & File
        console.print("\n[bold yellow]--- FILES, CRYPTO & PERSON (8-10, 21-30) ---[/bold yellow]")
        console.print("  [8] Phone Analysis         [21] PDF Metadata")
        console.print("  [9] Image Exif             [22] File Hash Calc")
        console.print("  [10] Username Recon        [23] Binary Strings")
        console.print("                             [24] Email MX Validator")
        console.print("                             [25] Gravatar Check")
        console.print("  [26] Crypto Address Check  [27] Hash Identifier")
        console.print("  [28] Password Strength     [29] Dork Generator")
        console.print("  [30] Text/Base64 Analysis")
        
        console.print("\n  [0] [bold red]Exit System[/bold red]")
        
        choice = Prompt.ask("\n[bold white]Select Option[/bold white]", default="0")
        
        if choice == "0":
            console.print("[red]Shutting down Pegasus OSINT...[/red]")
            sys.exit()
            
        console.print()
        handle_choice(choice)
        Prompt.ask("\n[bold cyan]>> Press Enter to return to menu...[/bold cyan]")

def handle_choice(choice):
    # Setup targets based on choice
    try:
        if choice == "1": get_ip_info(Prompt.ask("Enter Target IP/Domain"))
        elif choice == "2": perform_whois(Prompt.ask("Enter Domain Name"))
        elif choice == "3": dns_enumeration(Prompt.ask("Enter Domain Name"))
        elif choice == "4": port_scanner(Prompt.ask("Enter Target IP/Domain"))
        elif choice == "5": check_subdomains(Prompt.ask("Enter Domain Name"))
        
        elif choice == "6": analyze_headers(Prompt.ask("Enter URL"))
        elif choice == "7": crawl_page(Prompt.ask("Enter URL"))
        elif choice == "8": analyze_phone(Prompt.ask("Enter Phone (e.g. +62...)"))
        elif choice == "9": extract_exif(Prompt.ask("Enter Image Path"))
        elif choice == "10": check_username(Prompt.ask("Enter Username"))
        
        elif choice == "11": reverse_dns_lookup(Prompt.ask("Enter IP Address"))
        elif choice == "12": ssl_certificate_info(Prompt.ask("Enter Domain/Host"))
        elif choice == "13": banner_grabbing(Prompt.ask("Enter Host"), Prompt.ask("Enter Port", default="80"))
        elif choice == "14": mac_vendor_lookup(Prompt.ask("Enter MAC Address"))
        elif choice == "15": ip_obfuscator(Prompt.ask("Enter IP Address"))
        
        elif choice == "16": robots_txt_audit(Prompt.ask("Enter Base URL"))
        elif choice == "17": sitemap_extractor(Prompt.ask("Enter Base URL"))
        elif choice == "18": cookie_analyzer(Prompt.ask("Enter URL"))
        elif choice == "19": redirect_chain_tracer(Prompt.ask("Enter URL"))
        elif choice == "20": wayback_machine_check(Prompt.ask("Enter URL"))
        
        elif choice == "21": pdf_metadata_analysis(Prompt.ask("Enter PDF Path"))
        elif choice == "22": file_hash_calculator(Prompt.ask("Enter File Path"))
        elif choice == "23": string_extractor(Prompt.ask("Enter File Path"))
        elif choice == "24": email_mx_validator(Prompt.ask("Enter Email Address"))
        elif choice == "25": gravatar_check(Prompt.ask("Enter Email Address"))
        elif choice == "26": crypto_address_check(Prompt.ask("Enter Crypto Address"))
        elif choice == "27": hash_identifier(Prompt.ask("Enter Hash String"))
        elif choice == "28": password_entropy_check(Prompt.ask("Enter Password/String"))
        elif choice == "29": google_dork_helper(Prompt.ask("Enter Target Domain/Keyword"))
        elif choice == "30": text_analysis(Prompt.ask("Enter Text String"))
        
        else: console.print("[red]Invalid Option.[/red]")
    except Exception as e:
        console.print(f"[red]Error starting module: {e}[/red]")

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nAborted.")
        sys.exit()
