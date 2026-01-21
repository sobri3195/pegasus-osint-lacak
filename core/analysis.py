import phonenumbers
from phonenumbers import geocoder, carrier, timezone
from PIL import Image
from PIL.ExifTags import TAGS
import requests
import hashlib
import re
import base64
import PyPDF2
from utils.ui import print_info, print_success, print_error, print_audit_result

# --- ORIGINAL FEATURES (8-10) ---

def analyze_phone(number_str):
    """ 8. Phone Number Analysis """
    print_info(f"Analyzing Phone Number: {number_str}")
    try:
        if not number_str.startswith("+"): number_str = "+" + number_str
        x = phonenumbers.parse(number_str, None)
        if not phonenumbers.is_valid_number(x):
            print_error("Invalid Phone Number.")
            return

        print_audit_result("Formatted", phonenumbers.format_number(x, phonenumbers.PhoneNumberFormat.INTERNATIONAL))
        print_audit_result("Region", geocoder.description_for_number(x, "en"))
        print_audit_result("Carrier", carrier.name_for_number(x, "en"))
        print_audit_result("Timezones", str(timezone.time_zones_for_number(x)))
        print_success("Phone analysis complete.")
    except Exception as e:
        print_error(f"Error parsing number: {e}")

def extract_exif(image_path):
    """ 9. Exif Metadata Extraction """
    print_info(f"Extracting Exif Metadata from: {image_path}")
    try:
        with Image.open(image_path) as image:
            exif_data = image.getexif()
            if not exif_data: exif_data = image._getexif()

            if not exif_data:
                print_error("No Exif data found.")
                return
            
            for tag, value in exif_data.items():
                tag_name = TAGS.get(tag, tag)
                print_audit_result(str(tag_name), str(value)[:100])
            print_success("Exif extraction complete.")
    except Exception as e:
        print_error(f"Error opening image: {e}")

def check_username(username):
    """ 10. Username Recon """
    print_info(f"Checking Username '{username}' availability...")
    sites = {
        "GitHub": "https://github.com/{}",
        "Reddit": "https://www.reddit.com/user/{}",
        "Medium": "https://medium.com/@{}",
        "About.me": "https://about.me/{}",
        "Pastebin": "https://pastebin.com/u/{}",
        "Vimeo": "https://vimeo.com/{}"
    }
    
    found_count = 0
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0'})

    for site, url in sites.items():
        target_url = url.format(username)
        try:
            r = session.get(target_url, timeout=5)
            if r.status_code == 200:
                print_audit_result(f"Found on {site}", target_url)
                found_count += 1
        except: pass
            
    if found_count > 0: print_success(f"Username found on {found_count} sites.")
    else: print_error(f"Username '{username}' not found on checked sites.")

# --- NEW FEATURES (21-30) ---

def pdf_metadata_analysis(filepath):
    """ 21. PDF Metadata Analysis """
    print_info(f"Analyzing PDF Metadata: {filepath}")
    try:
        with open(filepath, 'rb') as f:
            pdf = PyPDF2.PdfReader(f)
            info = pdf.metadata
            if info:
                for key, value in info.items():
                    print_audit_result(key.replace('/', ''), value)
            else:
                print_error("No metadata found.")
            
            print_audit_result("Total Pages", len(pdf.pages))
            print_success("PDF Analysis complete.")
    except Exception as e:
        print_error(f"PDF Analysis failed: {e}")

def file_hash_calculator(filepath):
    """ 22. File Checksum Calculator """
    print_info(f"Calculating Hashes for: {filepath}")
    try:
        md5_hash = hashlib.md5()
        sha1_hash = hashlib.sha1()
        sha256_hash = hashlib.sha256()
        
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                md5_hash.update(byte_block)
                sha1_hash.update(byte_block)
                sha256_hash.update(byte_block)
        
        print_audit_result("MD5", md5_hash.hexdigest())
        print_audit_result("SHA1", sha1_hash.hexdigest())
        print_audit_result("SHA256", sha256_hash.hexdigest())
        print_success("Hashing complete.")
    except Exception as e:
        print_error(f"Hashing failed: {e}")

def string_extractor(filepath, min_len=4):
    """ 23. Binary String Extractor """
    print_info(f"Extracting Strings from: {filepath}")
    try:
        with open(filepath, "rb") as f:
            data = f.read()
            # Simple regex for printable chunks
            result = ""
            current_string = ""
            found = 0
            
            for byte in data:
                char = chr(byte)
                if 32 <= byte <= 126: # Printable ASCII
                    current_string += char
                else:
                    if len(current_string) >= min_len:
                        # Found one
                        if found < 20: # Limit output to console
                            print(f"   found: {current_string}")
                        found += 1
                    current_string = ""
            
            print_audit_result("Total Strings Found", found)
            if found > 20: print_info("... (Output truncated)")
            print_success("String extraction complete.")
    except Exception as e:
        print_error(f"Extraction failed: {e}")

def email_mx_validator(email):
    """ 24. Email MX Record Validator """
    import dns.resolver
    print_info(f"Validating Email MX for: {email}")
    try:
        domain = email.split('@')[1]
        records = dns.resolver.resolve(domain, 'MX')
        for mx in records:
            print_audit_result(f"MX Record (Priority {mx.preference})", str(mx.exchange))
        print_success("Domain has valid MX records.")
    except Exception as e:
        print_error(f"No valid MX records found for {domain}: {e}")

def gravatar_check(email):
    """ 25. Gravatar Discovery """
    print_info(f"Checking Gravatar for: {email}")
    email_hash = hashlib.md5(email.lower().encode('utf-8')).hexdigest()
    url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"
    try:
        r = requests.get(url)
        if r.status_code == 200:
            print_audit_result("Gravatar Status", "FOUND")
            print_audit_result("Image URL", url)
            print_info("Use 'd=retro' or 'd=identicon' in url to see generated ones.")
            print_success("Gravatar found.")
        else:
            print_error("No Gravatar image associated with this email.")
    except Exception as e:
        print_error(f"Check failed: {e}")

def crypto_address_check(address):
    """ 26. Crypto Address Validator (Regex) """
    print_info(f"Checking format for: {address}")
    
    # Simple regex Patterns
    patterns = {
        'Bitcoin (Legacy)': r'^[13][a-km-zA-Z1-9]{25,34}$',
        'Bitcoin (Segwit)': r'^bc1[a-zA-Z0-9]{25,90}$',
        'Ethereum': r'^0x[a-fA-F0-9]{40}$',
        'Litecoin': r'^[LM3][a-km-zA-Z1-9]{26,33}$'
    }
    
    matched = False
    for name, pattern in patterns.items():
        if re.match(pattern, address):
            print_audit_result("Valid Format For", name)
            matched = True
            
    if matched:
        print_success("Address format is valid.")
    else:
        print_error("Unknown format or invalid address.")

def hash_identifier(hash_str):
    """ 27. Hash Type Identifier """
    print_info(f"Identifying Hash Type: {hash_str}")
    l = len(hash_str)
    
    possibilities = []
    if l == 32: possibilities.append("MD5")
    if l == 40: possibilities.append("SHA1")
    if l == 64: possibilities.append("SHA-256")
    if l == 128: possibilities.append("SHA-512")
    
    if possibilities:
        print_audit_result("Possible Types", ", ".join(possibilities))
        print_success("Identification complete.")
    else:
        print_error("Could not identify common hash type (MD5/SHA1/256/512).")

def password_entropy_check(password):
    """ 28. Password Entropy Calculator """
    print_info("Calculating Password Entropy...")
    import math
    pool_size = 0
    if re.search(r'[a-z]', password): pool_size += 26
    if re.search(r'[A-Z]', password): pool_size += 26
    if re.search(r'[0-9]', password): pool_size += 10
    if re.search(r'[^a-zA-Z0-9]', password): pool_size += 32
    
    entropy = len(password) * math.log2(pool_size) if pool_size > 0 else 0
    
    print_audit_result("Entropy Bits", f"{entropy:.2f}")
    if entropy < 28: print_audit_result("Strength", "Very Weak")
    elif entropy < 36: print_audit_result("Strength", "Weak")
    elif entropy < 60: print_audit_result("Strength", "Reasonable")
    elif entropy < 128: print_audit_result("Strength", "Strong")
    else: print_audit_result("Strength", "Overkill")
    
    print_success("Calculation complete.")

def google_dork_helper(query):
    """ 29. Google Dork Generator """
    print_info(f"Generating Dorks for: {query}")
    
    dorks = [
        f"site:{query} filetype:pdf",
        f"site:{query} filetype:xlsx",
        f"site:{query} inurl:admin",
        f"site:{query} intitle:index.of",
        f"site:{query} intext:password",
        f"site:{query} \"login\""
    ]
    
    for dork in dorks:
        print(f"   [bold yellow]>[/bold yellow] {dork}")
        
    print_success("Copy these into Google Search.")

def text_analysis(text):
    """ 30. Text Analysis (Base64 check) """
    print_info("Analyzing Text String...")
    
    # Check Base64
    try:
        if len(text) % 4 == 0 and re.match('^[A-Za-z0-9+/]+={0,2}$', text):
            decoded = base64.b64decode(text).decode('utf-8', errors='ignore')
            print_audit_result("Base64 Decoded", decoded)
    except: pass
    
    print_audit_result("Length", len(text))
    print_success("Text analysis complete.")
