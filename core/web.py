import requests
from bs4 import BeautifulSoup
from utils.ui import print_info, print_success, print_error, print_audit_result
from fake_useragent import UserAgent
import re

# --- ORIGINAL FEATURES (6-7) ---

def analyze_headers(target):
    """ 6. HTTP Header Analysis """
    if not target.startswith('http'): target = 'http://' + target
    print_info(f"Analyzing HTTP Headers for: {target}")
    try:
        response = requests.head(target, timeout=10, allow_redirects=True)
        headers = response.headers
        security_headers = ['X-Frame-Options', 'X-XSS-Protection', 'Content-Security-Policy', 'Strict-Transport-Security', 'Server', 'X-Powered-By', 'Set-Cookie']
        
        for key, value in headers.items():
            if key in security_headers:
                 print_audit_result(f"[SEC] {key}", value)
        
        print_audit_result("Server", headers.get('Server', 'Not Disclosed'))
        print_audit_result("Powered By", headers.get('X-Powered-By', 'Not Disclosed'))
        print_success("Header analysis complete.")
    except Exception as e:
        print_error(f"Failed to fetch headers: {e}")

def crawl_page(target):
    """ 7. Deep Web Crawler """
    if not target.startswith('http'): target = 'http://' + target
    print_info(f"Crawling {target} for details...")
    try:
        ua = UserAgent()
        headers = {'User-Agent': ua.random}
        response = requests.get(target, timeout=10, headers=headers)
        soup = BeautifulSoup(response.text, 'html.parser')
        
        title = soup.title.string if soup.title else "No Title"
        print_audit_result("Page Title", title.strip())
        
        metas = soup.find_all('meta')
        for meta in metas:
            if 'name' in meta.attrs and meta.attrs['name'].lower() in ['description', 'keywords', 'author', 'generator']:
                print_audit_result(f"Meta {meta.attrs['name']}", meta.attrs.get('content', ''))

        links = soup.find_all('a')
        print_audit_result("Total Links Found", len(links))
        
        html_text = response.text.lower()
        if 'wordpress' in html_text or 'wp-content' in html_text: print_audit_result("CMS", "Possible WordPress")
        if 'shopify' in html_text: print_audit_result("Platform", "Shopify")
        
        print_success("Web crawl complete.")
    except Exception as e:
        print_error(f"Crawling failed: {e}")

# --- NEW FEATURES (16-20) ---

def robots_txt_audit(target):
    """ 16. Robots.txt Analyzer """
    if not target.startswith('http'): target = 'http://' + target
    target = target.rstrip('/') + "/robots.txt"
    
    print_info(f"Fetching Robots.txt: {target}")
    try:
        r = requests.get(target, timeout=10)
        if r.status_code == 200:
            lines = r.text.split('\n')
            disallowed = [line for line in lines if "Disallow" in line]
            print_audit_result("Status", "Found (200 OK)")
            print_audit_result("Total Rules", len(lines))
            print_audit_result("Disallowed Paths", len(disallowed))
            if len(disallowed) > 0:
                print_info("Sample Disallowed Paths:")
                for rule in disallowed[:5]:
                    print(f"    - {rule.strip()}")
            print_success("Robots.txt Analysis complete.")
        else:
            print_error(f"Robots.txt not found (Status: {r.status_code})")
    except Exception as e:
        print_error(f"Robots.txt fetch error: {e}")

def sitemap_extractor(target):
    """ 17. Sitemap.xml Extractor """
    if not target.startswith('http'): target = 'http://' + target
    target = target.rstrip('/') + "/sitemap.xml"
    
    print_info(f"Fetching Sitemap: {target}")
    try:
        r = requests.get(target, timeout=10)
        if r.status_code == 200:
            soup = BeautifulSoup(r.text, 'xml')
            urls = soup.find_all('loc')
            print_audit_result("Status", "Found (200 OK)")
            print_audit_result("Total URLs in Sitemap", len(urls))
            if len(urls) > 0:
                print_info("First 5 URLs:")
                for url in urls[:5]:
                    print(f"    - {url.text}")
            print_success("Sitemap Extraction complete.")
        else:
            print_error(f"Sitemap.xml not found (Status: {r.status_code})")
    except Exception as e:
        print_error(f"Sitemap fetch error: {e}")

def cookie_analyzer(target):
    """ 18. Cookie Security Inspector """
    if not target.startswith('http'): target = 'http://' + target
    print_info(f"Inspecting Cookies for: {target}")
    try:
        session = requests.Session()
        r = session.get(target, timeout=10)
        cookies = session.cookies
        
        print_audit_result("Total Cookies", len(cookies))
        for cookie in cookies:
            flags = []
            if cookie.secure: flags.append("Secure")
            if cookie.has_nonstandard_attr('HttpOnly') or cookie.get_nonstandard_attr('HttpOnly'): flags.append("HttpOnly") 
            # Note: requests cookie handling of HttpOnly is tricky as client doesn't always see valid server flags unless set strictly. 
            # We treat what we see. As a client, we see the cookie value.
            
            print_audit_result(f"Cookie: {cookie.name}", f"Domain: {cookie.domain} | Flags: {flags}")
            
        print_success("Cookie inspection complete.")
    except Exception as e:
        print_error(f"Cookie inspection failed: {e}")

def redirect_chain_tracer(target):
    """ 19. Redirect Chain Tracer """
    if not target.startswith('http'): target = 'http://' + target
    print_info(f"Tracing Redirects for: {target}")
    try:
        r = requests.get(target, timeout=10)
        if len(r.history) > 0:
            print_info("Chain Detected:")
            for i, resp in enumerate(r.history):
                print(f"   {i+1}. [bold white]{resp.status_code}[/bold white] -> {resp.url}")
            print(f"   {len(r.history)+1}. [bold green]{r.status_code}[/bold green] -> {r.url}")
            print_success(f"Total Hops: {len(r.history)}")
        else:
            print_success("No redirects found. Direct link.")
    except Exception as e:
        print_error(f"Tracer failed: {e}")

def wayback_machine_check(target):
    """ 20. Wayback Machine Availability """
    print_info(f"Checking Archive.org for: {target}")
    api_url = f"http://archive.org/wayback/available?url={target}"
    try:
        r = requests.get(api_url, timeout=10)
        data = r.json()
        if "archived_snapshots" in data and "closest" in data["archived_snapshots"]:
            closest = data["archived_snapshots"]["closest"]
            print_audit_result("Available", "Yes")
            print_audit_result("Latest Snapshot", closest['timestamp'])
            print_audit_result("URL", closest['url'])
            print_success("Wayback Machine check complete.")
        else:
            print_error("No snapshots found in Wayback Machine.")
    except Exception as e:
        print_error(f"Wayback check failed: {e}")
