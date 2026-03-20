import email
import re
import dns.resolver
from email import policy
from urllib.parse import urlparse

def parse_eml(file_path):
    with open(file_path, 'rb') as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    return msg

def extract_urls(msg):
    urls = []
    for part in msg.walk():
        if part.get_content_type() in ["text/plain", "text/html"]:
            content = part.get_content()
            # Simple regex to find URLs
            found_urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', content)
            urls.extend(found_urls)
    return list(set(urls)) # unique URLs

def check_suspicious_url(url):
    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path
    reasons = []
    
    # Check for IP address instead of domain
    if re.match(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+', domain):
        reasons.append("Uses IP address instead of domain name")
        
    # Check for long domain (often used to obscure the real domain)
    if len(domain) > 50:
        reasons.append("Unusually long domain name")
        
    # Check for multiple subdomains (e.g., login.paypal.com.scammer.com)
    if domain.count('.') > 3:
        reasons.append("Multiple subdomains detected")
        
    return reasons

def check_dns_records(domain):
    results = {'SPF': None, 'DKIM': 'Requires Selector for check', 'DMARC': None}
    
    # Check SPF
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        spf_records = [str(r).strip('"') for r in answers if 'v=spf1' in str(r)]
        results['SPF'] = spf_records[0] if spf_records else "No SPF record found"
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        results['SPF'] = "No SPF record found (or query failed)"

    # Check DMARC
    dmarc_domain = f"_dmarc.{domain}"
    try:
        answers = dns.resolver.resolve(dmarc_domain, 'TXT')
        dmarc_records = [str(r).strip('"') for r in answers if 'v=DMARC1' in str(r)]
        results['DMARC'] = dmarc_records[0] if dmarc_records else "No DMARC record found"
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        results['DMARC'] = "No DMARC record found (or query failed)"
        
    return results

def get_domain_from_email(email_address):
    if not email_address:
        return None
    match = re.search(r'@([\w.-]+)', email_address)
    if match:
        return match.group(1)
    return None

def analyze_email(file_path):
    print(f"--- Analyzing {file_path} ---")
    
    try:
        msg = parse_eml(file_path)
    except Exception as e:
        print(f"Error reading EML file: {e}")
        return

    # Basic Headers
    sender = msg.get('From', '')
    reply_to = msg.get('Reply-To', '')
    subject = msg.get('Subject', '')
    
    print("\n[HEADERS]")
    print(f"From: {sender}")
    print(f"Reply-To: {reply_to}")
    print(f"Subject: {subject}")
    
    if reply_to and reply_to != sender:
        print("  [! WARNING] Reply-To address differs from From address")

    # Verify Authentication-Results (Added to explicitly check pass/fail for Spoofing vs Original)
    auth_results = msg.get_all('Authentication-Results', [])
    print("\n[AUTHENTICATION VERDICT (Is it spoofed?)]")
    if not auth_results:
        print("  [?] No 'Authentication-Results' header found in the email.")
        print("      This usually happens if this is an exported/draft file or hasn't passed through a major email provider.")
    else:
        auth_string = ' '.join(auth_results).lower()
        
        # Check SPF
        if 'spf=pass' in auth_string:
            print("  [+] SPF: PASS (The sender IP is authorized by the domain owner)")
        elif 'spf=fail' in auth_string or 'spf=softfail' in auth_string:
            print("  [!] SPF: FAIL (The sender IP is NOT authorized! Likely spoofed)")
            
        # Check DKIM
        if 'dkim=pass' in auth_string:
            print("  [+] DKIM: PASS (The email has a valid cryptograpic signature from the domain)")
        elif 'dkim=fail' in auth_string:
            print("  [!] DKIM: FAIL (The email signature is invalid or tampered with! Likely spoofed)")
            
        # Check DMARC
        if 'dmarc=pass' in auth_string:
            print("  [+] DMARC: PASS (The email fully aligns and authenticates with the sender domain)")
        elif 'dmarc=fail' in auth_string:
            print("  [!] DMARC: FAIL (The email failed DMARC alignment! Highly suspicious)")
        
        # Final Verdict
        if 'spf=pass' in auth_string and ('dkim=pass' in auth_string or 'dmarc=pass' in auth_string):
            print("\n  => CONCLUSION: This appears to be an ORIGINAL, genuine email from the claimed sender domain.")
        elif 'spf=fail' in auth_string or 'dkim=fail' in auth_string or 'dmarc=fail' in auth_string:
            print("\n  => CONCLUSION: This appears to be a FORGED/SPOOFED email! Do not trust the sender name.")
        else:
            print("\n  => CONCLUSION: Authentication results are inconclusive.")

    # Domain Analysis
    sender_domain = get_domain_from_email(sender)
    
    if sender_domain:
        print(f"\n[DNS RECORDS for {sender_domain}]")
        records = check_dns_records(sender_domain)
        for record_type, value in records.items():
            print(f"{record_type}: {value}")
            if "No" in value and record_type in ['SPF', 'DMARC']:
                print(f"  [! WARNING] Missing {record_type} record. This domain is easier to spoof.")
    else:
        print("\nCould not extract domain from sender address.")

    # URL Analysis
    print("\n[URL ANALYSIS]")
    urls = extract_urls(msg)
    if not urls:
        print("No URLs found in the email body.")
    else:
        print(f"Found {len(urls)} unique URL(s):")
        for url in urls:
            suspicious_reasons = check_suspicious_url(url)
            print(f"- {url}")
            for reason in suspicious_reasons:
                print(f"  [! SUSPICIOUS] {reason}")

    print("\n--- Analysis Complete ---\n")

if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python analyzer.py <path_to_eml_file>")
        sys.exit(1)
        
    analyze_email(sys.argv[1])
