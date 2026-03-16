"""
Domain intelligence script that extracts Whois information to evaluate risk.
Detects domain age and unknown/suspicious components.
"""
import whois
import datetime
from urllib.parse import urlparse

def get_domain_age(domain):
    """
    Calculates the domain age from WHOIS creation date.
    New domains are highly correlated with phishing as attackers constantly
    create new domains to evade blacklists.
    """
    try:
        # Avoid redundant imports inside, but using dateutil is safer.
        # However, whois library usually converts simple ones to datetime. 
        # But let's handle if it returns a string by trying to parse basic format.
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        if type(creation_date) is list:
            creation_date = creation_date[0]
            
        if isinstance(creation_date, str):
            # Sometimes weird registrars just give string
            try:
                creation_date = datetime.datetime.strptime(creation_date, "%Y-%m-%d")
            except ValueError:
                # If we really can't parse the string, assume age is unknown
                return -1
        
        if creation_date:
            age = (datetime.datetime.now() - creation_date).days
            return max(age, 0)
        return -1 # Unable to fetch creation date
    except Exception as e:
        # Domain parsing failed (could be rate limited, or private WHOIS)
        return -1

def get_domain_reputation(url):
    """
    Evaluates risk based on domain properties including Punycode, TLDs, and Age.
    """
    score = 0
    reasons = []

    try:
        parsed_url = urlparse(url)
        # Normalize protocol if stripped
        if not parsed_url.netloc and url:
            parsed_url = urlparse('http://' + url)
        
        domain = parsed_url.netloc.lower()

        if not domain:
            return -1, ["Invalid domain structure"]

        # 1. Homograph Attack check (Punycode / Internationalized Domain Names)
        if "xn--" in domain:
            score += 50
            reasons.append(f"Homograph Attack (Punycode detected): '{domain}' may be maliciously spoofing characters.")

        # 2. Suspicious Top Level Domains (TLDs)
        suspicious_tlds = ['.xyz', '.top', '.pw', '.cc', '.club', '.work', '.tk', '.ml', '.ga', '.cf', '.gq', '.cam']
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            score += 20
            reasons.append(f"Suspicious Top-Level Domain (TLD) detected commonly used for abuse.")

        # 3. WHOIS Domain Age
        # Strip port numbers and www if present for the whois socket connection
        clean_whois_domain = domain.split(':')[0].replace("www.", "")
        age = get_domain_age(clean_whois_domain)
        
        if age == -1:
            score += 25
            reasons.append("WHOIS information hidden, missing, or rate-limited.")
        elif age < 30:
            # Domains < 30 days old are heavily suspicious
            score += 65
            reasons.append(f"Domain registered extremely recently ({age} days old).")
        elif age < 180:
             score += 35
             reasons.append(f"Domain is relatively new (< 6 months old).")
        else:
             # Very old domains act as a "discount" buffer during hybrid score synthesis
             reasons.append(f"Domain has an established age ({int(age/365)} years).")

        return score, reasons

    except Exception as e:
        return -1, [f"Domain intelligence pipeline failed: {str(e)}"]
