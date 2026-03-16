"""
Feature extraction module for URL analysis
Extracts structural and lexical traits indicating potential phishing.
"""
import re
from urllib.parse import urlparse

# Common keywords attackers use to disguise URLs
SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "account", "update", "bank", "password"]

# Common URL shorteners abused by phishers
SHORTENER_DOMAINS = [
    "bit.ly", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly", "tiny.cc"
]

def extract_features(url):
    """
    Extracts numerical features used by the ML model.
    """
    features = {}
    
    original_url = str(url).strip().lower()
    
    # 4. HTTPS Usage: Lack of HTTPS is a strong indicator of an unsafe site
    features["https_usage"] = 1 if original_url.startswith("https://") else 0
    
    # Normalize URL format to match the dataset which often strips schemas and www.
    clean_url = original_url
    if clean_url.startswith("http://"):
        clean_url = clean_url[7:]
    elif clean_url.startswith("https://"):
        clean_url = clean_url[8:]
        
    if clean_url.startswith("www."):
        clean_url = clean_url[4:]
        
    # 1. URL Length: Long URLs may obscure the true domain
    features["url_length"] = len(clean_url)
    
    # 2. Number of Dots: Multiple subdomains (dots) often indicate phishing
    features["number_of_dots"] = clean_url.count(".")
    
    # 3. Number of Hyphens: Phishers use hyphens to mimic legitimate brands
    features["number_of_hyphens"] = clean_url.count("-")
    
    try:
        # Split by '/' to get the raw domain part since urlparse needs schemas
        domain_part = clean_url.split('/')[0]
        
        # 5. Presence of IP Address: Legitimate sites rarely use raw IPs
        features["presence_of_ip_address"] = 1 if re.match(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", domain_part) else 0

        # 6. Number of Subdomains: (dots in domain minus 1 for TLD separator)
        # Handle cases where domain has no dots (like localhost)
        features["number_of_subdomains"] = max(0, domain_part.count(".") - 1)
        
        # 7. Shortened URL check
        features["is_shortened"] = 1 if any(domain_part == shortener for shortener in SHORTENER_DOMAINS) else 0

    except Exception:
        features["presence_of_ip_address"] = 0
        features["number_of_subdomains"] = 0
        features["is_shortened"] = 0

    # 8. Suspicious Keywords
    suspicious_count = 0
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in original_url:
            suspicious_count += 1
    features["suspicious_keywords"] = suspicious_count

    return features
