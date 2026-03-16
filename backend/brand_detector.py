"""
Brand Impersonation Detection Module.
Identifies if an unofficial or visually similar domain is pretending to be a major brand.
"""
from urllib.parse import urlparse
import re

# High-value targets frequently spoofed by phishers
TARGETED_BRANDS = [
    "paypal", "google", "amazon", "microsoft", "apple", "facebook", 
    "instagram", "netflix", "adobe", "chase", "wellsfargo", "bankofamerica",
    "steam", "dropbox", "github", "linkedin"
]

# Map aliases to prevent huge false positives on corporations that use alternate domains
SAFE_BRAND_DOMAINS = {
    "microsoft": ["microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "youtu.be"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "aws.amazon.com", "amazon.co.uk"],
    "facebook": ["facebook.com", "fb.com", "messenger.com"]
}

def check_brand_impersonation(url):
    """
    Checks if a URL contains strings related to targeted brands,
    but is NOT hosted on the brand's official TLD/domain root.
    """
    score = 0
    reasons = []

    try:
         parsed = urlparse(url)
         if not parsed.netloc and url:
              parsed = urlparse('http://' + url)
              
         domain = parsed.netloc.lower()

         for brand in TARGETED_BRANDS:
             # If the brand name appears anywhere in the raw URL
             if brand in url.lower():
                 
                 # Check against custom whitelist first
                 is_safe = False
                 if brand in SAFE_BRAND_DOMAINS:
                     for safe_domain in SAFE_BRAND_DOMAINS[brand]:
                         if domain.endswith(safe_domain):
                             is_safe = True
                             break
                             
                 if is_safe:
                     continue # Legitimate alternative corporate domain
                 
                 # Final default check: Is it actually just the main .com or .net?
                 if not domain.endswith(f"{brand}.com") and not domain.endswith(f"{brand}.net"):
                      score += 35
                      reasons.append(f"Potential Brand Impersonation: Mentions '{brand}' on an unofficial domain ({domain}).")
                      break # Only apply the penalty once even if they spoof multiple
    except Exception as e:
         pass
    
    return score, reasons
