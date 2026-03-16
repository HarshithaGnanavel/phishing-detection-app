"""
Entropy detection module computing randomness in the domain string.
Used to detect algorithmically generated domains (DGAs).
"""
import math
from urllib.parse import urlparse
from collections import Counter

def calculate_shannon_entropy(data):
    """
    Computes Shannon entropy for a given string representing domain
    randomness and unstructured data. High entropy implies random DGA-style characters.
    """
    if not data:
        return 0
        
    entropy = 0
    freqs = Counter(data)
    for freq in freqs.values():
        prob = freq / len(data)
        entropy -= prob * math.log2(prob)
        
    return entropy

def detect_domain_entropy(url):
    """
    Wrapper for analyzing the entropy of the domain structure specifically.
    """
    score = 0
    reasons = []

    try:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc
        
        # Remove top level domains (like .com) or "www." before checking entropy
        clean_domain = domain.replace("www.", "").split(".")[0]
        
        # Domains containing just hyphens/letters shouldn't have too high of an entropy
        entropy_val = calculate_shannon_entropy(clean_domain)
        
        # 3.8 is purely empirical for English domains, can trigger on some foreign languages too
        if entropy_val > 3.8:
            score += 25
            reasons.append(f"High string entropy detected ({entropy_val:.2f}): Domain may be algorithmically generated.")
            
    except Exception as e:
         pass
         
    return score, reasons, locals().get('entropy_val', 0)
