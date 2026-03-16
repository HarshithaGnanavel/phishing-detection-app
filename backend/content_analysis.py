"""
Content analysis module
Fetches a webpage and analyzes the HTML for signs of credential harvesting.
"""
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse

def analyze_html_content(url):
    """
    Checks the URL's content for suspicious elements commonly
    used maliciously to steal credentials.
    """
    try:
        # User-agent mimics a regular browser
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        response = requests.get(url, headers=headers, timeout=5)
        response.raise_for_status()

        soup = BeautifulSoup(response.content, 'html.parser')

        score = 0
        reasons = []

        # 1. Password input fields
        password_fields = soup.find_all('input', type='password')
        if password_fields:
            score += 20
            reasons.append("Password input field detected.")

        # 2. Login forms
        all_forms = soup.find_all('form', action=True)
        for form in all_forms:
             action = form.get('action', '').lower()
             if 'login' in action or 'auth' in action or 'signin' in action:
                 score += 15
                 reasons.append("Suspected login form detected.")
                 break

        # 3. Credit Card/Payment Fields
        cc_keywords = ['creditcard', 'cc_number', 'cardnumber', 'cvv']
        inputs = soup.find_all('input')
        for inp in inputs:
            name = inp.get('name', '').lower()
            if any(keyword in name for keyword in cc_keywords):
                score += 30
                reasons.append("Credit card/payment input field detected.")
                break

        # 4. OTP fields (avoid 'token' as it conflicts heavily with CSRF tokens)
        otp_keywords = ['otp', 'one-time', 'verification_code']
        for inp in inputs:
             name = inp.get('name', '').lower()
             if any(keyword in name for keyword in otp_keywords):
                 score += 25
                 reasons.append("OTP/Verification input field detected.")
                 break
        
        # 5. External Form Actions (Form posts to a different domain)
        parsed_url = urlparse(url)
        base_domain = parsed_url.netloc

        for form in all_forms:
            action = form.get('action')
            
            # Check if this form asks for a password (sensitive)
            is_sensitive = form.find('input', type='password') is not None
            
            if action and action.startswith("http") and is_sensitive:
                action_domain = urlparse(action).netloc
                
                # Extract root domain to avoid subdomain false positives e.g., accounts.google.com vs meet.google.com
                domain_parts = base_domain.split('.')
                root_domain = ".".join(domain_parts[-2:]) if len(domain_parts) >= 2 else base_domain
                
                if root_domain not in action_domain:
                   score += 25
                   reasons.append(f"Sensitive credential form submits to external domain ({action_domain}).")
                   break
        
        return score, reasons

    except requests.exceptions.Timeout:
         return 5, ["Content analysis timed out (Site may be unresponsive)."]
    except requests.exceptions.HTTPError as e:
         if e.response.status_code in [401, 403]:
             return 0, ["Web content blocked by server firewall/WAF. (Common for large domains)"]
         return 0, [f"Could not load webpage (HTTP {e.response.status_code})."]
    except requests.exceptions.ConnectionError:
         return 15, ["Failed to connect to website (Could be offline or invalid domain)."]
    except requests.exceptions.RequestException as e:
         return 0, [f"Content analysis network exception: {str(e)}"]
