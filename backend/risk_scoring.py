"""
Risk scoring system calculating overall phishing probability.
Aggregates ML, Content, Rule-based, and Domain Intelligence.
"""
def calculate_risk_score(url, ml_probability, content_score, content_reasons, domain_score, domain_reasons, brand_score, brand_reasons, entropy_score, entropy_reasons, features):
    """
    Hybrid risk scoring logic to determine whether a URL is phishing.
    Returns:
    - risk_score: 0-100%
    - status: "SAFE", "SUSPICIOUS", "HIGH RISK PHISHING"
    - reasons: List of specific reasons
    """
    total_reasons = []
    
    # Base risk determined by the machine learning model
    # Model's predict_proba outputs array like [prob_safe, prob_phishing]
    base_risk = ml_probability * 100
    
    # 2. Add domain intelligence score
    if domain_score > 0:
        base_risk += domain_score
        total_reasons.extend(domain_reasons)
    else:
        # Give a substantial risk discount for well-established, safe domains
        base_risk -= 30
        total_reasons.extend(domain_reasons)
    
    # 3. Add content analysis score
    if content_score > 0:
         # Halve the penalty for safe domains (since legit sites obviously have login forms too)
         penalty = content_score * 0.5 if domain_score == 0 else content_score
         base_risk += penalty
         total_reasons.extend(content_reasons)

    # 4. Brand Impersonation score
    if brand_score > 0:
        base_risk += brand_score
        total_reasons.extend(brand_reasons)
        
    # 5. Domain Entropy score
    if entropy_score > 0:
        base_risk += entropy_score
        total_reasons.extend(entropy_reasons)

    # Structure rules
    if features.get("https_usage") == 0:
         base_risk += 15
         total_reasons.append("URL does not use secure HTTPS.")
    
    if features.get("url_length", 0) > 75:
        base_risk += 10
        total_reasons.append(f"URL is unusually long ({features.get('url_length')} characters).")
        
    if features.get("suspicious_keywords", 0) > 0:
        # Less penalty for keywords on safe domains
        keyword_penalty = 5 if domain_score == 0 else 20
        base_risk += keyword_penalty * features.get('suspicious_keywords')
        total_reasons.append(f"Detected {features.get('suspicious_keywords')} suspicious keywords.")

    if features.get("presence_of_ip_address", 0) == 1:
        base_risk += 35
        total_reasons.append("URL contains raw IP address instead of domain name.")
        
    if features.get("is_shortened", 0) == 1:
        base_risk += 45 # Heavy penalty because it masks the true URL and bypasses structural checks
        total_reasons.append("URL Shortener service detected. High risk of obscured payload.")

    # Cap the final score between 0% and 100%
    final_score = max(0, min(int(base_risk), 100))
    
    if final_score < 40:
        status = "SAFE"
    elif final_score < 70:
        status = "SUSPICIOUS"
    else:
        status = "HIGH RISK PHISHING"

    if status == "SAFE" and not total_reasons:
        total_reasons.append("URL structure is standard.")
        total_reasons.append("Domain information appears normal.")

    return {
        "risk_score": final_score,
        "status": status,
        "reasons": total_reasons,
        "ml_confidence": f"{ml_probability * 100:.1f}%"
    }
