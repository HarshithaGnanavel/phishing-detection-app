"""
Main backend application server using Flask.
Provides endpoints for URL evaluation.
"""
from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import os
from feature_extractor import extract_features
from domain_utils import get_domain_reputation
from content_analysis import analyze_html_content
from risk_scoring import calculate_risk_score
from brand_detector import check_brand_impersonation
from entropy_scanner import detect_domain_entropy

app = Flask(__name__)
# Allow react frontend to make requests
CORS(app)

# Attempt to load the pre-trained ML Model.
# NOTE: Model must be reloaded when retrained again!!!!
current_dir = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(current_dir, '..', 'model', 'phishing_model.pkl')
try:
    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)
        print("Scikit-learn model loaded successfully.")
    else:
         model = None
         print("WARNING: ML model not found. System will rely entirely on static analysis.")
except Exception as e:
    print(f"Failed to load model: {e}")
    model = None

@app.route('/api/analyze', methods=['POST'])
def analyze_url():
    """
    POST /analyze endpoint to evaluate the submitted URL.
    Returns JSON containing risk score, prediction status, and reasons.
    """
    try:
        data = request.json
        if not data or 'url' not in data:
            return jsonify({'error': 'URL not provided.'}), 400

        url = data['url']

        # 1. Feature Extraction
        features = extract_features(url)

        # 2. Domain Intelligence
        domain_score, domain_reasons = get_domain_reputation(url)
        
        # 3. Content Analysis
        content_score, content_reasons = analyze_html_content(url)
        
        # 3b. Brand Impersonation
        brand_score, brand_reasons = check_brand_impersonation(url)
        
        # 3c. Entropy Analysis
        entropy_score, entropy_reasons, entropy_val = detect_domain_entropy(url)
        
        # 4. ML Prediction
        ml_probability = 0.0
        ml_features = []
        
        if model:
           # Ordered list based on features we defined
           feature_vector = [
               features["url_length"],
               features["number_of_dots"],
               features["number_of_hyphens"],
               features["presence_of_ip_address"],
               features["number_of_subdomains"],
               features["suspicious_keywords"]
           ]
           # Predict probability for the "phishing" class (1)
           prediction = model.predict_proba([feature_vector])[0]
           ml_probability = prediction[1]

        # 5. Hybrid Risk Scoring
        result = calculate_risk_score(
            url=url, 
            ml_probability=ml_probability, 
            content_score=content_score, 
            content_reasons=content_reasons, 
            domain_score=domain_score, 
            domain_reasons=domain_reasons, 
            brand_score=brand_score,
            brand_reasons=brand_reasons,
            entropy_score=entropy_score,
            entropy_reasons=entropy_reasons,
            features=features
         )

        return jsonify({
            'success': True,
            'url': url,
            'result': result,
            'features': features # Useful for debugging or displaying
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    # Running backend on 5000
    app.run(debug=True, port=5000)
