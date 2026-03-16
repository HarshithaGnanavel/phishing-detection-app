import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import joblib
import sys
import os

# To import feature extraction logically without messy __init__.py hacks
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../backend')))
from feature_extractor import extract_features

def load_data(filepath):
    """
    1. Loads dataset of phishing and legitimate URLs.
    Checks if the dataset exists as instructed.
    """
    if not os.path.exists(filepath):
        print(f"\nERROR: Could not find dataset at {filepath}.")
        print('Please download a phishing URL dataset and place it in dataset/phishing_urls.csv')
        sys.exit(1)

    df = pd.read_csv(filepath)
    return df

def process_features(df):
    """
    2. Extracts features from the URLs to use as input variables.
    Converts list of dicts to a DataFrame.
    """
    features_list = df['url'].apply(extract_features)
    
    # List comprehension to keep the precise order
    feature_matrix = []
    
    for _, feat_dict in enumerate(features_list):
        feature_vector = [
             feat_dict["url_length"],
             feat_dict["number_of_dots"],
             feat_dict["number_of_hyphens"],
             feat_dict["presence_of_ip_address"],
             feat_dict["number_of_subdomains"],
             feat_dict["suspicious_keywords"]
        ]
        feature_matrix.append(feature_vector)
    
    # Map the new dataset's target labels. Phishing = 1, anything else = 0.
    y = df['type'].apply(lambda x: 1 if x == 'phishing' else 0)
        
    return feature_matrix, y

def train():
    """
    Full ML Pipeline executed on script run.
    """
    print("1. Loading Dataset...")
    # Get the directory of the current script
    current_dir = os.path.dirname(os.path.abspath(__file__))
    # Construct the path to the dataset
    filepath = os.path.join(current_dir, '..', 'dataset', 'phishing_urls.csv')
    df = load_data(filepath)
    
    print("2. Extracting Features...")
    X, y = process_features(df)
    
    print("3. Splitting Training and Testing Data...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("4. Training RandomForestClassifier...")
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)
    
    print("5. Evaluating Performance...")
    y_pred = clf.predict(X_test)
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    
    print(f"\n--- Model Metrics ---")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1 Score:  {f1:.4f}")
    
    print("\n6. Saving Trained Model...")
    model_path = os.path.join(current_dir, 'phishing_model.pkl')
    joblib.dump(clf, model_path)
    print(f"Model saved to {model_path}")

if __name__ == '__main__':
    train()
