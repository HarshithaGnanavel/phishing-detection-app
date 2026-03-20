import React, { useState } from 'react';
import axios from 'axios';
import { ShieldAlert, ShieldCheck, ShieldQuestion, Loader2, Link, Search } from 'lucide-react';
import './App.css';

function App() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  // 1. Analyzes the URL when the button is pressed
  const analyzeUrl = async (e) => {
    e.preventDefault();
    
    // Quick validation
    if (!url) {
        setError('Please enter a URL.');
        return;
    }

    // Attempting to append protocol if missing for basic extraction
    let formattedUrl = url;
    if (!formattedUrl.startsWith('http://') && !formattedUrl.startsWith('https://')) {
        formattedUrl = 'http://' + formattedUrl; 
    }

    setLoading(true);
    setResult(null);
    setError('');

    try {
      const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000';
      const response = await axios.post(`${API_URL}/api/analyze`, {
        url: formattedUrl
      });
      
      if (response.data && response.data.success) {
          setResult(response.data.result);
      } else {
          setError('Failed to analyze the URL. Invalid response from server.');
      }
    } catch (err) {
      if (err.response && err.response.data && err.response.data.error) {
           setError(err.response.data.error);
      } else {
           setError('Network error. Is the Flask backend running?');
      }
    } finally {
      setLoading(false);
    }
  };

  // Helper function to pick styling/icons based on the status string
  const getStatusDisplay = (status, score) => {
      switch (status) {
          case 'SAFE':
              return { icon: <ShieldCheck className="status-icon safe" />, colorClass: 'safe-text', scoreClass: 'safe-score' };
          case 'SUSPICIOUS':
              return { icon: <ShieldQuestion className="status-icon suspicious" />, colorClass: 'suspicious-text', scoreClass: 'suspicious-score' };
          case 'HIGH RISK PHISHING':
              return { icon: <ShieldAlert className="status-icon danger" />, colorClass: 'danger-text', scoreClass: 'danger-score' };
          default:
              return { icon: <ShieldCheck />, colorClass: '', scoreClass: '' };
      }
  };

  return (
    <div className="app-container">
      <header className="header">
        <ShieldAlert className="logo-icon" size={32} />
        <h1>Proactive Phishing Detection</h1>
        <p className="subtitle">Real-time URL intelligence and content analysis</p>
      </header>

      <main className="main-content">
        <form onSubmit={analyzeUrl} className="search-form">
          <div className="input-wrapper">
             <Link className="input-icon" size={20} />
             <input 
                type="text" 
                placeholder="Paste URL to inspect (e.g. https://example.com)" 
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="url-input"
             />
          </div>
          <button type="submit" className="analyze-button" disabled={loading}>
            {loading ? <Loader2 className="spinner" size={20} /> : <Search size={20} />}
            {loading ? 'Analyzing...' : 'Analyze URL'}
          </button>
        </form>

        {error && (
            <div className="error-message">
                {error}
            </div>
        )}

        {/* 3. Display Result Card */}
        {result && (
            <div className={`result-card ${result.status.toLowerCase().replace(/ /g, '-')}`}>
                
                {/* Result Header Layout */}
                <div className="result-header">
                    <div className="status-section">
                        {getStatusDisplay(result.status).icon}
                        <div>
                            <h2 className={getStatusDisplay(result.status).colorClass}>
                                {result.status}
                            </h2>
                            <p className="ml-confidence">ML Confidence: {result.ml_confidence}</p>
                        </div>
                    </div>
                    
                    {/* Dynamic Risk Score */}
                    <div className="score-section">
                        <div className={`score-circle ${getStatusDisplay(result.status, result.risk_score).scoreClass}`}>
                            <span className="score-value">{result.risk_score}%</span>
                        </div>
                        <span className="score-label">Risk Score</span>
                    </div>
                </div>

                {/* 4. Explain why the model/rules made this decision */}
                <div className="reasons-section">
                    <h3>Risk Indicators</h3>
                    {result.reasons && result.reasons.length > 0 ? (
                        <ul className="reasons-list">
                            {result.reasons.map((reason, idx) => (
                                <li key={idx}>
                                    <span className="bullet">•</span> 
                                    {reason}
                                </li>
                            ))}
                        </ul>
                    ) : (
                        <p className="no-reasons">No significant risk indicators identified.</p>
                    )}
                </div>

            </div>
        )}
      </main>
      
      <footer>
        <p>Phishing Detection System • Evaluates URL Features, Domain Age & Site Content</p>
      </footer>
    </div>
  );
}

export default App;
