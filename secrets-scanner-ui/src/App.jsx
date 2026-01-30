import React, { useState, useEffect, useCallback } from 'react';

// --- Secret Patterns ---
const SECRET_PATTERNS = [
  // AWS
  { 
    name: "AWS Access Key", 
    pattern: /AKIA[0-9A-Z]{16}/g, 
    severity: "critical", 
    minEntropy: 3.5 
  },

  { 
    name: "AWS Secret Access Key", 
    pattern: /(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g, 
    severity: "critical", 
    minEntropy: 4.5 
  },

  // GitHub
  { 
    name: "GitHub Token", 
    pattern: /ghp_[A-Za-z0-9]{36}/g, 
    severity: "high", 
    minEntropy: 4.0 
  },

  // Google Cloud
  { 
    name: 
    "Google API Key", 
    pattern: /AIza[0-9A-Za-z\-_]{35}/g, 
    severity: "high", 
    minEntropy: 3.5 
  },

  // Stripe
  { 
    name: "Stripe Secret Key", 
    pattern: /sk_(live|test)_[0-9a-zA-Z]{24,}/g, 
    severity: "critical", 
    minEntropy: 3.5 
  },

  // Slack
  { 
    name: "Slack Bot Token", 
    pattern: /xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}/g, 
    severity: "high", 
    minEntropy: 3.5 
  },

  // JWT
  { 
    name: "JWT Token", 
    pattern: /eyJ[A-Za-z0-9_-]+?\.[A-Za-z0-9_-]+?\.[A-Za-z0-9_-]+/g, 
    severity: "medium",
    minEntropy: 3.0 
  },

  // Database URLs
  { 
    name: "Database Connection String", 
    pattern: /(postgres|mysql|mongodb):\/\/[^\s'"]+/g, 
    severity: "medium", 
    minEntropy: 2.5 
  },

  // Generic High-Entropy Secret
  { 
    name: "Generic High Entropy Secret", 
    pattern: /[A-Za-z0-9!@#$%^&*()_+=\-]{20,}/g, 
    severity: "low", 
    minEntropy: 4.5 
  }
];

// --- Utility Functions ---
function calculateEntropy(str) {
  const len = str.length;
  const freq = {};
  for (let i = 0; i < len; i++) freq[str[i]] = (freq[str[i]] || 0) + 1;
  return Object.values(freq).reduce((entropy, f) => {
    const p = f / len;
    return entropy - p * Math.log2(p);
  }, 0);
}

function calculateConfidence(secret, pattern) {
  const entropy = calculateEntropy(secret);
  const entropyScore = Math.min((entropy / 5) * 100, 100);
  let base = entropy >= pattern.minEntropy ? 85 : 70;
  return Math.round((base + entropyScore) / 2);
}

function redactSecret(secret) {
  if (secret.length <= 12) return secret.substring(0, 4) + '***';
  return secret.substring(0, 8) + '*'.repeat(Math.min(secret.length - 8, 20)) + '...';
}

function getSeverityColor(severity) {
  switch (severity) {
    case 'critical': return 'rgb(239, 68, 68)';
    case 'high': return 'rgb(249, 115, 22)';
    case 'medium': return 'rgb(234, 179, 8)';
    default: return 'rgb(107, 114, 128)';
  }
}

function getConfidenceColor(confidence) {
  if (confidence >= 80) return 'rgb(239, 68, 68)';
  if (confidence >= 60) return 'rgb(249, 115, 22)';
  return 'rgb(234, 179, 8)';
}

// --- Main Component ---
export default function App() {
  const [tailwindLoaded, setTailwindLoaded] = useState(false);
  const [inputText, setInputText] = useState('');
  const [findings, setFindings] = useState([]);
  const [isScanning, setIsScanning] = useState(false);
  const [scanCount, setScanCount] = useState(0);
  const [loadedFileName, setLoadedFileName] = useState('');

  useEffect(() => {
    if (!document.getElementById('tailwind-script')) {
      const script = document.createElement('script');
      script.id = 'tailwind-script';
      script.src = 'https://cdn.tailwindcss.com';
      script.onload = () => setTailwindLoaded(true);
      document.head.appendChild(script);
    } else setTailwindLoaded(true);
  }, []);

  const handleScan = useCallback(() => {
    setIsScanning(true);
    setFindings([]);

    setTimeout(() => {
      const results = [];

      SECRET_PATTERNS.forEach(pattern => {
        const matches = [...inputText.matchAll(pattern.pattern)];
        matches.forEach(match => {
          const secret = match[0];
          const position = match.index;
          const entropy = calculateEntropy(secret);
          if (entropy < pattern.minEntropy) return;
          results.push({
            id: `${pattern.name}-${position}`,
            type: pattern.name,
            secret,
            redacted: redactSecret(secret),
            position,
            entropy: entropy.toFixed(2),
            confidence: calculateConfidence(secret, pattern),
            severity: pattern.severity
          });
        });
      });

      results.sort((a, b) => b.confidence - a.confidence);
      setFindings(results);
      setIsScanning(false);
      setScanCount(prev => prev + 1);
    }, 200);
  }, [inputText]);

  const handleClear = () => {
    setInputText('');
    setFindings([]);
    setLoadedFileName('');
  };

  const handleFileUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (ev) => {
      const content = ev.target.result;
      if (typeof content === 'string') {
        setInputText(content);
        setLoadedFileName(file.name);
      }
    };
    reader.readAsText(file);
  };

  if (!tailwindLoaded) return <div className="p-8 text-center">Loading Tailwind...</div>;

  return (
    <div className="min-h-screen bg-white p-12 font-sans">
      <h1 className="text-3xl font-light mb-3">Secret Scanner</h1>
      <p className="text-gray-500 mb-8">Paste text to detect exposed API keys and tokens.</p>

      {/* File Upload */}
      <div className="mb-4">
        <label className="inline-block p-2 px-4 border rounded cursor-pointer bg-white hover:border-indigo-500 hover:text-indigo-500">
          📁 Upload File
          <input type="file" className="hidden" onChange={handleFileUpload} />
        </label>
        {loadedFileName && <span className="ml-2 text-gray-400">{loadedFileName}</span>}
      </div>

      {/* Input Text */}
      <textarea
        className="w-full h-64 p-4 border rounded mb-4 font-mono text-sm resize-y"
        value={inputText}
        onChange={(e) => setInputText(e.target.value)}
        placeholder="Paste code, logs, or configuration files..."
      />

      {/* Buttons */}
      <div className="flex gap-2 mb-6">
        <button
          className={`px-6 py-2 rounded text-white font-medium ${inputText && !isScanning ? 'bg-indigo-600 hover:bg-indigo-700' : 'bg-gray-300 cursor-not-allowed'}`}
          onClick={handleScan}
          disabled={!inputText || isScanning}
        >
          {isScanning ? 'Scanning...' : 'Scan'}
        </button>
        <button
          className="px-4 py-2 border rounded text-gray-600 hover:border-gray-400"
          onClick={handleClear}
        >
          Clear
        </button>
      </div>

      {/* Results */}
      {scanCount > 0 && (
        <div>
          {findings.length === 0 ? (
            <div className="p-6 bg-gray-50 border rounded text-center text-green-600">✓ No secrets detected</div>
          ) : (
            findings.map(f => (
              <div key={f.id} className="p-4 border rounded mb-2 shadow-sm hover:shadow-md transition flex justify-between">
                <div>
                  <div className="flex items-center gap-2 mb-1">
                    <span className="font-semibold">{f.type}</span>
                    <span style={{ color: getSeverityColor(f.severity), fontSize: '12px', fontWeight: '600' }}>{f.severity}</span>
                  </div>
                  <code className="bg-gray-100 p-1 rounded text-sm">{f.redacted}</code>
                </div>
                <div className="text-right">
                  <div style={{ color: getConfidenceColor(f.confidence), fontSize: '20px', fontWeight: '400' }}>{f.confidence}%</div>
                  <div className="text-xs text-gray-400 mt-1">Entropy: {f.entropy} bits</div>
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
