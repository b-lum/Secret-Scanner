import React, { useState, useEffect, useMemo, useCallback } from 'react';

// Secret patterns with metadata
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
    name: "Google API Key",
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


// Calculate Shannon entropy
function calculateEntropy(str) {
  const len = str.length;
  const frequencies = {};
  
  for (let i = 0; i < len; i++) {
    const char = str[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  
  let entropy = 0;
  for (const char in frequencies) {
    const probability = frequencies[char] / len;
    entropy -= probability * Math.log2(probability);
  }
  
  return entropy;
}

// Calculate confidence score (0-100)
function calculateConfidence(match, patternDef) {
  const entropy = calculateEntropy(match);
  const entropyScore = Math.min((entropy / 5) * 100, 100); // Normalize to 0-100
  
  // Base confidence from pattern match
  let baseConfidence = 70;
  
  // Adjust based on entropy vs expected
  if (entropy >= patternDef.minEntropy) {
    baseConfidence = 85;
  }
  
  // Average base confidence with entropy score
  const confidence = (baseConfidence + entropyScore) / 2;
  
  return Math.round(confidence);
}

// Redact secret for display (show first 8 chars, redact rest)
function redactSecret(secret) {
  if (secret.length <= 12) {
    return secret.substring(0, 4) + '***';
  }
  return secret.substring(0, 8) + '*'.repeat(Math.min(secret.length - 8, 20)) + '...';
}

// Parse GitHub URL to extract owner, repo, path, and ref
function parseGitHubUrl(url) {
  try {
    const patterns = [
      // https://github.com/owner/repo/blob/branch/path/to/file.js
      /github\.com\/([^\/]+)\/([^\/]+)\/blob\/([^\/]+)\/(.+)/,
      // https://github.com/owner/repo/tree/branch/path/to/dir
      /github\.com\/([^\/]+)\/([^\/]+)\/tree\/([^\/]+)\/(.+)/,
      // https://raw.githubusercontent.com/owner/repo/branch/path/to/file.js
      /raw\.githubusercontent\.com\/([^\/]+)\/([^\/]+)\/([^\/]+)\/(.+)/,
    ];

    for (const pattern of patterns) {
      const match = url.match(pattern);
      if (match) {
        return {
          owner: match[1],
          repo: match[2],
          ref: match[3],
          path: match[4]
        };
      }
    }

    return null;
  } catch (e) {
    return null;
  }
}

// Decode base64 content
function decodeBase64(base64String) {
  try {
    return atob(base64String);
  } catch (e) {
    return base64String;
  }
}

function SecretScanner() {
  const [tailwindLoaded, setTailwindLoaded] = useState(false);
  const [inputText, setInputText] = useState('');
  const [findings, setFindings] = useState([]);
  const [isScanning, setIsScanning] = useState(false);
  const [scanCount, setScanCount] = useState(0);
  const [githubUrl, setGithubUrl] = useState('');
  const [isLoadingGithub, setIsLoadingGithub] = useState(false);
  const [githubError, setGithubError] = useState('');
  const [loadedFileName, setLoadedFileName] = useState('');

  useEffect(() => {
    // Load Tailwind CSS
    if (!document.getElementById('tailwind-script')) {
      const tailwindScript = document.createElement('script');
      tailwindScript.id = 'tailwind-script';
      tailwindScript.src = 'https://cdn.tailwindcss.com';
      tailwindScript.onload = () => {
        setTimeout(() => setTailwindLoaded(true), 100);
      };
      document.head.appendChild(tailwindScript);
    } else {
      setTailwindLoaded(true);
    }
  }, []);

  // Apply white background to body for scrolling
  useEffect(() => {
    document.body.style.background = '#ffffff';
    document.documentElement.style.minHeight = '100%';
    return () => {
      document.body.style.background = '';
      document.documentElement.style.minHeight = '';
    };
  }, []);

  const handleScan = useCallback(() => {
    setIsScanning(true);
    setFindings([]);
    
    // Simulate scanning delay for UX
    setTimeout(() => {
      const results = [];
      
      SECRET_PATTERNS.forEach(patternDef => {
        const matches = [...inputText.matchAll(patternDef.pattern)];
        
        matches.forEach(match => {
          const secret = match[0];
          const position = match.index;
          const entropy = calculateEntropy(secret);

          if (entropy < patternDef.minEntropy) return;

          const confidence = calculateConfidence(secret, patternDef);
          
          results.push({
            id: `${patternDef.name}-${position}`,
            type: patternDef.name,
            secret,
            redacted: redactSecret(secret),
            position,
            entropy: entropy.toFixed(2),
            confidence,
            severity: patternDef.severity
          });
        });
      });
      
      // Sort by confidence (highest first)
      results.sort((a, b) => b.confidence - a.confidence);
      
      setFindings(results);
      setIsScanning(false);
      setScanCount(prev => prev + 1);
    }, 300);
  }, [inputText]);

  const handleClear = useCallback(() => {
    setInputText('');
    setFindings([]);
    setGithubUrl('');
    setGithubError('');
    setLoadedFileName('');
  }, []);

  const handleFileUpload = useCallback((event) => {
    const file = event.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (e) => {
      const content = e.target?.result;
      if (typeof content === 'string') {
        setInputText(content);
        setLoadedFileName(file.name);
        setGithubUrl('');
        setGithubError('');
      }
    };
    reader.readAsText(file);
  }, []);

  const handleGitHubFetch = useCallback(async () => {
    if (!githubUrl.trim()) return;

    setIsLoadingGithub(true);
    setGithubError('');
    setLoadedFileName('');

    try {
      const parsed = parseGitHubUrl(githubUrl.trim());
      
      if (!parsed) {
        setGithubError('Invalid GitHub URL. Use format: https://github.com/owner/repo/blob/branch/path/to/file');
        setIsLoadingGithub(false);
        return;
      }

      const response = await miyagiAPI.post('/github-get-repository-contents', {
        owner: parsed.owner,
        repo: parsed.repo,
        path: parsed.path,
        ref: parsed.ref
      });

      if (response.success && response.data?.contents) {
        const contents = response.data.contents;
        
        if (contents.type === 'file' && contents.content) {
          // Content is base64 encoded
          const decoded = decodeBase64(contents.content.replace(/\n/g, ''));
          setInputText(decoded);
          setLoadedFileName(contents.name);
          setGithubError('');
        } else if (contents.type === 'dir') {
          setGithubError('URL points to a directory. Please provide a direct file URL.');
        } else {
          setGithubError('Unable to read file content.');
        }
      } else {
        setGithubError(response.error || 'Failed to fetch from GitHub. Make sure the repository is public or you have access.');
      }
    } catch (error) {
      setGithubError('Failed to fetch from GitHub: ' + (error.message || 'Unknown error'));
    } finally {
      setIsLoadingGithub(false);
    }
  }, [githubUrl]);

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'rgb(239, 68, 68)'; // red-500
      case 'high': return 'rgb(249, 115, 22)'; // orange-500
      case 'medium': return 'rgb(234, 179, 8)'; // yellow-500
      default: return 'rgb(107, 114, 128)'; // gray-500
    }
  };

  const getConfidenceColor = (confidence) => {
    if (confidence >= 80) return 'rgb(239, 68, 68)';
    if (confidence >= 60) return 'rgb(249, 115, 22)';
    return 'rgb(234, 179, 8)';
  };

  if (!tailwindLoaded) {
    return <div style={{ padding: '20px', textAlign: 'center' }}>Loading...</div>;
  }

  return (
    <div style={{ 
      fontFamily: '-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", "Helvetica Neue", sans-serif',
      minHeight: '100vh',
      background: '#ffffff',
      padding: '48px 40px'
    }}>
      {/* Header */}
      <div style={{ maxWidth: '1000px', margin: '0 auto' }}>
        <div style={{ marginBottom: '48px' }}>
          <h1 style={{ 
            fontSize: '32px', 
            fontWeight: '300',
            color: '#000000',
            marginBottom: '12px',
            letterSpacing: '-0.5px'
          }}>
            Secret Scanner
          </h1>
          <p style={{ 
            fontSize: '15px', 
            color: '#6b7280',
            fontWeight: '400',
            lineHeight: '1.6'
          }}>
            Paste text to detect exposed API keys and tokens. Uses pattern matching and entropy analysis for confidence scoring.
          </p>
        </div>

        {/* Load Options Section */}
        <div style={{ 
          marginBottom: '32px',
          padding: '28px',
          background: '#fafafa',
          borderRadius: '12px',
          border: '1px solid #f0f0f0'
        }}>
          <div style={{
            fontSize: '13px',
            fontWeight: '600',
            color: '#9ca3af',
            marginBottom: '20px',
            letterSpacing: '0.5px'
          }}>
            LOAD FROM
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
            {/* File Upload */}
            <div>
              <label style={{
                display: 'inline-block',
                padding: '12px 24px',
                fontSize: '14px',
                fontWeight: '500',
                color: '#374151',
                background: '#ffffff',
                border: '1px solid #e5e7eb',
                borderRadius: '10px',
                cursor: 'pointer',
                transition: 'all 0.2s ease',
                letterSpacing: '0.3px'
              }}
              onMouseEnter={(e) => {
                e.target.style.borderColor = '#6366f1';
                e.target.style.color = '#6366f1';
              }}
              onMouseLeave={(e) => {
                e.target.style.borderColor = '#e5e7eb';
                e.target.style.color = '#374151';
              }}>
                📁 Upload File
                <input
                  type="file"
                  accept=".json,.yaml,.yml,.env,.txt,.js,.ts,.jsx,.tsx,.py,.rb,.go,.java,.php,.sh,.config"
                  onChange={handleFileUpload}
                  style={{ display: 'none' }}
                />
              </label>
              <span style={{
                marginLeft: '12px',
                fontSize: '13px',
                color: '#9ca3af',
                fontWeight: '400'
              }}>
                JSON, YAML, ENV, TXT, JS, TS, and more
              </span>
            </div>

            {/* GitHub URL */}
            <div>
              <div style={{ display: 'flex', gap: '12px' }}>
                <input
                  type="text"
                  value={githubUrl}
                  onChange={(e) => setGithubUrl(e.target.value)}
                  placeholder="https://github.com/owner/repo/blob/main/config.json"
                  style={{
                    flex: 1,
                    padding: '12px 20px',
                    fontSize: '14px',
                    fontFamily: 'inherit',
                    border: '1px solid #e5e7eb',
                    borderRadius: '10px',
                    outline: 'none',
                    color: '#1f2937',
                    background: '#ffffff',
                    transition: 'all 0.2s ease'
                  }}
                  onFocus={(e) => {
                    e.target.style.borderColor = '#6366f1';
                  }}
                  onBlur={(e) => {
                    e.target.style.borderColor = '#e5e7eb';
                  }}
                  onKeyPress={(e) => {
                    if (e.key === 'Enter') {
                      handleGitHubFetch();
                    }
                  }}
                />
                <button
                  onClick={handleGitHubFetch}
                  disabled={!githubUrl.trim() || isLoadingGithub}
                  style={{
                    padding: '12px 24px',
                    fontSize: '14px',
                    fontWeight: '500',
                    color: githubUrl.trim() && !isLoadingGithub ? '#374151' : '#9ca3af',
                    background: '#ffffff',
                    border: '1px solid #e5e7eb',
                    borderRadius: '10px',
                    cursor: githubUrl.trim() && !isLoadingGithub ? 'pointer' : 'not-allowed',
                    transition: 'all 0.2s ease',
                    letterSpacing: '0.3px',
                    whiteSpace: 'nowrap'
                  }}
                  onMouseEnter={(e) => {
                    if (githubUrl.trim() && !isLoadingGithub) {
                      e.target.style.borderColor = '#6366f1';
                      e.target.style.color = '#6366f1';
                    }
                  }}
                  onMouseLeave={(e) => {
                    if (githubUrl.trim() && !isLoadingGithub) {
                      e.target.style.borderColor = '#e5e7eb';
                      e.target.style.color = '#374151';
                    }
                  }}
                >
                  {isLoadingGithub ? 'Loading...' : 'Fetch'}
                </button>
              </div>
              {githubError && (
                <div style={{
                  marginTop: '12px',
                  padding: '12px 16px',
                  fontSize: '13px',
                  color: '#dc2626',
                  background: 'rgba(220, 38, 38, 0.05)',
                  borderRadius: '8px',
                  border: '1px solid rgba(220, 38, 38, 0.15)'
                }}>
                  {githubError}
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Input Section */}
        <div style={{ marginBottom: '32px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
            <label style={{
              fontSize: '13px',
              fontWeight: '500',
              color: '#374151',
              letterSpacing: '0.3px'
            }}>
              INPUT TEXT
            </label>
            {loadedFileName && (
              <span style={{
                fontSize: '12px',
                color: '#6366f1',
                fontWeight: '500',
                padding: '4px 12px',
                background: 'rgba(99, 102, 241, 0.08)',
                borderRadius: '6px'
              }}>
                📄 {loadedFileName}
              </span>
            )}
          </div>
          <textarea
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            placeholder="Paste code, logs, or configuration files here... or load from file/GitHub above"
            style={{
              width: '100%',
              minHeight: '280px',
              padding: '20px 24px',
              fontSize: '14px',
              fontFamily: '"SF Mono", Monaco, "Cascadia Code", "Roboto Mono", Consolas, monospace',
              border: '1px solid #f0f0f0',
              borderRadius: '12px',
              outline: 'none',
              resize: 'vertical',
              lineHeight: '1.6',
              color: '#1f2937',
              background: '#ffffff',
              boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
              transition: 'all 0.2s ease'
            }}
            onFocus={(e) => {
              e.target.style.borderColor = '#6366f1';
              e.target.style.boxShadow = '0 4px 16px rgba(99, 102, 241, 0.08)';
            }}
            onBlur={(e) => {
              e.target.style.borderColor = '#f0f0f0';
              e.target.style.boxShadow = '0 1px 3px rgba(0, 0, 0, 0.02)';
            }}
          />
        </div>

        {/* Action Buttons */}
        <div style={{ display: 'flex', gap: '12px', marginBottom: '48px' }}>
          <button
            onClick={handleScan}
            disabled={!inputText.trim() || isScanning}
            style={{
              padding: '14px 32px',
              fontSize: '14px',
              fontWeight: '500',
              color: '#ffffff',
              background: inputText.trim() && !isScanning ? '#6366f1' : '#e5e7eb',
              border: 'none',
              borderRadius: '10px',
              cursor: inputText.trim() && !isScanning ? 'pointer' : 'not-allowed',
              boxShadow: inputText.trim() && !isScanning ? '0 4px 16px rgba(99, 102, 241, 0.25)' : 'none',
              transition: 'all 0.2s ease',
              letterSpacing: '0.3px'
            }}
            onMouseEnter={(e) => {
              if (inputText.trim() && !isScanning) {
                e.target.style.background = '#4f46e5';
                e.target.style.transform = 'translateY(-1px)';
                e.target.style.boxShadow = '0 8px 24px rgba(99, 102, 241, 0.3)';
              }
            }}
            onMouseLeave={(e) => {
              if (inputText.trim() && !isScanning) {
                e.target.style.background = '#6366f1';
                e.target.style.transform = 'translateY(0)';
                e.target.style.boxShadow = '0 4px 16px rgba(99, 102, 241, 0.25)';
              }
            }}
          >
            {isScanning ? 'Scanning...' : 'Scan for Secrets'}
          </button>
          
          <button
            onClick={handleClear}
            disabled={!inputText && findings.length === 0}
            style={{
              padding: '14px 24px',
              fontSize: '14px',
              fontWeight: '500',
              color: '#6b7280',
              background: '#ffffff',
              border: '1px solid #f0f0f0',
              borderRadius: '10px',
              cursor: inputText || findings.length > 0 ? 'pointer' : 'not-allowed',
              transition: 'all 0.2s ease',
              letterSpacing: '0.3px'
            }}
            onMouseEnter={(e) => {
              if (inputText || findings.length > 0) {
                e.target.style.borderColor = '#d1d5db';
                e.target.style.color = '#374151';
              }
            }}
            onMouseLeave={(e) => {
              e.target.style.borderColor = '#f0f0f0';
              e.target.style.color = '#6b7280';
            }}
          >
            Clear
          </button>
        </div>

        {/* Results Section */}
        {scanCount > 0 && (
          <div>
            <div style={{ 
              display: 'flex', 
              justifyContent: 'space-between', 
              alignItems: 'center',
              marginBottom: '20px' 
            }}>
              <h2 style={{ 
                fontSize: '18px', 
                fontWeight: '500',
                color: '#000000',
                letterSpacing: '-0.3px'
              }}>
                Scan Results
              </h2>
              <div style={{
                fontSize: '13px',
                fontWeight: '500',
                color: findings.length > 0 ? '#ef4444' : '#10b981',
                padding: '6px 16px',
                borderRadius: '20px',
                background: findings.length > 0 ? 'rgba(239, 68, 68, 0.08)' : 'rgba(16, 185, 129, 0.08)'
              }}>
                {findings.length === 0 ? '✓ No secrets detected' : `⚠ ${findings.length} secret${findings.length > 1 ? 's' : ''} found`}
              </div>
            </div>

            {findings.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                {findings.map((finding) => (
                  <div
                    key={finding.id}
                    style={{
                      background: '#ffffff',
                      border: '1px solid #f0f0f0',
                      borderRadius: '12px',
                      padding: '24px',
                      boxShadow: '0 2px 8px rgba(0, 0, 0, 0.03)',
                      transition: 'all 0.2s ease'
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.boxShadow = '0 8px 24px rgba(0, 0, 0, 0.06)';
                      e.currentTarget.style.transform = 'translateY(-2px)';
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.boxShadow = '0 2px 8px rgba(0, 0, 0, 0.03)';
                      e.currentTarget.style.transform = 'translateY(0)';
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '16px' }}>
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
                          <h3 style={{ 
                            fontSize: '15px', 
                            fontWeight: '600',
                            color: '#111827'
                          }}>
                            {finding.type}
                          </h3>
                          <span style={{
                            fontSize: '11px',
                            fontWeight: '600',
                            color: getSeverityColor(finding.severity),
                            textTransform: 'uppercase',
                            letterSpacing: '0.5px'
                          }}>
                            {finding.severity}
                          </span>
                        </div>
                        <code style={{
                          fontSize: '13px',
                          fontFamily: '"SF Mono", Monaco, "Cascadia Code", monospace',
                          color: '#6b7280',
                          background: '#f9fafb',
                          padding: '4px 10px',
                          borderRadius: '6px',
                          display: 'inline-block'
                        }}>
                          {finding.redacted}
                        </code>
                      </div>
                      
                      <div style={{
                        fontSize: '24px',
                        fontWeight: '300',
                        color: getConfidenceColor(finding.confidence),
                        textAlign: 'right'
                      }}>
                        {finding.confidence}%
                        <div style={{
                          fontSize: '11px',
                          fontWeight: '500',
                          color: '#9ca3af',
                          marginTop: '2px',
                          letterSpacing: '0.5px'
                        }}>
                          CONFIDENCE
                        </div>
                      </div>
                    </div>

                    <div style={{ 
                      display: 'grid', 
                      gridTemplateColumns: '1fr 1fr',
                      gap: '16px',
                      paddingTop: '16px',
                      borderTop: '1px solid #f9fafb'
                    }}>
                      <div>
                        <div style={{ 
                          fontSize: '11px', 
                          fontWeight: '600',
                          color: '#9ca3af',
                          marginBottom: '4px',
                          letterSpacing: '0.5px'
                        }}>
                          ENTROPY
                        </div>
                        <div style={{ 
                          fontSize: '14px', 
                          fontWeight: '500',
                          color: '#374151'
                        }}>
                          {finding.entropy} bits
                        </div>
                      </div>
                      
                      <div>
                        <div style={{ 
                          fontSize: '11px', 
                          fontWeight: '600',
                          color: '#9ca3af',
                          marginBottom: '4px',
                          letterSpacing: '0.5px'
                        }}>
                          POSITION
                        </div>
                        <div style={{ 
                          fontSize: '14px', 
                          fontWeight: '500',
                          color: '#374151'
                        }}>
                          Character {finding.position}
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{
                textAlign: 'center',
                padding: '48px 24px',
                background: '#fafafa',
                borderRadius: '12px',
                border: '1px solid #f0f0f0'
              }}>
                <div style={{ 
                  fontSize: '48px', 
                  marginBottom: '16px',
                  opacity: '0.4'
                }}>
                  ✓
                </div>
                <p style={{ 
                  fontSize: '15px', 
                  color: '#6b7280',
                  fontWeight: '400'
                }}>
                  No secrets detected in the provided text
                </p>
              </div>
            )}
          </div>
        )}

        {/* Pattern Reference */}
        <div style={{ 
          marginTop: '64px', 
          paddingTop: '32px', 
          borderTop: '1px solid #f0f0f0' 
        }}>
          <h3 style={{ 
            fontSize: '13px', 
            fontWeight: '600',
            color: '#9ca3af',
            marginBottom: '16px',
            letterSpacing: '0.5px'
          }}>
            DETECTED PATTERNS
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {SECRET_PATTERNS.map((pattern, idx) => (
              <div key={idx} style={{ 
                fontSize: '13px', 
                color: '#6b7280',
                display: 'flex',
                alignItems: 'center',
                gap: '8px'
              }}>
                <span style={{ 
                  width: '6px', 
                  height: '6px', 
                  borderRadius: '50%', 
                  background: getSeverityColor(pattern.severity),
                  display: 'inline-block'
                }}></span>
                <span style={{ fontWeight: '500', color: '#374151' }}>{pattern.name}</span>
                <span style={{ color: '#d1d5db' }}>•</span>
                <code style={{ 
                  fontFamily: '"SF Mono", Monaco, monospace',
                  fontSize: '12px',
                  color: '#6b7280'
                }}>
                  {pattern.pattern.source}
                </code>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export default SecretScanner;
