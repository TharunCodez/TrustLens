/**
 * TrustLens Background Service Worker
 * Handles extension lifecycle, tab monitoring, and API communication
 */

const API_ENDPOINT = 'http://localhost:3001/api/analyze';

// Store analysis results per tab
const analysisCache = new Map();

// Listen for tab updates (navigation)
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // Only analyze when page is fully loaded and has a valid URL
  if (changeInfo.status === 'complete' && tab.url && !tab.url.startsWith('chrome://')) {
    console.log('[TrustLens] Tab updated:', tab.url);
    analyzeTab(tabId, tab.url);
  }
});

// Listen for active tab changes
chrome.tabs.onActivated.addListener((activeInfo) => {
  chrome.tabs.get(activeInfo.tabId, (tab) => {
    if (tab.url && !tab.url.startsWith('chrome://')) {
      console.log('[TrustLens] Tab activated:', tab.url);
      analyzeTab(activeInfo.tabId, tab.url);
    }
  });
});

/**
 * Main analysis orchestration
 */
async function analyzeTab(tabId, url) {
  try {
    // Check cache first (avoid re-analyzing same URL)
    if (analysisCache.has(url)) {
      const cached = analysisCache.get(url);
      updateBadge(tabId, cached.riskLevel);
      return;
    }

    // Inject content script to extract page metadata
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: extractPageMetadata
    });

    if (!results || !results[0] || !results[0].result) {
      console.warn('[TrustLens] Failed to extract metadata');
      return;
    }

    const metadata = results[0].result;
    console.log('[TrustLens] Extracted metadata:', metadata);

    // Send to backend API for analysis
    const analysis = await analyzeWithAPI({ url, ...metadata });
    
    // Cache result
    analysisCache.set(url, analysis);
    
    // Update badge based on risk level
    updateBadge(tabId, analysis.riskLevel);
    
    // Store result for popup
    await chrome.storage.local.set({
      [tabId]: analysis
    });

    console.log('[TrustLens] Analysis complete:', analysis);

  } catch (error) {
    console.error('[TrustLens] Analysis failed:', error);
    // Fail gracefully - don't alarm user if API is down
  }
}

/**
 * Extract metadata from page (runs in content context)
 */
function extractPageMetadata() {
  const metadata = {
    url: window.location.href,
    hostname: window.location.hostname,
    protocol: window.location.protocol,
    
    // Form detection
    hasForms: document.querySelectorAll('form').length > 0,
    hasPasswordFields: document.querySelectorAll('input[type="password"]').length > 0,
    hasPaymentFields: !!document.querySelector('input[type="text"][name*="card"], input[type="text"][name*="credit"]'),
    formCount: document.querySelectorAll('form').length,
    
    // Script patterns
    scriptCount: document.querySelectorAll('script').length,
    externalScriptCount: document.querySelectorAll('script[src]').length,
    
    // DOM characteristics
    linkCount: document.querySelectorAll('a').length,
    imageCount: document.querySelectorAll('img').length,
    iframeCount: document.querySelectorAll('iframe').length,
    
    // Meta tags
    hasSSL: window.location.protocol === 'https:',
    title: document.title,
    
    // Suspicious patterns
    hasObfuscatedJS: Array.from(document.querySelectorAll('script'))
      .some(script => {
        const text = script.textContent;
        return text.includes('eval(') || text.includes('unescape(') || text.includes('fromCharCode(');
      }),
    
    // URL characteristics
    urlLength: window.location.href.length,
    subdomainCount: window.location.hostname.split('.').length - 2,
    hasIPAddress: /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(window.location.hostname)
  };
  
  return metadata;
}

/**
 * Send metadata to backend API
 */
async function analyzeWithAPI(data) {
  try {
    const response = await fetch(API_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(data)
    });

    if (!response.ok) {
      throw new Error(`API returned ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    console.error('[TrustLens] API call failed:', error);
    
    // Fallback: basic local analysis
    return performBasicLocalAnalysis(data);
  }
}

/**
 * Fallback local analysis if API is unavailable
 */
function performBasicLocalAnalysis(data) {
  let riskScore = 0;
  const reasons = [];

  // No HTTPS
  if (!data.hasSSL) {
    riskScore += 30;
    reasons.push('Site uses insecure HTTP connection');
  }

  // Suspicious forms
  if (data.hasPasswordFields && !data.hasSSL) {
    riskScore += 40;
    reasons.push('Password field detected on non-HTTPS site');
  }

  // IP address in URL
  if (data.hasIPAddress) {
    riskScore += 25;
    reasons.push('URL contains IP address instead of domain name');
  }

  // Obfuscated JavaScript
  if (data.hasObfuscatedJS) {
    riskScore += 20;
    reasons.push('Obfuscated JavaScript detected');
  }

  const riskLevel = riskScore >= 60 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';

  return {
    riskScore,
    riskLevel,
    reasons: reasons.length > 0 ? reasons : ['No immediate threats detected'],
    source: 'local-fallback'
  };
}

/**
 * Update extension badge based on risk level
 */
function updateBadge(tabId, riskLevel) {
  const colors = {
    LOW: '#22c55e',     // Green
    MEDIUM: '#eab308',  // Yellow
    HIGH: '#ef4444'     // Red
  };

  const text = {
    LOW: '✓',
    MEDIUM: '!',
    HIGH: '⚠'
  };

  chrome.action.setBadgeBackgroundColor({ 
    color: colors[riskLevel] || colors.LOW,
    tabId 
  });

  chrome.action.setBadgeText({ 
    text: text[riskLevel] || '',
    tabId 
  });
}

// Clear cache periodically (every 30 minutes)
setInterval(() => {
  analysisCache.clear();
  console.log('[TrustLens] Cache cleared');
}, 30 * 60 * 1000);

console.log('[TrustLens] Background service worker initialized');
