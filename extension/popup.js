/**
 * TrustLens Popup Script
 * Displays analysis results in extension popup
 */

document.addEventListener('DOMContentLoaded', async () => {
  console.log('[TrustLens Popup] Initializing...');
  
  // Get current active tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  
  if (!tab || !tab.id) {
    showError('Unable to access current tab');
    return;
  }

  // Check if this is a chrome:// or extension page
  if (tab.url?.startsWith('chrome://') || tab.url?.startsWith('chrome-extension://')) {
    showError('Cannot analyze Chrome internal pages');
    return;
  }

  // Load analysis from storage
  loadAnalysis(tab.id, tab.url);

  // Refresh button
  document.getElementById('refreshBtn').addEventListener('click', async () => {
    console.log('[TrustLens Popup] Refresh clicked');
    showLoading();
    
    // Clear cache for this URL
    await chrome.storage.local.remove([tab.id.toString()]);
    
    // Trigger re-analysis by reloading the tab
    chrome.tabs.reload(tab.id);
    
    // Wait a bit and reload results
    setTimeout(() => loadAnalysis(tab.id, tab.url), 2000);
  });
});

/**
 * Load and display analysis results
 */
async function loadAnalysis(tabId, url) {
  try {
    showLoading();

    // Get stored analysis for this tab
    const storage = await chrome.storage.local.get([tabId.toString()]);
    const analysis = storage[tabId.toString()];

    if (!analysis) {
      console.log('[TrustLens Popup] No analysis found yet, waiting...');
      
      // Wait for analysis to complete
      setTimeout(() => loadAnalysis(tabId, url), 1000);
      return;
    }

    console.log('[TrustLens Popup] Analysis loaded:', analysis);
    displayAnalysis(analysis, url);

  } catch (error) {
    console.error('[TrustLens Popup] Error loading analysis:', error);
    showError('Failed to load analysis');
  }
}

/**
 * Display analysis results in UI
 */
function displayAnalysis(analysis, url) {
  hideLoading();
  hideError();

  const resultContainer = document.getElementById('analysisResult');
  resultContainer.classList.remove('hidden');

  // Update URL
  const urlDisplay = new URL(url).hostname;
  document.getElementById('currentUrl').textContent = urlDisplay;

  // Update risk score
  const riskScore = analysis.riskScore || 0;
  document.getElementById('riskScoreValue').textContent = riskScore;
  
  // Update circular progress
  const circumference = 2 * Math.PI * 45;
  const offset = circumference - (riskScore / 100) * circumference;
  document.getElementById('riskScoreFill').style.strokeDashoffset = offset;

  // Update risk level badge
  const riskLevel = analysis.riskLevel || 'LOW';
  const badge = document.getElementById('riskLevelBadge');
  const badgeText = document.getElementById('riskLevelText');
  
  badgeText.textContent = riskLevel;
  badge.className = 'risk-level-badge';
  badge.classList.add(`risk-${riskLevel.toLowerCase()}`);

  // Update circle color
  const circle = document.getElementById('riskScoreCircle');
  circle.className = 'risk-score-circle';
  circle.classList.add(`risk-${riskLevel.toLowerCase()}`);

  // Update status indicator
  const statusIndicator = document.getElementById('statusIndicator');
  const statusText = document.getElementById('statusText');
  
  statusIndicator.className = 'status-indicator';
  statusIndicator.classList.add(`status-${riskLevel.toLowerCase()}`);
  
  const statusMessages = {
    LOW: 'Secure',
    MEDIUM: 'Caution Advised',
    HIGH: 'High Risk'
  };
  statusText.textContent = statusMessages[riskLevel] || 'Analyzed';

  // Display reasons
  const reasonsList = document.getElementById('reasonsList');
  reasonsList.innerHTML = '';

  const reasons = analysis.reasons || [];
  reasons.forEach(reason => {
    const li = document.createElement('li');
    li.className = 'reason-item';
    
    const icon = document.createElement('span');
    icon.className = 'reason-icon';
    icon.textContent = getRiskIcon(riskLevel);
    
    const text = document.createElement('span');
    text.textContent = reason;
    
    li.appendChild(icon);
    li.appendChild(text);
    reasonsList.appendChild(li);
  });

  // Update timestamp
  document.getElementById('analysisTime').textContent = 
    `Last checked: ${new Date().toLocaleTimeString()}`;
}

/**
 * Get appropriate icon for risk level
 */
function getRiskIcon(riskLevel) {
  const icons = {
    LOW: '✓',
    MEDIUM: '⚠',
    HIGH: '⚠'
  };
  return icons[riskLevel] || '•';
}

/**
 * Show loading state
 */
function showLoading() {
  document.getElementById('loadingState').classList.remove('hidden');
  document.getElementById('analysisResult').classList.add('hidden');
  document.getElementById('errorState').classList.add('hidden');
}

/**
 * Hide loading state
 */
function hideLoading() {
  document.getElementById('loadingState').classList.add('hidden');
}

/**
 * Show error state
 */
function showError(message) {
  hideLoading();
  document.getElementById('analysisResult').classList.add('hidden');
  
  const errorState = document.getElementById('errorState');
  errorState.classList.remove('hidden');
  document.getElementById('errorMessage').textContent = message;
}

/**
 * Hide error state
 */
function hideError() {
  document.getElementById('errorState').classList.add('hidden');
}
