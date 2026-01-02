/**
 * TrustLens Content Script
 * Runs in webpage context to extract metadata and observe DOM
 */

console.log('[TrustLens] Content script loaded on:', window.location.href);

// Listen for messages from background script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'getMetadata') {
    const metadata = extractMetadata();
    sendResponse(metadata);
  }
  return true;
});

/**
 * Extract comprehensive page metadata
 */
function extractMetadata() {
  return {
    url: window.location.href,
    hostname: window.location.hostname,
    protocol: window.location.protocol,
    path: window.location.pathname,
    
    // Form analysis
    forms: Array.from(document.querySelectorAll('form')).map(form => ({
      action: form.action,
      method: form.method,
      hasPasswordField: form.querySelector('input[type="password"]') !== null,
      hasEmailField: form.querySelector('input[type="email"]') !== null,
      fieldCount: form.querySelectorAll('input, textarea, select').length
    })),
    
    // Link analysis
    externalLinks: Array.from(document.querySelectorAll('a[href^="http"]'))
      .filter(a => !a.href.includes(window.location.hostname))
      .length,
    
    // Script analysis
    scripts: Array.from(document.querySelectorAll('script[src]')).map(s => s.src),
    
    // Meta information
    metaTags: Array.from(document.querySelectorAll('meta')).reduce((acc, meta) => {
      const name = meta.getAttribute('name') || meta.getAttribute('property');
      const content = meta.getAttribute('content');
      if (name && content) {
        acc[name] = content;
      }
      return acc;
    }, {}),
    
    // Page characteristics
    title: document.title,
    hasSSL: window.location.protocol === 'https:',
    wordCount: document.body?.innerText?.split(/\s+/).length || 0
  };
}

// Observe DOM changes for dynamic content
const observer = new MutationObserver((mutations) => {
  // Check for suspicious dynamic form injections
  mutations.forEach(mutation => {
    mutation.addedNodes.forEach(node => {
      if (node.tagName === 'FORM' && node.querySelector('input[type="password"]')) {
        console.warn('[TrustLens] Password form dynamically added to page');
      }
    });
  });
});

// Start observing
observer.observe(document.body, {
  childList: true,
  subtree: true
});
