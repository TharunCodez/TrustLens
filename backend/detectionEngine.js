/**
 * TrustLens Rule-Based Detection Engine
 * Explainable security rules for phishing/scam detection
 */

/**
 * Brand keywords commonly used in impersonation attacks
 */
const BRAND_KEYWORDS = [
  'paypal', 'amazon', 'netflix', 'apple', 'microsoft', 'google',
  'facebook', 'instagram', 'twitter', 'linkedin', 'bank', 'chase',
  'wellsfargo', 'citibank', 'security', 'verify', 'update', 'suspended',
  'login', 'account', 'confirm', 'secure'
];

/**
 * Suspicious TLDs commonly used in phishing
 */
const SUSPICIOUS_TLDS = [
  '.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.top', '.xyz'
];

/**
 * Main analysis function - orchestrates all detection rules
 */
export function analyzeWebsite(metadata) {
  let riskScore = 0;
  const reasons = [];
  const triggeredRules = [];
  
  // Extract URL components
  const url = metadata.url || '';
  const hostname = metadata.hostname || '';
  const protocol = metadata.protocol || '';
  
  console.log('\n[Detection Engine] Running analysis rules...');
  
  // RULE 1: SSL/HTTPS Check
  if (!metadata.hasSSL || protocol !== 'https:') {
    riskScore += 30;
    reasons.push('⚠️ Site uses insecure HTTP connection (no encryption)');
    triggeredRules.push('NO_SSL');
    console.log('  ❌ Rule: NO_SSL (+30)');
  } else {
    console.log('  ✅ Rule: Has SSL');
  }
  
  // RULE 2: IP Address in URL
  if (metadata.hasIPAddress) {
    riskScore += 25;
    reasons.push('🔴 URL contains IP address instead of domain name');
    triggeredRules.push('IP_IN_URL');
    console.log('  ❌ Rule: IP_IN_URL (+25)');
  }
  
  // RULE 3: Password Field on Non-SSL
  if (metadata.hasPasswordFields && !metadata.hasSSL) {
    riskScore += 40;
    reasons.push('🚨 Password field detected on unencrypted site');
    triggeredRules.push('PASSWORD_NO_SSL');
    console.log('  ❌ Rule: PASSWORD_NO_SSL (+40)');
  }
  
  // RULE 4: Suspicious Payment Fields
  if (metadata.hasPaymentFields && !metadata.hasSSL) {
    riskScore += 35;
    reasons.push('🚨 Payment form detected on insecure connection');
    triggeredRules.push('PAYMENT_NO_SSL');
    console.log('  ❌ Rule: PAYMENT_NO_SSL (+35)');
  }
  
  // RULE 5: Obfuscated JavaScript
  if (metadata.hasObfuscatedJS) {
    riskScore += 20;
    reasons.push('⚠️ Obfuscated JavaScript code detected');
    triggeredRules.push('OBFUSCATED_JS');
    console.log('  ❌ Rule: OBFUSCATED_JS (+20)');
  }
  
  // RULE 6: Brand Keyword Impersonation
  const brandMatch = detectBrandImpersonation(hostname, url);
  if (brandMatch) {
    riskScore += 35;
    reasons.push(`🔴 Possible "${brandMatch}" brand impersonation detected`);
    triggeredRules.push('BRAND_IMPERSONATION');
    console.log(`  ❌ Rule: BRAND_IMPERSONATION (${brandMatch}) (+35)`);
  }
  
  // RULE 7: Suspicious TLD
  const suspiciousTLD = detectSuspiciousTLD(hostname);
  if (suspiciousTLD) {
    riskScore += 20;
    reasons.push(`⚠️ Suspicious domain extension: ${suspiciousTLD}`);
    triggeredRules.push('SUSPICIOUS_TLD');
    console.log(`  ❌ Rule: SUSPICIOUS_TLD (${suspiciousTLD}) (+20)`);
  }
  
  // RULE 8: URL Length Anomaly
  if (metadata.urlLength > 100) {
    riskScore += 15;
    reasons.push('⚠️ Unusually long URL detected');
    triggeredRules.push('LONG_URL');
    console.log(`  ❌ Rule: LONG_URL (${metadata.urlLength} chars) (+15)`);
  }
  
  // RULE 9: Excessive Subdomains
  if (metadata.subdomainCount > 3) {
    riskScore += 15;
    reasons.push('⚠️ Excessive subdomains in URL');
    triggeredRules.push('EXCESSIVE_SUBDOMAINS');
    console.log(`  ❌ Rule: EXCESSIVE_SUBDOMAINS (${metadata.subdomainCount}) (+15)`);
  }
  
  // RULE 10: High Entropy in Domain (randomness indicator)
  const entropy = calculateEntropy(hostname);
  if (entropy > 3.5) {
    riskScore += 15;
    reasons.push('⚠️ Domain name appears randomly generated');
    triggeredRules.push('HIGH_ENTROPY');
    console.log(`  ❌ Rule: HIGH_ENTROPY (${entropy.toFixed(2)}) (+15)`);
  }
  
  // RULE 11: Multiple Redirects (if available)
  if (metadata.redirectCount && metadata.redirectCount > 2) {
    riskScore += 15;
    reasons.push('⚠️ Multiple redirects detected');
    triggeredRules.push('EXCESSIVE_REDIRECTS');
    console.log(`  ❌ Rule: EXCESSIVE_REDIRECTS (${metadata.redirectCount}) (+15)`);
  }
  
  // RULE 12: Form Density (too many forms)
  if (metadata.formCount > 3) {
    riskScore += 10;
    reasons.push('⚠️ Unusually high number of forms on page');
    triggeredRules.push('HIGH_FORM_DENSITY');
    console.log(`  ❌ Rule: HIGH_FORM_DENSITY (${metadata.formCount}) (+10)`);
  }
  
  // RULE 13: Iframe Usage (potential clickjacking)
  if (metadata.iframeCount > 0) {
    riskScore += 10;
    reasons.push('⚠️ Page contains embedded iframes');
    triggeredRules.push('IFRAME_USAGE');
    console.log(`  ❌ Rule: IFRAME_USAGE (${metadata.iframeCount}) (+10)`);
  }
  
  // RULE 14: Suspicious URL patterns
  const suspiciousPatterns = detectSuspiciousPatterns(url);
  if (suspiciousPatterns.length > 0) {
    riskScore += suspiciousPatterns.length * 10;
    suspiciousPatterns.forEach(pattern => {
      reasons.push(`⚠️ Suspicious URL pattern: ${pattern}`);
    });
    triggeredRules.push('SUSPICIOUS_PATTERNS');
    console.log(`  ❌ Rule: SUSPICIOUS_PATTERNS (${suspiciousPatterns.join(', ')}) (+${suspiciousPatterns.length * 10})`);
  }
  
  // If no issues found, add positive signal
  if (riskScore === 0) {
    reasons.push('✅ No immediate security threats detected');
    console.log('  ✅ No rules triggered - site appears safe');
  }
  
  console.log(`\n[Detection Engine] Total Risk Score: ${riskScore}`);
  console.log(`[Detection Engine] Rules Triggered: ${triggeredRules.length}`);
  
  return {
    riskScore: Math.min(riskScore, 100), // Cap at 100
    reasons,
    triggeredRules
  };
}

/**
 * Detect brand impersonation attempts
 */
function detectBrandImpersonation(hostname, url) {
  const combined = (hostname + url).toLowerCase();
  
  for (const brand of BRAND_KEYWORDS) {
    if (combined.includes(brand)) {
      // Check if it's actually the legitimate domain
      const legitDomains = {
        'paypal': 'paypal.com',
        'amazon': 'amazon.com',
        'netflix': 'netflix.com',
        'apple': 'apple.com',
        'microsoft': 'microsoft.com',
        'google': 'google.com'
      };
      
      const legitDomain = legitDomains[brand];
      if (legitDomain && !hostname.endsWith(legitDomain)) {
        return brand;
      }
    }
  }
  
  return null;
}

/**
 * Check for suspicious top-level domains
 */
function detectSuspiciousTLD(hostname) {
  for (const tld of SUSPICIOUS_TLDS) {
    if (hostname.endsWith(tld)) {
      return tld;
    }
  }
  return null;
}

/**
 * Calculate Shannon entropy (randomness measure)
 * Higher entropy = more random = potentially generated domain
 */
function calculateEntropy(str) {
  const len = str.length;
  const frequencies = {};
  
  for (let i = 0; i < len; i++) {
    const char = str[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  
  let entropy = 0;
  for (const char in frequencies) {
    const p = frequencies[char] / len;
    entropy -= p * Math.log2(p);
  }
  
  return entropy;
}

/**
 * Detect suspicious URL patterns
 */
function detectSuspiciousPatterns(url) {
  const patterns = [];
  const lowerUrl = url.toLowerCase();
  
  // URL shorteners (could hide real destination)
  if (lowerUrl.includes('bit.ly') || lowerUrl.includes('tinyurl') || 
      lowerUrl.includes('goo.gl') || lowerUrl.includes('ow.ly')) {
    patterns.push('URL shortener');
  }
  
  // Suspicious query parameters
  if (lowerUrl.includes('verify') || lowerUrl.includes('confirm') ||
      lowerUrl.includes('update') || lowerUrl.includes('suspended')) {
    patterns.push('Suspicious keywords in URL');
  }
  
  // @ symbol in URL (can hide real domain)
  if (lowerUrl.includes('@')) {
    patterns.push('@ symbol in URL');
  }
  
  // Hyphen overuse (common in phishing)
  const hyphenCount = (url.match(/-/g) || []).length;
  if (hyphenCount > 5) {
    patterns.push('Excessive hyphens');
  }
  
  return patterns;
}
