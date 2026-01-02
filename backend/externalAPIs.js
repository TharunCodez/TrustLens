/**
 * TrustLens External API Integration Module
 * Google Safe Browsing, WHOIS, VirusTotal with intelligent caching
 */

import DomainIntelCache from './database/models/DomainIntelCache.js';

/**
 * Check external security APIs with caching
 * Returns array of warning messages
 */
export async function checkExternalAPIs(metadata) {
  const warnings = [];
  const hostname = metadata.hostname;
  
  console.log('[External APIs] Running checks...');
  
  try {
    // Check cache first to reduce API calls
    let cached = await DomainIntelCache.findOne({ domain: hostname });
    
    if (cached && cached.isCacheValid(168)) { // 7 days cache
      console.log(`  ✅ Using cached data for ${hostname} (${cached.cacheHits} hits)`);
      await cached.incrementCacheHit();
      
      // Use cached data
      if (cached.safeBrowsingStatus?.isThreat) {
        warnings.push(`🚨 Flagged by Google Safe Browsing: ${cached.safeBrowsingStatus.threatTypes.join(', ')}`);
      }
      
      if (cached.riskIndicators?.recentlyRegistered) {
        warnings.push(`⚠️ Domain registered recently (${cached.domainAge} days old)`);
      }
      
      if (cached.virusTotalScore && cached.virusTotalScore.malicious > 0) {
        warnings.push(`🚨 VirusTotal: ${cached.virusTotalScore.malicious} vendors flagged as malicious`);
      }
      
      return warnings;
    }
    
    // Fetch fresh data from APIs
    console.log(`  🔄 Fetching fresh data for ${hostname}`);
    
    const cacheData = {
      domain: hostname,
      lastUpdated: new Date(),
    };
    
    // OPTION 1: Google Safe Browsing API
    if (process.env.GOOGLE_SAFE_BROWSING_KEY) {
      try {
        const safeBrowsingResult = await checkGoogleSafeBrowsing(metadata.url);
        if (safeBrowsingResult.isThreat) {
          warnings.push(`🚨 Flagged by Google Safe Browsing: ${safeBrowsingResult.threatTypes.join(', ')}`);
          console.log('  ❌ Google Safe Browsing: THREAT DETECTED');
        } else {
          console.log('  ✅ Google Safe Browsing: Clean');
        }
        cacheData.safeBrowsingStatus = safeBrowsingResult;
      } catch (error) {
        console.warn('  ⚠️  Google Safe Browsing check failed:', error.message);
      }
    }
    
    // OPTION 2: WHOIS / Domain Age Check
    if (process.env.WHOIS_API_KEY) {
      try {
        const whoisData = await checkDomainAge(hostname);
        if (whoisData) {
          cacheData.whoisData = whoisData.raw;
          cacheData.domainAge = whoisData.age;
          cacheData.isNewDomain = whoisData.age < 30;
          cacheData.riskIndicators = {
            recentlyRegistered: whoisData.age < 30,
            expiringsSoon: whoisData.expiringsSoon,
            recentlyUpdated: whoisData.recentlyUpdated,
            hiddenWhois: whoisData.hiddenWhois,
          };
          
          if (whoisData.age < 30) {
            warnings.push(`⚠️ Domain registered recently (${whoisData.age} days old)`);
            console.log(`  ❌ WHOIS: Domain age ${whoisData.age} days - SUSPICIOUS`);
          } else {
            console.log(`  ✅ WHOIS: Domain age ${whoisData.age} days`);
          }
        }
      } catch (error) {
        console.warn('  ⚠️  WHOIS check failed:', error.message);
      }
    }
    
    // OPTION 3: VirusTotal API (rate-limited)
    if (process.env.VIRUSTOTAL_API_KEY && shouldCheckVirusTotal()) {
      try {
        const vtResult = await checkVirusTotal(metadata.url);
        if (vtResult && vtResult.malicious > 0) {
          warnings.push(`🚨 VirusTotal: ${vtResult.malicious} vendors flagged as malicious`);
          console.log(`  ❌ VirusTotal: ${vtResult.malicious} vendors flagged`);
          cacheData.virusTotalScore = vtResult;
        } else {
          console.log('  ✅ VirusTotal: Clean');
          cacheData.virusTotalScore = vtResult;
        }
      } catch (error) {
        console.warn('  ⚠️  VirusTotal check failed:', error.message);
      }
    }
    
    // Save to cache
    if (cached) {
      Object.assign(cached, cacheData);
      cached.fetchCount += 1;
      await cached.save();
    } else {
      await DomainIntelCache.create(cacheData);
    }
    
  } catch (error) {
    console.error('[External APIs] Error:', error.message);
    // Fail gracefully - don't block analysis
  }
  
  if (warnings.length === 0) {
    console.log('[External APIs] No threats detected');
  }
  
  return warnings;
}

/**
 * GOOGLE SAFE BROWSING API v4
 * Docs: https://developers.google.com/safe-browsing/v4
 * Free tier: 10,000 requests/day
 */
async function checkGoogleSafeBrowsing(url) {
  try {
    const apiKey = process.env.GOOGLE_SAFE_BROWSING_KEY;
    
    const response = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: {
            clientId: 'trustlens',
            clientVersion: '1.0.0'
          },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }]
          }
        })
      }
    );
    
    const data = await response.json();
    
    if (data.matches && data.matches.length > 0) {
      const threatTypes = data.matches.map(m => m.threatType);
      return {
        isThreat: true,
        threatTypes,
        checkedAt: new Date(),
      };
    }
    
    return { isThreat: false, checkedAt: new Date() };
    
  } catch (error) {
    console.error('[Safe Browsing] API Error:', error.message);
    return { isThreat: false, error: error.message };
  }
}

/**
 * WHOIS API - Domain age and registration data
 * Using WhoisXML API: https://www.whoisxmlapi.com/
 */
async function checkDomainAge(hostname) {
  try {
    const apiKey = process.env.WHOIS_API_KEY;
    const endpoint = `https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=${apiKey}&domainName=${hostname}&outputFormat=JSON`;
    
    const response = await fetch(endpoint);
    
    if (!response.ok) {
      throw new Error(`WHOIS API error: ${response.status}`);
    }
    
    const data = await response.json();
    
    if (data.WhoisRecord) {
      const record = data.WhoisRecord;
      const registryData = record.registryData || {};
      
      // Parse dates
      const createdDate = new Date(record.createdDate || registryData.createdDate);
      const expiryDate = new Date(record.expiresDate || registryData.expiresDate);
      const updatedDate = new Date(record.updatedDate || registryData.updatedDate);
      
      // Calculate ages
      const now = new Date();
      const ageInDays = Math.floor((now - createdDate) / (1000 * 60 * 60 * 24));
      const daysTillExpiry = Math.floor((expiryDate - now) / (1000 * 60 * 60 * 24));
      const daysSinceUpdate = Math.floor((now - updatedDate) / (1000 * 60 * 60 * 24));
      
      return {
        age: ageInDays,
        expiringsSoon: daysTillExpiry < 30,
        recentlyUpdated: daysSinceUpdate < 7,
        hiddenWhois: !record.registrant,
        raw: {
          createdDate,
          expiryDate,
          updatedDate,
          registrar: record.registrarName,
          registrantOrg: record.registrant?.organization,
          registrantCountry: record.registrant?.country,
          nameServers: record.nameServers?.hostNames || [],
        },
      };
    }
    
    return null;
    
  } catch (error) {
    console.error('[WHOIS] API Error:', error.message);
    return null;
  }
}

/**
 * VIRUSTOTAL API v3
 * Docs: https://developers.virustotal.com/reference/overview
 * Rate limit: 4 requests/minute (free tier)
 */
let lastVirusTotalCall = 0;
const VIRUSTOTAL_RATE_LIMIT = 15000; // 15 seconds between calls

function shouldCheckVirusTotal() {
  const now = Date.now();
  if (now - lastVirusTotalCall > VIRUSTOTAL_RATE_LIMIT) {
    lastVirusTotalCall = now;
    return true;
  }
  console.log('  ⏸️  VirusTotal: Rate limit - skipping');
  return false;
}

async function checkVirusTotal(url) {
  try {
    const apiKey = process.env.VIRUSTOTAL_API_KEY;
    
    // Encode URL for VirusTotal ID
    const urlId = Buffer.from(url).toString('base64').replace(/=/g, '');
    const endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;
    
    const response = await fetch(endpoint, {
      headers: {
        'x-apikey': apiKey,
      },
    });
    
    if (response.status === 404) {
      // URL not in database - would need to submit it
      // For now, return no data to avoid extra API calls
      console.log('  ℹ️  VirusTotal: URL not in database');
      return null;
    }
    
    if (!response.ok) {
      throw new Error(`VirusTotal API error: ${response.status}`);
    }
    
    const data = await response.json();
    
    if (data.data && data.data.attributes && data.data.attributes.last_analysis_stats) {
      const stats = data.data.attributes.last_analysis_stats;
      return {
        malicious: stats.malicious || 0,
        suspicious: stats.suspicious || 0,
        harmless: stats.harmless || 0,
        undetected: stats.undetected || 0,
        checkedAt: new Date(),
      };
    }
    
    return null;
    
  } catch (error) {
    console.error('[VirusTotal] API Error:', error.message);
    return null;
  }
}

/**
 * Rate limiting helper for API calls
 */
class RateLimiter {
  constructor(maxRequests, perMilliseconds) {
    this.maxRequests = maxRequests;
    this.perMilliseconds = perMilliseconds;
    this.requests = [];
  }
  
  async throttle() {
    const now = Date.now();
    this.requests = this.requests.filter(time => now - time < this.perMilliseconds);
    
    if (this.requests.length >= this.maxRequests) {
      const oldestRequest = this.requests[0];
      const waitTime = this.perMilliseconds - (now - oldestRequest);
      await new Promise(resolve => setTimeout(resolve, waitTime));
    }
    
    this.requests.push(Date.now());
  }
}

// Create rate limiters for each API
export const virusTotalLimiter = new RateLimiter(4, 60 * 1000); // 4 requests per minute
export const whoisLimiter = new RateLimiter(1, 1000); // 1 request per second
