/**
 * Domain Intelligence Cache Model
 * Caches domain age and WHOIS data to reduce API calls
 */

import mongoose from 'mongoose';

const domainIntelCacheSchema = new mongoose.Schema({
  // Domain information
  domain: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
    index: true,
  },

  // WHOIS data
  whoisData: {
    createdDate: Date,
    expiryDate: Date,
    updatedDate: Date,
    registrar: String,
    registrantOrg: String,
    registrantCountry: String,
    nameServers: [String],
  },

  // Computed metrics
  domainAge: {
    type: Number, // Age in days
  },
  isNewDomain: {
    type: Boolean,
    default: false,
  },
  riskIndicators: {
    recentlyRegistered: Boolean,
    expiringsSoon: Boolean,
    recentlyUpdated: Boolean,
    hiddenWhois: Boolean,
  },

  // External API responses (cached)
  safeBrowsingStatus: {
    isThreat: Boolean,
    threatTypes: [String],
    checkedAt: Date,
  },
  virusTotalScore: {
    malicious: Number,
    suspicious: Number,
    harmless: Number,
    undetected: Number,
    checkedAt: Date,
  },

  // Cache metadata
  lastUpdated: {
    type: Date,
    default: Date.now,
    index: true,
  },
  fetchCount: {
    type: Number,
    default: 1,
  },
  cacheHits: {
    type: Number,
    default: 0,
  },
}, {
  timestamps: true,
});

// TTL index - cache expires after 7 days
domainIntelCacheSchema.index({ lastUpdated: 1 }, { expireAfterSeconds: 604800 });

// Indexes for efficient lookups
domainIntelCacheSchema.index({ domain: 1, lastUpdated: -1 });
domainIntelCacheSchema.index({ isNewDomain: 1 });

// Methods
domainIntelCacheSchema.methods.incrementCacheHit = function() {
  this.cacheHits += 1;
  return this.save();
};

domainIntelCacheSchema.methods.isCacheValid = function(maxAgeInHours = 168) {
  const hoursSinceUpdate = (Date.now() - this.lastUpdated) / (1000 * 60 * 60);
  return hoursSinceUpdate < maxAgeInHours;
};

const DomainIntelCache = mongoose.model('DomainIntelCache', domainIntelCacheSchema);

export default DomainIntelCache;
