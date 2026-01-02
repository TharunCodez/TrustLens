/**
 * URL Analysis Log Model
 * Stores analysis results for demo analytics and debugging
 */

import mongoose from 'mongoose';

const urlAnalysisLogSchema = new mongoose.Schema({
  // Request metadata
  url: {
    type: String,
    required: true,
    index: true,
  },
  hostname: {
    type: String,
    required: true,
    index: true,
  },
  protocol: {
    type: String,
  },

  // Analysis results
  riskScore: {
    type: Number,
    required: true,
    min: 0,
    max: 100,
  },
  riskLevel: {
    type: String,
    enum: ['LOW', 'MEDIUM', 'HIGH'],
    required: true,
    index: true,
  },
  reasons: [{
    type: String,
  }],

  // Detection details
  triggeredRules: [{
    type: String,
  }],
  mlScore: {
    type: Number,
    min: 0,
    max: 1,
  },
  externalApiChecks: {
    type: Number,
    default: 0,
  },

  // Metadata
  metadata: {
    type: mongoose.Schema.Types.Mixed,
  },

  // Client information (for analytics)
  userAgent: String,
  clientIP: String,

  // Timestamps
  analyzedAt: {
    type: Date,
    default: Date.now,
    index: true,
  },
}, {
  timestamps: true,
});

// Indexes for efficient queries
urlAnalysisLogSchema.index({ hostname: 1, analyzedAt: -1 });
urlAnalysisLogSchema.index({ riskLevel: 1, analyzedAt: -1 });
urlAnalysisLogSchema.index({ analyzedAt: -1 });

// TTL index - automatically delete logs older than 30 days (for demo purposes)
urlAnalysisLogSchema.index({ analyzedAt: 1 }, { expireAfterSeconds: 2592000 });

const UrlAnalysisLog = mongoose.model('UrlAnalysisLog', urlAnalysisLogSchema);

export default UrlAnalysisLog;
