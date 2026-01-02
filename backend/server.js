/**
 * TrustLens Backend API
 * Phishing & Scam Detection Engine
 */

import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { analyzeWebsite } from './detectionEngine.js';
import { mlInference } from './mlIntegration.js';
import { checkExternalAPIs } from './externalAPIs.js';
import { connectToDatabase, isDatabaseConnected } from './database/connection.js';
import { UrlAnalysisLog } from './database/models/index.js';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors());
app.use(express.json());

// Request logging
app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path}`);
  next();
});

/**
 * Main analysis endpoint
 * POST /api/analyze
 */
app.post('/api/analyze', async (req, res) => {
  try {
    const metadata = req.body;
    
    console.log('\n=== TrustLens Analysis Started ===');
    console.log('URL:', metadata.url);
    console.log('Hostname:', metadata.hostname);
    
    // Step 1: Rule-based detection (PRIMARY)
    const ruleAnalysis = analyzeWebsite(metadata);
    console.log('\n[Rule Engine] Risk Score:', ruleAnalysis.riskScore);
    console.log('[Rule Engine] Reasons:', ruleAnalysis.reasons);
    
    // Step 2: ML inference (SECONDARY - supporting signal)
    let mlScore = 0;
    if (process.env.ENABLE_ML === 'true') {
      mlScore = await mlInference(metadata);
      console.log('[ML Engine] Score:', mlScore);
    }
    
    // Step 3: External API checks (OPTIONAL)
    let apiWarnings = [];
    if (process.env.ENABLE_EXTERNAL_APIS === 'true') {
      apiWarnings = await checkExternalAPIs(metadata);
      console.log('[External APIs] Warnings:', apiWarnings);
    }
    
    // Combine all signals
    let finalRiskScore = ruleAnalysis.riskScore;
    
    // ML adds supporting evidence (up to 15 points)
    if (mlScore > 0.7) {
      finalRiskScore += 15;
      ruleAnalysis.reasons.push('ML model detected suspicious patterns');
    }
    
    // External API warnings add weight
    if (apiWarnings.length > 0) {
      finalRiskScore += apiWarnings.length * 10;
      ruleAnalysis.reasons.push(...apiWarnings);
    }
    
    // Cap at 100
    finalRiskScore = Math.min(finalRiskScore, 100);
    
    // Determine final risk level
    const riskLevel = finalRiskScore >= 60 ? 'HIGH' : 
                     finalRiskScore >= 30 ? 'MEDIUM' : 'LOW';
    
    const response = {
      riskScore: finalRiskScore,
      riskLevel,
      reasons: ruleAnalysis.reasons,
      metadata: {
        rulesTriggered: ruleAnalysis.triggeredRules,
        mlScore: mlScore,
        externalApiChecks: apiWarnings.length,
        timestamp: new Date().toISOString()
      }
    };
    
    console.log('\n[Final Result] Risk Level:', riskLevel);
    console.log('[Final Result] Risk Score:', finalRiskScore);
    console.log('=== Analysis Complete ===\n');
    
    // Log to database (fail gracefully if DB unavailable)
    if (isDatabaseConnected()) {
      try {
        await UrlAnalysisLog.create({
          url: metadata.url,
          hostname: metadata.hostname,
          protocol: metadata.protocol,
          riskScore: finalRiskScore,
          riskLevel,
          reasons: ruleAnalysis.reasons,
          triggeredRules: ruleAnalysis.triggeredRules,
          mlScore: mlScore,
          externalApiChecks: apiWarnings.length,
          metadata: metadata,
          userAgent: req.headers['user-agent'],
          clientIP: req.ip || req.connection.remoteAddress,
        });
        console.log('[Database] Analysis logged successfully');
      } catch (dbError) {
        console.warn('[Database] Failed to log analysis:', dbError.message);
      }
    }
    
    res.json(response);
    
  } catch (error) {
    console.error('[Error] Analysis failed:', error);
    res.status(500).json({
      error: 'Analysis failed',
      message: error.message
    });
  }
});

/**
 * Health check endpoint
 */
app.get('/api/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    database: isDatabaseConnected(),
    features: {
      ruleEngine: true,
      mlInference: process.env.ENABLE_ML === 'true',
      externalAPIs: process.env.ENABLE_EXTERNAL_APIS === 'true',
      databaseLogging: isDatabaseConnected(),
      caching: isDatabaseConnected(),
    }
  });
});

/**
 * API info endpoint
 */
app.get('/api/info', (req, res) => {
  res.json({
    name: 'TrustLens Detection API',
    version: '1.0.0',
    description: 'Hybrid intelligence system for phishing and scam detection',
    features: {
      ruleEngine: 'Explainable rule-based detection',
      mlInference: 'TensorFlow.js + Hugging Face BERT models',
      externalAPIs: 'Google Safe Browsing, WHOIS, VirusTotal',
      database: 'MongoDB Atlas with intelligent caching',
    },
    endpoints: [
      { path: '/api/analyze', method: 'POST', description: 'Analyze website metadata' },
      { path: '/api/health', method: 'GET', description: 'Health check' },
      { path: '/api/info', method: 'GET', description: 'API information' },
      { path: '/api/stats', method: 'GET', description: 'Analytics statistics' }
    ]
  });
});

/**
 * Analytics stats endpoint
 */
app.get('/api/stats', async (req, res) => {
  try {
    if (!isDatabaseConnected()) {
      return res.status(503).json({
        error: 'Database not connected',
        message: 'Statistics require database connection'
      });
    }
    
    // Get recent analysis stats
    const last24Hours = new Date(Date.now() - 24 * 60 * 60 * 1000);
    
    const stats = await UrlAnalysisLog.aggregate([
      { $match: { analyzedAt: { $gte: last24Hours } } },
      {
        $group: {
          _id: '$riskLevel',
          count: { $sum: 1 },
          avgScore: { $avg: '$riskScore' }
        }
      }
    ]);
    
    const totalAnalyses = await UrlAnalysisLog.countDocuments({
      analyzedAt: { $gte: last24Hours }
    });
    
    const topRules = await UrlAnalysisLog.aggregate([
      { $match: { analyzedAt: { $gte: last24Hours } } },
      { $unwind: '$triggeredRules' },
      { $group: { _id: '$triggeredRules', count: { $sum: 1 } } },
      { $sort: { count: -1 } },
      { $limit: 10 }
    ]);
    
    res.json({
      period: 'Last 24 hours',
      totalAnalyses,
      riskLevelDistribution: stats,
      topTriggeredRules: topRules,
      timestamp: new Date().toISOString(),
    });
    
  } catch (error) {
    console.error('[Stats] Error:', error);
    res.status(500).json({
      error: 'Failed to fetch statistics',
      message: error.message
    });
  }
});

// Start server with database connection
app.listen(PORT, async () => {
  console.log(`\n🛡️  TrustLens API Server running on http://localhost:${PORT}`);
  
  // Connect to MongoDB
  if (process.env.MONGODB_URI) {
    try {
      await connectToDatabase();
      console.log(`\n💾 Database:`);
      console.log(`   - MongoDB Atlas: ✅ CONNECTED`);
      console.log(`   - Caching: ✅ ENABLED`);
      console.log(`   - Logging: ✅ ENABLED`);
    } catch (error) {
      console.log(`\n💾 Database:`);
      console.log(`   - MongoDB Atlas: ❌ FAILED (${error.message})`);
      console.log(`   - System will run without database features`);
    }
  } else {
    console.log(`\n💾 Database:`);
    console.log(`   - MongoDB: ⚠️  NOT CONFIGURED`);
  }
  
  console.log(`\n📊 Features:`);
  console.log(`   - Rule-based detection: ✅ ENABLED`);
  console.log(`   - ML inference: ${process.env.ENABLE_ML === 'true' ? '✅ ENABLED' : '⚠️  DISABLED'}`);
  console.log(`   - External APIs: ${process.env.ENABLE_EXTERNAL_APIS === 'true' ? '✅ ENABLED' : '⚠️  DISABLED'}`);
  console.log(`\n📡 Endpoints:`);
  console.log(`   POST /api/analyze  - Analyze website`);
  console.log(`   GET  /api/health   - Health check`);
  console.log(`   GET  /api/info     - API info`);
  console.log(`   GET  /api/stats    - Analytics stats\n`);
});

export default app;
