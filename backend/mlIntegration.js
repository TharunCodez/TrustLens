/**
 * TrustLens ML Integration Module
 * Supports TensorFlow.js (local) and Hugging Face (API) models
 */

import MLPrediction from './database/models/MLPrediction.js';

/**
 * Main ML inference function
 * Returns confidence score (0-1) as supporting signal
 */
export async function mlInference(metadata) {
  try {
    console.log('[ML Engine] Running inference...');
    
    // Extract features from metadata
    const features = extractFeatures(metadata);
    
    // Store predictions from multiple models
    const predictions = [];
    
    // Model 1: Local TensorFlow.js model (if enabled)
    if (process.env.ENABLE_TFJS === 'true') {
      try {
        const tfjsScore = await runTensorFlowJS(features);
        predictions.push({
          modelName: 'tensorflowjs-local',
          modelVersion: '1.0',
          score: tfjsScore,
          label: tfjsScore > 0.7 ? 'phishing' : 'legitimate',
          confidence: Math.abs(tfjsScore - 0.5) * 2, // Convert to 0-1 confidence
        });
        console.log(`  🧠 TensorFlow.js: ${(tfjsScore * 100).toFixed(1)}%`);
      } catch (error) {
        console.warn('  ⚠️  TensorFlow.js inference failed:', error.message);
      }
    }
    
    // Model 2: Hugging Face BERT phishing detection
    if (process.env.HUGGINGFACE_API_KEY) {
      try {
        const hfScore = await runHuggingFace(metadata.url, features);
        predictions.push({
          modelName: 'huggingface-bert-phishing',
          modelVersion: 'ealvaradob/bert-finetuned-phishing',
          score: hfScore.score,
          label: hfScore.label,
          confidence: hfScore.confidence,
        });
        console.log(`  🤗 Hugging Face: ${hfScore.label} (${(hfScore.score * 100).toFixed(1)}%)`);
      } catch (error) {
        console.warn('  ⚠️  Hugging Face inference failed:', error.message);
      }
    }
    
    // Ensemble: Average predictions (simple ensemble)
    let ensembleScore = 0;
    if (predictions.length > 0) {
      ensembleScore = predictions.reduce((sum, p) => sum + p.score, 0) / predictions.length;
      
      // Save predictions to database for analytics
      try {
        await MLPrediction.create({
          url: metadata.url,
          hostname: metadata.hostname,
          features,
          predictions,
          ensembleScore,
          ensembleLabel: ensembleScore > 0.7 ? 'phishing' : ensembleScore > 0.4 ? 'suspicious' : 'legitimate',
          requestMetadata: metadata,
        });
      } catch (dbError) {
        console.warn('  ⚠️  Failed to save ML prediction:', dbError.message);
      }
    }
    
    console.log(`[ML Engine] Ensemble Score: ${(ensembleScore * 100).toFixed(1)}%`);
    return ensembleScore;
    
  } catch (error) {
    console.error('[ML Engine] Error:', error.message);
    return 0; // Fail gracefully
  }
}

/**
 * Extract ML features from metadata
 */
function extractFeatures(metadata) {
  const url = metadata.url || '';
  const hostname = metadata.hostname || '';
  
  // URL-based features
  const urlLength = url.length;
  const domainLength = hostname.length;
  const hasIPAddress = metadata.hasIPAddress || false;
  const hasHTTPS = metadata.hasSSL || metadata.protocol === 'https:';
  
  // Count features
  const subdomainCount = metadata.subdomainCount || 0;
  const pathDepth = (url.split('/').length - 3); // depth after domain
  const queryParamCount = (url.split('?')[1] || '').split('&').filter(Boolean).length;
  const specialCharCount = (url.match(/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/g) || []).length;
  
  // Entropy calculation
  const entropy = calculateEntropy(hostname);
  
  // Character ratios
  const digitRatio = (hostname.match(/\d/g) || []).length / hostname.length;
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const dotCount = (hostname.match(/\./g) || []).length;
  
  // Form and content features
  const hasPasswordFields = metadata.hasPasswordFields || false;
  const hasPaymentFields = metadata.hasPaymentFields || false;
  const formCount = metadata.formCount || 0;
  const iframeCount = metadata.iframeCount || 0;
  const hasObfuscatedJS = metadata.hasObfuscatedJS || false;
  
  return {
    // Length features
    urlLength,
    domainLength,
    pathDepth,
    
    // Count features
    subdomainCount,
    queryParamCount,
    specialCharCount,
    hyphenCount,
    dotCount,
    formCount,
    iframeCount,
    
    // Boolean features
    hasIPAddress: hasIPAddress ? 1 : 0,
    hasHTTPS: hasHTTPS ? 1 : 0,
    hasPasswordFields: hasPasswordFields ? 1 : 0,
    hasPaymentFields: hasPaymentFields ? 1 : 0,
    hasObfuscatedJS: hasObfuscatedJS ? 1 : 0,
    
    // Computed features
    entropy,
    digitRatio,
  };
}

/**
 * Calculate Shannon entropy (randomness measure)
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
 * TensorFlow.js Local Inference
 * Using Teachable Machine or custom trained model
 */
async function runTensorFlowJS(features) {
  // PLACEHOLDER IMPLEMENTATION
  // In production, load actual TensorFlow.js model
  
  /*
  // Example implementation:
  import * as tf from '@tensorflow/tfjs-node';
  
  // Load model (trained using Teachable Machine or custom)
  const model = await tf.loadLayersModel('file://./models/phishing-detector/model.json');
  
  // Convert features to tensor
  const featureArray = [
    features.urlLength / 100,        // Normalize
    features.domainLength / 50,
    features.entropy / 5,
    features.hasIPAddress,
    features.hasHTTPS,
    features.subdomainCount / 5,
    // ... more features
  ];
  
  const input = tf.tensor2d([featureArray]);
  
  // Run inference
  const prediction = model.predict(input);
  const score = prediction.dataSync()[0];
  
  return score;
  */
  
  // Demo fallback: Simple heuristic-based score
  let score = 0;
  
  if (features.urlLength > 75) score += 0.2;
  if (features.hasIPAddress) score += 0.3;
  if (!features.hasHTTPS) score += 0.2;
  if (features.entropy > 3.5) score += 0.15;
  if (features.subdomainCount > 3) score += 0.15;
  
  return Math.min(score, 1.0);
}

/**
 * Hugging Face Inference API
 * Using BERT fine-tuned phishing detection models
 */
async function runHuggingFace(url, features) {
  try {
    const apiKey = process.env.HUGGINGFACE_API_KEY;
    
    // Try primary model first
    const models = [
      'ealvaradob/bert-finetuned-phishing',
      'mrm8488/bert-tiny-finetuned-phishing',
    ];
    
    for (const model of models) {
      try {
        const result = await queryHuggingFaceModel(model, url, apiKey);
        if (result) return result;
      } catch (error) {
        console.log(`  ⚠️  Model ${model} failed, trying next...`);
      }
    }
    
    // Fallback: Use feature-based classification
    return {
      score: features.hasIPAddress ? 0.8 : 0.3,
      label: features.hasIPAddress ? 'phishing' : 'legitimate',
      confidence: 0.6,
    };
    
  } catch (error) {
    throw new Error(`Hugging Face inference failed: ${error.message}`);
  }
}

/**
 * Query Hugging Face model API
 */
async function queryHuggingFaceModel(modelId, text, apiKey) {
  try {
    const endpoint = `https://api-inference.huggingface.co/models/${modelId}`;
    
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        inputs: text,
      }),
    });
    
    if (!response.ok) {
      if (response.status === 503) {
        // Model is loading
        console.log(`  ⏳ Model ${modelId} is loading...`);
        return null;
      }
      throw new Error(`HTTP ${response.status}`);
    }
    
    const data = await response.json();
    
    // Parse response (format varies by model)
    if (Array.isArray(data) && data[0]) {
      const result = data[0];
      
      // Handle classification output
      if (Array.isArray(result)) {
        const phishingScore = result.find(r => r.label.toLowerCase().includes('phishing'));
        if (phishingScore) {
          return {
            score: phishingScore.score,
            label: phishingScore.label,
            confidence: phishingScore.score,
          };
        }
      }
      
      // Handle single prediction
      if (result.label && result.score !== undefined) {
        return {
          score: result.label.toLowerCase().includes('phishing') ? result.score : 1 - result.score,
          label: result.label,
          confidence: result.score,
        };
      }
    }
    
    return null;
    
  } catch (error) {
    console.error(`[Hugging Face] Model ${modelId} error:`, error.message);
    return null;
  }
}

/**
 * ADDITIONAL ML APPROACHES (for future integration)
 * 
 * 1. Google Teachable Machine
 *    - Export to TensorFlow.js format
 *    - Train on URL features (tabular data)
 *    - Fast local inference
 * 
 * 2. Scikit-learn to ONNX
 *    - Train sklearn model (RandomForest, XGBoost)
 *    - Export to ONNX format
 *    - Run with onnxruntime-node
 * 
 * 3. Edge ML with TensorFlow Lite
 *    - Convert model to TFLite
 *    - Run on edge devices
 *    - Low latency inference
 * 
 * 4. AutoML Solutions
 *    - Google AutoML Tables
 *    - Azure AutoML
 *    - AWS SageMaker Autopilot
 * 
 * 5. Custom Deep Learning
 *    - LSTM/GRU for URL sequence analysis
 *    - CNN for visual phishing detection
 *    - Transformer models for text analysis
 */
