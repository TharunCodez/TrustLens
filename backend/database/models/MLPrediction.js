/**
 * ML Prediction Model
 * Stores ML model predictions for analysis and retraining
 */

import mongoose from 'mongoose';

const mlPredictionSchema = new mongoose.Schema({
  // Input data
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

  // Feature extraction
  features: {
    urlLength: Number,
    domainLength: Number,
    subdomainCount: Number,
    pathDepth: Number,
    queryParamCount: Number,
    hasIPAddress: Boolean,
    hasHTTPS: Boolean,
    entropy: Number,
    specialCharCount: Number,
    digitRatio: Number,
    // Add more features as needed
  },

  // Model predictions
  predictions: [{
    modelName: {
      type: String,
      required: true,
    },
    modelVersion: String,
    score: {
      type: Number,
      required: true,
      min: 0,
      max: 1,
    },
    label: {
      type: String,
      enum: ['phishing', 'legitimate', 'suspicious'],
    },
    confidence: Number,
    inferenceTime: Number, // in milliseconds
  }],

  // Ensemble result
  ensembleScore: {
    type: Number,
    min: 0,
    max: 1,
  },
  ensembleLabel: {
    type: String,
    enum: ['phishing', 'legitimate', 'suspicious'],
  },

  // Ground truth (if available for validation)
  actualLabel: {
    type: String,
    enum: ['phishing', 'legitimate', 'suspicious'],
  },
  verifiedBy: String,
  verifiedAt: Date,

  // Metadata
  requestMetadata: {
    type: mongoose.Schema.Types.Mixed,
  },

  predictedAt: {
    type: Date,
    default: Date.now,
    index: true,
  },
}, {
  timestamps: true,
});

// Indexes for efficient queries
mlPredictionSchema.index({ hostname: 1, predictedAt: -1 });
mlPredictionSchema.index({ 'predictions.modelName': 1, predictedAt: -1 });
mlPredictionSchema.index({ ensembleLabel: 1, actualLabel: 1 });
mlPredictionSchema.index({ predictedAt: -1 });

// TTL index - keep predictions for 30 days
mlPredictionSchema.index({ predictedAt: 1 }, { expireAfterSeconds: 2592000 });

// Statics for analytics
mlPredictionSchema.statics.getModelAccuracy = async function(modelName) {
  const predictions = await this.find({
    'predictions.modelName': modelName,
    actualLabel: { $exists: true },
  });

  if (predictions.length === 0) return null;

  let correct = 0;
  predictions.forEach(pred => {
    const modelPred = pred.predictions.find(p => p.modelName === modelName);
    if (modelPred && modelPred.label === pred.actualLabel) {
      correct++;
    }
  });

  return {
    accuracy: correct / predictions.length,
    totalPredictions: predictions.length,
    correctPredictions: correct,
  };
};

const MLPrediction = mongoose.model('MLPrediction', mlPredictionSchema);

export default MLPrediction;
