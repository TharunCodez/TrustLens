# TrustLens Backend - Production Setup Guide

## 📋 Overview

TrustLens is a production-ready phishing detection API that combines:
- **Rule-based detection** (explainable, fast)
- **Machine Learning** (TensorFlow.js + Hugging Face BERT)
- **External APIs** (Google Safe Browsing, WHOIS, VirusTotal)
- **MongoDB Atlas** (intelligent caching and analytics)

---

## 🚀 Quick Start

### 1. Install Dependencies

```bash
cd backend
npm install
```

Installs:
- `express` - Web framework
- `cors` - Cross-origin requests
- `dotenv` - Environment variables
- `mongoose` - MongoDB ODM

### 2. Configure Environment Variables

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Edit `.env` and add your API keys (see below for how to get them).

### 3. Start the Server

```bash
npm start
```

The API will be available at `http://localhost:3001`

---

## 🔑 API Keys Setup

### Required API Keys

#### 1. MongoDB Atlas (Database)

**Purpose:** Store analysis logs, cache domain intelligence, save ML predictions

**Setup:**
1. Go to https://www.mongodb.com/cloud/atlas/register
2. Create a free cluster (M0 Sandbox - Forever Free)
3. Click "Connect" → "Connect your application"
4. Copy the connection string
5. Replace `<password>` with your database user password
6. Add to `.env`:
   ```
   MONGODB_URI=mongodb+srv://<username>:<password>@cluster0.xxxxx.mongodb.net/?appName=TrustLens
   ```

**Note:** Database is optional but highly recommended for production. The system will work without it but lose caching and analytics features.

---

### Optional API Keys (External Security Intelligence)

#### 2. Google Safe Browsing API

**Purpose:** Check URLs against Google's threat database (malware, phishing)

**Free tier:** 10,000 requests/day

**Setup:**
1. Go to https://console.cloud.google.com/
2. Create a new project (or select existing)
3. Enable "Safe Browsing API"
4. Go to "Credentials" → "Create Credentials" → "API Key"
5. Copy the API key
6. Add to `.env`:
   ```
   GOOGLE_SAFE_BROWSING_KEY=AIzaSy...
   ```

**Docs:** https://developers.google.com/safe-browsing/v4/get-started

---

#### 3. WhoisXML API

**Purpose:** Get domain age, registration date, registrar information

**Free tier:** 500 requests/month

**Setup:**
1. Go to https://www.whoisxmlapi.com/
2. Sign up for a free account
3. Go to "My Products" → "WHOIS API"
4. Copy your API key
5. Add to `.env`:
   ```
   WHOIS_API_KEY=at_xxxxxxx
   ENABLE_WHOIS=true
   ```

**Docs:** https://www.whoisxmlapi.com/documentation/

---

#### 4. VirusTotal API

**Purpose:** Check URL reputation across 70+ antivirus engines

**Free tier:** 4 requests/minute, 500 requests/day

**Setup:**
1. Go to https://www.virustotal.com/gui/join-us
2. Sign up for a free account
3. Go to your profile → "API Key"
4. Copy the API key
5. Add to `.env`:
   ```
   VIRUSTOTAL_API_KEY=fa39bee8e...
   ```

**Docs:** https://developers.virustotal.com/reference/overview

**Note:** Free tier has strict rate limits (4 requests/minute). The system implements intelligent rate limiting.

---

#### 5. Hugging Face API

**Purpose:** Run ML inference using BERT phishing detection models

**Free tier:** Unlimited inference on public models (with rate limits)

**Setup:**
1. Go to https://huggingface.co/join
2. Sign up for a free account
3. Go to Settings → Access Tokens
4. Create a new token (read access is sufficient)
5. Add to `.env`:
   ```
   HUGGINGFACE_API_KEY=hf_xxxxxxx
   ```

**Docs:** https://huggingface.co/docs/api-inference/index

**Available Models:**
- `ealvaradob/bert-finetuned-phishing`
- `mrm8488/bert-tiny-finetuned-phishing`

---

## ⚙️ Feature Toggles

Control which features are enabled in `.env`:

```bash
# Core features
ENABLE_ML=true                  # Machine learning inference
ENABLE_EXTERNAL_APIS=true       # External security APIs
ENABLE_WHOIS=true              # WHOIS domain age checks
ENABLE_TFJS=false              # TensorFlow.js (requires model)

# Server
PORT=3001
```

### Feature Requirements

| Feature | Requires | Description |
|---------|----------|-------------|
| Rule-based detection | None | Always enabled |
| ML inference | `HUGGINGFACE_API_KEY` | Requires API key or local model |
| External APIs | API keys | Google/WHOIS/VirusTotal |
| Database caching | `MONGODB_URI` | Recommended for production |
| Analytics | `MONGODB_URI` | Requires database |

---

## 🗄️ Database Schema

### Collections

#### 1. `urlanalysislogs`
Stores all analysis results for analytics and debugging

**Fields:**
- `url` - Full URL analyzed
- `hostname` - Domain name
- `riskScore` - Final risk score (0-100)
- `riskLevel` - LOW/MEDIUM/HIGH
- `triggeredRules` - Array of rule names
- `mlScore` - ML model confidence (0-1)
- `metadata` - Full request metadata

**Indexes:**
- `hostname + analyzedAt` - Fast hostname lookups
- `riskLevel + analyzedAt` - Filter by risk
- TTL index - Auto-delete after 30 days

#### 2. `domainintelcaches`
Caches domain intelligence to reduce API calls

**Fields:**
- `domain` - Domain name (unique)
- `whoisData` - WHOIS registration data
- `domainAge` - Age in days
- `safeBrowsingStatus` - Google Safe Browsing result
- `virusTotalScore` - VirusTotal scan results
- `cacheHits` - Number of times cached data used

**Indexes:**
- `domain` - Unique index
- TTL index - Auto-expire after 7 days

#### 3. `mlpredictions`
Stores ML model predictions for analysis

**Fields:**
- `url` - URL analyzed
- `features` - Extracted feature vector
- `predictions` - Array of model predictions
- `ensembleScore` - Combined prediction score
- `actualLabel` - Ground truth (if verified)

---

## 🧪 Testing the API

### Health Check

```bash
curl http://localhost:3001/api/health
```

Response:
```json
{
  "status": "healthy",
  "database": true,
  "features": {
    "ruleEngine": true,
    "mlInference": true,
    "externalAPIs": true,
    "databaseLogging": true,
    "caching": true
  }
}
```

### Analyze a URL

```bash
curl -X POST http://localhost:3001/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "url": "http://suspicious-site.tk/login",
    "hostname": "suspicious-site.tk",
    "protocol": "http:",
    "hasSSL": false,
    "hasIPAddress": false,
    "hasPasswordFields": true,
    "urlLength": 35,
    "subdomainCount": 0
  }'
```

### Get Analytics Stats

```bash
curl http://localhost:3001/api/stats
```

---

## 🔒 Security Best Practices

### API Key Management

1. **Never commit API keys** to version control
2. Use `.env` file (already in `.gitignore`)
3. Rotate keys periodically
4. Use environment variables in production:
   ```bash
   export GOOGLE_SAFE_BROWSING_KEY=xxx
   export VIRUSTOTAL_API_KEY=xxx
   ```

### Rate Limiting

The system implements intelligent rate limiting:
- VirusTotal: 15 seconds between requests
- WHOIS: 1 request per second
- Caching reduces API calls by 80%+

### Database Security

1. Use strong MongoDB passwords
2. Enable IP whitelist in MongoDB Atlas
3. Never expose MongoDB URI publicly
4. Use database user with minimal permissions

---

## 📊 Monitoring & Analytics

### Available Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/analyze` | POST | Analyze website metadata |
| `/api/health` | GET | Health check with feature status |
| `/api/info` | GET | API information and capabilities |
| `/api/stats` | GET | Analytics (last 24h) |

### Key Metrics

- Total analyses (last 24h)
- Risk level distribution (LOW/MEDIUM/HIGH)
- Top triggered rules
- Cache hit ratio
- API response times

---

## 🚀 Production Deployment

### Environment Variables for Production

```bash
# Required
MONGODB_URI=mongodb+srv://prod_user:xxx@cluster.mongodb.net/?appName=TrustLens
PORT=3001

# Feature toggles
ENABLE_ML=true
ENABLE_EXTERNAL_APIS=true
ENABLE_WHOIS=true

# API keys (use production keys)
GOOGLE_SAFE_BROWSING_KEY=AIzaSy...
WHOIS_API_KEY=at_xxx
VIRUSTOTAL_API_KEY=fa39bee...
HUGGINGFACE_API_KEY=hf_xxx
```

### Recommended Setup

1. **Database:** MongoDB Atlas M10+ cluster (production tier)
2. **Hosting:** AWS EC2, Google Cloud Run, or Heroku
3. **Caching:** Redis for faster lookups (optional)
4. **Monitoring:** Sentry for error tracking
5. **Load Balancer:** For high traffic

---

## 🐛 Troubleshooting

### Database connection failed

**Error:** `MongooseServerSelectionError: Could not connect to any servers`

**Solutions:**
1. Check MongoDB URI is correct
2. Verify database user has correct permissions
3. Check IP whitelist in MongoDB Atlas (allow 0.0.0.0/0 for development)
4. Ensure network connectivity

### API rate limit exceeded

**Error:** `VirusTotal rate limit exceeded`

**Solutions:**
1. System automatically skips VirusTotal when rate limited
2. Upgrade to paid VirusTotal plan for higher limits
3. Database caching reduces API calls significantly

### ML inference failed

**Error:** `Hugging Face model loading`

**Solutions:**
1. Wait 20-30 seconds for model to warm up
2. System will fallback to heuristic scoring
3. Check API key is valid
4. Try alternative model

---

## 📚 Additional Resources

- [MongoDB Atlas Free Tier](https://www.mongodb.com/cloud/atlas/register)
- [Google Safe Browsing API](https://developers.google.com/safe-browsing)
- [VirusTotal API Docs](https://developers.virustotal.com/reference)
- [Hugging Face Models](https://huggingface.co/models?search=phishing)
- [WHOIS API Documentation](https://www.whoisxmlapi.com/documentation/)

---

## 🤝 Support

For issues or questions:
1. Check logs: `npm start` shows detailed console output
2. Test individual features using `/api/health`
3. Verify API keys are correct
4. Check database connection

---

## 📝 License

MIT License - See LICENSE file for details
