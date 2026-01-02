# 🛡️ TrustLens - Intelligent Phishing & Scam Detector

**Production-ready Chrome extension for real-time detection of fake, phishing, and scam websites using hybrid intelligence (rules + ML + APIs).**

---

## 🌟 Overview

TrustLens is a comprehensive security solution that passively monitors websites as users browse, providing instant, explainable risk assessments without requiring any user input. The system combines:

- **Rule-Based Detection** (Primary): 14+ explainable security rules
- **ML Inference** (Secondary): Hooks for TensorFlow.js and Hugging Face
- **External APIs** (Optional): Google Safe Browsing, WHOIS, VirusTotal

---

## 🎯 Key Features

### ✅ Zero User Input Required
- Automatically activates on every page
- Passive background monitoring
- Shows warnings only when risk is detected

### 🧠 Hybrid Intelligence System
- **14+ Detection Rules**: SSL checks, brand impersonation, obfuscated JS, suspicious URLs
- **ML Integration Ready**: TensorFlow.js and Hugging Face hooks
- **External API Support**: Google Safe Browsing, VirusTotal, WHOIS

### 🎨 Modern UI
- Clean, security-focused design
- Color-coded risk levels (Green/Yellow/Red)
- Explainable reasons for every detection
- Real-time risk score visualization

### 🔒 Privacy-First
- No personal data storage
- Lightweight and fast
- Fail-safe behavior (works offline)

---

## 📁 Project Structure

```
trustlens-extension-api/
├── extension/               # Chrome Extension (Manifest V3)
│   ├── manifest.json       # Extension configuration
│   ├── background.js       # Service worker (tab monitoring, API calls)
│   ├── content.js          # Page metadata extraction
│   ├── popup.html          # Extension popup UI
│   ├── popup.js            # Popup logic
│   ├── styles.css          # Modern, clean styles
│   └── icons/              # Extension icons (16, 32, 48, 128px)
│
├── backend/                # Node.js + Express API
│   ├── server.js           # Main API server
│   ├── detectionEngine.js  # Rule-based detection (14+ rules)
│   ├── mlIntegration.js    # ML inference hooks
│   ├── externalAPIs.js     # External security API integrations
│   ├── package.json        # Dependencies
│   └── .env.example        # Environment configuration template
│
└── README.md               # This file
```

---

## 🚀 Quick Start

### Prerequisites
- Node.js 18+ and npm/bun
- Chrome browser
- (Optional) API keys for external services

### 1. Install Backend Dependencies

```bash
cd backend
npm install
```

### 2. Configure Environment

```bash
cp .env.example .env
```

Edit `.env` to enable optional features:

```env
PORT=3001

# Feature toggles
ENABLE_ML=false              # Enable ML inference
ENABLE_EXTERNAL_APIS=false   # Enable external API checks
ENABLE_WHOIS=false           # Enable domain age checks

# API Keys (only if features enabled)
# GOOGLE_SAFE_BROWSING_KEY=your_key
# VIRUSTOTAL_API_KEY=your_key
# WHOIS_API_KEY=your_key
# HUGGINGFACE_API_KEY=your_key
```

### 3. Start Backend Server

```bash
npm start
# Server runs on http://localhost:3001
```

### 4. Load Chrome Extension

1. Open Chrome and go to `chrome://extensions/`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. TrustLens is now active! 🎉

### 5. Test the Extension

Visit these test URLs:

**Safe Sites:**
- https://google.com
- https://github.com
- https://stackoverflow.com

**Suspicious Patterns (Demo):**
- Any HTTP (non-HTTPS) site
- Sites with IP addresses in URL
- Pages with obfuscated JavaScript

---

## 🔍 How It Works

### 1. **Page Visit Detection**
When you visit a webpage, the background service worker detects the navigation.

### 2. **Metadata Extraction**
The content script extracts page metadata:
- URL characteristics (length, subdomains, IP addresses)
- Form presence (password fields, payment forms)
- Script patterns (obfuscated code)
- DOM structure (links, iframes)

### 3. **Analysis Pipeline**
Metadata is sent to the backend API which runs:

**A. Rule-Based Detection (Primary)**
- 14+ explainable security rules
- Each rule adds risk points and provides a reason
- Examples:
  - ❌ No HTTPS → +30 points
  - ❌ Password field on HTTP → +40 points
  - ❌ Brand impersonation → +35 points
  - ❌ IP address in URL → +25 points
  - ❌ Obfuscated JavaScript → +20 points

**B. ML Inference (Secondary - Optional)**
- Supports TensorFlow.js (local) and Hugging Face (remote)
- Acts as supporting signal (not sole decision maker)
- Can add up to +15 points

**C. External APIs (Optional)**
- Google Safe Browsing: Known malicious sites
- VirusTotal: Multi-vendor threat intelligence
- WHOIS: Domain age verification
- Each API warning adds +10 points

### 4. **Risk Calculation**
Final risk score determines level:
- **0-29 points**: LOW (Green) - Safe
- **30-59 points**: MEDIUM (Yellow) - Caution advised
- **60+ points**: HIGH (Red) - High risk

### 5. **User Notification**
Extension badge updates with risk indicator:
- ✓ Green badge: Safe
- ! Yellow badge: Caution
- ⚠ Red badge: High risk

Click extension icon to see detailed analysis.

---

## 🧪 Detection Rules Explained

### 1. **SSL/HTTPS Check** (+30 points)
- Detects HTTP (unencrypted) connections
- Critical for login/payment pages

### 2. **IP Address in URL** (+25 points)
- Legitimate sites use domain names, not IPs
- Common phishing tactic

### 3. **Password Field on Non-SSL** (+40 points)
- Password submission on HTTP is highly suspicious
- Credentials can be intercepted

### 4. **Payment Fields on Non-SSL** (+35 points)
- Payment forms must use HTTPS
- Financial data protection

### 5. **Obfuscated JavaScript** (+20 points)
- Detects eval(), unescape(), fromCharCode()
- Often used to hide malicious code

### 6. **Brand Impersonation** (+35 points)
- Checks for brand keywords (PayPal, Amazon, etc.)
- Verifies if domain matches legitimate domain

### 7. **Suspicious TLD** (+20 points)
- Flags high-risk extensions (.tk, .ml, .ga, .cf, .gq, .zip)
- Often used for temporary phishing sites

### 8. **URL Length Anomaly** (+15 points)
- URLs over 100 characters are suspicious
- Phishers often use long, complex URLs

### 9. **Excessive Subdomains** (+15 points)
- More than 3 subdomains is unusual
- Example: `secure.login.update.paypal-verify.com`

### 10. **High Domain Entropy** (+15 points)
- Measures randomness in domain name
- Randomly generated domains are suspicious

### 11. **Multiple Redirects** (+15 points)
- More than 2 redirects is suspicious
- Used to hide real destination

### 12. **High Form Density** (+10 points)
- More than 3 forms on one page is unusual
- Could indicate data harvesting

### 13. **Iframe Usage** (+10 points)
- Iframes can be used for clickjacking
- Legitimate sites use them sparingly

### 14. **Suspicious URL Patterns** (+10 each)
- URL shorteners (bit.ly, tinyurl)
- Suspicious keywords (verify, confirm, suspended)
- @ symbol in URL
- Excessive hyphens

---

## 🤖 ML Integration Guide

### Option 1: TensorFlow.js (Local Inference)

**Steps:**
1. Train model using [Google Teachable Machine](https://teachablemachine.withgoogle.com/)
2. Export model as JSON + weights
3. Place model files in `backend/models/`
4. Uncomment TensorFlow.js code in `mlIntegration.js`
5. Install: `npm install @tensorflow/tfjs-node`

**Example dataset features:**
- URL length, subdomain count, has SSL, has IP address
- Form count, password fields, payment fields
- Script patterns, link count, iframe count

### Option 2: Hugging Face API (Remote Inference)

**Steps:**
1. Get API key from [Hugging Face](https://huggingface.co/settings/tokens)
2. Add to `.env`: `HUGGINGFACE_API_KEY=your_key`
3. Set `ENABLE_ML=true`
4. Uncomment Hugging Face code in `mlIntegration.js`

**Recommended model:**
- [bert-finetuned-phishing](https://huggingface.co/ealvaradob/bert-finetuned-phishing)

---

## 🌐 External API Setup

### Google Safe Browsing

**Get API Key:**
1. Visit [Google Cloud Console](https://console.cloud.google.com/)
2. Enable Safe Browsing API
3. Create API key
4. Add to `.env`: `GOOGLE_SAFE_BROWSING_KEY=your_key`
5. Set `ENABLE_EXTERNAL_APIS=true`

**Free Tier:** 10,000 requests/day

### VirusTotal

**Get API Key:**
1. Sign up at [VirusTotal](https://www.virustotal.com/gui/join-us)
2. Get API key from account settings
3. Add to `.env`: `VIRUSTOTAL_API_KEY=your_key`
4. Set `ENABLE_EXTERNAL_APIS=true`

**Free Tier:** 4 requests/minute, 500/day

### WHOIS / Domain Age

**Get API Key:**
1. Sign up at [WHOIS XML API](https://www.whoisxmlapi.com/)
2. Get API key
3. Add to `.env`: `WHOIS_API_KEY=your_key`
4. Set `ENABLE_WHOIS=true`

**Free Tier:** 500 requests/month

---

## 🧪 Testing & Demo

### Test URLs

**Safe Sites (LOW risk):**
```
https://google.com
https://github.com
https://stackoverflow.com
```

**Suspicious Patterns (MEDIUM risk):**
```
http://example.com (no HTTPS)
http://192.168.1.1 (IP address)
```

**High Risk Simulation:**
Create a local HTML file with:
- HTTP connection
- Password field
- Obfuscated JavaScript
- Multiple forms

### Demo Mode

The system includes demo logging for presentations:

```javascript
// Background console shows:
[TrustLens] Tab updated: https://example.com
[TrustLens] Extracted metadata: {...}
[Rule Engine] Risk Score: 45
[ML Engine] Score: 0.6
[Final Result] Risk Level: MEDIUM
```

---

## 🔧 API Endpoints

### POST /api/analyze
Analyze website metadata and return risk assessment.

**Request:**
```json
{
  "url": "https://example.com",
  "hostname": "example.com",
  "hasSSL": true,
  "hasPasswordFields": false,
  "formCount": 1,
  "hasObfuscatedJS": false,
  ...
}
```

**Response:**
```json
{
  "riskScore": 15,
  "riskLevel": "LOW",
  "reasons": [
    "✅ No immediate security threats detected"
  ],
  "metadata": {
    "rulesTriggered": [],
    "mlScore": 0.1,
    "externalApiChecks": 0,
    "timestamp": "2024-01-15T10:30:00Z"
  }
}
```

### GET /api/health
Health check endpoint.

### GET /api/info
API information and available endpoints.

---

## 📊 Performance

- **Analysis Time**: < 500ms (rules only)
- **Memory Usage**: ~30MB (extension) + ~50MB (backend)
- **Network**: 1 API call per page load (~2KB payload)
- **Battery Impact**: Minimal (passive monitoring)

---

## 🛠️ Development

### Run Backend in Dev Mode
```bash
cd backend
npm run dev  # Auto-reload on file changes
```

### Reload Extension
After code changes:
1. Go to `chrome://extensions/`
2. Click reload icon on TrustLens card
3. Refresh any open tabs

### Enable Debug Logging
Check console logs:
- **Extension**: Right-click extension icon → Inspect popup
- **Background**: `chrome://extensions/` → Background page → Inspect
- **Backend**: Terminal running server

---

## 🚢 Deployment

### Backend Deployment
Deploy to any Node.js hosting:

**Heroku:**
```bash
heroku create trustlens-api
git subtree push --prefix backend heroku main
```

**Railway:**
```bash
railway init
railway up
```

**Vercel/Netlify:**
Use serverless functions or edge runtime.

**Update Extension:**
Change API endpoint in `extension/background.js`:
```javascript
const API_ENDPOINT = 'https://your-api-domain.com/api/analyze';
```

### Chrome Web Store
1. Create developer account ($5 one-time fee)
2. Zip extension folder
3. Upload to Chrome Web Store
4. Submit for review

---

## 🔒 Security & Privacy

### Privacy Guarantees
- ✅ No user data stored
- ✅ No browsing history logged
- ✅ URL metadata only (no content)
- ✅ All processing is ephemeral
- ✅ No tracking or analytics

### Security Best Practices
- API communication over HTTPS only
- No eval() or unsafe JavaScript
- Manifest V3 (modern security model)
- Rate limiting on API calls
- Fail-safe fallback (offline mode)

---

## 📚 Tech Stack

### Extension
- **Manifest V3**: Modern Chrome extension standard
- **Vanilla JavaScript**: No framework overhead
- **Chrome APIs**: tabs, scripting, storage

### Backend
- **Node.js 18+**: Modern JavaScript runtime
- **Express**: Lightweight web framework
- **No database**: Stateless API design

### Optional Integrations
- **TensorFlow.js**: Local ML inference
- **Hugging Face**: Remote ML models
- **Google Safe Browsing**: Threat intelligence
- **VirusTotal**: Multi-vendor scanning
- **WHOIS APIs**: Domain age verification

---

## 🤝 Contributing

This is a hackathon project demonstrating production-ready security tooling.

**Future Enhancements:**
- [ ] Browser-based ML inference (no backend required)
- [ ] Firefox & Edge support
- [ ] Mobile browser compatibility
- [ ] Real-time threat feed integration
- [ ] User-configurable sensitivity levels
- [ ] Whitelist management
- [ ] Enhanced reporting dashboard

---

## 📄 License

MIT License - Free for educational and commercial use.

---

## 🙏 Acknowledgments

Built for **CyberTech Hackathon** with focus on:
- ✅ Production-ready code
- ✅ Explainable AI decisions
- ✅ Modular, extensible architecture
- ✅ Clear documentation
- ✅ Demo-friendly features

---

## 📞 Support

For questions or issues:
- Check console logs (extension + backend)
- Review `.env` configuration
- Verify API keys are valid
- Test with known safe/unsafe URLs

**Happy browsing, stay safe! 🛡️**
