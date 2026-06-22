Threat Link Detector (TLD)

Overview

Threat Link Detector (TLD) is a cybersecurity web application designed to analyze URLs and identify potential threats before users visit suspicious websites.

The system performs multiple security checks and generates a risk assessment report to help users determine whether a link is safe or potentially malicious.

Features

URL Threat Analysis

- Scans URLs for suspicious indicators.
- Calculates an overall risk score.
- Provides security recommendations.

VirusTotal Integration

- Checks URLs against VirusTotal threat intelligence.
- Detects known malicious or suspicious links.

SSL Certificate Inspection

- Verifies SSL certificate validity.
- Displays issuer information.
- Detects missing or invalid SSL certificates.

Domain Intelligence

- Extracts domain information.
- Displays hostname and related details.

Risk Scoring Engine

- Combines results from different security checks.
- Generates a final threat level.

Browser Extension Support

- Chrome Extension built using Manifest V3.
- Allows quick URL scanning directly from the browser.
- Redirects users to the web application for detailed analysis.

Technology Stack

Frontend

- HTML
- CSS
- JavaScript

Backend

- Python
- FastAPI
- Uvicorn

APIs and Services

- VirusTotal API

Project Structure

tldext1.2/
│
├── backend_vt.py
├── index.html
├── manifest.json
├── popup.html
├── popup.js
├── content.js
├── background.js
├── assets/
└── README.md

Prerequisites

Install Python 3.10 or above.

Verify installation:

python --version

Installation

Clone the repository:

git clone https://github.com/fatimasidra606/preminitld.git

Move into the project folder:

cd preminitld

Install required dependencies:

pip install -r requirements.txt

Running the Backend

Open VS Code Terminal and execute:

python -m uvicorn backend_vt:app --reload

Expected output:

Uvicorn running on http://127.0.0.1:8000
Application startup complete.

Clearing Cache (Optional)

If changes are not reflected properly, remove Python cache:

Remove-Item -Recurse -Force __pycache__

Then restart the server:

python -m uvicorn backend_vt:app --reload

Running the Frontend

Open "index.html" in a browser.

OR

Use Live Server in VS Code:

1. Right-click "index.html"
2. Select "Open with Live Server"

Chrome Extension Setup

1. Open Google Chrome.
2. Navigate to:

chrome://extensions

3. Enable Developer Mode.
4. Click "Load Unpacked".
5. Select the extension folder.
6. The extension will be installed and ready for use.

Usage

1. Enter a URL into the input field.
2. Click Scan.
3. The system performs:
   - VirusTotal Analysis
   - SSL Verification
   - Domain Checks
   - Risk Assessment
4. View the generated security report.

Future Enhancements

- Additional threat intelligence integrations.
- Enhanced machine learning based detection.
- Expanded browser support.
- Advanced reporting dashboard.

Authors

Developed as a Cybersecurity Mini Project.

License

This project is developed for educational and academic purposes.
