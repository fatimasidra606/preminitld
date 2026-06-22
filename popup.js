const WEBAPP = "http://127.0.0.1:8000/report";
const BACKEND = "http://127.0.0.1:8000/scan";

function getVerdictClass(verdict) {
  if (verdict === "SAFE") return "safe";
  if (verdict === "SUSPICIOUS") return "suspicious";
  return "malicious";
}

function showScanning() {
  document.getElementById("root").innerHTML = `
    <div class="scanning">
      <div class="scan-txt">⟳ SCANNING CURRENT PAGE...</div>
    </div>
  `;
}

function showError() {
  document.getElementById("root").innerHTML = `
    <div class="error">
      <div class="err-txt">
        ⚠ BACKEND OFFLINE<br><br>
        Run this in terminal:<br>
        python -m uvicorn backend_vt:app --reload
      </div>
    </div>
  `;
}

function showResult(data) {
  const cls = getVerdictClass(data.verdict);
  document.getElementById("root").innerHTML = `
    <div class="${cls}">
      <div class="topbar"></div>
      <div class="result">
        <div class="verdict-row">
          <div class="verdict-word">${data.verdict}</div>
          <div class="score-circle">
            <div class="score-num">${data.score}</div>
            <div class="score-lbl">SAFETY</div>
          </div>
        </div>
        <div class="info-box">
          <div class="info-row">
            <span class="info-key">DOMAIN</span>
            <span class="info-val">${data.domain}</span>
          </div>
          <div class="info-row">
            <span class="info-key">IP ADDRESS</span>
            <span class="info-val">${data.ip}</span>
          </div>
          <div class="info-row">
            <span class="info-key">COUNTRY</span>
            <span class="info-val">${data.country}</span>
          </div>
          <div class="info-row">
            <span class="info-key">TLS ISSUER</span>
            <span class="info-val">${data.tls}</span>
          </div>
          <div class="info-row">
            <span class="info-key">SCANNED AT</span>
            <span class="info-val">${data.time}</span>
          </div>
        </div>
        <button class="btn-full" id="fullreport">
          🔍 VIEW FULL REPORT
        </button>
      </div>
    </div>
  `;

  document.getElementById("fullreport").addEventListener("click", () => {
    chrome.tabs.create({ url: `${WEBAPP}?url=${encodeURIComponent(data.url)}` });
  });
}

// Main — scan current tab directly
showScanning();

chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
  const tab = tabs[0];
  if (!tab || !tab.url || tab.url.startsWith("chrome")) {
    showError();
    return;
  }

  try {
    const res = await fetch(`${BACKEND}?domain=${encodeURIComponent(tab.url)}`);
    const data = await res.json();

    const scoreStr = data["Verdict (Readable)"]?.["Score (0-100 Safety Rating)"] || "50 / 100";
    const score = parseInt(scoreStr);

    let currentHost = "";
    try { currentHost = new URL(tab.url).hostname; } catch(e) {}

    let verdict = "SAFE";
    if (score <= 30) verdict = "MALICIOUS";
    else if (score <= 60) verdict = "SUSPICIOUS";

    showResult({
      url: tab.url,
      score: score,
      verdict: verdict,
      domain: data["Domain"] || tab.url,
      ip: data["IP Address"] || "N/A",
      country: data["Country"] || "N/A",
      tls: data["TLS Issuer"] || "N/A",
      time: new Date().toLocaleTimeString()
    });

  } catch (err) {
    showError();
  }
});