const BACKEND = "http://127.0.0.1:8000/scan";
const WEBAPP = "http://127.0.0.1:8000/report";

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;
  if (!tab.url) return;
  if (!tab.url.startsWith("http://") && !tab.url.startsWith("https://")) return;
  if (tab.url.includes("127.0.0.1")) return;
  if (tab.url.includes("localhost")) return;
  if (tab.url.includes("chrome-extension")) return;

  try {
    const res = await fetch(`${BACKEND}?domain=${encodeURIComponent(tab.url)}`);
    const data = await res.json();

    const scoreRaw = data["Verdict (Readable)"]?.["Score (0-100 Safety Rating)"] ?? "50 / 100";
    const score = typeof scoreRaw === "number" ? scoreRaw : parseInt(String(scoreRaw));

    let verdict = "SAFE";
    if (score <= 30) verdict = "MALICIOUS";
    else if (score <= 60) verdict = "SUSPICIOUS";

    chrome.storage.local.set({
      lastScan: {
        url: tab.url,
        score: score,
        verdict: verdict,
        domain: data["Domain"] || tab.url,
        ip: data["IP Address"] || "N/A",
        country: data["Country"] || "N/A",
        tls: data["TLS Issuer"] || "N/A",
        time: new Date().toLocaleTimeString()
      }
    });

    const color = verdict === "SAFE" ? "#00e5a0" : verdict === "SUSPICIOUS" ? "#ffb830" : "#ff3355";
    const text = verdict === "SAFE" ? "✓" : "!";
    chrome.action.setBadgeText({ text, tabId });
    chrome.action.setBadgeBackgroundColor({ color, tabId });

  } catch (err) {
    chrome.action.setBadgeText({ text: "?", tabId });
    chrome.action.setBadgeBackgroundColor({ color: "#4a7a9b", tabId });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "getLastScan") {
    chrome.storage.local.get("lastScan", (result) => {
      sendResponse(result.lastScan || null);
    });
    return true;
  }

  if (message.type === "openTab" && message.url) {
    chrome.tabs.create({ url: message.url });
  }
});