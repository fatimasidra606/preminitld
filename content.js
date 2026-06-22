console.log("TVL content.js loaded on:", window.location.hostname);

chrome.runtime.sendMessage({ type: "getLastScan" }, (data) => {
  console.log("TVL got data:", JSON.stringify(data));
  
  if (!data) {
    console.log("TVL: no data, returning");
    return;
  }

  console.log("TVL verdict:", data.verdict);
  console.log("TVL data.url:", data.url);
  console.log("TVL data.domain:", data.domain);
  console.log("TVL currentHost:", window.location.hostname);

  // TEMPORARILY skip all checks — force show banner
  const color = "#ff3355";
  const wrapper = document.createElement("div");
  wrapper.id = "tvl-banner";
  wrapper.style.cssText = `
    position:fixed;top:0;left:0;right:0;z-index:999999;
    background:${color};color:#fff;
    padding:12px 20px;
    font-family:'Segoe UI',sans-serif;
    font-size:14px;font-weight:600;
    display:flex;align-items:center;
    justify-content:space-between;
    box-shadow:0 4px 20px rgba(0,0,0,0.4);
  `;
  wrapper.innerHTML = `🚨 THREATVLINK TEST BANNER — verdict: ${data.verdict} score: ${data.score}`;
  document.body.appendChild(wrapper);
  console.log("TVL: banner appended");
});