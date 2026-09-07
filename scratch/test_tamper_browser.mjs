import { spawn } from 'child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const tempProfile = mkdtempSync(join(tmpdir(), 'chrome-tamper-'));

const chrome = spawn(
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  [
    '--headless=new',
    '--remote-debugging-port=9222',
    `--user-data-dir=${tempProfile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--window-size=1280,1800',
  ],
  { stdio: 'ignore' }
);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function main() {
  let targetWsUrl = null;
  for (let i = 0; i < 20; i++) {
    await sleep(500);
    try {
      const res = await fetch('http://127.0.0.1:9222/json/new?http://127.0.0.1:5173', { method: 'PUT' });
      const tab = await res.json();
      if (tab && tab.webSocketDebuggerUrl) {
        targetWsUrl = tab.webSocketDebuggerUrl;
        break;
      }
    } catch (e) {
      try {
        const res = await fetch('http://127.0.0.1:9222/json');
        const tabs = await res.json();
        const pageTab = tabs.find((t) => t.type === 'page');
        if (pageTab && pageTab.webSocketDebuggerUrl) {
          targetWsUrl = pageTab.webSocketDebuggerUrl;
          break;
        }
      } catch (e2) {}
    }
  }

  if (!targetWsUrl) {
    console.error('Failed to connect to Chrome on 9222');
    chrome.kill();
    process.exit(1);
  }

  const ws = new WebSocket(targetWsUrl);
  let msgId = 1;
  const pending = new Map();

  function send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = msgId++;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  const networkResponses = [];
  const consoleLogs = [];

  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(msg.error);
      else resolve(msg.result);
      return;
    }

    if (msg.method === 'Runtime.consoleAPICalled') {
      const args = msg.params.args.map((a) => a.value || a.description).join(' ');
      consoleLogs.push(`[${msg.params.type}] ${args}`);
    } else if (msg.method === 'Network.responseReceived') {
      networkResponses.push({
        url: msg.params.response.url,
        status: msg.params.response.status,
      });
    }
  };

  await new Promise((resolve) => (ws.onopen = resolve));

  await send('Page.enable');
  await send('Runtime.enable');
  await send('DOM.enable');
  await send('Network.enable');

  console.log('Navigating to http://127.0.0.1:5173 ...');
  await send('Page.navigate', { url: 'http://127.0.0.1:5173' });
  await sleep(3000);

  // 1. Click Operations Tab
  console.log('Clicking Engine Operations tab...');
  await send('Runtime.evaluate', {
    expression: `
      (() => {
        const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Engine Operations'));
        if (btn) btn.click();
      })()
    `,
  });
  await sleep(1500);

  // 2. Click Tamper Analysis Tab
  console.log('Clicking Tamper Analysis tab...');
  const tabClickResult = await send('Runtime.evaluate', {
    expression: `
      (() => {
        const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Tamper Analysis'));
        if (btn) {
          btn.click();
          return 'Found and clicked: ' + btn.textContent.trim();
        }
        return 'Tamper Analysis tab button NOT found';
      })()
    `,
    returnByValue: true,
  });
  console.log('Tab switch result:', tabClickResult.result.value);
  await sleep(1500);

  // 3. Upload test image via DOM.setFileInputFiles
  console.log('Uploading test_sample_tampered.jpg...');
  const doc = await send('DOM.getDocument');
  const fileInputNode = await send('DOM.querySelector', {
    nodeId: doc.root.nodeId,
    selector: 'input[type="file"][accept*=".png"]',
  });

  const testImgPath = 'C:\\Users\\HP\\OneDrive\\Desktop\\FORENSICVAULT\\storage\\tamper_analysis\\test_sample_tampered.jpg';
  await send('DOM.setFileInputFiles', {
    files: [testImgPath],
    nodeId: fileInputNode.nodeId,
  });
  await sleep(1500);

  // Check upload state in DOM
  const uploadState = await send('Runtime.evaluate', {
    expression: `
      JSON.stringify({
        hasFileName: document.body.innerText.includes('test_sample_tampered.jpg'),
        analyzeBtnEnabled: !Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Analyze Image for Tampering'))?.disabled
      })
    `,
    returnByValue: true,
  });
  console.log('Upload state in UI:', uploadState.result.value);

  // 4. Click "Analyze Image for Tampering"
  console.log('Clicking Analyze Image for Tampering button...');
  await send('Runtime.evaluate', {
    expression: `
      (() => {
        const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Analyze Image for Tampering'));
        if (btn) btn.click();
      })()
    `,
  });

  // Wait for the analysis request and image to load
  console.log('Waiting for analysis and image render...');
  await sleep(4000);

  // 5. Inspect UI Results and Image Rendering
  const resultsEvaluation = await send('Runtime.evaluate', {
    expression: `
      (() => {
        const images = Array.from(document.querySelectorAll('img')).map(img => ({
          alt: img.alt,
          src: img.src,
          naturalWidth: img.naturalWidth,
          naturalHeight: img.naturalHeight,
          complete: img.complete,
          renderedWidth: img.width,
          renderedHeight: img.height
        }));

        const body = document.body.innerText;
        const hasAnomaliesBadge = body.includes('ANOMALIES DETECTED');
        const hasSoftwareFlag = body.includes('Adobe Photoshop CC 2024');
        const hasTimestampFlag = body.includes('Timestamp inconsistency detected');
        const hasMaxDiff = body.includes('Peak Error') || body.includes('Max Pixel Difference');
        const hasMeanDiff = body.includes('Average Error') || body.includes('Mean Pixel Difference');

        return JSON.stringify({
          hasAnomaliesBadge,
          hasSoftwareFlag,
          hasTimestampFlag,
          hasMaxDiff,
          hasMeanDiff,
          images
        }, null, 2);
      })()
    `,
    returnByValue: true,
  });

  console.log('\n--- BROWSER DOM EVALUATION RESULT ---');
  console.log(resultsEvaluation.result.value);

  // 6. Capture Full Screenshot
  const screenshot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
  const screenshotPath = 'C:\\Users\\HP\\OneDrive\\Desktop\\FORENSICVAULT\\storage\\tamper_analysis\\browser_tamper_screenshot.png';
  writeFileSync(screenshotPath, Buffer.from(screenshot.data, 'base64'));
  console.log('\nScreenshot successfully captured and saved at:', screenshotPath);

  // Print network calls related to tamper
  console.log('\n--- NETWORK CALLS TRIGGERED ---');
  for (const res of networkResponses) {
    if (res.url.includes('tamper') || res.url.includes('operations')) {
      console.log(`  ${res.status} ${res.url}`);
    }
  }

  ws.close();
  chrome.kill();
  try {
    rmSync(tempProfile, { recursive: true, force: true });
  } catch (e) {}
}

main().catch((err) => {
  console.error('Test execution error:', err);
  chrome.kill();
  try {
    rmSync(tempProfile, { recursive: true, force: true });
  } catch (e) {}
  process.exit(1);
});
