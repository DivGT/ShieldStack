/**
 * ShieldStack Guard v2.0 - Background Service Worker
 * Manages extension lifecycle, automatic backend startup via Native Messaging,
 * health probes, and scanning requests.
 */

const BACKEND_URL = 'http://127.0.0.1:5000';
const HEALTH_URL = `${BACKEND_URL}/health`;
const NATIVE_HOST_NAME = 'com.shieldstack.guard';
const STARTUP_TIMEOUT_MS = 10000;
const POLL_INTERVAL_MS = 250;
const API_ENDPOINTS = new Map([
  ['/health', new Set(['GET'])],
  ['/scan', new Set(['POST'])],
  ['/rules', new Set(['GET'])],
  ['/user-blocklist', new Set(['GET', 'POST'])],
  ['/stats', new Set(['GET'])],
  ['/audit-logs', new Set(['GET', 'DELETE'])]
]);

let backendStartingPromise = null;
let lastKnownStatus = { running: false, ready: false, lastChecked: 0 };

/**
 * Sends a message to the native messaging host.
 */
function sendNativeMessage(commandPayload) {
  return new Promise((resolve, reject) => {
    try {
      if (typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.sendNativeMessage) {
        return reject(new Error('Chrome native messaging API is not available'));
      }

      chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, commandPayload, (response) => {
        if (chrome.runtime.lastError) {
          const errMsg = chrome.runtime.lastError.message || 'Native host communication failed';
          reject(new Error(errMsg));
        } else {
          resolve(response || {});
        }
      });
    } catch (e) {
      reject(e);
    }
  });
}

function validateCustomPatterns(value) {
  if (!Array.isArray(value) || value.length > 100) {
    throw new Error('Custom rules must be an array of at most 100 phrases');
  }

  const patterns = value.map((pattern) => {
    if (typeof pattern !== 'string' || pattern.length > 120) {
      throw new Error('Each custom rule must be a string of at most 120 characters');
    }
    return pattern.trim().replace(/\s+/g, ' ').toLowerCase();
  }).filter(Boolean);

  return [...new Set(patterns)];
}

/**
 * Performs a fast HTTP probe to the /health endpoint.
 */
async function probeHealth(timeoutMs = 1000) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const resp = await fetch(HEALTH_URL, {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      signal: controller.signal
    });
    if (!resp.ok) {
      lastKnownStatus = { running: false, ready: false, lastChecked: Date.now() };
      return { ok: false, ready: false, error: `HTTP ${resp.status}` };
    }

    const data = await resp.json();
    const isReady = data && data.project === 'ShieldStack Guard' && data.status === 'healthy' && data.ready === true;
    lastKnownStatus = {
      running: true,
      ready: Boolean(isReady),
      data,
      lastChecked: Date.now()
    };
    return { ok: true, ready: isReady, data };
  } catch (err) {
    lastKnownStatus = { running: false, ready: false, error: err.message, lastChecked: Date.now() };
    return { ok: false, ready: false, error: err.message };
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Idempotently ensures the ShieldStack backend is running and ready.
 * Reuses existing running instances; deduplicates concurrent startup requests.
 */
async function ensureBackendRunning() {
  // 1. Probe if backend is already online and ready
  const currentHealth = await probeHealth(800);
  if (currentHealth.ok && currentHealth.ready) {
    return {
      ok: true,
      status: 'already_running',
      data: currentHealth.data
    };
  }

  // 2. If a startup is already in progress, await the existing promise (Idempotent!)
  if (backendStartingPromise) {
    return backendStartingPromise;
  }

  // 3. Initiate startup via Native Messaging Host
  backendStartingPromise = (async () => {
    try {
      console.log('[ShieldStack] Backend offline. Requesting startup via native host...');
      let nativeResult;
      try {
        nativeResult = await sendNativeMessage({ command: 'start' });
      } catch (nativeErr) {
        throw new Error(
          `Native host error: ${nativeErr.message}. ` +
          `Please run install_host.bat in backend/native_host to register the host.`
        );
      }

      if (!nativeResult || !nativeResult.success) {
        const errType = nativeResult?.error || 'STARTUP_ERROR';
        const errMsg = nativeResult?.message || 'Failed to start backend.';
        throw new Error(`[${errType}] ${errMsg}`);
      }

      // If native host reported already running or started, poll /health until ready
      const t0 = Date.now();
      while (Date.now() - t0 < STARTUP_TIMEOUT_MS) {
        const health = await probeHealth(600);
        if (health.ok && health.ready) {
          console.log(`[ShieldStack] Backend verified healthy and ready in ${Date.now() - t0}ms`);
          return {
            ok: true,
            status: nativeResult.status || 'started',
            data: health.data,
            startupTimeMs: Date.now() - t0
          };
        }
        await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
      }

      throw new Error(`Backend started (PID ${nativeResult.pid || '?'}) but timed out waiting for readiness check.`);
    } finally {
      backendStartingPromise = null;
    }
  })();

  return backendStartingPromise;
}

/**
 * Requests backend shutdown via native host.
 */
async function stopBackend() {
  try {
    const res = await sendNativeMessage({ command: 'stop' });
    lastKnownStatus = { running: false, ready: false, lastChecked: Date.now() };
    return { ok: true, ...res };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

/**
 * Scans text using the backend server.
 */
async function scanTextWithBackend(prompt, customPatterns = []) {
  if (typeof prompt !== 'string' || !prompt.trim() || prompt.length > 12000) {
    throw new Error('Text must contain 1 to 12,000 characters');
  }
  const validatedPatterns = validateCustomPatterns(customPatterns);

  // Ensure backend is running and ready before sending scan request
  await ensureBackendRunning();

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 8000);
  let response;
  try {
    response = await fetch(`${BACKEND_URL}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        prompt,
        custom_patterns: validatedPatterns
      }),
      signal: controller.signal
    });
  } catch (error) {
    if (error.name === 'AbortError') {
      throw new Error('Backend scan timed out after 8 seconds');
    }
    throw new Error(`Backend scan request failed: ${error.message}`);
  } finally {
    clearTimeout(timeoutId);
  }

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({ error: 'Scan failed' }));
    throw new Error(errorData.error || `HTTP ${response.status}: Scan failed`);
  }

  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error('Backend returned an invalid JSON response');
  }
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    throw new Error('Backend returned an unexpected response');
  }
  return result;
}

async function requestBackend(path, method = 'GET', body) {
  const allowedMethods = API_ENDPOINTS.get(path);
  if (!allowedMethods || !allowedMethods.has(method)) {
    throw new Error('Backend endpoint or method is not allowed');
  }

  if (method === 'POST' && path === '/scan') {
    if (!body || typeof body !== 'object' || Array.isArray(body)
      || typeof body.prompt !== 'string' || !body.prompt.trim()
      || body.prompt.length > 12000) {
      throw new Error('Scan request must include text of 1 to 12,000 characters');
    }
    body = {
      prompt: body.prompt,
      custom_patterns: validateCustomPatterns(body.custom_patterns || [])
    };
  } else if (method === 'POST' && path === '/user-blocklist') {
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw new Error('Blocklist request must be a JSON object');
    }
    body = {
      custom_patterns: validateCustomPatterns(body.custom_patterns || [])
    };
  }

  await ensureBackendRunning();
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 8000);
  let response;
  try {
    response = await fetch(`${BACKEND_URL}${path}`, {
      method,
      headers: method === 'POST' ? { 'Content-Type': 'application/json' } : {},
      body: method === 'POST' ? JSON.stringify(body) : undefined,
      signal: controller.signal
    });
  } catch (error) {
    if (error.name === 'AbortError') {
      throw new Error('Backend request timed out after 8 seconds');
    }
    throw new Error(`Backend request failed: ${error.message}`);
  } finally {
    clearTimeout(timeoutId);
  }

  let data;
  try {
    data = await response.json();
  } catch {
    throw new Error('Backend returned an invalid JSON response');
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('Backend returned an unexpected response');
  }
  if (!response.ok) {
    throw new Error(data.error || `Backend returned HTTP ${response.status}`);
  }
  return data;
}

/**
 * Message handler for extension components (popup and content script).
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== 'object' || typeof message.type !== 'string') return false;

  // 1. Ensure Backend is Running
  if (message.type === 'ensureBackend') {
    ensureBackendRunning()
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  // 2. Get Backend Status
  if (message.type === 'getBackendStatus') {
    probeHealth(800)
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (message.type === 'backendRequest') {
    if (sender.id !== chrome.runtime.id) {
      sendResponse({ ok: false, error: 'Request must come from ShieldStack extension UI' });
      return false;
    }
    requestBackend(message.path, message.method || 'GET', message.body)
      .then((data) => sendResponse({ ok: true, data }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  // 3. Stop Backend
  if (message.type === 'stopBackend') {
    stopBackend()
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  // 4. Get System Diagnostics
  if (message.type === 'getDiagnostics') {
    sendNativeMessage({ command: 'diagnostics' })
      .then((diag) => sendResponse({ ok: true, diagnostics: diag }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  // 5. Scan Text (from content script or popup)
  if (message.type === 'scanText') {
    if (typeof message.text !== 'string' || !message.text.trim() || message.text.length > 12000) {
      sendResponse({ ok: false, error: 'Text must contain 1 to 12,000 characters' });
      return false;
    }
    let customPatterns;
    try {
      customPatterns = validateCustomPatterns(message.customPatterns || []);
    } catch (error) {
      sendResponse({ ok: false, error: error.message });
      return false;
    }

    // Check if extension protection is enabled
    chrome.storage.local.get(['shieldstackActive'], (storage) => {
      if (storage.shieldstackActive === false) {
        sendResponse({ ok: false, deactivated: true, error: 'ShieldStack Guard is currently deactivated.' });
        return;
      }

      scanTextWithBackend(message.text, customPatterns)
        .then((result) => sendResponse({ ok: true, result }))
        .catch((error) => sendResponse({ ok: false, error: error.message }));
    });
    return true;
  }

  // 6. Custom Patterns Storage
  if (message.type === 'savePatterns') {
    let customPatterns;
    try {
      customPatterns = validateCustomPatterns(message.customPatterns || []);
    } catch (error) {
      sendResponse({ ok: false, error: error.message });
      return false;
    }
    chrome.storage.local.set({ customPatterns }, () => {
      sendResponse({ ok: true });
    });
    return true;
  }

  if (message.type === 'getPatterns') {
    chrome.storage.local.get(['customPatterns'], (data) => {
      sendResponse({ ok: true, customPatterns: data.customPatterns || [] });
    });
    return true;
  }

  // 7. Protection State Toggle
  if (message.type === 'setProtectionState') {
    const isActive = Boolean(message.active);
    chrome.storage.local.set({ shieldstackActive: isActive }, () => {
      if (!isActive && message.stopBackendIfInactive) {
        stopBackend();
      }
      sendResponse({ ok: true, active: isActive });
    });
    return true;
  }

  if (message.type === 'getProtectionState') {
    chrome.storage.local.get(['shieldstackActive'], (data) => {
      const active = data.shieldstackActive !== false; // Default is true
      sendResponse({ ok: true, active });
    });
    return true;
  }

  return false;
});
