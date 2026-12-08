const FIELD_SELECTOR = [
  'textarea',
  'input[type="text"]',
  'input[type="email"]',
  'input[type="search"]',
  'input[type="tel"]',
  'input:not([type])',
  '[contenteditable="true"]',
  '[contenteditable="plaintext-only"]',
  '[role="textbox"]',
  '[role="searchbox"]',
  '.CodeMirror textarea',
  '.CodeMirror-line',
  '.cm-content',
  '.monaco-editor textarea',
  '.monaco-mouse-cursor-text',
  'div[spellcheck="true"]',
  'div[spellcheck="false"]'
].join(', ');

const customPatternsKey = 'customPatterns';
const warningMap = new WeakMap();
const protectedForms = new WeakSet();
const lastScannedValues = new WeakMap();
const pendingScans = new WeakMap();
const pendingSubmissions = new WeakSet();

function getCustomPatterns() {
  return new Promise((resolve) => {
    chrome.storage.local.get([customPatternsKey], (data) => {
      const list = Array.isArray(data[customPatternsKey]) ? data[customPatternsKey] : [];
      resolve(list);
    });
  });
}

function getFieldText(field) {
  if (!field) return '';

  if (field.isContentEditable || field.getAttribute('role') === 'textbox' || field.getAttribute('role') === 'searchbox') {
    return field.textContent || '';
  }

  if (field.closest('.CodeMirror') || field.closest('.cm-editor') || field.closest('.monaco-editor')) {
    return field.value || field.textContent || '';
  }

  return field.value || '';
}

function setFieldText(field, value) {
  if (!field) return;

  if (field.isContentEditable || field.getAttribute('role') === 'textbox' || field.getAttribute('role') === 'searchbox') {
    field.textContent = value || '';
    return;
  }

  if (field.closest('.CodeMirror') || field.closest('.cm-editor') || field.closest('.monaco-editor')) {
    field.value = value || '';
    return;
  }

  field.value = value || '';
}

function setRiskState(field, risk) {
  if (!field) return;

  field.dataset.shieldstackRisk = risk || 'SAFE';
  const isCritical = risk === 'CRITICAL';
  const isHigh = risk === 'HIGH';
  const isMedium = risk === 'MEDIUM';
  const isDanger = isCritical || isHigh || isMedium;

  field.style.border = isCritical
    ? '2px solid #ff0055'
    : isHigh
    ? '2px solid #ff5f7f'
    : isMedium
    ? '2px solid #ffb700'
    : '2px solid #00f0ff';

  field.style.boxShadow = isCritical
    ? '0 0 0 2px rgba(255,0,85,0.35)'
    : isHigh
    ? '0 0 0 2px rgba(255,95,127,0.25)'
    : isMedium
    ? '0 0 0 2px rgba(255,183,0,0.25)'
    : '0 0 0 2px rgba(0,240,255,0.18)';

  const existing = warningMap.get(field);
  if (existing) {
    existing.remove();
  }

  if (isDanger) {
    const badge = document.createElement('div');
    badge.textContent = isCritical
      ? 'ShieldStack: Critical Threat Blocked'
      : isHigh
      ? 'ShieldStack: High Risk Blocked'
      : 'ShieldStack: Sensitive PII Redacted';
    badge.style.position = 'absolute';
    badge.style.top = '-8px';
    badge.style.right = '8px';
    badge.style.background = isCritical ? '#ff0055' : isHigh ? '#ff5f7f' : '#ffb700';
    badge.style.color = '#ffffff';
    badge.style.fontSize = '10px';
    badge.style.padding = '4px 8px';
    badge.style.borderRadius = '999px';
    badge.style.fontWeight = '700';
    badge.style.zIndex = '99999';
    badge.style.pointerEvents = 'none';

    const wrapper = field.closest('div, form, label, section, article') || field;
    if (wrapper && wrapper !== field) {
      wrapper.style.position = wrapper.style.position || 'relative';
      wrapper.appendChild(badge);
      warningMap.set(field, badge);
    }
  }
}

async function scanText(text) {
  const customPatterns = await getCustomPatterns();

  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({
      type: 'scanText',
      text,
      customPatterns
    }, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }

      if (!response || !response.ok) {
        if (response && response.deactivated) {
          resolve({ risk: 'SAFE', action: 'ALLOW' });
          return;
        }
        reject(new Error(response?.error || 'Scan failed'));
        return;
      }

      resolve(response.result);
    });
  });
}

async function handleField(field) {
  const pending = pendingScans.get(field);
  if (pending) return pending;

  const scanPromise = (async () => {
    const text = getFieldText(field);
    if (!text || !text.trim()) {
      setRiskState(field, 'LOW');
      field.removeAttribute('data-shieldstack-risk');
      lastScannedValues.set(field, text);
      return true;
    }

    try {
      const result = await scanText(text);
      if (getFieldText(field) !== text) return false;

      const risk = result?.risk || 'LOW';
      const sanitized = result?.action === 'SANITIZE'
        && typeof result.sanitized_prompt === 'string'
        && result.sanitized_prompt !== text;
      setRiskState(field, sanitized ? 'MEDIUM' : risk);

      if (result?.sanitized_prompt && result.sanitized_prompt !== text) {
        setFieldText(field, result.sanitized_prompt);
        field.dispatchEvent(new Event('input', { bubbles: true }));
      }

      if (sanitized) {
        field.dataset.shieldstackRisk = 'SANITIZED';
        field.dataset.shieldstackSanitized = 'true';
        field.setAttribute('data-shieldstack-risk', 'SANITIZED');
      } else if (risk === 'HIGH' || risk === 'MEDIUM') {
        field.dataset.shieldstackSanitized = 'false';
        field.setAttribute('data-shieldstack-risk', risk);
      } else {
        field.dataset.shieldstackSanitized = 'false';
        field.removeAttribute('data-shieldstack-risk');
      }

      lastScannedValues.set(field, getFieldText(field));
      return true;
    } catch (error) {
      console.warn('ShieldStack scan failed:', error.message);
      return false;
    }
  })();

  pendingScans.set(field, scanPromise);
  try {
    return await scanPromise;
  } finally {
    pendingScans.delete(field);
  }
}

function attachFieldProtection(field) {
  if (!field || field.dataset.shieldstackAttached === 'true') return;

  const scheduleScan = () => {
    const value = getFieldText(field);
    if (!value || !value.trim()) {
      setRiskState(field, 'LOW');
      field.removeAttribute('data-shieldstack-risk');
      lastScannedValues.set(field, value);
      return;
    }

    window.clearTimeout(field._shieldTimer);
    field._shieldTimer = window.setTimeout(() => handleField(field), 250);
  };

  field.addEventListener('input', scheduleScan, true);
  field.addEventListener('paste', scheduleScan, true);
  field.addEventListener('change', scheduleScan, true);
  field.addEventListener('blur', scheduleScan, true);
  field.addEventListener('beforeinput', scheduleScan, true);
  field.dataset.shieldstackAttached = 'true';
}

function protectForms() {
  const fields = document.querySelectorAll(FIELD_SELECTOR);
  fields.forEach((field) => attachFieldProtection(field));

  document.querySelectorAll('form').forEach((form) => {
    if (protectedForms.has(form)) return;
    form.addEventListener('submit', (event) => {
      const fieldsInForm = [...form.querySelectorAll(FIELD_SELECTOR)];
      const suspicious = fieldsInForm.filter((field) => {
        const risk = field.dataset.shieldstackRisk || field.getAttribute('data-shieldstack-risk');
        return risk === 'CRITICAL' || risk === 'HIGH' || risk === 'MEDIUM';
      });

      if (suspicious.length > 0) {
        event.preventDefault();
        event.stopImmediatePropagation();
        alert('ShieldStack blocked this submission because a scan found potentially unsafe content.');
        return;
      }

      const unscannedFields = fieldsInForm.filter((field) => {
        const text = getFieldText(field);
        return text.trim() && lastScannedValues.get(field) !== text;
      });
      if (unscannedFields.length === 0) return;

      event.preventDefault();
      event.stopImmediatePropagation();
      if (pendingSubmissions.has(form)) return;
      pendingSubmissions.add(form);

      Promise.all(unscannedFields.map((field) => handleField(field)))
        .then((results) => {
          if (!results.every(Boolean)) {
            alert('ShieldStack could not verify this text. The form was not submitted; retry the scan.');
            return;
          }

          const blocked = fieldsInForm.some((field) => {
            const risk = field.dataset.shieldstackRisk || field.getAttribute('data-shieldstack-risk');
            return risk === 'CRITICAL' || risk === 'HIGH' || risk === 'MEDIUM';
          });
          if (blocked) {
            alert('ShieldStack blocked this submission because a scan found potentially unsafe content.');
          } else if (unscannedFields.some((field) => field.dataset.shieldstackSanitized === 'true')) {
            alert('Sensitive values were replaced with redaction markers. Review the text, then submit again.');
          } else {
            alert('ShieldStack scanned the text. Review it, then submit again to continue.');
          }
        })
        .finally(() => pendingSubmissions.delete(form));
    }, true);
    protectedForms.add(form);
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    protectForms();
    const observer = new MutationObserver(() => protectForms());
    observer.observe(document.body || document.documentElement, {
      childList: true,
      subtree: true
    });
  }, { once: true });
} else {
  protectForms();
  const observer = new MutationObserver(() => protectForms());
  observer.observe(document.body || document.documentElement, {
    childList: true,
    subtree: true
  });
}
