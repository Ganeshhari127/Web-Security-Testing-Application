// ═══════════════════════════════════════════════════════════
//  WebScanner Pro — Frontend JS
//  Handles: tab switching, OTP flow, scan polling
// ═══════════════════════════════════════════════════════════

// ── Tab Switching ───────────────────────────────────────────
function switchTab(tabId) {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === tabId);
  });
  document.querySelectorAll('.tab-content').forEach(pane => {
    pane.classList.toggle('active', pane.id === tabId);
  });
}

// ── Flash auto-dismiss ──────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.flash').forEach(el => {
    el.addEventListener('click', () => el.remove());
    setTimeout(() => { if (el.parentNode) el.remove(); }, 6000);
  });
  // Default tab (if not set by caller's script)
  if (!document.querySelector('.tab-content.active')) {
    const first = document.querySelector('.tab-btn');
    if (first) switchTab(first.dataset.tab);
  }
});

// ═══════════════════════════════════════════════════════════
//  OTP Flow
// ═══════════════════════════════════════════════════════════
function setPhoneMsg(text, type) {
  const el = document.getElementById('phone-msg');
  if (!el) return;
  el.textContent  = text;
  el.className    = 'phone-msg ' + (type || '');
}

function sendOtp() {
  const phone = (document.getElementById('phone-input')?.value || '').trim();
  if (!phone || phone.length < 7) {
    setPhoneMsg('Enter a valid phone number.', 'error');
    return;
  }

  const btn = document.getElementById('send-otp-btn');
  btn.disabled    = true;
  btn.textContent = 'Sending…';

  fetch('/send-otp', {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify({ phone }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.success) {
      setPhoneMsg(data.message, 'success');

      // Show dev OTP box
      if (data.dev_otp) {
        const box = document.getElementById('dev-otp-box');
        if (box) {
          box.style.display = 'block';
          box.textContent   = `🔐 Dev OTP: ${data.dev_otp}`;
        }
        // Auto-fill digit boxes for dev convenience
        fillOtpBoxes(data.dev_otp);
      }

      // Show OTP section
      const sec = document.getElementById('otp-section');
      if (sec) sec.style.display = 'block';

      // Countdown resend
      let seconds  = 60;
      btn.textContent = `Resend OTP (${seconds}s)`;
      const t = setInterval(() => {
        seconds--;
        btn.textContent = `Resend OTP (${seconds}s)`;
        if (seconds <= 0) {
          clearInterval(t);
          btn.disabled    = false;
          btn.textContent = 'Resend OTP';
        }
      }, 1000);
    } else {
      setPhoneMsg(data.message, 'error');
      btn.disabled    = false;
      btn.textContent = 'Send OTP';
    }
  })
  .catch(() => {
    setPhoneMsg('Network error — please try again.', 'error');
    btn.disabled    = false;
    btn.textContent = 'Send OTP';
  });
}

function fillOtpBoxes(otpStr) {
  const boxes = document.querySelectorAll('.otp-digit');
  [...otpStr.slice(0, 6)].forEach((ch, i) => {
    if (boxes[i]) boxes[i].value = ch;
  });
}

function getOtpValue() {
  const boxes = document.querySelectorAll('.otp-digit');
  if (boxes.length) return [...boxes].map(b => b.value).join('');
  const hidden = document.getElementById('otp-input');
  return hidden ? hidden.value.trim() : '';
}

function verifyOtp() {
  const phone = (document.getElementById('phone-input')?.value || '').trim();
  const otp   = getOtpValue().trim();

  if (!otp || otp.length !== 6) {
    setPhoneMsg('Enter all 6 digits of the OTP.', 'error');
    return;
  }

  const btn = document.getElementById('verify-otp-btn');
  btn.disabled    = true;
  btn.textContent = 'Verifying…';

  fetch('/verify-otp', {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify({ phone, otp }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.success) {
      setPhoneMsg('✓ Verified! Redirecting…', 'success');
      window.location.href = data.redirect;
    } else {
      setPhoneMsg(data.message, 'error');
      btn.disabled    = false;
      btn.textContent = 'Verify & Login';
      // Clear boxes on wrong OTP
      document.querySelectorAll('.otp-digit').forEach(b => b.value = '');
      document.querySelector('.otp-digit')?.focus();
    }
  })
  .catch(() => {
    setPhoneMsg('Network error — please try again.', 'error');
    btn.disabled    = false;
    btn.textContent = 'Verify & Login';
  });
}

// ═══════════════════════════════════════════════════════════
//  Scan Progress Polling
// ═══════════════════════════════════════════════════════════
let _pollInterval = null;
let _pollScanId   = null;
let _fakeProgress = 8;   // start at 8%

function startPolling(scanId) {
  _pollScanId = scanId;
  setToolStatus('all', 'running');
  updateProgressBar(_fakeProgress, 'Initializing…');
  _pollInterval = setInterval(_checkStatus, 3500);
  setTimeout(_checkStatus, 500);  // immediate first check
}

function _checkStatus() {
  fetch(`/scan-status/${_pollScanId}`)
    .then(r => r.json())
    .then(data => {
      if (data.status === 'completed') {
        clearInterval(_pollInterval);
        updateProgressBar(100, 'Scan complete! ✓');
        setToolStatus('done', null, data.results);
        showResultsPreview(data.results);
      } else if (data.status === 'failed') {
        clearInterval(_pollInterval);
        updateProgressBar(100, 'Scan failed ✗');
        setToolStatus('error');
      } else {
        // Still running — animate progress
        _fakeProgress = Math.min(_fakeProgress + Math.random() * 7, 92);
        updateProgressBar(_fakeProgress, `Scanning… ${Math.floor(_fakeProgress)}%`);
      }
    })
    .catch(console.error);
}

function updateProgressBar(pct, label) {
  const bar = document.getElementById('scan-progress-bar');
  const lbl = document.getElementById('progress-label');
  if (bar) bar.style.width = `${pct}%`;
  if (lbl) lbl.textContent = label || '';
}

const TOOL_ORDER = ['nmap', 'whatweb', 'nikto', 'gobuster', 'owasp_zap'];

function setToolStatus(state, _unused, results) {
  document.querySelectorAll('.scan-status-item').forEach((item, i) => {
    const dot     = item.querySelector('.status-dot');
    const statusEl= item.querySelector('.tool-status');
    const tool    = item.dataset.tool;

    if (state === 'running') {
      setTimeout(() => {
        if (dot)      dot.className    = 'status-dot running';
        if (statusEl) statusEl.textContent = 'Scanning in parallel…';
      }, i * 300);
    } else if (state === 'done' && results) {
      const d = results.tools?.[tool];
      if (!d) return;
      if (d.status === 'not_installed') {
        dot.className    = 'status-dot error';
        statusEl.textContent = '❌ Not installed';
      } else if (d.status === 'timeout') {
        dot.className    = 'status-dot error';
        statusEl.textContent = '⏱️ Timed out';
      } else if (d.status === 'info') {
        dot.className    = 'status-dot done';
        statusEl.textContent = 'ℹ️ Info available';
      } else {
        dot.className    = 'status-dot done';
        statusEl.textContent = '✅ Completed';
      }
    } else {
      if (dot)      dot.className    = 'status-dot error';
      if (statusEl) statusEl.textContent = '❌ Failed';
    }
  });
}

function showResultsPreview(results) {
  const container = document.getElementById('results-container');
  if (!container || !results?.tools) return;
  container.style.display = 'block';

  const meta = {
    nmap:      { icon: '🔍', label: 'Nmap' },
    whatweb:   { icon: '🌐', label: 'WhatWeb' },
    nikto:     { icon: '🛡️', label: 'Nikto' },
    gobuster:  { icon: '📁', label: 'Gobuster' },
    owasp_zap: { icon: '⚡', label: 'OWASP ZAP' },
  };

  const statusClass = s =>
    s === 'completed'     ? 'badge-success' :
    s === 'not_installed' ? 'badge-danger'  :
    s === 'timeout'       ? 'badge-warning' :
    s === 'info'          ? 'badge-info'    : 'badge-warning';

  const statusLabel = s =>
    s === 'completed'     ? '✅ Completed' :
    s === 'not_installed' ? '❌ Not Installed' :
    s === 'timeout'       ? '⏱️ Timed Out' :
    s === 'info'          ? 'ℹ️ Info'  : '⚠️ ' + s;

  let html = '';
  for (const [key, data] of Object.entries(results.tools)) {
    const m = meta[key] || { icon: '🔧', label: key };
    html += `
      <div class="result-block">
        <div class="result-tool-header">
          <span style="font-size:1.3rem">${m.icon}</span>
          <strong style="color:var(--accent-cyan)">${m.label}</strong>
          <span class="badge ${statusClass(data.status)}" style="margin-left:auto">${statusLabel(data.status)}</span>
        </div>
        <pre class="result-output">${esc(data.output || data.error || '(no output)')}</pre>
      </div>`;
  }

  const body = document.getElementById('results-body');
  if (body) body.innerHTML = html;

  const link = document.getElementById('view-full-link');
  if (link) link.style.display = 'inline-flex';
}

function esc(str) {
  return str.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
