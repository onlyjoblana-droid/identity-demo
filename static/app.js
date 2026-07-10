const tabs = document.querySelectorAll('.tab');
const panels = document.querySelectorAll('.panel');
const statusBox = document.getElementById('status-box');
const ssoButton = document.getElementById('sso-btn');
const ldapForm = document.getElementById('ldap-form');
const passwordForm = document.getElementById('password-form');
const API_BASE = window.location.origin;

const DEFAULT_CREDENTIALS = [
  { email: 'admin@demo.com', password: 'Demo123!' },
  { email: 'user@demo.com', password: 'Password1!' }
];

function setStatus(title, message, ok = true) {
  if (!statusBox) return;

  statusBox.innerHTML = `
    <span class="status-label">${title}</span>
    <p>${message}</p>
  `;
  statusBox.style.borderColor = ok ? 'rgba(83, 210, 255, 0.25)' : 'rgba(255, 102, 102, 0.35)';
  statusBox.style.background = ok ? 'rgba(83, 210, 255, 0.12)' : 'rgba(255, 102, 102, 0.12)';
}

function showResetNotice() {
  const params = new URLSearchParams(window.location.search);
  if (params.get('reset') === '1') {
    setStatus('Session direset', 'Sesi demo telah dibersihkan. Anda bisa login kembali.', true);
  }
}

async function authenticatePasswordLogin(email, password) {
  const normalizedEmail = email?.toString().trim().toLowerCase();
  const normalizedPassword = password?.toString();

  if (!normalizedEmail || !normalizedPassword) {
    return { success: false, message: 'Email dan password wajib diisi.' };
  }

  if (!normalizedEmail.includes('@')) {
    return { success: false, message: 'Format email tidak valid.' };
  }

  try {
    const response = await fetch(`${API_BASE}/api/auth/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: normalizedEmail, password: normalizedPassword })
    });
    const data = await response.json();
    return data;
  } catch (error) {
    return { success: false, message: `Login gagal: ${error.message}` };
  }
}

async function authenticateLdapLogin(domain, username, password) {
  try {
    const response = await fetch(`${API_BASE}/api/auth/ldap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, username, password })
    });
    const data = await response.json();
    return data;
  } catch (error) {
    return { success: false, message: `LDAP gagal: ${error.message}` };
  }
}

function redirectToSuccessPage(email) {
  const params = new URLSearchParams({ email });
  window.location.href = `success.html?${params.toString()}`;
}

function initDemoLogin() {
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      tabs.forEach((item) => {
        item.classList.remove('active');
        item.setAttribute('aria-selected', 'false');
      });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');

      panels.forEach((panel) => {
        const isActive = panel.id === tab.dataset.target;
        panel.classList.toggle('active', isActive);
        panel.hidden = !isActive;
      });
    });
  });

  ssoButton?.addEventListener('click', async () => {
    setStatus('Memproses SSO', 'Mengalihkan ke endpoint SSO backend...');
    window.location.href = `${API_BASE}/api/sso/login`;
  });

  ldapForm?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(ldapForm);
    const domain = data.get('domain')?.toString().trim();
    const username = data.get('username')?.toString().trim();
    const password = data.get('password')?.toString();

    if (!domain || !username || !password) {
      setStatus('Gagal', 'Semua kolom AD/LDAP wajib diisi.', false);
      return;
    }

    const result = await authenticateLdapLogin(domain, username, password);
    setStatus(result.success ? 'AD/LDAP berhasil' : 'Gagal', result.message, result.success);
  });

  passwordForm?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(passwordForm);
    const email = data.get('email')?.toString().trim();
    const password = data.get('password')?.toString();
    const result = await authenticatePasswordLogin(email, password);

    if (result.success) {
      redirectToSuccessPage(email);
      return;
    }

    setStatus('Gagal', result.message, false);
  });

  const emailInput = passwordForm?.querySelector('input[name="email"]');
  const passwordInput = passwordForm?.querySelector('input[name="password"]');

  if (emailInput && passwordInput) {
    emailInput.value = DEFAULT_CREDENTIALS[0].email;
    passwordInput.value = DEFAULT_CREDENTIALS[0].password;
  }

  showResetNotice();
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', initDemoLogin);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { DEFAULT_CREDENTIALS, authenticatePasswordLogin };
}
