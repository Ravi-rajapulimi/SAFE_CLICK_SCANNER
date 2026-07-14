/**
 * script.js v2 – Safe Click Scanner | Quantum Defenders
 * Core frontend logic: theme, particles, typing, toast, scroll-reveal, scan form.
 */

/* ═══════════════════════════════════════════════════════════
   THEME (dark / light)
═══════════════════════════════════════════════════════════ */
(function initTheme() {
  const stored = localStorage.getItem('scs-theme') || 'dark';
  document.body.dataset.theme = stored;
  updateThemeIcon(stored);
})();

function updateThemeIcon(theme) {
  const icon = document.getElementById('themeIcon');
  if (!icon) return;
  icon.className = theme === 'dark' ? 'fas fa-sun' : 'fas fa-moon';
}

document.addEventListener('DOMContentLoaded', () => {
  const toggleBtn = document.getElementById('themeToggle');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      const current = document.body.dataset.theme;
      const next    = current === 'dark' ? 'light' : 'dark';
      document.body.dataset.theme = next;
      localStorage.setItem('scs-theme', next);
      updateThemeIcon(next);
    });
  }
});

/* ═══════════════════════════════════════════════════════════
   TOAST NOTIFICATION SYSTEM
═══════════════════════════════════════════════════════════ */
function showToast(message, type = 'info', duration = 4500) {
  const container = document.getElementById('toastContainer');
  if (!container) return;

  const iconMap = {
    success: 'fa-circle-check',
    danger:  'fa-circle-xmark',
    warning: 'fa-triangle-exclamation',
    info:    'fa-circle-info',
  };
  const icon = iconMap[type] || iconMap.info;

  const toast = document.createElement('div');
  toast.className = 'toast-custom';
  toast.setAttribute('role', 'alert');
  toast.setAttribute('aria-live', 'assertive');
  toast.innerHTML = `
    <i class="fas ${icon} toast-icon-${type}" aria-hidden="true"></i>
    <span>${message}</span>
    <button class="toast-close" aria-label="Close notification" onclick="dismissToast(this.parentElement)">
      <i class="fas fa-xmark" aria-hidden="true"></i>
    </button>
  `;

  container.appendChild(toast);

  const timerId = setTimeout(() => dismissToast(toast), duration);
  toast.dataset.timerId = timerId;
}

function dismissToast(toast) {
  if (!toast || !toast.parentElement) return;
  clearTimeout(parseInt(toast.dataset.timerId));
  toast.classList.add('toast-out');
  setTimeout(() => toast.remove(), 320);
}

// Process flash messages injected by Flask via data attributes
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.flash-data').forEach(el => {
    showToast(el.dataset.msg, el.dataset.type || 'info');
  });
});

/* ═══════════════════════════════════════════════════════════
   SCROLL-REVEAL ANIMATION
═══════════════════════════════════════════════════════════ */
function initScrollReveal() {
  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          observer.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.12, rootMargin: '0px 0px -40px 0px' }
  );

  document.querySelectorAll('.scroll-reveal').forEach(el => observer.observe(el));
}

document.addEventListener('DOMContentLoaded', initScrollReveal);

/* ═══════════════════════════════════════════════════════════
   ANIMATED COUNTER
═══════════════════════════════════════════════════════════ */
function animateCounter(el) {
  const target   = parseInt(el.dataset.counter, 10) || 0;
  const duration = 1400;
  const step     = target / (duration / 16);
  let   current  = 0;

  const timer = setInterval(() => {
    current += step;
    if (current >= target) {
      el.textContent = target.toLocaleString();
      clearInterval(timer);
    } else {
      el.textContent = Math.floor(current).toLocaleString();
    }
  }, 16);
}

document.addEventListener('DOMContentLoaded', () => {
  const counterObserver = new IntersectionObserver(
    (entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          animateCounter(entry.target);
          counterObserver.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.5 }
  );
  document.querySelectorAll('[data-counter]').forEach(el => counterObserver.observe(el));
});

/* ═══════════════════════════════════════════════════════════
   TYPING EFFECT
═══════════════════════════════════════════════════════════ */
const TYPING_URLS = [
  'https://google.com',
  'http://paypal-secure-login.tk',
  'https://github.com',
  'http://free-prize-winner.gq',
  'https://amazon.com',
  'http://192.168.1.1/admin',
];

function initTypingEffect() {
  const el = document.getElementById('typingText');
  if (!el) return;

  let urlIndex  = 0;
  let charIndex = 0;
  let isDeleting = false;

  function type() {
    const current = TYPING_URLS[urlIndex];
    const visible = isDeleting
      ? current.slice(0, charIndex - 1)
      : current.slice(0, charIndex + 1);

    el.textContent = visible;

    if (!isDeleting) {
      charIndex++;
      if (charIndex > current.length) {
        isDeleting = true;
        setTimeout(type, 1800);
        return;
      }
    } else {
      charIndex--;
      if (charIndex === 0) {
        isDeleting = false;
        urlIndex   = (urlIndex + 1) % TYPING_URLS.length;
        setTimeout(type, 400);
        return;
      }
    }
    setTimeout(type, isDeleting ? 45 : 80);
  }

  setTimeout(type, 800);
}

document.addEventListener('DOMContentLoaded', initTypingEffect);

/* ═══════════════════════════════════════════════════════════
   PARTICLE SYSTEM
═══════════════════════════════════════════════════════════ */
function initParticles() {
  const container = document.querySelector('.particles');
  if (!container) return;

  // Reduce particles on mobile to avoid jank
  const count = window.innerWidth < 600 ? 8 : 20;

  const COLOURS = [
    'rgba(0,212,255,0.5)',
    'rgba(30,144,255,0.4)',
    'rgba(124,58,237,0.4)',
    'rgba(16,185,129,0.3)',
  ];

  for (let i = 0; i < count; i++) {
    const p = document.createElement('div');
    p.className = 'particle';

    const size  = Math.random() * 4 + 2;
    const left  = Math.random() * 100;
    const dur   = Math.random() * 10 + 7;
    const delay = Math.random() * 10;
    const colour = COLOURS[Math.floor(Math.random() * COLOURS.length)];

    p.style.cssText = `
      width:${size}px; height:${size}px;
      left:${left}%;
      background:${colour};
      --dur:${dur}s; --delay:${delay}s;
      box-shadow: 0 0 ${size * 3}px ${colour};
    `;

    container.appendChild(p);
  }
}

document.addEventListener('DOMContentLoaded', initParticles);

/* ═══════════════════════════════════════════════════════════
   SCAN FORM
═══════════════════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  const scanForm    = document.getElementById('scanForm');
  const scanInput   = document.getElementById('urlInput');
  const scanBtn     = document.getElementById('scanBtn');
  const overlay     = document.getElementById('loadingOverlay');

  if (!scanForm) return;

  scanForm.addEventListener('submit', function (e) {
    const raw = (scanInput?.value || '').trim();

    if (!raw) {
      e.preventDefault();
      showToast('Please enter a URL to scan.', 'warning');
      scanInput?.focus();
      return;
    }

    // Basic format hint
    if (!raw.includes('.')) {
      e.preventDefault();
      showToast('Please enter a valid URL (e.g. https://example.com)', 'warning');
      scanInput?.focus();
      return;
    }

    // Show loading overlay
    if (overlay) overlay.classList.add('show');
    if (scanBtn) {
      scanBtn.disabled = true;
      scanBtn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Scanning…';
    }
  });

  // Hide overlay if user navigates back
  window.addEventListener('pageshow', () => {
    if (overlay) overlay.classList.remove('show');
    if (scanBtn) {
      scanBtn.disabled = false;
      scanBtn.innerHTML = '<i class="fas fa-shield-halved me-2"></i>Scan URL';
    }
  });

  // Allow scanning on Enter key in input
  scanInput?.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') scanForm.dispatchEvent(new Event('submit', { cancelable: true }));
  });

  // Paste URL button
  const pasteBtn = document.getElementById('pasteBtn');
  if (pasteBtn && navigator.clipboard) {
    pasteBtn.addEventListener('click', async () => {
      try {
        const text = await navigator.clipboard.readText();
        if (scanInput) {
          scanInput.value = text.trim();
          scanInput.focus();
          showToast('URL pasted from clipboard.', 'info', 2500);
        }
      } catch {
        showToast('Clipboard access denied.', 'warning', 2500);
      }
    });
  } else if (pasteBtn) {
    pasteBtn.style.display = 'none';
  }
});

/* ═══════════════════════════════════════════════════════════
   COPY RESULT TO CLIPBOARD
═══════════════════════════════════════════════════════════ */
function copyToClipboard(text, label) {
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text).then(() => {
      showToast(`${label || 'Copied'} to clipboard!`, 'success', 2500);
    }).catch(() => {
      showToast('Copy failed.', 'danger', 2500);
    });
  } else {
    // Legacy fallback
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    showToast(`${label || 'Copied'} to clipboard!`, 'success', 2500);
  }
}

/* ═══════════════════════════════════════════════════════════
   RISK BAR ANIMATION (result page)
═══════════════════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  const fills = document.querySelectorAll('.risk-bar-fill, .proba-fill');
  fills.forEach(el => {
    const pct = parseFloat(el.dataset.pct) || 0;
    // Start at 0, then animate to target
    el.style.width = '0%';
    requestAnimationFrame(() => {
      setTimeout(() => { el.style.width = `${pct}%`; }, 100);
    });
  });

  // Algo bar fills (dashboard)
  document.querySelectorAll('.algo-bar-fill').forEach(el => {
    const pct = parseFloat(el.dataset.pct) || 0;
    el.style.width = '0%';
    requestAnimationFrame(() => {
      setTimeout(() => { el.style.width = `${pct}%`; }, 300);
    });
  });
});

/* ═══════════════════════════════════════════════════════════
   SMOOTH SCROLL
═══════════════════════════════════════════════════════════ */
document.querySelectorAll('a[href^="#"]').forEach(a => {
  a.addEventListener('click', function (e) {
    const target = document.querySelector(this.getAttribute('href'));
    if (target) {
      e.preventDefault();
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  });
});
