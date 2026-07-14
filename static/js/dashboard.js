/**
 * dashboard.js v2 – Safe Click Scanner | Quantum Defenders
 * Renders Chart.js charts, animates stat counters, and initialises
 * the algorithm comparison bars on the analytics dashboard.
 */

'use strict';

// ─── Chart.js Global Defaults ─────────────────────────────────────────────────
Chart.defaults.color            = '#94a3b8';
Chart.defaults.borderColor      = 'rgba(0,212,255,0.08)';
Chart.defaults.font.family      = "'Inter', sans-serif";
Chart.defaults.font.size        = 12;
Chart.defaults.animation.duration = 900;
Chart.defaults.plugins.legend.display = false;

// ─── Palette ──────────────────────────────────────────────────────────────────
const PALETTE = {
  cyan:    '#00d4ff',
  blue:    '#1e90ff',
  purple:  '#7c3aed',
  green:   '#10b981',
  yellow:  '#f59e0b',
  red:     '#ef4444',
  orange:  '#f97316',
};

const CATEGORY_COLOURS = {
  safe:       { bg: 'rgba(16,185,129,0.7)',  border: '#10b981' },
  phishing:   { bg: 'rgba(239,68,68,0.7)',   border: '#ef4444' },
  suspicious: { bg: 'rgba(245,158,11,0.7)',  border: '#f59e0b' },
  malware:    { bg: 'rgba(249,115,22,0.7)',   border: '#f97316' },
};

// ─── Load Dashboard Data ───────────────────────────────────────────────────────
const rawData = document.getElementById('dashboardData');
if (!rawData) {
  console.warn('[Dashboard] #dashboardData element not found.');
}

let dash = {};
try {
  dash = rawData ? JSON.parse(rawData.textContent) : {};
} catch (e) {
  console.error('[Dashboard] Failed to parse dashboard data:', e);
}

// ─── Utility ──────────────────────────────────────────────────────────────────
function safeGet(obj, ...keys) {
  return keys.reduce((acc, k) => (acc && acc[k] !== undefined ? acc[k] : null), obj);
}

function getGradient(ctx, colorTop, colorBottom) {
  const grad = ctx.createLinearGradient(0, 0, 0, ctx.canvas.height);
  grad.addColorStop(0,   colorTop);
  grad.addColorStop(1,   colorBottom);
  return grad;
}

// ─── Daily Trend Chart ────────────────────────────────────────────────────────
function renderDailyChart() {
  const canvas = document.getElementById('dailyChart');
  if (!canvas) return;

  const labels = dash.daily_labels || [];
  const counts = dash.daily_counts || [];

  const ctx  = canvas.getContext('2d');
  const grad = getGradient(ctx, 'rgba(0,212,255,0.35)', 'rgba(0,212,255,0.0)');

  new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [{
        label:           'Scans',
        data:            counts,
        borderColor:     PALETTE.cyan,
        backgroundColor: grad,
        borderWidth:     2.5,
        pointBackgroundColor: PALETTE.cyan,
        pointBorderColor:     '#050d1a',
        pointBorderWidth:     2,
        pointRadius:          4,
        pointHoverRadius:     7,
        fill:            true,
        tension:         0.42,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        tooltip: {
          backgroundColor: 'rgba(5,13,26,0.92)',
          borderColor:     'rgba(0,212,255,0.25)',
          borderWidth:     1,
          titleColor:      '#e2e8f0',
          bodyColor:       '#94a3b8',
          callbacks: {
            label: ctx => ` ${ctx.parsed.y} scan${ctx.parsed.y !== 1 ? 's' : ''}`,
          },
        },
      },
      scales: {
        x: {
          grid: { color: 'rgba(0,212,255,0.05)' },
          ticks: { font: { size: 11 } },
        },
        y: {
          grid: { color: 'rgba(0,212,255,0.05)' },
          ticks: {
            font: { size: 11 },
            stepSize: 1,
            callback: v => Number.isInteger(v) ? v : null,
          },
          min: 0,
        },
      },
    },
  });
}

// ─── Category Doughnut Chart ──────────────────────────────────────────────────
function renderCategoryChart() {
  const canvas = document.getElementById('categoryChart');
  if (!canvas) return;

  const labels  = dash.category_labels || [];
  const counts  = dash.category_counts || [];
  const total   = counts.reduce((a, b) => a + b, 0);

  const bgColours     = labels.map(l => (CATEGORY_COLOURS[l] || { bg:  PALETTE.cyan }).bg);
  const borderColours = labels.map(l => (CATEGORY_COLOURS[l] || { border: '#00d4ff' }).border);

  new Chart(canvas.getContext('2d'), {
    type: 'doughnut',
    data: {
      labels,
      datasets: [{
        data:            counts,
        backgroundColor: bgColours,
        borderColor:     borderColours,
        borderWidth:     2,
        hoverOffset:     10,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '68%',
      plugins: {
        legend: {
          display: true,
          position: 'bottom',
          labels: {
            padding:   14,
            boxWidth:  12,
            color:     '#94a3b8',
            font: { size: 11 },
          },
        },
        tooltip: {
          backgroundColor: 'rgba(5,13,26,0.92)',
          borderColor:     'rgba(0,212,255,0.25)',
          borderWidth:     1,
          callbacks: {
            label: ctx => {
              const pct = total ? ((ctx.parsed / total) * 100).toFixed(1) : 0;
              return ` ${ctx.label}: ${ctx.parsed} (${pct}%)`;
            },
          },
        },
      },
    },
  });
}

// ─── Weekly Bar Chart ─────────────────────────────────────────────────────────
function renderWeeklyChart() {
  const canvas = document.getElementById('weeklyChart');
  if (!canvas) return;

  const labels = dash.weekly_labels || [];
  const counts = dash.weekly_counts || [];

  new Chart(canvas.getContext('2d'), {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label:           'Scans',
        data:            counts,
        backgroundColor: 'rgba(0,212,255,0.25)',
        borderColor:     PALETTE.cyan,
        borderWidth:     1.5,
        borderRadius:    6,
        hoverBackgroundColor: 'rgba(0,212,255,0.5)',
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        tooltip: {
          backgroundColor: 'rgba(5,13,26,0.92)',
          borderColor:     'rgba(0,212,255,0.25)',
          borderWidth:     1,
        },
      },
      scales: {
        x: { grid: { color: 'rgba(0,212,255,0.05)' } },
        y: {
          grid: { color: 'rgba(0,212,255,0.05)' },
          min: 0,
          ticks: { stepSize: 1, callback: v => Number.isInteger(v) ? v : null },
        },
      },
    },
  });
}

// ─── Algorithm Comparison Bars ────────────────────────────────────────────────
function renderAlgoBars() {
  const comparisons = dash.comparisons || {};
  const maxAcc      = Math.max(...Object.values(comparisons), 50);

  document.querySelectorAll('.algo-bar-fill[data-pct]').forEach(el => {
    const pct = Math.min(parseFloat(el.dataset.pct), 100);
    // Normalise bar width relative to max accuracy
    const normalised = ((pct - 50) / (maxAcc - 50)) * 100;
    el.style.width = '0%';
    requestAnimationFrame(() => {
      setTimeout(() => {
        el.style.width = `${Math.max(0, normalised)}%`;
      }, 400);
    });
  });
}

// ─── Initialise ───────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  renderDailyChart();
  renderCategoryChart();
  renderWeeklyChart();
  renderAlgoBars();
});
