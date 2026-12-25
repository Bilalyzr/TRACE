/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        display: ['var(--display)'],
        sans: ['var(--ui)'],
        mono: ['var(--mono)'],
      },
      colors: {
        trace: {
          bg: 'var(--canvas)',
          surface: 'var(--surface)',
          panel: 'var(--stone)',
          hover: 'var(--hover-fill)',
          border: 'var(--line)',
          'border-strong': 'var(--line-strong)',
          ink: 'var(--ink)',
          slate: 'var(--slate)',
          muted: 'var(--muted)',
          accent: 'var(--navy)',
          'accent-hover': 'var(--hover)',
          'accent-soft': 'var(--tint)',
          cyan: 'var(--accent)',
          'cyan-ink': 'var(--accent-ink)',
          amber: 'var(--accent-2)',
          'amber-ink': 'var(--accent-2-ink)',
          success: 'var(--low)',
          warn: 'var(--high)',
          danger: 'var(--critical)',
          critical: 'var(--critical)',
          hold: 'var(--hold)',
          info: 'var(--info)',
        },
        nav: {
          bg: 'var(--nav-bg)',
          surface: 'var(--nav-surface)',
          'surface-hover': 'var(--nav-surface-hover)',
          'surface-active': 'var(--nav-surface-active)',
          border: 'var(--nav-border)',
          'border-lit': 'var(--nav-border-lit)',
          text: 'var(--nav-text)',
          'text-muted': 'var(--nav-text-muted)',
        },
      },
      boxShadow: {
        glow: 'var(--shadow-glow)',
        raised: 'var(--shadow-raised)',
      },
    },
  },
  plugins: [],
};
