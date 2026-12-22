/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['var(--ui)'],
      },
      colors: {
        trace: {
          bg: 'var(--canvas)',
          surface: 'var(--surface)',
          panel: 'var(--stone)',
          border: 'var(--line)',
          accent: 'var(--navy)',
          success: 'var(--low)',
          warn: 'var(--high)',
          danger: 'var(--critical)',
          critical: 'var(--critical)',
        },
      },
    },
  },
  plugins: [],
};
