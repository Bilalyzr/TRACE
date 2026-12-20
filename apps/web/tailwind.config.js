/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Noto Sans"', '"Noto Sans Tamil"', 'system-ui', 'sans-serif'],
      },
      colors: {
        trace: {
          bg: '#0b1120',
          surface: '#111827',
          panel: '#172033',
          border: '#24324a',
          accent: '#38bdf8',
          success: '#10b981',
          warn: '#f59e0b',
          danger: '#ef4444',
          critical: '#dc2626',
        },
      },
    },
  },
  plugins: [],
};
