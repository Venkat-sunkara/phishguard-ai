/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#050914',
          900: '#080E1E',
          850: '#0C1428',
          800: '#101B36',
          700: '#182647',
          600: '#24365F',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 28px -6px rgba(59, 130, 246, 0.35)',
        'glow-purple': '0 0 28px -6px rgba(139, 92, 246, 0.35)',
      },
    },
  },
  plugins: [],
};
