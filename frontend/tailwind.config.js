/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        darkbg: '#070B14',
        cardbg: 'rgba(15, 23, 42, 0.75)',
        cyberblue: '#0EA5E9',
        cyberemerald: '#10B981',
        cyberpurple: '#8B5CF6',
        cyberamber: '#F59E0B',
        cyberrose: '#F43F5E',
      },
      fontFamily: {
        heading: ['Outfit', 'sans-serif'],
        body: ['Inter', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      }
    },
  },
  plugins: [],
}
