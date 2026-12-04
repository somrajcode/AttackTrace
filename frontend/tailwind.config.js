/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "var(--color-soc-bg)",
          card: "var(--color-soc-card)",
          border: "var(--color-soc-border)",
          hover: "var(--color-soc-hover)",
          accent: "#0284C7",
          cyan: "#38BDF8",
          red: "#EF4444",
          amber: "#F59E0B",
          emerald: "#10B981",
          muted: "var(--color-soc-muted)"
        }
      }
    },
  },
  plugins: [],
}
