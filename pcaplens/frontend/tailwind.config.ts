import type { Config } from "tailwindcss";

export default {
  content: [
    "./components/**/*.{js,vue,ts,tsx}",
    "./layouts/**/*.vue",
    "./pages/**/*.vue",
    "./plugins/**/*.{js,ts}",
    "./app.vue",
    "./error.vue",
  ],
  theme: {
    extend: {
      fontFamily: {
        mono: ["'JetBrains Mono'", "'Fira Code'", "ui-monospace", "monospace"],
        sans: ["'Inter'", "ui-sans-serif", "system-ui", "sans-serif"],
      },
      colors: {
        accent: {
          DEFAULT: "#7c3aed", // violet-600
          hover: "#6d28d9",
          light: "#ede9fe",
          muted: "#7c3aed33",
        },
      },
    },
  },
  plugins: [],
} satisfies Config;
