import tailwindcss from "@tailwindcss/vite";
import { transformWithEsbuild } from "vite";

// Files that contain React JSX and must NOT be processed by Vue's JSX plugin.
// We pre-transform them with esbuild (React runtime) before @vitejs/plugin-vue-jsx sees them.
const REACT_TSX = /components\/analysis\/(TimelineChart|ConversationGraph|PacketTable|IocPanel|StreamViewer|CredentialPanel)\.tsx(\?.*)?$/;

const reactTsxPlugin = {
  name: "vite-react-tsx-pre",
  enforce: "pre" as const,
  async transform(code: string, id: string) {
    if (!REACT_TSX.test(id)) return null;
    return transformWithEsbuild(code, id, {
      loader: "tsx",
      jsx: "automatic",
      jsxImportSource: "react",
      target: "esnext",
    });
  },
};

// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  ssr: false,

  modules: [],

  css: ["~/assets/css/tailwind.css"],

  runtimeConfig: {
    public: {
      apiUrl: process.env.NUXT_PUBLIC_API_URL ?? "http://localhost:3001",
    },
  },

  // Only auto-import .vue files as components — exclude .tsx to avoid name conflicts
  components: {
    dirs: [
      {
        path: "~/components",
        extensions: ["vue"],
        pathPrefix: true,
      },
    ],
  },

  vite: {
    plugins: [reactTsxPlugin, tailwindcss()],
    esbuild: {
      jsx: "automatic",
      jsxImportSource: "react",
    },
    optimizeDeps: {
      include: [
        "react",
        "react-dom",
        "react-dom/client",
        "react/jsx-runtime",
        "d3",
        "cytoscape",
        "@tanstack/react-table",
        "@tanstack/react-virtual",
        "zustand",
      ],
    },
    resolve: {
      dedupe: ["react", "react-dom"],
    },
  },

  build: {
    transpile: ["@tanstack/react-table", "@tanstack/react-virtual"],
  },

  typescript: {
    strict: true,
  },

  compatibilityDate: "2024-11-01",
});
