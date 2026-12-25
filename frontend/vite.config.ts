import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    // Vite 6's default browsers. Newer versions of Vite raise this list with each
    // major release, which could leave out older phones and tablets without notice.
    target: ["es2020", "chrome87", "edge88", "firefox78", "safari14"],
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8080",
    },
  },
});
