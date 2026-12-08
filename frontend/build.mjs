// Bundles the React app with esbuild into backend/static, which the API server serves.
// esbuild compiles TypeScript/JSX in milliseconds and needs no config beyond this file.
//   npm run build        one-off production build
//   npm run watch        rebuild on change (run the API server alongside)
import * as esbuild from "esbuild";
import { copyFileSync, mkdirSync } from "node:fs";

const outdir = new URL("../backend/static/", import.meta.url).pathname;
mkdirSync(outdir, { recursive: true });
copyFileSync(new URL("./index.html", import.meta.url).pathname, outdir + "index.html");

const options = {
  entryPoints: { app: "src/main.tsx" },
  bundle: true,
  minify: !process.argv.includes("--watch"),
  sourcemap: true,
  target: "es2020",
  outdir,
  loader: { ".css": "css" },
  define: { "process.env.NODE_ENV": '"production"' },
  // Lets the build find React in a shared node_modules folder (NODE_PATH) if present.
  nodePaths: process.env.NODE_PATH ? process.env.NODE_PATH.split(":") : [],
  logLevel: "info",
};

if (process.argv.includes("--watch")) {
  const ctx = await esbuild.context(options);
  await ctx.watch();
} else {
  await esbuild.build(options);
}
