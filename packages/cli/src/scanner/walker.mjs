import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".turbo",
  ".vercel",
  ".cache",
  ".pytest_cache",
  "__pycache__",
  ".venv",
  "venv",
  "coverage",
  ".idea",
  ".vscode",
]);

const TEXT_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".html",
  ".htm",
  ".css",
  ".scss",
  ".json",
  ".yaml",
  ".yml",
  ".graphql",
  ".gql",
  ".env",
  ".map",
]);

const MAX_READ_BYTES = 512 * 1024; // 512 KB per file to stay fast and safe

/**
 * Normalize paths to forward slashes relative to root for clean cross-platform reports.
 */
export function toPosixRel(rootDir, absPath) {
  return path.relative(rootDir, absPath).split(path.sep).join("/");
}

function isScannableFile(fileName) {
  const lower = fileName.toLowerCase();
  if (lower === ".env" || lower.startsWith(".env.")) return true;
  if (lower.endsWith(".js.map") || lower.endsWith(".css.map") || lower.endsWith(".mjs.map")) return true;
  const ext = path.extname(lower);
  return TEXT_EXTENSIONS.has(ext);
}

/**
 * Walk a local directory synchronously with zero network access and safe size/depth guards.
 */
export function walkProject(targetDir) {
  const rootDir = path.resolve(targetDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Target directory does not exist: ${rootDir}`);
  }

  const files = [];
  let totalBytes = 0;

  function visit(currentDir, depth) {
    if (depth > 14) return;
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const absPath = path.join(currentDir, entry.name);
      const relPath = toPosixRel(rootDir, absPath);

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        // Skip internal Next.js cache/trace folders while keeping .next/static for artifact checks
        if (relPath === ".next/cache" || relPath === ".next/trace") continue;
        visit(absPath, depth + 1);
        continue;
      }

      if (!entry.isFile()) continue;
      if (!isScannableFile(entry.name)) continue;

      let stat;
      try {
        stat = fs.statSync(absPath);
      } catch {
        continue;
      }

      let content = "";
      const isMap = entry.name.toLowerCase().endsWith(".map");
      if (!isMap && stat.size <= MAX_READ_BYTES) {
        try {
          content = fs.readFileSync(absPath, "utf8");
          totalBytes += stat.size;
        } catch {
          content = "";
        }
      } else if (isMap) {
        totalBytes += Math.min(stat.size, 4096);
      }

      files.push({
        absPath,
        relPath,
        name: entry.name,
        ext: path.extname(entry.name).toLowerCase(),
        size: stat.size,
        content,
      });
    }
  }

  visit(rootDir, 0);

  return {
    rootDir,
    files,
    totalBytes,
  };
}

/**
 * Infer project name and web stack from package.json and file layout.
 */
export function detectStack(rootDir, files) {
  let projectName = path.basename(rootDir);
  const stack = new Set();

  const pkgFile = files.find((f) => f.relPath === "package.json");
  if (pkgFile && pkgFile.content) {
    try {
      const pkg = JSON.parse(pkgFile.content);
      if (pkg.name && typeof pkg.name === "string") {
        projectName = pkg.name;
      }
      const allDeps = {
        ...(pkg.dependencies || {}),
        ...(pkg.devDependencies || {}),
      };
      if (allDeps.next) {
        const hasAppDir = files.some((f) => /^(src\/)?app\//.test(f.relPath));
        stack.add(hasAppDir ? "Next.js (App Router)" : "Next.js");
      }
      if (allDeps.vite) stack.add("Vite");
      if (allDeps.react) stack.add("React");
      if (allDeps.typescript || files.some((f) => f.ext === ".ts" || f.ext === ".tsx")) {
        stack.add("TypeScript");
      }
      if (allDeps.openai || allDeps["@anthropic-ai/sdk"] || allDeps.ai || allDeps["@google/genai"]) {
        stack.add("AI / LLM SDK");
      }
      if (allDeps.tailwindcss) stack.add("Tailwind CSS");
    } catch {
      // Ignore invalid package.json
    }
  }

  if (files.some((f) => /^next\.config\./.test(f.relPath))) {
    if (![...stack].some((s) => s.startsWith("Next.js"))) {
      const hasAppDir = files.some((f) => /^(src\/)?app\//.test(f.relPath));
      stack.add(hasAppDir ? "Next.js (App Router)" : "Next.js");
    }
  }
  if (files.some((f) => /^vite\.config\./.test(f.relPath))) stack.add("Vite");
  if (files.some((f) => /^(src\/)?(app|pages)\/api\//.test(f.relPath))) stack.add("API Routes");
  if (stack.size === 0) stack.add("Web Application");

  return {
    projectName,
    stack: [...stack],
  };
}
