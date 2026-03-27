import { spawn } from "node:child_process";
import { createReadStream, existsSync } from "node:fs";
import { stat } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const FRONTEND_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const DIST_DIR = resolve(FRONTEND_ROOT, "dist");
const VITE_BIN = resolve(FRONTEND_ROOT, "node_modules", "vite", "bin", "vite.js");
const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 5173;

const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".ico": "image/x-icon",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

function readOption(name) {
  const index = process.argv.indexOf(name);
  if (index !== -1 && index + 1 < process.argv.length) {
    return process.argv[index + 1];
  }

  const prefixed = process.argv.find((value) => value.startsWith(`${name}=`));
  if (prefixed) {
    return prefixed.slice(name.length + 1);
  }

  return undefined;
}

function getHost() {
  return readOption("--host") ?? DEFAULT_HOST;
}

function getPort() {
  const rawPort = readOption("--port");
  if (!rawPort) {
    return DEFAULT_PORT;
  }

  const parsed = Number(rawPort);
  return Number.isFinite(parsed) ? parsed : DEFAULT_PORT;
}

function sendNotFound(response) {
  response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
  response.end("Not found");
}

async function resolveRequestPath(requestPath) {
  const pathname = decodeURIComponent((requestPath ?? "/").split("?")[0]);
  const normalizedPath = normalize(pathname).replace(/^(\.\.(\/|\\|$))+/, "");
  const relativePath = normalizedPath === "\\" || normalizedPath === "/" ? "index.html" : normalizedPath.replace(/^[/\\]+/, "");
  const candidatePath = resolve(DIST_DIR, relativePath);

  if (!candidatePath.startsWith(DIST_DIR)) {
    return null;
  }

  try {
    const candidateStats = await stat(candidatePath);
    if (candidateStats.isFile()) {
      return candidatePath;
    }
  } catch {
    // Fall back to the SPA entrypoint below when the asset route does not exist.
  }

  if (extname(relativePath)) {
    return null;
  }

  return resolve(DIST_DIR, "index.html");
}

function startDistServer(host, port) {
  if (!existsSync(DIST_DIR)) {
    console.error("Vite could not start and frontend/dist is missing, so no fallback UI is available.");
    process.exit(1);
  }

  const server = createServer(async (request, response) => {
    try {
      const filePath = await resolveRequestPath(request.url);
      if (!filePath) {
        sendNotFound(response);
        return;
      }

      const contentType =
        MIME_TYPES[extname(filePath).toLowerCase()] ?? "application/octet-stream";

      response.writeHead(200, { "Content-Type": contentType });
      createReadStream(filePath).pipe(response);
    } catch (error) {
      response.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
      response.end("Failed to serve frontend fallback.");
      console.error(error);
    }
  });

  server.on("error", (error) => {
    console.error(`Static fallback server failed to start: ${error.message}`);
    process.exit(1);
  });

  server.listen(port, host, () => {
    console.warn("Vite dev server failed because esbuild service mode is blocked on this machine.");
    console.warn(`Serving frontend/dist instead at http://${host}:${port}/`);
    console.warn("This fallback shows the current dashboard build, but it does not hot-reload source edits.");
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function runViteOrFallback() {
  const host = getHost();
  const port = getPort();
  const viteArgs = [VITE_BIN, ...process.argv.slice(2)];
  let viteProcess;
  let fallbackStarted = false;

  const fallbackToDist = (reason) => {
    if (fallbackStarted) {
      return;
    }
    fallbackStarted = true;
    console.warn(reason);
    startDistServer(host, port);
  };

  try {
    viteProcess = spawn(process.execPath, viteArgs, {
      cwd: FRONTEND_ROOT,
      windowsHide: true,
      stdio: "inherit",
    });
  } catch (error) {
    fallbackToDist(
      `Vite could not be launched (${error.code ?? error.name}). Falling back to frontend/dist.`
    );
    return;
  }

  viteProcess.on("error", (error) => {
    fallbackToDist(
      `Vite failed to launch (${error.code ?? error.name}). Falling back to frontend/dist.`
    );
  });

  viteProcess.on("exit", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }

    if (code !== 0) {
      fallbackToDist(`Vite exited with code ${code}. Falling back to frontend/dist.`);
      return;
    }

    process.exit(0);
  });
}

runViteOrFallback();
