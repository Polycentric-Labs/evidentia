import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";

/** Tokens of the test servers. They open nothing else. */
export const TOKEN = "e2e".repeat(8);
export const OTHER_TOKEN = "new".repeat(8);

const UI = path.resolve(import.meta.dirname, "../..");
const PYTHON =
  process.env.EVIDENTIA_E2E_PYTHON ??
  path.resolve(
    UI,
    "../../.venv",
    process.platform === "win32" ? "Scripts/python.exe" : "bin/python",
  );

export interface Running {
  port: number;
  /** The address of a browser on the same computer. */
  local: string;
  /** The same server under a name that is not a loopback name. */
  stranger: string;
  stop(): Promise<void>;
}

const running = (port: number, stop: () => Promise<void>): Running => ({
  port,
  local: `http://127.0.0.1:${port}`,
  stranger: `http://console.test:${port}`,
  stop,
});

async function listen(server: http.Server): Promise<Running> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return running(
    (server.address() as AddressInfo).port,
    () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
}

async function freePort(): Promise<number> {
  const probe = await listen(http.createServer());
  await probe.stop();
  return probe.port;
}

interface ApiOptions {
  token?: string;
  port?: number;
  env?: Record<string, string>;
}

/** Start the API server as `evidentia serve` does, with a real token file or with none. */
export async function startApi({ token, port, env }: ApiOptions = {}): Promise<Running> {
  const home = mkdtempSync(path.join(tmpdir(), "evidentia-e2e-"));
  const stores = "EVIDENCE_STORE POAM_STORE CATALOG VENDOR_STORE AI_REGISTRY MODEL_STORE GAP_STORE EXPLAIN_CACHE AI_ACQUISITION WORKFLOW_STORE RETENTION_STORE METRIC_STORE CHALLENGE_STORE"
    .split(" ")
    .map((name) => [`EVIDENTIA_${name}_DIR`, path.join(home, name)]);
  // Nothing of the caller's own Evidentia setup reaches the server.
  const inherited = Object.entries(process.env).filter(
    ([name]) => !name.toUpperCase().startsWith("EVIDENTIA_"),
  );
  const environment: NodeJS.ProcessEnv = {
    ...Object.fromEntries([...inherited, ...stores]),
    EVIDENTIA_CONMON_STATE_FILE: path.join(home, "conmon.yaml"),
    EVIDENTIA_CONMON_ALERT_DEDUP_FILE: path.join(home, "dedup.json"),
    EVIDENTIA_CONMON_DAEMON_STATUS_FILE: path.join(home, "status.json"),
    EVIDENTIA_CONMON_DAEMON_HISTORY_FILE: path.join(home, "history.jsonl"),
    ...env,
  };
  if (token) {
    const file = path.join(home, "token");
    writeFileSync(file, `${token}\n`, { mode: 0o600 });
    environment.EVIDENTIA_API_AUTH_TOKEN_FILE = file;
  }

  const chosen = port ?? (await freePort());
  const output: string[] = [];
  const child: ChildProcess = spawn(
    PYTHON,
    [path.join(import.meta.dirname, "server.py"), String(chosen)],
    { cwd: home, env: environment, stdio: ["ignore", "pipe", "pipe"] },
  );
  child.stdout?.on("data", (chunk) => output.push(String(chunk)));
  child.stderr?.on("data", (chunk) => output.push(String(chunk)));
  const exited = new Promise<void>((resolve) => child.once("close", () => resolve()));

  const server = running(chosen, async () => {
    child.kill();
    await exited;
    rmSync(home, { recursive: true, force: true, maxRetries: 5 });
  });
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline && child.exitCode === null) {
    const health = await fetch(`${server.local}/api/health`).catch(() => null);
    if (health?.ok) return server;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  await server.stop();
  throw new Error(`The API server did not start:\n${output.join("")}`);
}

/** A reverse proxy that signs everybody in: it adds the token, as the nginx recipe does. */
export function startProxy(target: Running, token: string): Promise<Running> {
  return listen(
    http.createServer((request, response) => {
      const forwarded = http.request(
        {
          host: "127.0.0.1",
          port: target.port,
          method: request.method,
          path: request.url,
          headers: {
            ...request.headers,
            authorization: `Bearer ${token}`,
            "x-forwarded-for": request.socket.remoteAddress ?? "",
          },
        },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.pipe(response);
        },
      );
      forwarded.on("error", () => response.destroy());
      request.pipe(forwarded);
    }),
  );
}

export interface Model extends Running {
  /** Resolves with the next question. The model answers it when `answer` is called. */
  asked(): Promise<{ answer(): void }>;
}

/** A local model server in the protocol of Ollama that takes as long as a test wants. */
export async function startModel(): Promise<Model> {
  const waiting: ((question: { answer(): void }) => void)[] = [];
  const questions: { answer(): void }[] = [];
  const server = await listen(
    http.createServer(async (request, response) => {
      let body = "";
      for await (const chunk of request) body += String(chunk);
      const { model, tools } = JSON.parse(body);
      const explanation = {
        framework_id: "f",
        control_id: "c",
        control_title: "t",
        // The server refuses an answer that is shorter than its schema asks for.
        plain_english: "The model says hello. ".repeat(4).trim(),
        why_it_matters: "The stream arrives in the browser. ".repeat(4).trim(),
        what_to_do: ["Read it once.", "Read it twice.", "Read it again."],
        effort_estimate: "Less than one minute of reading.",
      };
      const question = {
        answer: () => {
          response.setHeader("Content-Type", "application/json");
          response.end(
            JSON.stringify({
              model,
              done: true,
              message: tools?.length
                ? {
                    role: "assistant",
                    content: "",
                    tool_calls: [
                      {
                        function: {
                          name: tools[0].function.name,
                          arguments: explanation,
                        },
                      },
                    ],
                  }
                : { role: "assistant", content: JSON.stringify(explanation) },
            }),
          );
        },
      };
      const next = waiting.shift();
      if (next) next(question);
      else questions.push(question);
    }),
  );
  return {
    ...server,
    asked: () =>
      new Promise((resolve) => {
        const question = questions.shift();
        if (question) resolve(question);
        else waiting.push(resolve);
      }),
  };
}

/** Serve a folder of files the way a static host does, with index.html for every other path. */
export function startStatic(folder: string): Promise<Running> {
  const root = path.join(UI, folder);
  if (!existsSync(path.join(root, "index.html")))
    throw new Error(`${folder}/ is missing. Build it first, see playwright.config.ts.`);
  const types: Record<string, string> = {
    ".html": "text/html",
    ".js": "text/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
  };
  return listen(
    http.createServer(async (request, response) => {
      const { readFile } = await import("node:fs/promises");
      const wanted = path.join(root, new URL(request.url ?? "/", "http://x").pathname);
      const file =
        wanted.startsWith(root) && existsSync(wanted) && statSync(wanted).isFile()
          ? wanted
          : path.join(root, "index.html");
      response.setHeader(
        "Content-Type",
        types[path.extname(file)] ?? "application/octet-stream",
      );
      response.end(await readFile(file));
    }),
  );
}
