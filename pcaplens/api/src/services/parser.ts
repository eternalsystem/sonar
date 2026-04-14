import path from "path";
import type { AnalysisResult } from "../schemas/analysis";

const PYTHON_SCRIPT = path.resolve(import.meta.dir, "../python/analyze.py");
const PYTHON_BIN    = process.env.PYTHON_BIN ?? "python3";

function fmt(bytes: number): string {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)}MB`;
}

export async function runPythonAnalysis(
  filePath: string,
  sessionId: string
): Promise<AnalysisResult> {
  const start = Date.now();
  console.log(`\n[${sessionId}] ▶ Python analysis starting`);
  console.log(`[${sessionId}]   file : ${path.basename(filePath)}`);
  console.log(`[${sessionId}]   cmd  : ${PYTHON_BIN} ${PYTHON_SCRIPT}`);

  const proc = Bun.spawn([PYTHON_BIN, PYTHON_SCRIPT, filePath], {
    stdout: "pipe",
    stderr: "pipe",
  });

  // Drain stderr concurrently — using text() avoids per-chunk overhead
  const stderrPromise = new Response(proc.stderr).text().then((text) => {
    text.split("\n").filter(Boolean).forEach((line) => {
      console.log(`[${sessionId}] ⚙  ${line}`);
    });
  });

  // Read stdout (JSON output from Python)
  const stdoutPromise = new Response(proc.stdout).text();

  // Wait for both streams AND exit together — avoids deadlocks
  const [stdout, exitCode] = await Promise.all([
    stdoutPromise,
    proc.exited,
    stderrPromise,
  ]);

  const elapsed = ((Date.now() - start) / 1000).toFixed(2);

  if (exitCode !== 0) {
    console.error(`[${sessionId}] ✗ Python exited with code ${exitCode} after ${elapsed}s`);
    throw new Error(`Python analysis failed (exit ${exitCode})`);
  }

  let result: AnalysisResult;
  try {
    result = JSON.parse(stdout) as AnalysisResult;
  } catch {
    console.error(`[${sessionId}] ✗ Failed to parse JSON (${stdout.length} bytes)`);
    console.error(`[${sessionId}]   preview: ${stdout.slice(0, 300)}`);
    throw new Error(`Failed to parse Python output: ${stdout.slice(0, 200)}`);
  }

  const s = result.summary;
  console.log(`[${sessionId}] ✓ Analysis done in ${elapsed}s`);
  console.log(`[${sessionId}]   packets      : ${s.packetCount.toLocaleString()}`);
  console.log(`[${sessionId}]   duration     : ${(s.durationMs / 1000).toFixed(3)}s`);
  console.log(`[${sessionId}]   unique IPs   : ${s.uniqueIps}`);
  console.log(`[${sessionId}]   protocols    : ${JSON.stringify(s.protocols)}`);
  console.log(`[${sessionId}]   conversations: ${result.conversations.length}`);
  console.log(`[${sessionId}]   streams      : ${Object.keys(result.streams ?? {}).length}`);
  console.log(`[${sessionId}]   IOC ips      : ${result.iocs.ips.length}`);
  console.log(`[${sessionId}]   response     : ${fmt(stdout.length)}`);

  return result;
}
