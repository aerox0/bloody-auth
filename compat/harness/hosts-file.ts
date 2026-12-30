import {
  appendFileSync,
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";

const HOSTS_PATH = "/etc/hosts";
const LOCK_DIR = "/tmp/opencode";
const LOCK_PATH = `${LOCK_DIR}/bloody-auth-etc-hosts.lock`;
const STALE_LOCK_MS = 30_000;
const LOCK_TIMEOUT_MS = 10_000;

function sleepSync(ms: number): void {
  const buf = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buf, 0, 0, ms);
}

function withHostsLock<T>(fn: () => T): T {
  mkdirSync(LOCK_DIR, { recursive: true });
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd: number | null = null;
  while (fd === null) {
    try {
      fd = openSync(LOCK_PATH, "wx");
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "EEXIST") throw error;
      try {
        const st = statSync(LOCK_PATH);
        if (Date.now() - st.mtimeMs > STALE_LOCK_MS) {
          unlinkSync(LOCK_PATH);
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error("Timed out waiting for /etc/hosts lock");
      }
      sleepSync(10);
    }
  }
  try {
    return fn();
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Ignore close failure.
    }
    try {
      unlinkSync(LOCK_PATH);
    } catch {
      // Ignore unlock failure.
    }
  }
}

export function addHostsEntries(lines: readonly string[]): void {
  const normalized = lines.map((l) => l.trim()).filter((l) => l.length > 0);
  if (normalized.length === 0) return;
  withHostsLock(() => {
    appendFileSync(HOSTS_PATH, `\n${normalized.join("\n")}\n`, "utf8");
  });
}

export function removeHostsEntries(lines: readonly string[]): void {
  const targets = new Set(
    lines.map((l) => l.trim()).filter((l) => l.length > 0),
  );
  if (targets.size === 0) return;
  withHostsLock(() => {
    const contents = readFileSync(HOSTS_PATH, "utf8");
    const filtered = contents
      .split("\n")
      .filter((line) => !targets.has(line.trim()))
      .join("\n");
    writeFileSync(HOSTS_PATH, filtered, "utf8");
  });
}
