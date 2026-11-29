import fs from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * True when the module at `importMetaUrl` is the process entry point.
 *
 * The naive check `import.meta.url === \`file://${process.argv[1]}\`` silently fails
 * when the install path contains spaces or CJK characters (percent-encoded in the URL),
 * when it is reached through a symlink (macOS /tmp -> /private/tmp), or on Windows.
 * In that case `node src/mcp-server.mjs` would exit without serving anything.
 * @param {string} importMetaUrl
 */
export function isMainModule(importMetaUrl) {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(fileURLToPath(importMetaUrl)) === fs.realpathSync(entry);
  } catch {
    return false;
  }
}
