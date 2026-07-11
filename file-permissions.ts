import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import * as path from "node:path";
import * as os from "node:os";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function normalizePath(p: string): string {
  const resolved = path.resolve(p).replace(/\\/g, "/");
  return resolved.length > 1 ? resolved.replace(/\/+$/, "") : resolved;
}

function expandTilde(p: string): string {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}

function isInsideAllowed(resolvedPath: string, allowedRoots: string[]): boolean {
  const normPath = normalizePath(resolvedPath);
  for (const root of allowedRoots) {
    const normRoot = normalizePath(root);
    if (normPath === normRoot || normPath.startsWith(normRoot + "/")) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Bash analysis constants
// ---------------------------------------------------------------------------

const DESTRUCTIVE_COMMANDS: Record<string, true> = {
  rm: true, rmdir: true,
  cp: true, mv: true, ln: true, install: true,
  mkdir: true, mktemp: true,
  touch: true,
  dd: true,
  tee: true,
  chmod: true, chown: true,
};

const COPY_MOVE_COMMANDS: Record<string, true> = { cp: true, mv: true, ln: true, install: true };

const OUTPUT_FLAG_COMMANDS: Record<string, true> = { curl: true, wget: true };

// Device sinks: writing to these doesn't touch the filesystem
const SAFE_REDIRECT_TARGETS: Record<string, true> = {
  "/dev/null": true, "/dev/stdout": true, "/dev/stderr": true,
};

const REDIRECT_RE = /(?:^|[\s;|&])(?:\d+&?)?>(?:>?)\s*(\S+)/g;

// ---------------------------------------------------------------------------
// Bash path extraction
// ---------------------------------------------------------------------------

function looksLikePath(token: string): boolean {
  if (token.startsWith("/") || token.startsWith("./") || token.startsWith("../") || token.startsWith("~/")) return true;
  if (token.includes("/") && !token.startsWith("-") && !token.startsWith("--")) return true;
  return false;
}

function getFirstWord(cmd: string): string {
  let trimmed = cmd.trim();
  // Strip sudo/env prefixes
  while (trimmed.startsWith("sudo ") || trimmed.startsWith("env ")) {
    trimmed = trimmed.replace(/^(?:sudo|env)\s+/, "");
  }
  const spaceIdx = trimmed.indexOf(" ");
  return spaceIdx === -1 ? trimmed : trimmed.slice(0, spaceIdx);
}

function extractPathTokens(cmd: string): string[] {
  const tokens: string[] = [];
  // Split on whitespace, filter for path-like tokens, skip flags
  const parts = cmd.split(/\s+/);
  for (const part of parts) {
    if (part.startsWith("-")) continue; // skip flags
    if (looksLikePath(part)) {
      tokens.push(part);
    }
  }
  return tokens;
}

function extractRedirectTargets(cmd: string): string[] {
  const targets: string[] = [];
  const re = new RegExp(REDIRECT_RE.source, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(cmd)) !== null) {
    const target = m[1];
    if (!target) continue;
    // Skip fd references like &1, &2
    if (/^&\d+$/.test(target)) continue;
    // Skip comparison operators
    if (target.startsWith("=")) continue;
    targets.push(target);
  }
  return targets;
}

function extractDdOutput(cmd: string): string | null {
  const m = cmd.match(/\bof=(\S+)/);
  return m ? m[1] : null;
}

function extractCurlWgetOutput(cmd: string, firstWord: string): string | null {
  if (firstWord === "curl") {
    const shortMatch = cmd.match(/\s-o\s+(\S+)/);
    if (shortMatch) return shortMatch[1];
    const longMatch = cmd.match(/\s--output(?:=|\s+)(\S+)/);
    if (longMatch) return longMatch[1];
  }
  if (firstWord === "wget") {
    const shortMatch = cmd.match(/\s-O\s+(\S+)/);
    if (shortMatch) return shortMatch[1];
    const longMatch = cmd.match(/\s--output-document(?:=|\s+)(\S+)/);
    if (longMatch) return longMatch[1];
  }
  return null;
}
function resolveAndCheck(targetPath: string, cwd: string, allowedRoots: string[]): { inside: boolean; resolved: string } {
  const expanded = expandTilde(targetPath);
  const resolved = normalizePath(path.resolve(cwd, expanded));
  return { inside: isInsideAllowed(resolved, allowedRoots), resolved };
}

// ---------------------------------------------------------------------------
// Bash validation
// ---------------------------------------------------------------------------

function validateBash(command: string, cwd: string, allowedRoots: string[]): { block: boolean; reason?: string } {
  // 1. Check redirect targets on ALL commands
  for (const target of redirectTargets) {
    const { inside, resolved } = resolveAndCheck(target, cwd, allowedRoots);
    if (!inside && !SAFE_REDIRECT_TARGETS[resolved]) {
      return { block: true, reason: `bash denied: redirect target "${resolved}" is outside the allowed directories` };
    }
  }

  const firstWord = getFirstWord(command);

  // 2. Check destructive commands
  if (DESTRUCTIVE_COMMANDS[firstWord]) {
    const pathTokens = extractPathTokens(command);

    // dd: also check of= target
    if (firstWord === "dd") {
      const ddTarget = extractDdOutput(command);
      if (ddTarget) {
        const { inside, resolved } = resolveAndCheck(ddTarget, cwd, allowedRoots);
        if (!inside) {
          return { block: true, reason: `bash denied: dd output target "${resolved}" is outside the allowed directories` };
        }
      }
    }

    // tee: all non-flag path args are write targets
    if (firstWord === "tee") {
      for (const token of pathTokens) {
        const { inside, resolved } = resolveAndCheck(token, cwd, allowedRoots);
        if (!inside) {
          return { block: true, reason: `bash denied: tee target "${resolved}" is outside the allowed directories` };
        }
      }
      return { block: false };
    }

    // chmod/chown: skip first arg (mode/owner), check remaining as file targets
    if (firstWord === "chmod" || firstWord === "chown") {
      const fileArgs = pathTokens.slice(1);
      for (const token of fileArgs) {
        const { inside, resolved } = resolveAndCheck(token, cwd, allowedRoots);
        if (!inside) {
          return { block: true, reason: `bash denied: ${firstWord} target "${resolved}" is outside the allowed directories` };
        }
      }
      return { block: false };
    }

    // cp/mv/ln/install: last path token is destination, rest are sources
    if (COPY_MOVE_COMMANDS[firstWord] && pathTokens.length >= 2) {
      const destToken = pathTokens[pathTokens.length - 1];
      const { inside, resolved } = resolveAndCheck(destToken, cwd, allowedRoots);
      if (!inside) {
        return { block: true, reason: `bash denied: ${firstWord} destination "${resolved}" is outside the allowed directories` };
      }
      return { block: false };
    }

    // All other destructive commands: check every path token
    for (const token of pathTokens) {
      const { inside, resolved } = resolveAndCheck(token, cwd, allowedRoots);
      if (!inside) {
        return { block: true, reason: `bash denied: ${firstWord} target "${resolved}" is outside the allowed directories` };
      }
    }
  }

  // 3. Check curl/wget output flags
  if (OUTPUT_FLAG_COMMANDS[firstWord]) {
    const outPath = extractCurlWgetOutput(command, firstWord);
    if (outPath) {
      const { inside, resolved } = resolveAndCheck(outPath, cwd, allowedRoots);
      if (!inside) {
        return { block: true, reason: `bash denied: ${firstWord} output target "${resolved}" is outside the allowed directories` };
      }
    }
  }

  return { block: false };
}


// ---------------------------------------------------------------------------
// Extension entry point
// ---------------------------------------------------------------------------

export default function filePermissions(pi: ExtensionAPI) {
  // Session start: log active restriction
  pi.on("session_start", async (_event, ctx) => {
    const msg = `[file-permissions] write/edit restricted to CWD + ~/.omp`;
    pi.logger.info(msg);
    if (ctx.hasUI) {
      ctx.ui.setStatus("file-permissions", msg);
    }
  });

  // System prompt injection: tell the LLM about the restriction
  pi.on("before_agent_start", async (event, ctx) => {
    return {
      systemPrompt: event.systemPrompt + [
        "",
        "## File Permission Policy",
        `Write and edit operations are restricted to the working directory (${ctx.cwd}) and ~/.omp.`,
        "Bash commands that modify files outside these directories will be blocked.",
        "Use `read` to inspect files anywhere; use `write`/`edit` only within the allowed directories.",
        "If blocked, do not attempt workarounds — report the limitation.",
      ].join("\n"),
    };
  });

  // Tool call interception: enforce restrictions
  pi.on("tool_call", async (event, ctx) => {
    const cwd = normalizePath(ctx.cwd);
    const ompDir = normalizePath(path.join(os.homedir(), ".omp"));
    const allowedRoots = [cwd, ompDir];

    // --- write tool ---
    if (event.toolName === "write") {
      const targetPath = typeof event.input.path === "string" ? event.input.path : "";
      if (!targetPath) {
        return { block: true, reason: "write requires a path" };
      }
      const resolved = normalizePath(path.resolve(cwd, expandTilde(targetPath)));
      if (!isInsideAllowed(resolved, allowedRoots)) {
        return { block: true, reason: `write denied: path "${resolved}" is outside the allowed directories (CWD and ~/.omp)` };
      }
      return undefined;
    }

    // --- edit tool ---
    if (event.toolName === "edit") {
      const input = typeof event.input.input === "string" ? event.input.input : "";
      const pathMatch = input.match(/^\[(.+?)#[0-9A-Fa-f]{4}\]/m);
      if (!pathMatch) {
        return undefined;
      }
      const targetPath = pathMatch[1];
      const resolved = normalizePath(path.resolve(cwd, expandTilde(targetPath)));
      if (!isInsideAllowed(resolved, allowedRoots)) {
        return { block: true, reason: `edit denied: path "${resolved}" is outside the allowed directories (CWD and ~/.omp)` };
      }
      return undefined;
    }

    // --- bash tool ---
    if (event.toolName === "bash") {
      const command = typeof event.input.command === "string" ? event.input.command : "";
      if (!command) return undefined;
      const result = validateBash(command, cwd, allowedRoots);
      if (result.block) {
        return { block: true, reason: result.reason };
      }
      return undefined;
    }

    return undefined;
  });
}
