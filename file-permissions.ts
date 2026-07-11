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

// Unraid: /mnt/cache/<share> and /mnt/user/<share> point to the same files.
// If CWD is under one, allow the mirror under the other.
function buildMirrorRoot(cwd: string): string | null {
  if (cwd === "/mnt/cache") return "/mnt/user";
  if (cwd === "/mnt/user") return "/mnt/cache";
  if (cwd.startsWith("/mnt/cache/")) return "/mnt/user/" + cwd.slice("/mnt/cache/".length);
  if (cwd.startsWith("/mnt/user/")) return "/mnt/cache/" + cwd.slice("/mnt/user/".length);
  return null;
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
  chmod: true, chown: true, sed: true,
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

function splitSubCommands(cmd: string): string[] {
  return cmd.split(/\s*(?:;|&&|\|\||\||&)\s*/).filter((s) => s.length > 0);
}

function extractPathTokens(cmd: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < cmd.length) {
    // skip whitespace
    while (i < cmd.length && /\s/.test(cmd[i])) i++;
    if (i >= cmd.length) break;
    let token = "";
    let quoted = false;
    let quoteChar = "";
    while (i < cmd.length) {
      const c = cmd[i];
      if (quoted) {
        if (c === quoteChar) { quoted = false; i++; continue; }
        token += c;
        i++;
      } else {
        if (c === '"' || c === "'") { quoted = true; quoteChar = c; i++; continue; }
        if (/\s/.test(c)) break;
        token += c;
        i++;
      }
    }
    if (!token || token.startsWith("-")) continue;
    if (looksLikePath(token)) tokens.push(token);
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

function checkSubCommand(subCmd: string, cwd: string, allowedRoots: string[]): { block: boolean; reason?: string } {
  const firstWord = getFirstWord(subCmd);
  if (!firstWord) return { block: false };

  // Destructive commands
  if (DESTRUCTIVE_COMMANDS[firstWord]) {
    const pathTokens = extractPathTokens(subCmd);

    if (firstWord === "dd") {
      const ddTarget = extractDdOutput(subCmd);
      if (ddTarget) {
        const { inside, resolved } = resolveAndCheck(ddTarget, cwd, allowedRoots);
        if (!inside) {
          return { block: true, reason: `bash denied: dd output target "${resolved}" is outside the allowed directories` };
        }
      }
    }

    if (firstWord === "tee") {
      for (const token of pathTokens) {
        const { inside, resolved } = resolveAndCheck(token, cwd, allowedRoots);
        if (!inside) {
          return { block: true, reason: `bash denied: tee target "${resolved}" is outside the allowed directories` };
        }
      }
      return { block: false };
    }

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

    if (COPY_MOVE_COMMANDS[firstWord] && pathTokens.length >= 2) {
      const destToken = pathTokens[pathTokens.length - 1];
      const { inside, resolved } = resolveAndCheck(destToken, cwd, allowedRoots);
      if (!inside) {
        return { block: true, reason: `bash denied: ${firstWord} destination "${resolved}" is outside the allowed directories` };
      }
      return { block: false };
    }

    for (const token of pathTokens) {
      const { inside, resolved } = resolveAndCheck(token, cwd, allowedRoots);
      if (!inside) {
        return { block: true, reason: `bash denied: ${firstWord} target "${resolved}" is outside the allowed directories` };
      }
    }
  }

  // curl/wget output flags
  if (OUTPUT_FLAG_COMMANDS[firstWord]) {
    const outPath = extractCurlWgetOutput(subCmd, firstWord);
    if (outPath) {
      const { inside, resolved } = resolveAndCheck(outPath, cwd, allowedRoots);
      if (!inside) {
        return { block: true, reason: `bash denied: ${firstWord} output target "${resolved}" is outside the allowed directories` };
      }
    }
  }

  return { block: false };
}

function validateBash(command: string, cwd: string, allowedRoots: string[]): { block: boolean; reason?: string } {
  // 1. Check redirect targets on the full command
  const redirectTargets = extractRedirectTargets(command);
  for (const target of redirectTargets) {
    const { inside, resolved } = resolveAndCheck(target, cwd, allowedRoots);
    if (!inside && !SAFE_REDIRECT_TARGETS[resolved]) {
      return { block: true, reason: `bash denied: redirect target "${resolved}" is outside the allowed directories` };
    }
  }

  // 2. Split on command separators and check each sub-command
  for (const subCmd of splitSubCommands(command)) {
    const result = checkSubCommand(subCmd, cwd, allowedRoots);
    if (result.block) return result;
  }

  return { block: false };
}


// ---------------------------------------------------------------------------
// Extension entry point
// ---------------------------------------------------------------------------

export default function filePermissions(pi: ExtensionAPI) {
  // Session start: log active restriction
  pi.on("session_start", async (_event, ctx) => {
    const mirror = buildMirrorRoot(normalizePath(ctx.cwd));
    const msg = mirror
      ? `[file-permissions] restricted to CWD + ${mirror} + ~/.omp`
      : `[file-permissions] restricted to CWD + ~/.omp`;
    pi.logger.info(msg);
    if (ctx.hasUI) {
      ctx.ui.setStatus("file-permissions", msg);
    }
  });

  // System prompt injection: tell the LLM about the restriction
  pi.on("before_agent_start", async (event, ctx) => {
    const mirror = buildMirrorRoot(normalizePath(ctx.cwd));
    const dirsMsg = mirror
      ? `the working directory (${ctx.cwd}), its mirror (${mirror}), and ~/.omp`
      : `the working directory (${ctx.cwd}) and ~/.omp`;
    return {
      systemPrompt: event.systemPrompt + [
        "",
        "## File Permission Policy",
        `Write and edit operations are restricted to ${dirsMsg}.`,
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
    const mirror = buildMirrorRoot(cwd);
    if (mirror) allowedRoots.push(mirror);

    // --- write tool ---
    if (event.toolName === "write") {
      const targetPath = typeof event.input.path === "string" ? event.input.path : "";
      if (!targetPath) {
        return { block: true, reason: "write requires a path" };
      }
      const resolved = normalizePath(path.resolve(cwd, expandTilde(targetPath)));
      if (!isInsideAllowed(resolved, allowedRoots)) {
        return { block: true, reason: `write denied: path "${resolved}" is outside the allowed directories` };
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
        return { block: true, reason: `edit denied: path "${resolved}" is outside the allowed directories` };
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
