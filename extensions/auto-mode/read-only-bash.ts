import { tmpdir } from "node:os";
import { existsSync, globSync } from "node:fs";
import type { BashAnalysis, BashCommandAnalysis } from "./bash.ts";
import { HOME } from "./constants.ts";
import { expandHomePattern, isInside, resolveInputPath, resolvePathForPolicy } from "./paths.ts";
import {
  hasUnquotedPathnameExpansion,
  matchesAllowedToolPatterns,
  matchesDeniedPath,
  recursiveSearchMayReachDeniedPath,
} from "./permissions.ts";
import type { EffectiveConfig } from "./types.ts";

/**
 * Read-only shell commands that skip the classifier, like Claude Code's
 * built-in set. Anything not recognised here is classified as usual.
 * A path must be in the working directory, the temp directory, or covered by a
 * `read(...)` entry in permissions.allow.
 */
const ANY_FLAGS = new Set([
  "ls", "cat", "echo", "printf", "pwd", "head", "tail", "grep", "wc", "stat",
  "du", "diff", "cut", "tr", "basename", "dirname", "true", "false",
]);
const SENSITIVE = /\.env\b|\.env$|secret|credential|password|token|\.pem$|\.key$|id_(rsa|ed25519|ecdsa)|auth\.json/i;
const GIT_READS = new Set(["status", "diff", "log", "show", "rev-parse", "ls-files", "blame", "shortlog", "describe", "merge-base"]);

function gitIsReadOnly(args: string[]): boolean {
  let i = 0;
  while (args[i] === "--no-pager" || args[i] === "-C") i += args[i] === "-C" ? 2 : 1;
  const [sub, ...rest] = args.slice(i);
  if (rest.some((arg) => /^--(output|ext-diff|textconv|contents)/.test(arg))) return false;
  if (GIT_READS.has(sub ?? "")) return true;
  if (sub === "branch") return rest.every((arg) => /^(-a|-r|-v|-vv|--all|--remotes|--show-current|--list)$/.test(arg));
  if (sub === "worktree" || sub === "stash") return rest[0] === "list";
  return sub === "remote" && rest.every((arg) => arg === "-v");
}

function commandIsReadOnly(name: string, args: string[]): boolean {
  if (ANY_FLAGS.has(name)) return true;
  const flags = args.filter((arg) => arg.startsWith("-"));
  switch (name) {
    case "cd": return args.length === 1 && flags.length === 0 && args[0] !== "";
    case "which": return flags.every((flag) => flag === "-a");
    case "uniq": return flags.length === args.length;
    case "sort": return flags.every((flag) => /^-([nruhVfbdgsk\d.,]+|t.)$/.test(flag));
    case "rg": return !flags.some((flag) => /^--(pre|hostname-bin|search-zip)|^-[a-zA-Z]*z/.test(flag));
    case "find": return !args.some((arg) => /^-(exec|ok|delete|fprint|fls|files0-from)/.test(arg));
    case "sed": return flags.includes("-n") && flags.every((flag) => /^-[nE]+$/.test(flag)) &&
      /^[\d,$;p\s]+$/.test(args.find((arg) => !arg.startsWith("-")) ?? "");
    case "jq": return !args.some((arg) => /\benv\b|\$ENV|\b(include|import)\b|^-[a-zA-Z]*[fL]|^--(from-file|library)/.test(arg));
    case "git": return gitIsReadOnly(args);
    default: return false;
  }
}

function pathIsReadable(path: string, cwd: string, config: EffectiveConfig): boolean {
  const real = resolvePathForPolicy(path) ?? path;
  if (SENSITIVE.test(path) || SENSITIVE.test(real)) return false;
  if (matchesDeniedPath(path, config.deniedPaths) || matchesDeniedPath(real, config.deniedPaths)) return false;
  if (recursiveSearchMayReachDeniedPath(real, config.deniedPaths)) return false;
  const realCwd = resolvePathForPolicy(cwd) ?? cwd;
  if (realCwd !== "/" && !isInside(resolvePathForPolicy(HOME) ?? HOME, realCwd) && isInside(real, realCwd)) return true;
  if (real !== tmpdir() && isInside(real, tmpdir())) return true;
  return matchesAllowedToolPatterns(config.permissionAllow, "read", { path: real }, cwd);
}

function globIsReadable(pattern: string, cwd: string, config: EffectiveConfig): boolean {
  try {
    const matches = globSync(pattern);
    return matches.length <= 1000 && matches.every((match) => pathIsReadable(match, cwd, config));
  } catch {
    return false;
  }
}

function redirectsAreHarmless(command: BashCommandAnalysis): boolean {
  return command.redirects.every((redirect) =>
    !redirect.heredoc && !redirect.targetDynamic && !redirect.variableName &&
    ((/^&?>>?$/.test(redirect.operator) && redirect.target === "/dev/null") ||
      (redirect.operator === ">&" && /^[12]$/.test(redirect.target ?? "")))
  );
}

export function isReadOnlyBash(
  analysis: BashAnalysis | undefined,
  cwd: string,
  config: EffectiveConfig,
): boolean {
  if (!analysis || analysis.errors.length > 0 || !analysis.allowStructureSafe || analysis.commands.length === 0) return false;
  if (analysis.redirects.length !== analysis.commands.reduce((n, command) => n + command.redirects.length, 0)) return false;
  // A failed `cd` leaves the shell where it was, so relative paths must be
  // readable from every directory the script may be in.
  const cwds = [cwd];
  if (!pathIsReadable(cwd, cwd, config)) return false;
  for (const command of analysis.commands) {
    const { name, args, argTexts } = command;
    if (!name || command.dynamic || command.dynamicName || command.dynamicShellScript) return false;
    // Rejects assignments such as `PATH=x ls`, and wrappers such as `env ls`.
    if (!command.raw.trimStart().startsWith(name) || command.effectiveCommand.name !== name) return false;
    if (!redirectsAreHarmless(command) || !commandIsReadOnly(name, args)) return false;
    if (name === "echo" || name === "printf" || name === "true" || name === "false") continue;
    for (const [index, arg] of args.entries()) {
      const text = argTexts[index] ?? arg;
      const glob = hasUnquotedPathnameExpansion(text);
      if (/^[^'"]*\{.*(,|\.\.).*\}/.test(text) || SENSITIVE.test(arg)) return false;
      if (glob && ["find", "sort", "sed", "git", "rg", "jq"].includes(name)) return false;
      if (arg.startsWith("-")) {
        if (/[/~]/.test(arg)) return false;
        continue;
      }
      if (/^~[^/]/.test(arg)) return false;
      for (const base of cwds) {
        const path = resolveInputPath(base, expandHomePattern(arg));
        if (!path) return false;
        // Search patterns and jq filters are not paths: they don't exist.
        if (!glob && name !== "cd" && !existsSync(path)) continue;
        if (!pathIsReadable(path, cwd, config)) return false;
        // `cat .e*` can reach .env, or a link that leads elsewhere, so check
        // what the pattern matches too.
        if (glob && !globIsReadable(path, cwd, config)) return false;
      }
    }
    if (name === "cd") {
      for (const base of [...cwds]) {
        const next = resolveInputPath(base, expandHomePattern(args[0]!));
        if (!next) return false;
        cwds.push(next);
      }
      if (cwds.length > 16) return false;
    }
  }
  return true;
}
