// check.mjs: the public-text check, run by .github/workflows/public-text.yml on a pull request of a
// public repository. It reads the text the pull request would publish:
//
//   - the lines its diff adds, and the paths of the files it adds, changes or renames;
//   - its title and its body, and in Actions every earlier title and every earlier revision of
//     the body, which GitHub keeps public in the pull request's history;
//   - the message, author and committer of every commit from the merge base to the head, and each
//     one's own patch, read as the diff is: a line a later commit removes is still public on the
//     commit that added it. A merge's patch is its own lines alone (git's remerge diff), so what
//     a merge of the base brings in, public already, is not read again;
//
// and matches each line against the classes of patterns.json, and, when given gitleaks, has gitleaks
// look for secrets in the same text. A hit is printed as its place (a file and line, the title, a line
// of the body, or a commit and line) and its class, never as the text it matched, so the log doesn't
// publish that text a second time. Exit 0 when nothing is hit, 1 when something is, and 2 when the
// check could not run, in which case nothing was checked.
//
//   node check.mjs --patterns <patterns.json> --repo <clone> [--gitleaks <gitleaks binary>]
//
// In Actions it reads the pull request from the event's file, GITHUB_EVENT_PATH, and its earlier
// titles and body revisions from GitHub's GraphQL API, with the job's own token, GITHUB_TOKEN, which
// needs no permission beyond reading the pull request; anywhere else, from BASE_SHA and HEAD_SHA
// (full shas), PR_TITLE and PR_BODY, with no earlier revision. GITHUB_EVENT_NAME, when set, must be
// pull_request. It runs no code from the pull request: git reads the clone, and nothing in it is
// executed.
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// load reads patterns.json's text into its classes, and refuses a file it cannot read whole.
export function load(text) {
  const doc = JSON.parse(text);
  if (doc.version !== 1 || !Array.isArray(doc.classes) || doc.classes.length === 0) {
    throw new Error("patterns: want version 1 and at least one class");
  }
  const names = new Set();
  return doc.classes.map((c) => {
    if (typeof c.name !== "string" || !/^[a-z][a-z-]*$/.test(c.name) || names.has(c.name)) {
      throw new Error("patterns: every class has a distinct name of lower-case letters and -");
    }
    names.add(c.name);
    if (typeof c.what !== "string" || typeof c.pattern !== "string") {
      throw new Error(`patterns: class ${c.name} wants what and pattern`);
    }
    const flags = c.flags ?? "";
    if (!/^[imsu]*$/.test(flags)) throw new Error(`patterns: class ${c.name}: flags may hold only i, m, s and u`);
    const allow = c.allow ?? [];
    if (!Array.isArray(allow) || allow.some((a) => typeof a !== "string")) {
      throw new Error(`patterns: class ${c.name}: allow is a list of expressions`);
    }
    const group = c.allowGroup ?? 0;
    if (!Number.isInteger(group) || group < 0) throw new Error(`patterns: class ${c.name}: allowGroup is a group number`);
    return {
      name: c.name,
      what: c.what,
      re: new RegExp(c.pattern, flags + "g"),
      allow: allow.map((a) => new RegExp(a, "i")),
      group,
    };
  });
}

// scan is the hits in text, one per match: its 1-based line and its class.
export function scan(classes, text) {
  const out = [];
  (text ?? "").split("\n").forEach((raw, i) => {
    const line = raw.replace(/\r$/, "");
    for (const c of classes) {
      for (const m of line.matchAll(c.re)) {
        const part = m[c.group] ?? "";
        if (c.allow.some((a) => a.test(part))) continue;
        out.push({ line: i + 1, cls: c });
      }
    }
  });
  return out;
}

// unquote reads a path as git writes it in a diff header: bare, or in double quotes with C escapes.
export function unquote(p) {
  if (!p.startsWith('"')) return p;
  const bytes = [];
  const body = p.slice(1, -1);
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== "\\") {
      bytes.push(...Buffer.from(ch, "utf8"));
      continue;
    }
    const next = body[++i];
    if (/[0-7]/.test(next)) {
      bytes.push(parseInt(body.slice(i, i + 3), 8));
      i += 2;
    } else {
      bytes.push({ n: 10, t: 9, r: 13, a: 7, b: 8, f: 12, v: 11 }[next] ?? next.charCodeAt(0));
    }
  }
  return Buffer.from(bytes).toString("utf8");
}

// scanDiff is the hits in a diff written with --unified=0: in the lines it adds, each at its line in
// the new file, and in the paths it adds, changes or renames to.
export function scanDiff(classes, diff) {
  const files = []; // the paths, in the diff's order
  const hits = []; // {file, line, cls}, line 0 for the path itself
  const added = []; // {file, line, text}: each path and added line, in order, for gitleaks
  let file = -1;
  let next = 0; // the new file's line the next added line is at
  let olds = 0; // the removed lines still to come in this hunk
  let news = 0; // the added lines still to come in this hunk
  const begin = (path) => {
    if (file !== -1 && files[file] === path) return;
    files.push(path);
    file = files.length - 1;
    added.push({ file, line: 0, text: path });
    for (const h of scan(classes, path)) hits.push({ file, line: 0, cls: h.cls });
  };
  for (const raw of diff.split("\n")) {
    // Inside a hunk, a line is read by its first character alone, so an added line that starts
    // with ++ or a removed one that starts with -- is never read as a header.
    if (olds + news > 0) {
      if (raw.startsWith("+") && news > 0) {
        added.push({ file, line: next, text: raw.slice(1) });
        for (const h of scan(classes, raw.slice(1))) hits.push({ file, line: next, cls: h.cls });
        next++;
        news--;
      } else if (raw.startsWith("-") && olds > 0) {
        olds--;
      } else if (!raw.startsWith("\\")) {
        throw new Error("the diff has a hunk shorter than its header says");
      }
      continue;
    }
    if (raw.startsWith("diff --git ")) {
      file = -1;
    } else if (raw.startsWith("rename to ")) {
      begin(unquote(raw.slice("rename to ".length)));
    } else if (raw.startsWith("+++ ")) {
      const p = unquote(raw.slice(4));
      if (p !== "/dev/null") begin(p.replace(/^b\//, ""));
    } else if (raw.startsWith("@@ ")) {
      const m = raw.match(/^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
      if (!m) throw new Error("the diff has a hunk header this check cannot read");
      olds = m[1] === undefined ? 1 : Number(m[1]);
      next = Number(m[2]);
      news = m[3] === undefined ? 1 : Number(m[3]);
    }
  }
  return { files, hits, added };
}

// findings is the hits in entries, the paths and added lines of a diff that scanDiff read, whose
// paths are files: patterns.json's classes in each one's text, and, given gitleaks, gitleaks's
// findings, with gitleaks-testdata.toml for the lines added to a file at testdataPath,
// gitleaks-gosum.toml for the lines added to a file at gosumPath, and gitleaks.toml for every path
// and every other line. Each hit is {file, line, cls, what}, at its entry's file and line, line 0 for
// a path.
function findings(classes, files, entries, bin) {
  const out = [];
  for (const a of entries) {
    for (const h of scan(classes, a.text)) out.push({ file: a.file, line: a.line, cls: h.cls.name, what: h.cls.what });
  }
  if (!bin) return out;
  // The entries go to gitleaks one to a line, so a finding's line is the index of what it found in.
  const testdata = (a) => a.line > 0 && testdataPath.test(files[a.file]);
  const gosum = (a) => a.line > 0 && gosumPath.test(files[a.file]);
  const runs = [
    { config: gitleaksConfig, lines: entries.filter((a) => !testdata(a) && !gosum(a)) },
    { config: gitleaksTestdataConfig, lines: entries.filter(testdata) },
    { config: gitleaksGosumConfig, lines: entries.filter(gosum) },
  ];
  for (const { config, lines } of runs) {
    if (lines.length === 0) continue;
    // Each line ends in a newline, the last one too. gitleaks gives an allowlist whose regexTarget
    // is line the text from the newline before the match to the newline after it; a last line with
    // no newline after it would be given as the whole input, which no one-line allowance matches.
    for (const f of gitleaks(bin, lines.map((a) => `${a.text}\n`).join(""), config)) {
      const a = lines[f.StartLine - 1];
      if (!a) throw new Error("gitleaks reported a line past the end of the diff");
      out.push({ file: a.file, line: a.line, cls: "secret", what: secret(f) });
    }
  }
  return out;
}

const secret = (f) => `a secret (gitleaks rule ${f.RuleID})`;

// The flags of every diff the check reads, the head diff and each commit's patch alike. --text: a
// file git calls binary is read line by line like any other, so its content and its path are
// checked. Without it, git prints one line saying the files differ, and nothing to scan.
const diffFlags = ["--text", "--no-color", "--no-ext-diff", "--unified=0", "-M"];

// A time as GitHub writes one, the only text of a revision's that a hit's place holds.
const stamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

// readRevisions is the pull request's earlier revisions as run takes them, {title, body}, each a list
// of {at, text}: a title as it was before it was renamed at at, and the body as it was edited at at.
// Anything else is refused, so a revision that could not be read is never one read as clean.
export function readRevisions(v) {
  const list = (k) => {
    const l = v?.[k];
    if (!Array.isArray(l) || l.some((e) => typeof e?.text !== "string" || typeof e.at !== "string" || !stamp.test(e.at))) {
      throw new Error(`the pull request's earlier ${k}s are not a list of texts and times`);
    }
    return l;
  };
  return { title: list("title"), body: list("body") };
}

// The GraphQL queries fetchRevisions pages through, by the pull request's connection each reads.
const revisionQueries = {
  userContentEdits:
    "query($id: ID!, $after: String) { node(id: $id) { ... on PullRequest { userContentEdits(first: 100, after: $after) { pageInfo { hasNextPage endCursor } nodes { editedAt deletedAt diff } } } } }",
  timelineItems:
    "query($id: ID!, $after: String) { node(id: $id) { ... on PullRequest { timelineItems(first: 100, after: $after, itemTypes: [RENAMED_TITLE_EVENT]) { pageInfo { hasNextPage endCursor } nodes { ... on RenamedTitleEvent { createdAt previousTitle } } } } } }",
};

// fetchRevisions reads the pull request of the event's file, GITHUB_EVENT_PATH, from GitHub's GraphQL
// API (GITHUB_GRAPHQL_URL) with the token GITHUB_TOKEN: the body's every revision that GitHub keeps
// (userContentEdits, whose diff is the whole body as edited), and the title before each rename
// (RenamedTitleEvent). A revision whose owner deleted it from the history is not public, and is left
// out; a body edit that is not deleted and has no diff, or a rename with no earlier title or time, is
// one that could not be read, and throws. get is fetch, or a stand-in. Any failure throws, so a history
// that could not be read is never read as an empty one; nothing it read is ever in what it throws.
//
// It takes the token: env's GITHUB_TOKEN is deleted before anything else is done, read or refused, so
// that, given process.env, no git or gitleaks this check starts after it holds the token.
export async function fetchRevisions(env, get = fetch) {
  const token = env.GITHUB_TOKEN;
  delete env.GITHUB_TOKEN;
  if (!env.GITHUB_EVENT_PATH) throw new Error("GITHUB_EVENT_PATH is not set");
  const id = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")).pull_request?.node_id;
  if (typeof id !== "string" || !/^[A-Za-z0-9_=-]+$/.test(id)) throw new Error("the event names no pull request's node");
  if (!token) throw new Error("GITHUB_TOKEN is not set, so the pull request's earlier revisions cannot be read");
  const url = env.GITHUB_GRAPHQL_URL || "https://api.github.com/graphql";
  if (!url.startsWith("https://")) throw new Error("GITHUB_GRAPHQL_URL is not an https url");
  const all = async (field) => {
    const nodes = [];
    let after = null;
    for (let i = 0; i < 100; i++) {
      const r = await get(url, {
        method: "POST",
        headers: { authorization: `bearer ${token}`, "content-type": "application/json", "user-agent": "public-text" },
        body: JSON.stringify({ query: revisionQueries[field], variables: { id, after } }),
      });
      if (!r.ok) throw new Error(`GitHub's GraphQL API answered ${r.status} for the pull request's ${field}`);
      const doc = await r.json();
      if (Array.isArray(doc?.errors) && doc.errors.length > 0) {
        throw new Error(`GitHub's GraphQL API answered an error for the pull request's ${field}: ${String(doc.errors[0]?.type ?? "no type")}`);
      }
      const page = doc?.data?.node?.[field];
      if (!Array.isArray(page?.nodes) || typeof page.pageInfo?.hasNextPage !== "boolean") {
        throw new Error(`GitHub's GraphQL API answered no ${field} for the pull request`);
      }
      nodes.push(...page.nodes);
      if (!page.pageInfo.hasNextPage) return nodes;
      after = page.pageInfo.endCursor;
      if (typeof after !== "string") throw new Error(`GitHub's GraphQL API answered a page of ${field} with no cursor`);
    }
    throw new Error(`the pull request has more than 100 pages of ${field}`);
  };
  const body = [];
  for (const n of await all("userContentEdits")) {
    if (n && n.deletedAt != null) continue;
    if (typeof n?.diff !== "string") throw new Error("GitHub's GraphQL API answered a body edit that is not deleted and has no diff");
    body.push({ at: n.editedAt, text: n.diff });
  }
  const title = [];
  for (const n of await all("timelineItems")) {
    if (typeof n?.previousTitle !== "string" || typeof n.createdAt !== "string") {
      throw new Error("GitHub's GraphQL API answered a title rename with no earlier title or no time");
    }
    title.push({ at: n.createdAt, text: n.previousTitle });
  }
  return readRevisions({ title, body });
}

// escape writes a value into a workflow command, as GitHub reads one.
const escape = (s, prop) => {
  let out = String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
  if (prop) out = out.replace(/:/g, "%3A").replace(/,/g, "%2C");
  return out;
};

// The gitleaks configs beside this file. gitleaks.toml is gitleaks's own rules, for every line but
// those below. gitleaks-testdata.toml is the same rules and one allowlist entry, for the lines a pull
// request adds to a file whose path is testdataPath: a golangci-lint plugin's recorded JSON.
// gitleaks-gosum.toml is the same rules and one allowlist entry, for the lines a pull request adds to
// a file whose path is gosumPath: a Go checksum file, go.sum or go.work.sum in any folder, or a tool's
// .sum file in tools/. gitleaks reads text on its stdin and sees no path, so the path is decided here,
// from git's diff; gitleaks's own paths allowlist for go.sum never matches.
const gitleaksConfig = join(dirname(fileURLToPath(import.meta.url)), "gitleaks.toml");
const gitleaksTestdataConfig = join(dirname(fileURLToPath(import.meta.url)), "gitleaks-testdata.toml");
const gitleaksGosumConfig = join(dirname(fileURLToPath(import.meta.url)), "gitleaks-gosum.toml");
export const testdataPath = /^plugins\/golangci-lint\/[^/]+\/testdata\/.+\.json$/;
export const gosumPath = /(?:^|\/)go\.(?:work\.)?sum$|^tools\/[^/]+\.sum$/;

// gitleaks has the gitleaks binary scan input, given on its stdin, and returns the findings of its
// JSON report. Text is given on stdin, never as a clone to scan, because gitleaks honours a
// .gitleaksignore inside a clone it scans, which the pull request could add. It runs in an empty
// folder of its own, with this check's config and with inline gitleaks:allow comments ignored, so
// nothing the pull request holds can tell it to look away. Any failure of gitleaks itself throws, so
// a scan that did not run is never read as a clean one.
function gitleaks(bin, input, config = gitleaksConfig) {
  const dir = mkdtempSync(join(tmpdir(), "public-text-"));
  const report = join(dir, "report.json");
  const r = spawnSync(
    bin,
    [
      "stdin",
      "--config", config,
      "--gitleaks-ignore-path", dir,
      "--ignore-gitleaks-allow",
      "--redact",
      "--no-banner",
      "--no-color",
      "--log-level", "error",
      "--exit-code", "0",
      "--report-format", "json",
      "--report-path", report,
    ],
    { cwd: dir, env: { PATH: process.env.PATH ?? "" }, input: input ?? "", encoding: "utf8", maxBuffer: 1 << 28 },
  );
  if (r.error || r.status !== 0) {
    throw new Error(`gitleaks failed (${r.error ? r.error.code : `exit ${r.status}`}): ${(r.stderr ?? "").trim().split("\n").pop()}`);
  }
  const findings = JSON.parse(readFileSync(report, "utf8"));
  if (!Array.isArray(findings)) throw new Error("gitleaks wrote a report that is not a list");
  return findings;
}

// pullRequest reads the pull request's base and head shas, title and body. In Actions it reads them
// from the event's own file, GITHUB_EVENT_PATH, and never from the environment: the runner prints a
// step's env block in the log, which would publish the title and body there a second time. Anywhere
// else, it reads BASE_SHA, HEAD_SHA, PR_TITLE and PR_BODY.
export function pullRequest(env) {
  if (env.GITHUB_ACTIONS === "true" && !env.GITHUB_EVENT_PATH) throw new Error("GITHUB_EVENT_PATH is not set");
  if (!env.GITHUB_EVENT_PATH) {
    return { base: env.BASE_SHA ?? "", head: env.HEAD_SHA ?? "", title: env.PR_TITLE ?? "", body: env.PR_BODY ?? "" };
  }
  const p = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")).pull_request;
  if (p === null || typeof p !== "object") throw new Error("the event holds no pull request");
  const text = (v, what) => {
    if (v === null || v === undefined) return "";
    if (typeof v !== "string") throw new Error(`the pull request's ${what} is not text`);
    return v;
  };
  const sha = (v) => (typeof v === "string" ? v : "");
  return { base: sha(p.base?.sha), head: sha(p.head?.sha), title: text(p.title, "title"), body: text(p.body, "body") };
}

// run is the check: it prints each hit and a summary, and returns the exit status. revisions is the
// pull request's earlier titles and body revisions, as fetchRevisions reads them; in Actions a run
// without them is 2, and anywhere else there are none unless given.
export function run(argv, env, out = console.log, revisions = undefined) {
  const args = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!["--patterns", "--repo", "--gitleaks"].includes(argv[i]) || argv[i + 1] === undefined) {
      out(`::error title=public-text::usage: check.mjs --patterns <file> --repo <clone> [--gitleaks <binary>]`);
      return 2;
    }
    args[argv[i].slice(2)] = argv[i + 1];
  }
  // gitleaks runs in a folder of its own, so a path to it is made absolute here; a bare name is
  // still looked up on PATH.
  if (args.gitleaks && args.gitleaks.includes("/")) args.gitleaks = resolve(args.gitleaks);
  if (!args.patterns || !args.repo) {
    out(`::error title=public-text::usage: check.mjs --patterns <file> --repo <clone> [--gitleaks <binary>]`);
    return 2;
  }
  if (env.GITHUB_EVENT_NAME !== undefined && env.GITHUB_EVENT_NAME !== "pull_request") {
    out(`::error title=public-text::public-text runs on pull_request only, and this run is ${escape(env.GITHUB_EVENT_NAME)}`);
    return 2;
  }
  let pr;
  try {
    pr = pullRequest(env);
  } catch (e) {
    out(`::error title=public-text::the check could not run, so nothing was checked: ${escape(e.message.split("\n")[0])}`);
    return 2;
  }
  if (env.GITHUB_ACTIONS === "true" && revisions === undefined) {
    out(`::error title=public-text::the check could not run, so nothing was checked: the pull request's earlier revisions were not read`);
    return 2;
  }
  for (const k of ["base", "head"]) {
    if (!/^[0-9a-f]{40}$/.test(pr[k])) {
      out(`::error title=public-text::the pull request's ${k} is not a full commit sha`);
      return 2;
    }
  }

  const hits = []; // {place, file?, line?, what, cls}
  let files;
  let commits;
  let earlier;
  try {
    earlier = revisions === undefined ? { title: [], body: [] } : readRevisions(revisions);
    const classes = load(readFileSync(args.patterns, "utf8"));
    const git = (...a) =>
      execFileSync("git", ["-C", args.repo, "-c", "core.quotePath=false", ...a], { encoding: "utf8", maxBuffer: 1 << 30 });
    const base = git("merge-base", pr.base, pr.head).trim();
    const range = `${base}..${pr.head}`;

    const diff = scanDiff(classes, git("diff", ...diffFlags, base, pr.head));
    files = diff.files;
    // The diff's hits are gathered first, gitleaks's with the rest, so that a file whose path either
    // one hits is named by its number in the diff in every line about it, never by its path.
    const fileHits = findings(classes, files, diff.added, args.gitleaks);
    const named = new Set(fileHits.filter((h) => h.line === 0).map((h) => h.file));
    for (const h of fileHits) {
      if (h.line === 0) hits.push({ place: `the path of file ${h.file + 1} of the diff`, cls: h.cls, what: h.what });
      else if (named.has(h.file)) hits.push({ place: `file ${h.file + 1} of the diff, line ${h.line}`, cls: h.cls, what: h.what });
      else hits.push({ place: `${files[h.file]}, line ${h.line}`, file: files[h.file], line: h.line, cls: h.cls, what: h.what });
    }

    for (const h of scan(classes, pr.title)) hits.push({ place: "the pull request's title", cls: h.cls.name, what: h.cls.what });
    for (const h of scan(classes, pr.body)) hits.push({ place: `the pull request's body, line ${h.line}`, cls: h.cls.name, what: h.cls.what });

    // An earlier title the same as the title is read as the title, and a revision's line the same as
    // a line of the body as the body's; every other one is named by its time.
    const bodyNow = new Set(pr.body.split("\n").map((l) => l.replace(/\r$/, "")));
    const freshLine = (text, n) => {
      const line = text.split("\n")[n - 1];
      return line === undefined || !bodyNow.has(line.replace(/\r$/, ""));
    };
    const titles = earlier.title.filter((e) => e.text !== pr.title);
    for (const e of titles) {
      for (const h of scan(classes, e.text)) hits.push({ place: `the pull request's title before ${e.at}`, cls: h.cls.name, what: h.cls.what });
    }
    for (const e of earlier.body) {
      for (const h of scan(classes, e.text)) {
        if (freshLine(e.text, h.line)) hits.push({ place: `the pull request's body as it was at ${e.at}, line ${h.line}`, cls: h.cls.name, what: h.cls.what });
      }
    }

    // -z ends each commit's record with a NUL, a byte git never lets a message, a name or an email
    // hold. A record is the sha, the author, the committer, then the message.
    commits = git("log", "-z", "--format=%H%n%an <%ae>%n%cn <%ce>%n%B", range)
      .split("\0")
      .filter((r) => r !== "")
      .map((r) => {
        const [sha, author, committer, ...msg] = r.split("\n");
        if (!/^[0-9a-f]{40}$/.test(sha) || committer === undefined) throw new Error("git log wrote a record the check cannot read");
        return { sha, author, committer, msg: msg.join("\n") };
      });
    for (const c of commits) {
      for (const who of ["author", "committer"]) {
        for (const h of scan(classes, c[who])) hits.push({ place: `commit ${c.sha}, ${who}`, cls: h.cls.name, what: h.cls.what });
      }
      for (const h of scan(classes, c.msg)) hits.push({ place: `commit ${c.sha}, message line ${h.line}`, cls: h.cls.name, what: h.cls.what });
    }

    // Each commit's own patch, read as the head diff is. What the head diff holds is not read again:
    // a line it adds to the same path is its hit already, and a path it holds is named, or not, as
    // it is there. A merge's patch is its remerge diff: what the merge's own commit changes from the
    // merge git would make of its parents, so a merge of the base reads none of the base's lines.
    const key = (path, a) => `${path}\0${a.line === 0 ? "" : "+"}\0${a.text}`;
    const held = new Set(diff.added.map((a) => key(files[a.file], a)));
    const heldNamed = new Set(fileHits.filter((h) => h.line === 0).map((h) => files[h.file]));
    // git log lists the newest first; the patches are read oldest first, so their hits come in the
    // order the history made them.
    for (const c of [...commits].reverse()) {
      const d = scanDiff(classes, git("show", "--format=", ...diffFlags, "--diff-merges=remerge", c.sha));
      const patchHits = findings(classes, d.files, d.added.filter((a) => !held.has(key(d.files[a.file], a))), args.gitleaks);
      const patchNamed = new Set(patchHits.filter((h) => h.line === 0).map((h) => h.file));
      d.files.forEach((p, i) => heldNamed.has(p) && patchNamed.add(i));
      for (const h of patchHits) {
        let place = `commit ${c.sha}, ${d.files[h.file]}, line ${h.line}`;
        if (h.line === 0) place = `commit ${c.sha}, the path of file ${h.file + 1} of its patch`;
        else if (patchNamed.has(h.file)) place = `commit ${c.sha}, file ${h.file + 1} of its patch, line ${h.line}`;
        hits.push({ place, cls: h.cls, what: h.what });
      }
    }

    if (args.gitleaks) {
      for (const f of gitleaks(args.gitleaks, pr.title)) hits.push({ place: "the pull request's title", cls: "secret", what: secret(f) });
      for (const f of gitleaks(args.gitleaks, pr.body)) {
        hits.push({ place: `the pull request's body, line ${f.StartLine}`, cls: "secret", what: secret(f) });
      }
      for (const e of titles) {
        for (const f of gitleaks(args.gitleaks, e.text)) hits.push({ place: `the pull request's title before ${e.at}`, cls: "secret", what: secret(f) });
      }
      for (const e of earlier.body) {
        for (const f of gitleaks(args.gitleaks, e.text)) {
          if (freshLine(e.text, f.StartLine)) hits.push({ place: `the pull request's body as it was at ${e.at}, line ${f.StartLine}`, cls: "secret", what: secret(f) });
        }
      }
      for (const c of commits) {
        for (const f of gitleaks(args.gitleaks, c.msg)) {
          hits.push({ place: `commit ${c.sha}, message line ${f.StartLine}`, cls: "secret", what: secret(f) });
        }
      }
    }
  } catch (e) {
    out(`::error title=public-text::the check could not run, so nothing was checked: ${escape(e.message.split("\n")[0])}`);
    return 2;
  }

  for (const h of hits) {
    const at = h.file ? ` file=${escape(h.file, true)},line=${h.line},` : " ";
    out(`::error${at}title=public-text ${h.cls}::${escape(h.place)}: ${escape(h.what)}`);
  }
  const revs = earlier.title.length + earlier.body.length;
  const scope = `${files.length} files, the title, the body and ${commits.length} commits' messages, identities and patches, and ${revs} earlier revisions of the title and body${args.gitleaks ? ", with gitleaks" : ", without gitleaks"}`;
  const counts = {};
  for (const h of hits) counts[h.cls] = (counts[h.cls] ?? 0) + 1;
  const tally = Object.entries(counts)
    .map(([k, n]) => `${k} ${n}`)
    .join(", ");
  const line = hits.length ? `public-text: ${hits.length} hits (${tally}) over ${scope}` : `public-text: no hits over ${scope}`;
  out(line);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${line}\n`);
  return hits.length ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let revisions;
  let read = true;
  if (process.env.GITHUB_ACTIONS === "true") {
    try {
      revisions = await fetchRevisions(process.env);
    } catch (e) {
      console.log(`::error title=public-text::the check could not run, so nothing was checked: ${escape(e.message.split("\n")[0])}`);
      read = false;
    }
  }
  process.exitCode = read ? run(process.argv.slice(2), process.env, console.log, revisions) : 2;
}
