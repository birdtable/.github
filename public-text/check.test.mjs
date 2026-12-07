// The tests of check.mjs: node --test public-text/
//
// Every text that a class hits is built by joining its parts at run time, so this file holds none of
// them as written. The tests that run gitleaks itself take its path from GITLEAKS, and fail rather
// than pass quietly when CI is set and GITLEAKS is not.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { fetchRevisions, gosumPath, load, readRevisions, run, scan, scanDiff, testdataPath, unquote } from "./check.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const patterns = join(here, "patterns.json");
const classes = load(readFileSync(patterns, "utf8"));
const j = (...parts) => parts.join("");
const classesOf = (text) => scan(classes, text).map((h) => h.cls.name);

// The texts each class hits, and the near misses it lets through.
const cases = {
  home: {
    hit: [
      j("/Use", "rs/fixture/x"),
      j("cd /ho", "me/fixture/src"),
      j("C:", "\\Users\\fixture\\x"),
      j("C:", "\\\\Users\\\\fixture\\\\x"),
      j("c:/", "users/fixture/x"),
      j("file:///Use", "rs/fixture/x"),
      j('"/ho', 'me/fixture/"'),
    ],
    miss: [
      j("/Use", "rs/a/x"),
      j("/ho", "me/u/x"),
      j("C:", "\\Users\\<user>\\x"),
      j("/ho", "me/someone/x"),
      j("C:", "\\Users\\..\\x"),
      j("https://github.com/use", "rs/fixture/x"),
      j("/tmp/ho", "me/fixture/x"),
      j("/ho", "me/fixture"),
    ],
  },
  email: {
    hit: [j("someone", "@", "birdtable.fixture"), j("a.b+c", "@", "mail.fixture.org"), j("x", "@", "v2mail.org"), j("x", "@", "v1.2.3mail.org")],
    miss: [
      j("12345+someone", "@", "users.noreply.github.com"),
      j("noreply", "@", "github.com"),
      j("noreply", "@", "anthropic.com"),
      j("someone", "@", "example.com"),
      j("someone", "@", "mail.example.org"),
      j("someone", "@", "example.net"),
      j("someone", "@", "host.example"),
      j("someone", "@", "host.invalid"),
      j("someone", "@", "host.test"),
      j("someone", "@", "localhost"),
      j("golang.org/toolchain", "@", "v0.0.1-go1.27.4.darwin"),
    ],
  },
  decision: {
    hit: [j("P", "D-1"), j("as G", "D-43 says"), j("X", "D-9"), j("D", "L-886"), j("AB", "C", "D-12")],
    miss: [j("BS", "D-3"), j("BS", "D-2-Clause"), j("P", "D-"), j("p", "d-1"), j("ABC", "D", "D-1")],
  },
  session: {
    hit: [j("https://claude.ai/code/", "session_", "01R3"), j("session_", "014a3uhWBYey8jPfkQ93")],
    miss: [j("session_", "id"), j("new_", "session_state"), j("session_", "short")],
  },
  agent: {
    hit: [
      j("platform", "-hub"),
      j("review", "-fable"),
      j("fable", "-process"),
      j("files", "-review-2"),
      j("process", "-1"),
      j("files", "-lead"),
      j("console", "-lander"),
      j("process", "-review"),
      j("to console", "-7."),
      j("tmp/process", "-1"),
      j("x.files", "-lead"),
      // A lent session's label, by its form: L-<word>-<n>, W-<n>, and the three unnumbered ones.
      j("L-se", "c-1"),
      j("(L-con", "sole-12)"),
      j("tmp/L-se", "c-1."),
      j("W", "-1"),
      j("by W", "-23,"),
      j("L-he", "avy"),
      j("L-pro", "ver"),
      j("L-sp", "are"),
    ],
    miss: [
      j("utf", "-8"),
      j("go-files", "-3"),
      j("tmp/testkit", "-1"),
      j("second", "-review"),
      j("socket", "-4"),
      j("n", "-1"),
      j("processes", "-1"),
      j("URL-se", "c-1"),
      j("x-L-se", "c-1"),
      j("L-se", "c-1x"),
      j("L", "-2"),
      j("L-sha", "ped"),
      j("L-he", "avyweight"),
      j("an L-spa", "red row"),
      j("HW", "-2"),
      j("x-W", "-2"),
      j("W", "-2b"),
      j("W", "-"),
    ],
  },
  private: {
    hit: [
      j("Review at abc (go-proc", "-private#480, CHANGES)"),
      j("see https://github.com/birdtable/hatch", "-private/issues/139"),
      j("go-files", "-private/pull/7"),
      j("github.com/birdtable/go-files", "-private"),
      j("GO-PROC", "-PRIVATE#1"),
    ],
    miss: [
      "fixes #480",
      "a private field",
      "go-proc#49",
      "privately#3",
      j("-private", "#3"),
      j("go-proc", "-private"),
      j("go-proc", "-private/blob/main"),
      j("github.com/birdtable/private", "-notes"),
    ],
  },
  // The text a masking layer writes where a secret-shaped value was. The first hit is the line go-run's
  // redact/example_test.go was committed with.
  mask: {
    hit: [
      j("\t\tpassword: [red", "acted: generic-api-key]"),
      j("[RED", "ACTED: aws-access-token]"),
      j("token=[Red", "acted:x"),
    ],
    miss: [
      "redacted",
      "the value is redacted in the log",
      "[redacted]",
      "redacted: generic-api-key",
      "[redact: x]",
      "[ redacted: x]",
    ],
  },
};

for (const [name, { hit, miss }] of Object.entries(cases)) {
  test(`${name}: each hit is found, and in that class only`, () => {
    for (const t of hit) assert.deepEqual(classesOf(t), [name], `hit ${JSON.stringify(t)}`);
  });
  test(`${name}: each near miss is let through`, () => {
    for (const t of miss) assert.deepEqual(classesOf(t).filter((c) => c === name), [], `miss ${JSON.stringify(t)}`);
  });
}

test("scan: one hit per match, at its line, with a CR at a line's end ignored", () => {
  const text = ["clean", j("P", "D-1 and P", "D-2\r"), j("process", "-1")].join("\n");
  assert.deepEqual(
    scan(classes, text).map((h) => [h.line, h.cls.name]),
    [
      [2, "decision"],
      [2, "decision"],
      [3, "agent"],
    ],
  );
  assert.deepEqual(scan(classes, undefined), []);
});

test("load: refuses a file it cannot read whole", () => {
  const good = { version: 1, classes: [{ name: "x", what: "x", pattern: "x" }] };
  const bad = [
    { ...good, version: 2 },
    { version: 1, classes: [] },
    { version: 1, classes: [{ name: "X", what: "x", pattern: "x" }] },
    { version: 1, classes: [{ name: "x", what: "x", pattern: "x" }, { name: "x", what: "x", pattern: "y" }] },
    { version: 1, classes: [{ name: "x", what: "x", pattern: "x", flags: "g" }] },
    { version: 1, classes: [{ name: "x", what: "x", pattern: "x", flags: "y" }] },
    { version: 1, classes: [{ name: "x", what: "x", pattern: "(" }] },
    { version: 1, classes: [{ name: "x", what: "x", pattern: "x", allow: "x" }] },
    { version: 1, classes: [{ name: "x", what: "x", pattern: "x", allowGroup: -1 }] },
    { version: 1, classes: [{ name: "x", pattern: "x" }] },
  ];
  assert.equal(load(JSON.stringify(good)).length, 1);
  for (const b of bad) assert.throws(() => load(JSON.stringify(b)), undefined, JSON.stringify(b));
});

test("unquote: reads git's quoted paths", () => {
  assert.equal(unquote("b/plain.txt"), "b/plain.txt");
  assert.equal(unquote('"b/a \\"b\\".txt"'), 'b/a "b".txt');
  assert.equal(unquote('"b/caf\\303\\251\\t.txt"'), "b/caf\u00e9\t.txt");
});

test("scanDiff: added lines at their new lines, paths, renames, and no header read inside a hunk", () => {
  const diff = [
    "diff --git a/a.txt b/a.txt",
    "index 1..2 100644",
    "--- a/a.txt",
    "+++ b/a.txt",
    "@@ -3 +3,2 @@",
    j("-old P", "D-1"),
    "+clean",
    j("++++ ", "process", "-1"),
    "@@ -10,0 +12 @@",
    j("+P", "D-2"),
    "\\ No newline at end of file",
    "diff --git a/old.txt b/new.txt",
    "similarity index 90%",
    "rename from old.txt",
    j("rename to ", "fable", "-x.txt"),
    j("--- a/", "old.txt"),
    j("+++ b/", "fable", "-x.txt"),
    "@@ -1 +1 @@",
    "-a",
    j("+P", "D-3"),
    "diff --git a/gone.txt b/gone.txt",
    "deleted file mode 100644",
    "--- a/gone.txt",
    "+++ /dev/null",
    "@@ -1 +0,0 @@",
    j("-P", "D-4"),
    "",
  ].join("\n");
  const { files, hits, added } = scanDiff(classes, diff);
  assert.deepEqual(files, ["a.txt", j("fable", "-x.txt")]);
  assert.deepEqual(
    hits.map((h) => [h.file, h.line, h.cls.name]),
    [
      [0, 4, "agent"],
      [0, 12, "decision"],
      [1, 0, "agent"],
      [1, 1, "decision"],
    ],
  );
  assert.deepEqual(
    added.map((a) => [a.file, a.line]),
    [
      [0, 0],
      [0, 3],
      [0, 4],
      [0, 12],
      [1, 0],
      [1, 1],
    ],
  );
  assert.throws(() => scanDiff(classes, "+++ b/a\n@@ -1 +1,2 @@\n+one\ndiff --git a/b b/b\n"));
});

// repo makes a clone with a base commit and a head commit on top of it, and returns their shas.
// repo makes a repository with a base commit and one more, which adds files (text or a Buffer) with
// message, made by t <t@example.com> unless who names another author or committer.
function repo(files, message, who = {}) {
  const dir = mkdtempSync(join(tmpdir(), "public-text-test-"));
  const git = (...a) =>
    execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...a], {
      encoding: "utf8",
      env: { ...process.env, ...(a[0] === "commit" && a.includes("--allow-empty") ? who : {}) },
    });
  git("init", "-q");
  writeFileSync(join(dir, "README"), "base\n");
  git("add", "README");
  git("commit", "-q", "-m", "base");
  const base = git("rev-parse", "HEAD").trim();
  for (const [p, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    writeFileSync(join(dir, p), text);
    git("add", p);
  }
  git("commit", "-q", "--allow-empty", "-m", message);
  return { dir, base, head: git("rev-parse", "HEAD").trim() };
}

function check(r, env, extra = [], revisions = undefined) {
  const lines = [];
  const code = run(["--patterns", patterns, "--repo", r.dir, ...extra], { BASE_SHA: r.base, HEAD_SHA: r.head, ...env }, (l) => lines.push(l), revisions);
  return { code, out: lines.join("\n") };
}

test("run: a clean pull request is 0", () => {
  const r = repo({ "a.txt": "nothing here\n" }, "add a.txt");
  const { code, out } = check(r, { PR_TITLE: "Add a.txt", PR_BODY: "Adds it.", GITHUB_EVENT_NAME: "pull_request" });
  assert.equal(code, 0, out);
  assert.match(out, /public-text: no hits over 1 files, the title, the body and 1 commits' messages, identities and patches, and 0 earlier revisions of the title and body, without gitleaks/);
});

test("run: hits in a file, the title, the body and a message are 1, each named by place and class, never by text", () => {
  const home = j("/ho", "me/fixture/");
  const mail = j("someone", "@", "birdtable.fixture");
  const dec = j("X", "D-9");
  const sess = j("session_", "014a3uhWBYey8jPfkQ93");
  const agent = j("console", "-99");
  const r = repo({ "dir/a.txt": `one\n${home}\n`, [j("dir/", agent, ".txt")]: "x\n" }, `fix\n\nas ${dec} says`);
  const { code, out } = check(r, { PR_TITLE: `mail ${mail}`, PR_BODY: `line one\r\n${sess}` });
  assert.equal(code, 1, out);
  const want = [
    /::error file=dir\/a\.txt,line=2,title=public-text home::dir\/a\.txt, line 2: a home folder path/,
    /::error title=public-text agent::the path of file \d of the diff: an agent name/,
    /::error title=public-text email::the pull request's title: an email address/,
    /::error title=public-text session::the pull request's body, line 2: a session link or id/,
    new RegExp(`::error title=public-text decision::commit ${r.head}, message line 3: a decision id`),
    /public-text: 5 hits \(home 1, agent 1, email 1, session 1, decision 1\) over 2 files/,
  ];
  for (const w of want) assert.match(out, w);
  for (const t of [home, mail, dec, sess, agent]) assert.ok(!out.includes(t), `the log holds ${t}`);
});

test("run: a private tracker in a diff line, the body and a message is 1, and the word private is 0", () => {
  const issue = j("go-proc", "-private#480");
  const url = j("https://github.com/birdtable/go-proc", "-private/issues/480");
  const r = repo({ "a.txt": `one\nsee ${url}\n` }, `fix\n\nas ${issue} says`);
  const { code, out } = check(r, { PR_TITLE: "Fix it", PR_BODY: `line one\n${issue}` });
  assert.equal(code, 1, out);
  for (const w of [
    /::error file=a\.txt,line=2,title=public-text private::a\.txt, line 2: a private tracker's issue or a private repository's url/,
    /::error title=public-text private::the pull request's body, line 2: a private tracker's issue/,
    new RegExp(`::error title=public-text private::commit ${r.head}, message line 3: a private tracker's issue`),
    /public-text: 3 hits \(private 3\) over 1 files/,
  ]) {
    assert.match(out, w);
  }
  for (const t of [issue, url]) assert.ok(!out.includes(t), `the log holds ${t}`);
  const prose = "a private field, privately#3, and go-proc#49";
  const clean = check(repo({ "a.txt": `${prose}\n` }, `fix\n\n${prose}`), { PR_TITLE: "Private fields", PR_BODY: prose });
  assert.equal(clean.code, 0, clean.out);
});

test("run: a masking artefact in a diff line, the title, the body and a message is 1, and the word redacted is 0", () => {
  const line = j("\t\tpassword: [red", "acted: generic-api-key]");
  const mask = j("[red", "acted: generic-api-key]");
  const r = repo({ "redact/example_test.go": `package redact\n${line}\n` }, `docs: an example\n\nwith ${mask}`);
  const { code, out } = check(r, { PR_TITLE: `Example ${mask}`, PR_BODY: `line one\n${mask}` });
  assert.equal(code, 1, out);
  for (const w of [
    /::error file=redact\/example_test\.go,line=2,title=public-text mask::redact\/example_test\.go, line 2: a masking artefact, text an agent's tooling wrote where a secret-shaped value was: write the example by hand, or rebuild it from a value that is not secret-shaped/,
    /::error title=public-text mask::the pull request's title: a masking artefact/,
    /::error title=public-text mask::the pull request's body, line 2: a masking artefact/,
    new RegExp(`::error title=public-text mask::commit ${r.head}, message line 3: a masking artefact`),
    /public-text: 4 hits \(mask 4\) over 1 files/,
  ]) {
    assert.match(out, w);
  }
  for (const t of [line, mask]) assert.ok(!out.includes(t), `the log holds ${t}`);
  const prose = "the token is redacted in the log";
  const clean = check(repo({ "a.txt": `${prose}\n` }, `fix\n\n${prose}`), { PR_TITLE: "Redacted tokens", PR_BODY: prose });
  assert.equal(clean.code, 0, clean.out);
});

test("run: a file git calls binary is checked, its content and its path", () => {
  const home = j("/ho", "me/fixture/");
  const dec = j("X", "D-9");
  const agent = j("console", "-99");
  const r = repo(
    {
      "blob.bin": Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(`\n${home}\n${dec}\n`)]),
      [j("bin/", agent, ".bin")]: Buffer.from([0, 1, 2, 10]),
    },
    "m",
  );
  const { code, out } = check(r, {});
  assert.equal(code, 1, out);
  for (const w of [
    /::error file=blob\.bin,line=2,title=public-text home::blob\.bin, line 2: a home folder path/,
    /::error file=blob\.bin,line=3,title=public-text decision::blob\.bin, line 3: a decision id/,
    /::error title=public-text agent::the path of file \d of the diff: an agent name/,
    /public-text: 3 hits \(agent 1, home 1, decision 1\) over 2 files/,
  ]) {
    assert.match(out, w);
  }
  for (const t of [home, dec, agent]) assert.ok(!out.includes(t), `the log holds ${t}`);
});

test("run: a record separator in a message hides nothing after it", () => {
  const dec = j("X", "D-8");
  const r = repo({ "a.txt": "x\n" }, `fix\n\nclean line\x1e${dec} after a record separator\nlast`);
  const { code, out } = check(r, {});
  assert.equal(code, 1, out);
  assert.match(out, new RegExp(`::error title=public-text decision::commit ${r.head}, message line 3: a decision id`));
  assert.ok(!out.includes(dec));
});

test("run: each commit's author and committer are checked, and named by place, never by text", () => {
  const mail = j("someone", "@", "birdtable.fixture");
  const agent = j("console", "-99");
  const r = repo({ "a.txt": "x\n" }, "m", {
    GIT_AUTHOR_NAME: "A",
    GIT_AUTHOR_EMAIL: mail,
    GIT_COMMITTER_NAME: agent,
    GIT_COMMITTER_EMAIL: "1+a@users.noreply.github.com",
  });
  const { code, out } = check(r, {});
  assert.equal(code, 1, out);
  assert.match(out, new RegExp(`::error title=public-text email::commit ${r.head}, author: an email address`));
  assert.match(out, new RegExp(`::error title=public-text agent::commit ${r.head}, committer: an agent name`));
  assert.match(out, /public-text: 2 hits \(email 1, agent 1\) over 1 files, the title, the body and 1 commits' messages, identities and patches/);
  for (const t of [mail, agent]) assert.ok(!out.includes(t), `the log holds ${t}`);
  // A no-reply author and committer are clean.
  assert.equal(check(repo({ "a.txt": "x\n" }, "m", { GIT_AUTHOR_EMAIL: "noreply@github.com" }), {}).code, 0);
});

test("run: a body signed with a lent session's label is 1, in each form, and a near miss is 0", () => {
  const r = repo({ "a.txt": "x\n" }, "m");
  for (const label of [j("L-se", "c-1"), j("W", "-2"), j("L-he", "avy"), j("L-pro", "ver"), j("L-sp", "are")]) {
    const { code, out } = check(r, { PR_TITLE: "t", PR_BODY: `Fixes it.\n\n${label}` });
    assert.equal(code, 1, out);
    assert.match(out, /::error title=public-text agent::the pull request's body, line 3: an agent name/);
    assert.ok(!out.includes(label), `the log holds ${label}`);
  }
  const near = [j("URL-se", "c-1"), j("L-sha", "ped"), j("W", "-2b")].join(" ");
  assert.equal(check(r, { PR_TITLE: "t", PR_BODY: `Fixes it.\n\n${near}` }).code, 0);
});

test("run: in Actions the pull request comes from the event's file, never from the environment", () => {
  const r = repo({ "a.txt": "x\n" }, "m");
  const dir = mkdtempSync(join(tmpdir(), "public-text-test-"));
  const event = (pull_request) => {
    const f = join(dir, `e${Math.random()}.json`);
    writeFileSync(f, JSON.stringify({ pull_request }));
    return { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: f };
  };
  const none = { title: [], body: [] };
  const ck = (env) => check(r, env, [], none);
  const agent = j("console", "-99");
  const pr = { base: { sha: r.base }, head: { sha: r.head }, title: "t", body: null };
  // The event's title is read, and the environment's clean one is not.
  const hit = ck({ ...event({ ...pr, title: `as ${agent}` }), PR_TITLE: "clean", PR_BODY: "clean" });
  assert.equal(hit.code, 1, hit.out);
  assert.match(hit.out, /::error title=public-text agent::the pull request's title: an agent name/);
  assert.ok(!hit.out.includes(agent));
  // A null body is an empty one.
  assert.equal(ck(event(pr)).code, 0);
  // In Actions, a run not given the pull request's earlier revisions reads nothing.
  const unread = check(r, event(pr));
  assert.equal(unread.code, 2, unread.out);
  assert.match(unread.out, /the pull request's earlier revisions were not read/);
  // The event's shas are read, and the environment's are not.
  assert.equal(ck(event({ ...pr, head: { sha: "HEAD" } })).code, 2);
  assert.equal(ck(event({ ...pr, base: undefined })).code, 2);
  assert.equal(ck(event({ ...pr, title: 7 })).code, 2);
  assert.equal(ck(event(null)).code, 2);
  assert.equal(ck({ GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request" }).code, 2);
  assert.equal(ck({ ...event(pr), GITHUB_EVENT_PATH: join(dir, "none.json") }).code, 2);
});

test("run: anything but a pull_request event, a bad sha, a bad patterns file or bad arguments are 2", () => {
  const r = repo({ "a.txt": "x\n" }, "m");
  assert.equal(check(r, { GITHUB_EVENT_NAME: "pull_request_target" }).code, 2);
  assert.equal(check(r, { GITHUB_EVENT_NAME: "push" }).code, 2);
  assert.equal(check({ ...r, head: "HEAD" }, {}).code, 2);
  assert.equal(check({ ...r, base: r.base.slice(0, 12) }, {}).code, 2);
  assert.equal(check({ ...r, base: "0".repeat(40) }, {}).code, 2);
  const bad = join(mkdtempSync(join(tmpdir(), "public-text-test-")), "p.json");
  writeFileSync(bad, "{");
  assert.equal(run(["--patterns", bad, "--repo", r.dir], { BASE_SHA: r.base, HEAD_SHA: r.head }, () => {}), 2);
  assert.equal(run(["--patterns", patterns], { BASE_SHA: r.base, HEAD_SHA: r.head }, () => {}), 2);
  assert.equal(run(["--patterns", patterns, "--repo", r.dir, "--other", "x"], { BASE_SHA: r.base, HEAD_SHA: r.head }, () => {}), 2);
});

// fake writes a stand-in for gitleaks that checks how it was called, and reports each line of its
// input that holds FAKE-SECRET, as rule fake-rule under gitleaks.toml and fake-testdata-rule under
// gitleaks-testdata.toml, or exits 3 when its input holds FAIL.
function fake() {
  const dir = mkdtempSync(join(tmpdir(), "public-text-fake-"));
  const bin = join(dir, "gitleaks");
  writeFileSync(
    bin,
    `#!/usr/bin/env node
const fs = require("node:fs");
const a = process.argv.slice(2);
const at = (f) => a[a.indexOf(f) + 1];
const want = ["stdin", "--config", "--gitleaks-ignore-path", "--ignore-gitleaks-allow", "--redact", "--exit-code", "--report-path"];
for (const w of want) if (!a.includes(w)) { console.error("missing " + w); process.exit(4); }
const configs = { ${JSON.stringify(join(here, "gitleaks.toml"))}: "fake-rule", ${JSON.stringify(join(here, "gitleaks-testdata.toml"))}: "fake-testdata-rule", ${JSON.stringify(join(here, "gitleaks-gosum.toml"))}: "fake-gosum-rule" };
const rule = configs[at("--config")];
if (!rule) { console.error("config"); process.exit(4); }
if (fs.realpathSync(at("--gitleaks-ignore-path")) !== fs.realpathSync(process.cwd()) || fs.readdirSync(process.cwd()).length !== 0) { console.error("cwd"); process.exit(4); }
if (Object.keys(process.env).some((k) => k.startsWith("GITLEAKS"))) { console.error("env"); process.exit(4); }
const input = fs.readFileSync(0, "utf8");
if (input.includes("FAIL")) { console.error("it failed"); process.exit(3); }
const found = [];
input.split("\\n").forEach((l, i) => { if (l.includes("FAKE-SECRET")) found.push({ RuleID: rule, StartLine: i + 1, Secret: "REDACTED" }); });
fs.writeFileSync(at("--report-path"), JSON.stringify(found));
`,
  );
  chmodSync(bin, 0o755);
  return bin;
}

test("run: gitleaks's findings in the diff, the title, the body and a message are named by place, and its failure is 2", () => {
  const bin = fake();
  const r = repo({ "a.txt": "one\ntwo FAKE-SECRET\n", "b.txt": "clean\n" }, "m\n\nFAKE-SECRET");
  const { code, out } = check(r, { PR_TITLE: "FAKE-SECRET", PR_BODY: "x\nFAKE-SECRET", GITLEAKS_CONFIG: "/nowhere" }, ["--gitleaks", bin]);
  assert.equal(code, 1, out);
  for (const w of [
    /::error file=a\.txt,line=2,title=public-text secret::a\.txt, line 2: a secret \(gitleaks rule fake-rule\)/,
    /::error title=public-text secret::the pull request's title: a secret/,
    /::error title=public-text secret::the pull request's body, line 2: a secret/,
    new RegExp(`::error title=public-text secret::commit ${r.head}, message line 3: a secret`),
    /public-text: 4 hits \(secret 4\) over 2 files, the title, the body and 1 commits' messages, identities and patches, and 0 earlier revisions of the title and body, with gitleaks/,
  ]) {
    assert.match(out, w);
  }
  // A relative path to gitleaks is read from the folder the check was started in.
  // A file whose path gitleaks hits is named by its number, in every line about it.
  const p = repo({ "FAKE-SECRET/a.txt": "FAKE-SECRET\n" }, "m");
  const named = check(p, {}, ["--gitleaks", bin]);
  assert.equal(named.code, 1, named.out);
  assert.match(named.out, /::error title=public-text secret::the path of file 1 of the diff: a secret/);
  assert.match(named.out, /::error title=public-text secret::file 1 of the diff, line 1: a secret/);
  assert.ok(!named.out.includes("FAKE-SECRET/a.txt"));
  const rel = check(r, { PR_TITLE: "FAKE-SECRET" }, ["--gitleaks", relative(process.cwd(), bin)]);
  assert.equal(rel.code, 1, rel.out);
  assert.equal(check(r, { PR_TITLE: "FAIL" }, ["--gitleaks", bin]).code, 2);
  assert.equal(check(r, {}, ["--gitleaks", join(dirname(bin), "missing")]).code, 2);
});

test("testdataPath is a golangci-lint plugin's testdata JSON at the repository's root, and nothing else", () => {
  for (const p of [
    "plugins/golangci-lint/v2.6.0/testdata/cases/basic/response.json",
    "plugins/golangci-lint/2.6.0/testdata/a.json",
  ]) {
    assert.ok(testdataPath.test(p), p);
  }
  for (const p of [
    "plugins/golangci-lint/v2.6.0/cases/basic/response.json",
    "plugins/golangci-lint/v2.6.0/testdata/cases/basic/response.txt",
    "plugins/golangci-lint/v2.6.0/testdata/cases/basic/response.json.txt",
    "vendor/plugins/golangci-lint/v2.6.0/testdata/a.json",
    "plugins/golangci-lint/testdata/a.json",
    "plugins/golangci-lint/v2.6.0/x/testdata/a.json",
    "plugins/other/v2.6.0/testdata/a.json",
  ]) {
    assert.ok(!testdataPath.test(p), p);
  }
});

test("run: a testdata JSON's added lines go to gitleaks with gitleaks-testdata.toml, and its path and every other line with gitleaks.toml", () => {
  const bin = fake();
  const td = "plugins/golangci-lint/v2.6.0/testdata/cases/a/response.json";
  const r = repo(
    {
      [td]: "clean\nFAKE-SECRET\n",
      "plugins/golangci-lint/v2.6.0/cases/a/response.json": "FAKE-SECRET\n",
      "plugins/golangci-lint/v2.6.0/testdata/cases/a/response.txt": "FAKE-SECRET\n",
      "vendor/plugins/golangci-lint/v2.6.0/testdata/a.json": "FAKE-SECRET\n",
      "plugins/golangci-lint/v2/testdata/FAKE-SECRET.json": "clean\nFAKE-SECRET\n",
    },
    "m",
  );
  const { code, out } = check(r, {}, ["--gitleaks", bin]);
  assert.equal(code, 1, out);
  for (const w of [
    new RegExp(`${td.replace(/\./g, "\\.")}, line 2: a secret \\(gitleaks rule fake-testdata-rule\\)`),
    /plugins\/golangci-lint\/v2\.6\.0\/cases\/a\/response\.json, line 1: a secret \(gitleaks rule fake-rule\)/,
    /plugins\/golangci-lint\/v2\.6\.0\/testdata\/cases\/a\/response\.txt, line 1: a secret \(gitleaks rule fake-rule\)/,
    /vendor\/plugins\/golangci-lint\/v2\.6\.0\/testdata\/a\.json, line 1: a secret \(gitleaks rule fake-rule\)/,
    /the path of file \d of the diff: a secret \(gitleaks rule fake-rule\)/,
    /file \d of the diff, line 2: a secret \(gitleaks rule fake-testdata-rule\)/,
    /public-text: 6 hits \(secret 6\)/,
  ]) {
    assert.match(out, w);
  }
});

test("gosumPath is go.sum or go.work.sum in any folder, or a .sum file in tools/, and nothing else", () => {
  for (const p of ["go.sum", "go.work.sum", "a/go.sum", "a/b/go.work.sum", "tools/hatch.sum", "tools/changie.sum"]) {
    assert.ok(gosumPath.test(p), p);
  }
  for (const p of [
    "docs/x.sum",
    "x.sum",
    "ago.sum",
    "a/xgo.sum",
    "go.sum.txt",
    "go.sum/a.go",
    "go.mod",
    "go.work",
    "go_sum",
    "goXsum",
    "go.workXsum",
    "tools/a/b.sum",
    "a/tools/hatch.sum",
    "tools/hatch.sum.txt",
    "tools/.sum/a",
  ]) {
    assert.ok(!gosumPath.test(p), p);
  }
});

test("run: a checksum file's added lines go to gitleaks with gitleaks-gosum.toml, and its path and every other line with gitleaks.toml", () => {
  const bin = fake();
  const r = repo(
    {
      "go.sum": "clean\nFAKE-SECRET\n",
      "tools/hatch.sum": "FAKE-SECRET\n",
      "docs/x.sum": "FAKE-SECRET\n",
      "a.go": "FAKE-SECRET\n",
      "FAKE-SECRET/go.sum": "clean\nFAKE-SECRET\n",
    },
    "m\n\nFAKE-SECRET",
  );
  const { code, out } = check(r, { PR_TITLE: "FAKE-SECRET" }, ["--gitleaks", bin]);
  assert.equal(code, 1, out);
  for (const w of [
    /::error file=go\.sum,line=2,title=public-text secret::go\.sum, line 2: a secret \(gitleaks rule fake-gosum-rule\)/,
    /tools\/hatch\.sum, line 1: a secret \(gitleaks rule fake-gosum-rule\)/,
    /docs\/x\.sum, line 1: a secret \(gitleaks rule fake-rule\)/,
    /a\.go, line 1: a secret \(gitleaks rule fake-rule\)/,
    /the path of file \d of the diff: a secret \(gitleaks rule fake-rule\)/,
    /file \d of the diff, line 2: a secret \(gitleaks rule fake-gosum-rule\)/,
    /the pull request's title: a secret \(gitleaks rule fake-rule\)/,
    new RegExp(`commit ${r.head}, message line 3: a secret \\(gitleaks rule fake-rule\\)`),
    /public-text: 8 hits \(secret 8\)/,
  ]) {
    assert.match(out, w);
  }
});

test("run: the real gitleaks finds a secret that the pull request tries to hide from it", (t) => {
  const bin = process.env.GITLEAKS;
  if (!bin) {
    assert.ok(!process.env.CI, "CI is set and GITLEAKS is not, so this test cannot run");
    t.diagnostic("GITLEAKS is not set, so the real gitleaks was not run");
    return;
  }
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  let key = "";
  for (let i = 0; i < 40; i++) key += chars[Math.floor(Math.random() * chars.length)];
  const line = j("aws_", "secret = ", JSON.stringify(key));
  const first = repo({ "a.txt": `${line}\n` }, "m");
  const found = check(first, {}, ["--gitleaks", bin]);
  assert.equal(found.code, 1, found.out);
  assert.match(found.out, /a\.txt, line 1: a secret \(gitleaks rule /);
  assert.ok(!found.out.includes(key), "the log holds the secret");
  // The same line with an inline allow, beside an ignore file and a config that allows every path.
  const r = repo(
    {
      "a.txt": `${line} # ${j("gitleaks", ":allow")}\n`,
      ".gitleaksignore": "a.txt:generic-api-key:1\n",
      ".gitleaks.toml": "[allowlist]\npaths = ['''.*''']\n",
    },
    "m",
  );
  const hidden = check(r, {}, ["--gitleaks", bin]);
  assert.equal(hidden.code, 1, hidden.out);
  assert.match(hidden.out, /a\.txt, line 1: a secret \(gitleaks rule /);
});

test("run: the real gitleaks allows a linter list in a golangci-lint plugin's testdata, and nothing else", (t) => {
  const bin = process.env.GITLEAKS;
  if (!bin) {
    assert.ok(!process.env.CI, "CI is set and GITLEAKS is not, so this test cannot run");
    t.diagnostic("GITLEAKS is not set, so the real gitleaks was not run");
    return;
  }
  const k = j("ke", "y");
  const at = (o) => JSON.stringify(o);
  // A linter list as a plugin's recorded response holds it, on one line and printed with spaces.
  const list = [
    at([{ [k]: "exhaustruct_v5", on: false }, { [k]: "err113", on: true }, { [k]: "govet", on: true }]),
    "{",
    `  "${k}": "exhaustruct_v5",`,
    '  "on": false',
    "}",
    "",
  ].join("\n");
  // 40 lower-case hex, of entropy 3.8: above the 3.5 that generic-api-key wants, as a real key's is.
  const hex = createHash("sha1").update("public-text fixture 2b").digest("hex");
  const mixed = createHash("sha256").update("public-text fixture 3").digest("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 32);
  const tok = j("tok", "en");
  const td = "plugins/golangci-lint/v2.6.0/testdata/cases";
  const files = {
    // 1. passes: the list at that path.
    [`${td}/basic/response.json`]: list,
    // 2. fails: a 40-character lower-case hex value under key at that path.
    [`${td}/hex/response.json`]: `${at({ [k]: hex })}\n`,
    // 3. fails: a mixed-case, high-entropy value under key at that path.
    [`${td}/mixed/response.json`]: `${at({ [k]: mixed })}\n`,
    // 4. fails: the same list at other paths.
    "plugins/golangci-lint/v2.6.0/cases/basic/response.json": list,
    [`${td}/basic/response.txt`]: list,
    [`vendor/${td}/basic/response.json`]: list,
    // 5. fails: a value under another field name at that path, alone and beside an allowed key, and
    // a longer field name that ends in key.
    [`${td}/other/response.json`]: [
      at({ [tok]: mixed }),
      at({ [k]: "exhaustruct_v5", [tok]: mixed }),
      at({ [j("x_", k)]: "exhaustruct_v5" }),
      "",
    ].join("\n"),
    // 6. the seam of the testdata run: a file at that path whose added lines hold the allowed list
    // and also a value under another field name is still flagged at that line, and only there.
    [`${td}/seam/response.json`]: `${list}{\n  "${tok}": "${mixed}"\n}\n`,
  };
  const { code, out } = check(repo(files, "m"), {}, ["--gitleaks", bin]);
  assert.equal(code, 1, out);
  const want = [
    [`${td}/hex/response.json`, 1],
    [`${td}/mixed/response.json`, 1],
    ["plugins/golangci-lint/v2.6.0/cases/basic/response.json", 1],
    ["plugins/golangci-lint/v2.6.0/cases/basic/response.json", 3],
    [`${td}/basic/response.txt`, 1],
    [`${td}/basic/response.txt`, 3],
    [`vendor/${td}/basic/response.json`, 1],
    [`vendor/${td}/basic/response.json`, 3],
    [`${td}/other/response.json`, 1],
    [`${td}/other/response.json`, 2],
    [`${td}/other/response.json`, 3],
    [`${td}/seam/response.json`, 7],
  ];
  for (const [f, line] of want) {
    assert.ok(out.includes(`::error file=${f},line=${line},title=public-text secret::${f}, line ${line}: a secret (gitleaks rule generic-api-key)`), `${f}:${line}\n${out}`);
  }
  assert.ok(!out.includes(`file=${td}/basic/response.json,`), out);
  assert.match(out, new RegExp(`public-text: ${want.length} hits \\(secret ${want.length}\\)`));
  assert.ok(!out.includes(hex) && !out.includes(mixed), "the log holds the secret");
});

// history is a repository with one commit on main, and the means to add more: git, run in it, and
// put, which writes a file and stages every change.
function history() {
  const dir = mkdtempSync(join(tmpdir(), "public-text-test-"));
  const git = (...a) =>
    execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...a], {
      encoding: "utf8",
    }).trim();
  const put = (p, text) => {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    writeFileSync(join(dir, p), text);
    git("add", "-A");
  };
  git("init", "-q");
  put("README", "base\n");
  git("commit", "-q", "-m", "base");
  return { dir, git, put };
}

test("run: a planted name a later commit removes is 1, read in the commit that added it, and a clean history is 0", () => {
  const home = j("/ho", "me/fixture/");
  const agent = j("console", "-99");
  const { dir, git, put } = history();
  const base = git("rev-parse", "HEAD");
  put("a.txt", `keep\n${home}\n`);
  git("commit", "-q", "-m", "one");
  const one = git("rev-parse", "HEAD");
  put("a.txt", "keep\n");
  put(j("dir/", agent, ".txt"), `${home}\n`);
  git("commit", "-q", "-m", "two");
  const two = git("rev-parse", "HEAD");
  git("rm", "-q", j("dir/", agent, ".txt"));
  put("dir/b.txt", "x\n");
  git("commit", "-q", "-m", "three");
  const { code, out } = check({ dir, base, head: git("rev-parse", "HEAD") }, {});
  assert.equal(code, 1, out);
  for (const w of [
    new RegExp(`::error title=public-text home::commit ${one}, a\\.txt, line 2: a home folder path`),
    new RegExp(`::error title=public-text agent::commit ${two}, the path of file 2 of its patch: an agent name`),
    new RegExp(`::error title=public-text home::commit ${two}, file 2 of its patch, line 1: a home folder path`),
    /public-text: 3 hits \(home 2, agent 1\) over 2 files, the title, the body and 3 commits' messages, identities and patches/,
  ]) {
    assert.match(out, w);
  }
  for (const t of [home, agent]) assert.ok(!out.includes(t), `the log holds ${t}`);
  // The same history with nothing planted is 0.
  const c = history();
  const cbase = c.git("rev-parse", "HEAD");
  c.put("a.txt", "keep\nsoon gone\n");
  c.git("commit", "-q", "-m", "one");
  c.put("a.txt", "keep\n");
  c.git("commit", "-q", "-m", "two");
  const clean = check({ dir: c.dir, base: cbase, head: c.git("rev-parse", "HEAD") }, {});
  assert.equal(clean.code, 0, clean.out);
});

test("run: a merge's own lines are read, and the base's commits a merge brings in are not read again", () => {
  const dec = j("X", "D-9");
  const agent = j("console", "-99");
  const { dir, git, put } = history();
  git("checkout", "-q", "-b", "work");
  put("a.txt", "a\n");
  git("commit", "-q", "-m", "a");
  git("checkout", "-q", "main");
  // The base's own commit, public already on the base: not this pull request's text.
  put("b.txt", `${dec}\n`);
  git("commit", "-q", "-m", `main\n\nas ${dec}`);
  const base = git("rev-parse", "HEAD");
  git("checkout", "-q", "work");
  git("merge", "-q", "--no-ff", "--no-commit", "main");
  put("c.txt", `${agent}\n`);
  git("commit", "-q", "-m", "merge main");
  const merge = git("rev-parse", "HEAD");
  git("rm", "-q", "c.txt");
  git("commit", "-q", "-m", "drop c.txt");
  const { code, out } = check({ dir, base, head: git("rev-parse", "HEAD") }, {});
  assert.equal(code, 1, out);
  assert.match(out, new RegExp(`::error title=public-text agent::commit ${merge}, c\\.txt, line 1: an agent name`));
  assert.match(out, /public-text: 1 hits \(agent 1\) over 1 files, the title, the body and 3 commits' messages, identities and patches/);
  assert.ok(!out.includes(agent), "the log holds the name");
});

test("run: an earlier title or body revision that held a planted name is 1, named by its time, and the body's own lines once", () => {
  const r = repo({ "a.txt": "x\n" }, "m");
  const sess = j("session_", "014a3uhWBYey8jPfkQ93");
  const agent = j("console", "-99");
  const dec = j("X", "D-9");
  const body = `Fixes it.\n\nnow ${dec}`;
  const revisions = {
    title: [
      { at: "2026-12-07T08:00:00Z", text: `t ${agent}` },
      { at: "2026-12-07T08:01:00Z", text: "t" },
    ],
    body: [
      { at: "2026-12-07T08:00:00Z", text: `Fixes it.\r\n${sess}` },
      { at: "2026-12-07T08:05:00.123Z", text: body },
    ],
  };
  const { code, out } = check(r, { PR_TITLE: "t", PR_BODY: body }, [], revisions);
  assert.equal(code, 1, out);
  for (const w of [
    /::error title=public-text decision::the pull request's body, line 3: a decision id/,
    /::error title=public-text agent::the pull request's title before 2026-12-07T08:00:00Z: an agent name/,
    /::error title=public-text session::the pull request's body as it was at 2026-12-07T08:00:00Z, line 2: a session link or id/,
    /public-text: 3 hits \(decision 1, agent 1, session 1\) over 1 files, the title, the body and 1 commits' messages, identities and patches, and 4 earlier revisions of the title and body, without gitleaks/,
  ]) {
    assert.match(out, w);
  }
  for (const t of [sess, agent, dec]) assert.ok(!out.includes(t), `the log holds ${t}`);
  // A history with nothing planted is 0.
  const clean = { title: [{ at: "2026-12-07T08:00:00Z", text: "an older title" }], body: [{ at: "2026-12-07T08:00:00Z", text: "an older body" }] };
  const ok = check(r, { PR_TITLE: "t", PR_BODY: "now" }, [], clean);
  assert.equal(ok.code, 0, ok.out);
  // Revisions run cannot read are 2.
  for (const bad of [{ title: [] }, { title: [], body: [{ at: "yesterday", text: "x" }] }, { title: [{ at: "2026-12-07T08:00:00Z" }], body: [] }, null]) {
    assert.equal(check(r, {}, [], bad).code, 2, JSON.stringify(bad));
  }
});

test("run: gitleaks reads each commit's patch and each earlier revision, and names each by place", () => {
  const bin = fake();
  const { dir, git, put } = history();
  const base = git("rev-parse", "HEAD");
  put("a.txt", "one FAKE-SECRET\n");
  git("commit", "-q", "-m", "one");
  const one = git("rev-parse", "HEAD");
  put("a.txt", "clean\n");
  git("commit", "-q", "-m", "two");
  const revisions = {
    title: [{ at: "2026-12-07T08:00:00Z", text: "FAKE-SECRET" }],
    body: [{ at: "2026-12-07T08:00:00Z", text: "x\nFAKE-SECRET\nkept FAKE-SECRET" }],
  };
  const { code, out } = check({ dir, base, head: git("rev-parse", "HEAD") }, { PR_TITLE: "t", PR_BODY: "kept FAKE-SECRET" }, ["--gitleaks", bin], revisions);
  assert.equal(code, 1, out);
  for (const w of [
    new RegExp(`::error title=public-text secret::commit ${one}, a\\.txt, line 1: a secret \\(gitleaks rule fake-rule\\)`),
    /::error title=public-text secret::the pull request's title before 2026-12-07T08:00:00Z: a secret/,
    /::error title=public-text secret::the pull request's body as it was at 2026-12-07T08:00:00Z, line 2: a secret/,
    /::error title=public-text secret::the pull request's body, line 1: a secret/,
    /public-text: 4 hits \(secret 4\)/,
  ]) {
    assert.match(out, w);
  }
});

// eventFile writes an event file whose pull request is node, and returns its path.
function eventFile(node) {
  const f = join(mkdtempSync(join(tmpdir(), "public-text-test-")), "event.json");
  writeFileSync(f, JSON.stringify({ pull_request: node }));
  return f;
}

test("fetchRevisions reads every page of the body's edits and the title's renames, and refuses what it cannot read", async () => {
  const env = { GITHUB_EVENT_PATH: eventFile({ node_id: "PR_kwDOA1b2c3" }), GITHUB_TOKEN: "fixture", GITHUB_GRAPHQL_URL: "https://graphql.invalid/graphql" };
  const pages = {
    "userContentEdits:": { hasNextPage: true, endCursor: "c1", nodes: [{ editedAt: "2026-12-07T08:05:00Z", deletedAt: null, diff: "second" }] },
    "userContentEdits:c1": {
      hasNextPage: false,
      endCursor: null,
      nodes: [
        { editedAt: "2026-12-07T08:01:00Z", deletedAt: "2026-12-07T08:02:00Z", diff: null },
        { editedAt: "2026-12-07T08:00:00Z", deletedAt: null, diff: "first" },
      ],
    },
    "timelineItems:": { hasNextPage: false, endCursor: null, nodes: [{ createdAt: "2026-12-07T08:03:00Z", previousTitle: "old title" }] },
  };
  const calls = [];
  const get = (answer) => async (url, init) => {
    const q = JSON.parse(init.body);
    calls.push({ url, auth: init.headers.authorization, id: q.variables.id });
    const field = q.query.includes("userContentEdits") ? "userContentEdits" : "timelineItems";
    return answer(field, q.variables.after ?? "");
  };
  const page = (field, after) => {
    const p = pages[`${field}:${after}`];
    return { ok: true, status: 200, json: async () => ({ data: { node: { [field]: { pageInfo: { hasNextPage: p.hasNextPage, endCursor: p.endCursor }, nodes: p.nodes } } } }) };
  };
  // fetchRevisions takes the token: each call is given a copy of its env, which holds no GITHUB_TOKEN
  // after it, read or refused.
  const taken = (e) => assert.ok(!Object.hasOwn(e, "GITHUB_TOKEN"), "the env still holds GITHUB_TOKEN");
  const mine = { ...env };
  const got = await fetchRevisions(mine, get(page));
  taken(mine);
  assert.deepEqual(got, {
    title: [{ at: "2026-12-07T08:03:00Z", text: "old title" }],
    body: [
      { at: "2026-12-07T08:05:00Z", text: "second" },
      { at: "2026-12-07T08:00:00Z", text: "first" },
    ],
  });
  assert.equal(calls.length, 3);
  for (const c of calls) assert.deepEqual(c, { url: env.GITHUB_GRAPHQL_URL, auth: "bearer fixture", id: "PR_kwDOA1b2c3" });
  // Every failure throws its own refusal, and none says the token. Each row names the refusal it
  // expects, so a row is never passed by a later refusal of another field.
  const answer = (v, status = 200) => get(() => ({ ok: status === 200, status, json: async () => v }));
  // The body's edits as one page, and the title's renames as an empty last page.
  const answerPage = (pageInfo, nodes) =>
    get((field) =>
      field === "userContentEdits"
        ? { ok: true, status: 200, json: async () => ({ data: { node: { userContentEdits: { pageInfo, nodes } } } }) }
        : { ok: true, status: 200, json: async () => ({ data: { node: { timelineItems: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } }) },
    );
  // The body's edits as page answers them, and the title's renames as nodes.
  const answerTimeline = (nodes) =>
    get((field, after) =>
      field === "timelineItems"
        ? { ok: true, status: 200, json: async () => ({ data: { node: { timelineItems: { pageInfo: { hasNextPage: false, endCursor: null }, nodes } } } }) }
        : page(field, after),
    );
  const edit = /answered a body edit that is not deleted and has no diff/;
  const rename = /answered a title rename with no earlier title or no time/;
  const refused = [
    [{ ...env, GITHUB_TOKEN: "" }, get(page), /GITHUB_TOKEN is not set/],
    [{ ...env, GITHUB_GRAPHQL_URL: "http://graphql.invalid/graphql" }, get(page), /GITHUB_GRAPHQL_URL is not an https url/],
    [{ ...env, GITHUB_EVENT_PATH: eventFile({ node_id: "a b" }) }, get(page), /the event names no pull request's node/],
    [{ ...env, GITHUB_EVENT_PATH: undefined }, get(page), /GITHUB_EVENT_PATH is not set/],
    [env, answer({}, 403), /answered 403 for the pull request's userContentEdits/],
    [env, answer({ errors: [{ type: "FORBIDDEN", message: "x" }] }), /answered an error for the pull request's userContentEdits: FORBIDDEN/],
    [env, answer({ data: { node: null } }), /answered no userContentEdits for the pull request/],
    [env, answerPage({ hasNextPage: true, endCursor: null }, []), /answered a page of userContentEdits with no cursor/],
    [env, answerPage({ hasNextPage: false }, [{ editedAt: "now", deletedAt: null, diff: "x" }]), /the pull request's earlier bodys are not a list of texts and times/],
    // A revision that is there but could not be read: a body edit not deleted with no diff, a null
    // node, and a rename with no earlier title, or none of its fields, or no time.
    [env, answerPage({ hasNextPage: false, endCursor: null }, [{ editedAt: "2026-12-07T08:00:00Z", deletedAt: null, diff: null }]), edit],
    [env, answerPage({ hasNextPage: false, endCursor: null }, [{ editedAt: "2026-12-07T08:00:00Z", diff: 7 }]), edit],
    [env, answerPage({ hasNextPage: false, endCursor: null }, [null]), edit],
    [env, answerTimeline([{ createdAt: "2026-12-07T08:03:00Z", previousTitle: null }]), rename],
    [env, answerTimeline([{}]), rename],
    [env, answerTimeline([{ previousTitle: "old title" }]), rename],
  ];
  for (const [e, g, want] of refused) {
    const mine = { ...e };
    await assert.rejects(fetchRevisions(mine, g), (err) => {
      assert.match(err.message, want);
      assert.ok(!err.message.includes("fixture"), "the refusal holds the token");
      return true;
    });
    taken(mine);
  }
  assert.deepEqual(readRevisions({ title: [], body: [] }), { title: [], body: [] });
});

test("fetchRevisions reads this pull request's history with the job's own token", async (t) => {
  if (process.env.GITHUB_EVENT_NAME !== "pull_request") {
    t.diagnostic("not a pull_request run, so there is no pull request to read");
    return;
  }
  assert.ok(process.env.GITHUB_TOKEN, "a pull_request run is given GITHUB_TOKEN, so this test can read its own pull request");
  const got = await fetchRevisions(process.env);
  const body = (JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8")).pull_request.body ?? "").replace(/\r\n/g, "\n");
  // An edited body's history holds the body as it is now; one never edited has no history.
  if (got.body.length > 0) assert.ok(got.body.some((e) => e.text.replace(/\r\n/g, "\n") === body), "no revision is the body as it is now");
  t.diagnostic(`${got.body.length} body revisions and ${got.title.length} earlier titles`);
});

test("run: the real gitleaks allows a Go checksum line in a go.sum, go.work.sum or tools .sum file, and nothing else", (t) => {
  const bin = process.env.GITLEAKS;
  if (!bin) {
    assert.ok(!process.env.CI, "CI is set and GITLEAKS is not, so this test cannot run");
    t.diagnostic("GITLEAKS is not set, so the real gitleaks was not run");
    return;
  }
  // Real checksum lines, from go.sum files: a module whose path holds auth puts auth, a colon and the
  // checksum on one line, which generic-api-key reads as a secret. Each is built from its fields, so
  // this file holds none as one line.
  const sum = (mod, v, gomod, h) => `${mod} ${v}${gomod} h1:${h}`;
  const modules = [
    sum("golang.org/x/oauth2", "v0.37.0", "", "JUlcxA8oAtauLfiH8FX2/FkAWHAdi0QtGCGc+hofE98="),
    sum("golang.org/x/oauth2", "v0.38.0", "", "uW7XQbcu1eoiQS7uMJvLOjPMl04bTbmY1VeRPxvbspI="),
    sum("cloud.google.com/go/auth", "v0.24.0", "", "UYMbF8otPZnLAkNJ5/LYQYOq0ARcJS1P4JqTeMKbCYU="),
  ];
  const gomods = [
    sum("golang.org/x/oauth2", "v0.37.0", "/go.mod", "IxwZNxUULJmpBFf9K/9NTMSIfZZuvuTy1gGxhigP/58="),
    sum("cloud.google.com/go/auth", "v0.24.0", "/go.mod", "IFG/AMA1VWfuTrdbieEsB2GcpJyJV/phGAvogkOoPR4="),
  ];
  // The module lines first and last, so the first line of gitleaks's input and its last are each one.
  const sums = [modules[0], gomods[0], modules[1], gomods[1], modules[2], ""].join("\n");
  // A fixed key of 40 mixed-case letters and digits, of entropy 4.7, holding none of gitleaks's stop
  // words, so the rows below never pass by chance.
  const key = createHash("sha512").update("public-text fixture 5").digest("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 40);
  const keyLine = j("api", "_key = ", JSON.stringify(key));
  // A checksum-shaped line whose module path holds an AWS access key id, which aws-access-token finds:
  // a fixed id of entropy 3.9, above the 3 that rule wants.
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const id = j("AK", "IA", [...createHash("sha256").update("public-text fixture 6").digest().subarray(0, 16)].map((b) => upper[b % 32]).join(""));
  const hash = createHash("sha256").update("public-text fixture 4").digest("base64");
  const aws = sum(`example.com/${id}`, "v1.0.0", "", hash);
  // Checksum-shaped lines whose module field, or version field, is a key and its value.
  const keyed = j("api", "_key=", key);
  const inModule = sum(keyed, "v0", "", hash);
  const inVersion = sum("example.com/m", `v0.1.0:${keyed}`, "", hash);
  const files = {
    // 1. passes: real checksum lines in go.sum, go.work.sum, a folder's go.sum and tools/hatch.sum.
    "go.sum": sums,
    "go.work.sum": sums,
    "mod/go.sum": sums,
    "tools/hatch.sum": sums,
    // 2. fails: a key in a .go file.
    "key.go": `${keyLine}\n`,
    // 3. fails: a key after a checksum, on a line of its own, and before a checksum, in go.sum; a
    // checksum-shaped line that another rule finds; and a key in a checksum-shaped line's module field
    // and in its version field.
    "bad/go.sum": [`${modules[0]} ${keyLine}`, keyLine, `${keyLine} ${modules[0]}`, aws, inModule, inVersion, ""].join("\n"),
    // 4. fails: the checksum lines in a .go file, so the allowance follows the path, not the text.
    "sums.go": sums,
    // 5. fails: the checksum lines in a .sum file outside gosumPath.
    "docs/x.sum": sums,
  };
  const { code, out } = check(repo(files, "m"), {}, ["--gitleaks", bin]);
  assert.equal(code, 1, out);
  // The module lines are lines 1, 3 and 5 of sums; the /go.mod lines hold no word generic-api-key
  // wants beside their colon, so they are found nowhere.
  const want = [
    ["key.go", 1],
    ["bad/go.sum", 1],
    ["bad/go.sum", 2],
    ["bad/go.sum", 3],
    ["bad/go.sum", 4],
    ["bad/go.sum", 5],
    ["bad/go.sum", 6],
    ["sums.go", 1],
    ["sums.go", 3],
    ["sums.go", 5],
    ["docs/x.sum", 1],
    ["docs/x.sum", 3],
    ["docs/x.sum", 5],
  ];
  const got = new Set([...out.matchAll(/^::error file=([^,]+),line=(\d+),title=public-text secret::/gm)].map((m) => `${m[1]}:${m[2]}`));
  assert.deepEqual([...got].sort(), want.map(([f, line]) => `${f}:${line}`).sort(), out);
  for (const [f, line] of [["sums.go", 1], ["sums.go", 3], ["sums.go", 5], ["docs/x.sum", 1], ["docs/x.sum", 3], ["docs/x.sum", 5]]) {
    assert.ok(out.includes(`${f}, line ${line}: a secret (gitleaks rule generic-api-key)`), `${f}:${line}\n${out}`);
  }
  assert.ok(out.includes("bad/go.sum, line 4: a secret (gitleaks rule aws-access-token)"), out);
  assert.ok(!out.includes(key) && !out.includes(id), "the log holds the secret");
});

test("the workflow and its test fetch the same gitleaks", () => {
  const pin = (f) =>
    readFileSync(join(here, "..", ".github", "workflows", f), "utf8")
      .split("\n")
      .filter((l) => /GITLEAKS_(VERSION|SHA256):/.test(l))
      .map((l) => l.trim());
  const used = pin("public-text.yml");
  assert.equal(used.length, 2);
  assert.deepEqual(pin("public-text-test.yml"), used);
});
