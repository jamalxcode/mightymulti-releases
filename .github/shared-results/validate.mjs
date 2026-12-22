#!/usr/bin/env node
// The check on new shared-results issues in the releases repo: it finds
// the submission block in an issue's body, checks its signature (ed25519,
// with the submitter's own install key) and every field, and prints a
// one-line verdict. Exit 0: valid; 1: not.
//
// The same rules, field by field, as the app's Go code
// (internal/shared/submission.go: ParseIssue and ParseCompact), which the
// publisher's script runs again before anything is published. No
// dependencies: Node 20's own modules only.
//
//   ISSUE_BODY_FILE=body.txt node validate.mjs
//   node validate.mjs body.txt
import { createHash, createPublicKey, verify } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const FENCE = '```mm-shared-results';
export const MAX_DATA = 12000; // base64 characters in the data line
export const MAX_PAYLOAD = 64 << 10; // what the data may unpack to
const MAX_SKILLS = 64;
const MAX_TRIES = 30;
const EARLIEST = Date.UTC(2024, 0, 1) / 1000;
export const SERVICES = ['openrouter', 'openai', 'anthropic', 'google', 'xai'];
// FORMATS are the compact formats read, each with the skill ids it may
// list (the Go code's formats: the same lists, checked by its tests).
export const FORMATS = new Map([
  [2, ['language', 'writing', 'editing', 'summarising', 'tone', 'copy', 'reasoning', 'maths', 'planning', 'ideas', 'teaching', 'knowledge',
    'research', 'extraction', 'data', 'memory', 'instructions', 'tools', 'multistep', 'coding', 'code-fix', 'code-read', 'code-test',
    'code-security', 'code-speed', 'seeing', 'charts', 'reading', 'pictures', 'graphics', 'video', 'music', 'honesty', 'factcheck',
    'behaviour', 'safety', 'sources', 'selfcorrect', 'spine', 'selfknow', 'lane', 'calibration', 'privacy', 'rights', 'hearing', 'speaking']],
]);
// EXAM_VERSION is a specialist's exam results (its model makes only media,
// tested by its craft exams): format 2's skills, with "x", the exams they
// came from; each exam's skills are the only ones it may list.
export const EXAM_VERSION = 3;
FORMATS.set(EXAM_VERSION, FORMATS.get(2));
export const EXAM_SKILLS = new Map([['music', ['music']], ['film', ['video']], ['art', ['pictures', 'graphics']]]);
const formatList = () => [...FORMATS.keys()].map(String).sort().join(', ');

// statusFits says whether a skill's status agrees with passed of tries,
// by the app's own rules: shown, every try passed; partly, some;
// not-shown, none; cant, claimed-only and untested, no tries at all.
function statusFits(status, passed, tries) {
  switch (status) {
    case 'shown': return tries > 0 && passed === tries;
    case 'partly': return passed > 0 && passed < tries;
    case 'not-shown': return tries > 0 && passed === 0;
    default: return tries === 0;
  }
}

const STATUSES = ['shown', 'partly', 'not-shown', 'cant', 'claimed-only', 'untested'];
const CHECKED = ['', 'app', 'judges', 'app and judges'];
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/;
const APP_RE = /^[0-9A-Za-z.+-]{1,32}$/;
const TESTS_RE = /^[0-9a-f]{0,32}$/;
const SKILL_RE = /^[a-z0-9-]{1,40}$/;
const B64_RE = /^[A-Za-z0-9_-]*$/;

const fail = (why) => { throw new Error(why); };

// splitKey reads a model's key ("openrouter:openai/gpt-6"); null when it
// isn't a public service's model.
export function splitKey(key) {
  if (typeof key !== 'string') return null;
  const t = key.trim();
  const i = t.indexOf(':');
  if (i < 0) return null;
  const service = t.slice(0, i);
  const model = t.slice(i + 1);
  return SERVICES.includes(service) && MODEL_RE.test(model) ? { service, model } : null;
}

// b64 decodes strict base64url without padding (null when it isn't).
function b64(s) {
  if (!B64_RE.test(s) || s.length % 4 === 1) return null;
  const b = Buffer.from(s, 'base64url');
  return b.toString('base64url') === s ? b : null;
}

// submissionMessage is what a submission's signature covers.
export const submissionMessage = (payload) => Buffer.concat([Buffer.from('Mighty Multi shared results submission\n'), payload]);

// submitterOf is a short id of a submitter's key: no one's name.
export const submitterOf = (pub) => createHash('sha256').update(pub).digest('hex').slice(0, 16);

const fmt = (n) => String(n);

// checkCompact checks a submission's payload, every field, in the Go
// code's order. It returns the payload's model key.
export function checkCompact(top, nowMs = Date.now()) {
  if (!top || typeof top !== 'object' || Array.isArray(top)) fail("the data isn't an object");
  const keys = (o, what, known, required) => {
    for (const k of Object.keys(o).sort()) {
      if (!known.includes(k)) fail(`${what} has a field it shouldn't (${JSON.stringify([...k].length > 20 ? `${[...k].slice(0, 20).join('')}…` : k)})`);
      else if (o[k] === null) fail(`${what}'s ${k} is empty`);
    }
    for (const k of required) if (!Object.hasOwn(o, k)) fail(`${what} has no ${k}`);
  };
  const str = (x, what, ok) => (typeof x === 'string' && ok(x) ? x : fail(`${what} isn't valid`));
  const num = (x, lo, hi, what) => (typeof x === 'number' && Number.isFinite(x) && x >= lo && x <= hi ? x : fail(`${what} isn't a number from ${fmt(lo)} to ${fmt(hi)}`));
  const int = (x, lo, hi, what) => (Number.isInteger(num(x, lo, hi, what)) ? x : fail(`${what} isn't a whole number`));
  const optInt = (x, lo, hi, what) => (x === undefined ? 0 : int(x, lo, hi, what));
  const optBool = (x, what) => (x === undefined ? false : typeof x === 'boolean' ? x : fail(`${what} isn't true or false`));
  const list = (x, most, what) => {
    if (!Array.isArray(x)) fail(`${what} isn't a list`);
    if (x.length > most) fail(`${what} has more than ${most}`);
    return x;
  };

  const exam = top.v === EXAM_VERSION; // a specialist's exams: "x" says which
  keys(top, 'the data', ['v', 'm', 'a', 'p', 't', 'q', 'i', 'd', 'cut', 's', ...(exam ? ['x'] : [])], ['v', 'm', 'a', 'p', 't', 'i', 'd', 's', ...(exam ? ['x'] : [])]);
  let known = typeof top.v === 'number' ? FORMATS.get(top.v) : undefined;
  if (!known) fail(`the format isn't one this check reads (${formatList()}): share the results again from the latest app`);
  if (exam) {
    known = [];
    const xs = list(top.x, EXAM_SKILLS.size, 'the exams');
    const had = [];
    for (const x of xs) {
      const id = str(x, 'an exam', (s) => EXAM_SKILLS.has(s));
      if (had.includes(id)) fail('an exam is listed twice');
      had.push(id);
      known.push(...EXAM_SKILLS.get(id));
    }
    if (!had.length) fail('there are no exams in it');
  }
  const m = str(top.m, 'the model', (s) => !!splitKey(s) && s === s.trim());
  str(top.a, 'the app version', (s) => APP_RE.test(s));
  int(top.p, 0, 1e6, "the profiles' version");
  str(top.t, 'the test set', (s) => TESTS_RE.test(s));
  optBool(top.q, 'quick');
  const cut = optBool(top.cut, 'cut');
  const hi = Math.floor(nowMs / 1000) + 86400;
  const iv = int(top.i, EARLIEST, hi, "the interview's date");
  const d = int(top.d, EARLIEST, hi, "the tests' date");
  if (d < iv) fail("the tests' date is before the interview's");
  const skills = list(top.s, MAX_SKILLS, 'the skills');
  if (!skills.length) fail('there are no skills in it');
  const seen = new Set();
  skills.forEach((o, i) => {
    const w = `skill ${i + 1}`;
    if (!o || typeof o !== 'object' || Array.isArray(o)) fail(`${w} isn't an object`);
    keys(o, w, ['k', 's', 'p', 'n', 'l', 'o', 'c', 'pp', 'sp', 't'], ['k', 's', 'p', 'n', 'pp', 'sp', 't']);
    const k = str(o.k, `${w}'s id`, (s) => SKILL_RE.test(s));
    if (!known.includes(k)) fail(`${w}'s id isn't a skill this format knows`);
    if (seen.has(k)) fail(`${w}'s id is listed twice`);
    seen.add(k);
    const status = str(o.s, `${w}'s status`, (s) => STATUSES.includes(s));
    const p = int(o.p, 0, 1000, `${w}'s passed`);
    const n = int(o.n, 0, 1000, `${w}'s tries`);
    if (p > n) fail(`${w} passed more tries than it took`);
    const l = optInt(o.l, 0, 10, `${w}'s level`);
    const top_ = optInt(o.o, 0, 10, `${w}'s top level`);
    if (!statusFits(status, p, n)) fail(`${w}'s status (${status}) doesn't fit ${p} of ${n} tries passed`);
    if ((p === 0 && l > 0) || (top_ > 0 && l > top_)) fail(`${w}'s level doesn't fit its passes and top level`);
    if (Object.hasOwn(o, 'c')) str(o.c, `${w}'s checked-by`, (s) => CHECKED.includes(s));
    num(o.pp, 0, 1000, `${w}'s cost per pass`);
    num(o.sp, 0, 1000, `${w}'s spent`);
    const tries = list(o.t, MAX_TRIES, `${w}'s tries`);
    if (tries.length > n) fail(`${w} lists more tries than it took`);
    tries.forEach((a, j) => {
      const x = `${w}, try ${j + 1}`;
      if (!Array.isArray(a) || a.length !== 5) fail(`${x} isn't five numbers`);
      num(a[0], -1, 100, `${x}'s score`);
      int(a[1], 0, 1, `${x}'s passed`);
      int(a[2], 0, 10, `${x}'s level`);
      num(a[3], 0, 1000, `${x}'s cost`);
      num(a[4], 0, 86400, `${x}'s seconds`);
    });
    // the tries listed: every one when it isn't cut, and never more
    // passed or failed ones than its counts
    const pass = tries.reduce((sum, a) => sum + a[1], 0);
    const fails = tries.length - pass;
    if ((!cut && (tries.length !== n || pass !== p)) || pass > p || fails > n - p) fail(`${w}'s tries don't add up to its passed and tries`);
  });
  return m;
}

// parseIssue checks an issue's body: its one submission block, its
// signature and its payload. It gives the model's key and the submitter.
export function parseIssue(body, nowMs = Date.now()) {
  if (typeof body !== 'string') fail("there's no submission block in it");
  let block = [];
  let found = 0;
  let open = false;
  for (const raw of body.split('\n')) {
    const l = raw.trim();
    if (!open && l === FENCE) { found++; open = true; block = []; } else if (open && l === '```') open = false;
    else if (open) block.push(l);
  }
  if (!found) fail("there's no submission block in it");
  if (found > 1) fail("there's more than one submission block in it");
  if (open) fail("the submission block isn't closed");
  if (block.length !== 4 || block[0] !== 'v1') fail("the submission block isn't in the known format (v1, key, sig, data)");
  const field = (l, name) => (l.startsWith(`${name}: `) ? l.slice(name.length + 2) : null);
  const k = field(block[1], 'key');
  const s = field(block[2], 'sig');
  const d = field(block[3], 'data');
  if (k === null || s === null || d === null) fail("the submission block's lines aren't key, sig and data");
  const pub = b64(k);
  if (!pub || pub.length !== 32) fail("the key isn't an ed25519 public key");
  const sig = b64(s);
  if (!sig || sig.length !== 64) fail("the signature isn't an ed25519 signature");
  if (d.length > MAX_DATA) fail('the data is too big');
  const z = b64(d);
  if (!z) fail("the data isn't base64");
  let payload;
  try {
    payload = gunzipSync(z, { maxOutputLength: MAX_PAYLOAD });
  } catch (e) {
    fail(e?.code === 'ERR_BUFFER_TOO_LARGE' ? 'the data unpacks too big' : "the data isn't gzip");
  }
  let ok = false;
  try {
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: k }, format: 'jwk' });
    ok = verify(null, submissionMessage(payload), key, sig);
  } catch { ok = false; }
  if (!ok) fail("the signature doesn't match the data");
  let top;
  try { top = JSON.parse(new TextDecoder().decode(payload)); } catch { fail("the data isn't JSON"); }
  const model = checkCompact(top, nowMs);
  return { model, submitter: submitterOf(pub) };
}

// verdict is the one-line verdict on an issue's body, and whether it's
// valid.
export function verdict(body, nowMs = Date.now()) {
  try {
    const { model, submitter } = parseIssue(body, nowMs);
    return { ok: true, line: `valid: results for ${model} from submitter ${submitter}` };
  } catch (e) {
    return { ok: false, line: `invalid: ${e.message}` };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const path = process.argv[2] || process.env.ISSUE_BODY_FILE;
  const body = path ? readFileSync(path, 'utf8') : (process.env.ISSUE_BODY ?? '');
  const v = verdict(body);
  console.log(v.line);
  process.exit(v.ok ? 0 : 1);
}
