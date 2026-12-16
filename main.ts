// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// Semantics: three JavaScript regex replacements over the whole text, in
// order -- keys /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> [KEY], then emails
// /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL] on the
// result, then cards /\b(?:\d{4}[- ]?){3}\d{4}\b/g -> [CARD] on that.
// This program computes exactly those three passes, but not by handing
// the first two patterns to the regex engine:
//
// * The text is decoded as latin1, not UTF-8. Latin1 maps each byte to
//   the code point of the same value, so ASCII bytes keep their
//   identity (all three patterns are pure ASCII), the bytes of a
//   multi-byte UTF-8 sequence become U+0080..U+00FF -- in no pattern
//   class and not word characters, exactly like the decoded character
//   -- and re-encoding restores every untouched byte verbatim, CRLF
//   included. It also keeps the string one-byte in V8 however much
//   non-ASCII text the log holds; a UTF-8 decode widens the whole
//   string to two-byte once one character passes U+00FF.
//
// * Keys: every match contains "k_" (sk_, pk_ and mfk_ all do), so the
//   scan jumps between "k_" occurrences with indexOf, checks the one
//   or two characters before it, and walks the tail once. Candidates
//   are visited left to right and a match resumes after its tail,
//   which is the regex's leftmost, non-overlapping order; a failed
//   candidate's tail is shorter than 12, so no successful match can
//   start inside it (its tail would contain the later match's prefix
//   and 12+ tail characters and would not have failed).
//
// * Emails: the regex is quadratic on long log tokens -- at every
//   position inside a token it greedily takes the local-part class,
//   fails to find "@", and backtracks one character at a time. But a
//   match is decided by its "@": the local part must be the maximal
//   run of local-class characters ending right before the "@" (the
//   class has no "@", so backtracking the local part can never reach
//   a different "@"), and the domain part is the maximal domain-class
//   run after it, ending at the rightmost dot in that run that has a
//   domain character before it and two letters after it, plus the
//   full letter run after that dot. So the scan jumps between "@"
//   signs with indexOf and checks each one directly; after a match it
//   resumes at the match end, clamping the next local part there,
//   exactly where the regex search would resume. Total work is linear
//   with a small constant, however long the tokens between "@" signs.
//
// * Cards: the pattern is already a fast native scan; it is written
//   with [0-9] spelled out and the {4} groups unrolled, which V8
//   executes measurably faster than \d{4} quantifiers. It is the same
//   pattern: \d is [0-9], and (?:[- ]?){3} is three optional
//   separators in order.
// require, not import: with no package.json, Node runs main.ts as
// CommonJS, and an import line would make it parse the file, fail,
// warn, and reparse as ESM on every run. The fallback covers an ESM
// context, where require does not exist.
const { readFileSync, writeFileSync, readdirSync } =
  typeof require !== 'undefined'
    ? require('node:fs')
    : process.getBuiltinModule('node:fs');

// Character-class flags for byte values 0..255 (the text is latin1, so
// every code unit is a byte): 1 = email local class, 2 = email domain
// class, 4 = letter, 8 = key-tail class.
const F = new Uint8Array(256);
for (let c = 48; c <= 57; c++) F[c] = 1 | 2 | 8; // 0-9
for (let c = 65; c <= 90; c++) F[c] = 1 | 2 | 4 | 8; // A-Z
for (let c = 97; c <= 122; c++) F[c] = 1 | 2 | 4 | 8; // a-z
F[46] = 1 | 2; // .
F[45] = 1 | 2 | 8; // -
F[95] = 1 | 8; // _
F[37] = 1; // %
F[43] = 1; // +

const CARD =
  /\b[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9]\b/g;

function redactKeys(s) {
  const n = s.length;
  let out = null;
  let last = 0; // start of the not-yet-copied span
  let pos = 0; // a match may not start before here
  let i = s.indexOf('k_');
  while (i !== -1) {
    let start = -1;
    const before = i >= 1 ? s.charCodeAt(i - 1) : -1;
    if (before === 115 || before === 112) start = i - 1; // sk_ or pk_
    else if (before === 102 && i >= 2 && s.charCodeAt(i - 2) === 109) {
      start = i - 2; // mfk_
    }
    if (start >= pos && start !== -1) {
      let j = i + 2;
      while (j < n && (F[s.charCodeAt(j)] & 8)) j++;
      if (j - (i + 2) >= 12) {
        out = (out === null ? '' : out) + s.slice(last, start) + '[KEY]';
        last = j;
        pos = j;
        i = s.indexOf('k_', pos);
        continue;
      }
    }
    i = s.indexOf('k_', i + 1);
  }
  return out === null ? s : out + s.slice(last);
}

function redactEmails(s) {
  const n = s.length;
  let out = null;
  let last = 0;
  let pos = 0; // end of the previous match; local parts clamp here
  let at = s.indexOf('@');
  while (at !== -1) {
    if (at > pos && (F[s.charCodeAt(at - 1)] & 1)) {
      // Domain run after the "@"; remember the rightmost dot that can
      // end the match (domain character before it, two letters after).
      let dot = -1;
      let i = at + 1;
      for (; i < n; i++) {
        const c = s.charCodeAt(i);
        if (!(F[c] & 2)) break;
        if (
          c === 46 &&
          i > at + 1 &&
          (F[s.charCodeAt(i + 1)] & 4) &&
          (F[s.charCodeAt(i + 2)] & 4)
        ) {
          dot = i;
        }
      }
      if (dot !== -1) {
        let end = dot + 1;
        while (end < n && (F[s.charCodeAt(end)] & 4)) end++;
        let start = at - 1;
        while (start > pos && (F[s.charCodeAt(start - 1)] & 1)) start--;
        out = (out === null ? '' : out) + s.slice(last, start) + '[EMAIL]';
        last = end;
        pos = end;
        at = s.indexOf('@', pos);
        continue;
      }
      at = s.indexOf('@', i); // no "@" hides inside the domain run
      continue;
    }
    at = s.indexOf('@', at + 1);
  }
  return out === null ? s : out + s.slice(last);
}

function redact(text) {
  return redactEmails(redactKeys(text)).replace(CARD, '[CARD]');
}

let names = null;
try {
  names = readdirSync('/input');
} catch {
  names = null;
}

if (names !== null && names.length > 0) {
  const name = names[0];
  const id = name.endsWith('.in') ? name.slice(0, -3) : name;
  const text = readFileSync('/input/' + name, 'latin1');
  writeFileSync('/output/' + id + '.out', redact(text), 'latin1');
} else {
  // Sample-check fallback: no /input directory, so pipe stdin to stdout.
  writeFileSync(1, redact(readFileSync(0, 'latin1')), 'latin1');
}
