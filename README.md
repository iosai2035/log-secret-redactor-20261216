# Fastest Log Secret Redactor

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/iosai2035/log-secret-redactor-20261216/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/iosai2035/log-secret-redactor-20261216/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Scrubs API keys, email addresses and 16-digit card numbers out of a log
file in pure Node.js, leaving every other byte untouched. Least CPU wins,
so the program is built around one idea: let V8's native regex engine do
the scanning, and never give it a two-byte string to scan.

## Approach

The three replacements run in the brief's order — keys, then emails on
the key-redacted text, then cards — with leftmost/greedy matching,
ASCII `\b`/`\d`, matches starting inside words (`disk_usage_bytes_total`
becomes `di[KEY]`) and later passes seeing earlier replacements, all
exact. But only the card pass is handed to the regex engine:

- **Latin1, not UTF-8.** Latin1 maps each byte to the code point of the
  same value, so ASCII bytes keep their identity (all three patterns
  are pure ASCII), the bytes of a multi-byte UTF-8 sequence become code
  points U+0080–U+00FF that no pattern class or `\b` accepts — exactly
  how the decoded character behaves — and re-encoding as latin1
  restores every untouched byte verbatim, CRLF included. The string
  also stays one-byte in V8 however much non-ASCII text the log holds;
  a UTF-8 decode widens the whole string to two-byte as soon as one
  character passes U+00FF.
- **Keys by `indexOf('k_')`.** Every key prefix (`sk_`, `pk_`, `mfk_`)
  contains `k_`, so the scan jumps between those occurrences, checks
  the character or two before each, and walks the tail once.
- **Emails by `indexOf('@')`.** The email regex is quadratic on long
  log tokens: at every position inside a token it greedily takes the
  local-part class, fails to find `@`, and backtracks a character at a
  time (about 65 ms of the ~75 ms the three naive `replace` calls take
  on the 1.8 MB practice log). Yet a match is decided by its `@`: the
  local part is the maximal local-class run ending right before it, and
  the domain ends at the rightmost dot of the domain-class run after
  it that has a domain character before it and two letters after it.
  Checking each `@` directly makes the pass linear.
- **Cards by regex**, with `[0-9]` spelled out and the groups unrolled
  instead of `\d{4}` quantifiers, which V8 runs measurably faster.

On the practice log the transform (decode, three passes, encode) takes
roughly 9–11 ms locally against roughly 88 ms for the brief's three
UTF-8 `replace` calls; output is byte-identical on every kit example
and on 60,000 fuzzed inputs checked against the naive implementation.

## Run

```sh
node main.ts            # reads the only file in /input, writes /output/<id>.out
node main.ts < log.txt  # no /input directory: pipes stdin to stdout instead
```

Node.js 22, standard library only, no network.
