# Deep Search

Byte-pattern, YARA hex-string, regular-expression, text-string, integer-value and IL /
Pseudo C text search for Binary Ninja. Every search runs in a cancellable background task and
ends in a report whose addresses you can click; matches can also be tagged, highlighted and
saved as CSV or JSON.

## Commands

All commands are in the **Plugins > Deep Search** menu.

| Command | What it does |
|---|---|
| Hex Pattern... | Search for hex bytes with `??`, nibble and bit wildcards. |
| YARA Hex String... | Search for a YARA hex string (jumps, alternations, `~` negation, comments). |
| Regular Expression... | Search the bytes with a Python regular expression. |
| Text String... | Search for text in one or more encodings, optionally ignoring case, XOR- or base64-encoded. |
| Integer Value... | Search for an integer or pointer stored as 1, 2, 4 or 8 bytes, little or big endian. |
| IL Text... | Search the disassembly, LLIL, MLIL, HLIL, Pseudo C or SSA text of all functions or of the current function. |
| Search Within Selection... | Pick a pattern type, then search only inside the selected address range. |
| Find Selected Bytes... | Open the hex form filled with the selected bytes (relocated bytes become `??`) to find them elsewhere. |
| IL Text in Selection... | IL text search limited to the functions that overlap the selection. |
| Find Next Match | Go to the nearest match of the most recent byte search after the cursor. |
| Find Previous Match | Go to the nearest match of the most recent byte search before the cursor. |
| Repeat Last Search | Run the most recent search of this database again (with the same scope or selection). |
| Search History... | Pick a remembered search and run it again, change it first, remove it, or clear the history. |
| Save Last Results... | Save every result of the most recent search (not only the rows the report shows) as CSV or JSON. |
| Clear Tags and Highlights... | Remove the plugin's tags (all of them, or only those of one search) and its highlights, after asking. |

The byte search forms ask where to search:

* **All segments** (the default) - the readable segments of the view,
* **Executable segments** / **Non-executable segments** - the readable segments with or
  without the executable flag,
* **Whole view** - every segment from the view's start to its end, also segments without
  the readable flag (an execute-only segment, for example), as long as Binary Ninja returns
  their bytes; the gaps between segments are not mapped and are skipped without reading,
* **Raw file** - the file as stored on disk (file offsets), including bytes no segment maps
  (PE overlays, data after the last section, unmapped headers). Each match shows its file
  offset and, where the file offset is mapped, its address; tags, links and highlights use
  that address.

The segment scopes skip segments that are not readable; if a view has no readable segments at
all, *All segments* searches the whole view. A selection search reads every selected byte that
lies in a segment. The report counts the bytes that were skipped because no segment maps them
apart from bytes that could not be read. The forms also offer *Report overlapping matches* and
*Save results to (optional)*. An invalid pattern is reported with the problem marked in the
pattern (`At character 7: 4D 5A >>G0 00`), and the form opens again with what you typed;
press *Cancel* to give up.

## Pattern syntax

### Hex

Hex bytes in any of these spellings (they can be mixed):

* `4D 5A 90 00` or `4d5a9000` - bytes inside a group need no spaces,
* `\x4D\x5A\x90` - C escapes; `"..."` quotes, commas and `-` separate bytes too, so
  `"\x4D\x5A"`, `0x4D, 0x5A, 0x90` and `4D-5A-90` work,
* `??` - any byte; a lone `?` between spaces is accepted too (IDA style: `E8 ? ? ? ?`),
* `4?` - high nibble 4, any low nibble; `?D` - any high nibble, low nibble D,
* `b0100????` - bit by bit, most significant first (`?` = any bit): the REX prefixes `40`-`4F`,
* `48&F8` - the byte ANDed with the mask `F8` must equal `48` (`48`-`4F`),
* a last token made of `x` and `?` is a code-style mask (IDA / x64dbg signatures): in
  `\x48\x8B\x05\x00\x00\x00\x00 xxx????` every `?` turns its byte into a wildcard.

`4D 5A ?? 00 ?? ?? 5? ?F`

### YARA hex strings

The syntax of YARA hex strings, with or without the surrounding braces:

* plain hex bytes with `??` and nibble wildcards (`4?`, `?D`),
* jumps: `[6]` (exactly 6 bytes), `[4-6]`, `[10-]` (10 or more), `[-]` (any number),
* alternations: `( 62 B4 | 56 | 45 ?? 67 )`, which may be nested (up to 32 levels),
* negation: `~00` (any byte but 00), `~4?`, `~?0`,
* comments: `// to the end of the line` and `/* ... */`.

The pattern field accepts several lines, so a hex string pasted from a rule keeps its line
structure and its `//` comments. If a one-line pattern contains `//` followed by more
hex-looking text, the report warns that the comment hides that text (use `/* */` instead).

YARA's structural rules are enforced: a string or an alternative cannot start or end with a
jump, `[0]` is invalid, jumps inside an alternation must be bounded and at most 200 bytes, and
`~??` is rejected. A jump bound can be at most 1048576 and a pattern can span at most 16 MiB.

`{ 4D 5A [2-4] ( 50 45 | 4E 45 ) ~00 }`

Jumps match as few bytes as possible (`01 [0-4] 02` on `01 02 02` matches `01 02`), and the
alternatives of a group are tried from left to right. A backtracking regular expression would
need time quadratic in the data for `01 [-] 02`, and exponential in the nesting depth for a
jump inside an alternation (`( 01 [0-200] ( 01 [0-200] 02 | 03 ) | 03 )`: hours per
megabyte). Neither is used for them:

* variable jumps at the top level only are matched part by part - each jump-free part is
  searched on its own and the parts are joined,
* a variable jump inside an alternation, and alternatives that can match the same bytes in a
  row (`( 01 | 01 01 ) ( 01 | 01 01 ) ...`), are matched with bit sets over the whole block:
  a few big-integer operations per pattern element and block find every start position where
  the pattern can match, and a walk over the kept choices gives each match the end the
  leftmost alternatives and shortest jumps produce.

Both report exactly the matches of the backtracking regex and take time linear in the data
(and in the size of the pattern): `01 [-] 02` or the nested pattern above over a megabyte of
`01` bytes take milliseconds, and the search can be cancelled while a block is searched. A
pattern matched with bit sets may combine at most 64 unbounded jumps (`[-]`, `[N-]`) with its
jumps inside alternations; a longer one is rejected with that reason.

### Regular expressions

A Python `re` regular expression applied to the raw bytes:

* `.` matches any byte, including `\n` (`re.DOTALL` is always on),
* the pattern may only contain characters U+0000 to U+00FF, each standing for one byte; write
  anything else as `\xNN`,
* *Ignore case* only folds ASCII letters,
* a pattern that can match the empty string (`a*`, `(MZ)?`) is rejected,
* capture groups (numbered or named, up to 16) are shown for every match in the report and
  saved in CSV and JSON exports,
* when more pattern follows a repeat, prefer a bounded repeat: `[\x20-\x7e]{8,256}\x00`
  rather than `[\x20-\x7e]{8,}\x00` (see *How byte searches work*); the report warns about
  an unbounded repeat (`*`, `+`, `{n,}`) that more pattern follows.

`MZ.{58}\x40\x00\x00\x00PE\x00\x00`

### Text strings

The text is matched literally (no escapes or wildcards) in the selected encodings: ASCII,
UTF-8, UTF-16LE (wide), UTF-16BE, UTF-32LE, UTF-32BE, Latin-1, Windows-1252, several of them at
once (for example *All of ASCII, UTF-8, UTF-16LE and UTF-16BE*), or any other Python codec
typed into *Other encodings*, such as `cp932` (Shift-JIS), `euc_jp`, `gbk`, `big5`, `euc_kr`,
`cp1251`, `cp437` or `cp037` (EBCDIC); join several with `+`. Codecs that add a byte order mark
or keep state between characters (`utf-16` without a byte order, `utf-7`, `iso2022_jp`) are
rejected.

* *Ignore case* matches every case form of each character: `k` also finds `K` and the Kelvin
  sign, `s` also finds the long s, `σ` finds `Σ` and `ς`. Case forms the encoding cannot
  represent are skipped.
* *Only where a NUL terminator follows* requires the encoded NUL character right after the text.
* *Search the text* can also look for every **single-byte XOR** form (keys from *XOR keys*,
  such as `1-255` or `0x20`), or for the **base64** text of the string at each of the three
  byte alignments (optionally also as UTF-16LE). The report's *Variant* column tells which key,
  encoding or form each match is. Base64 cannot be combined with *Ignore case*.
* UTF-16 and UTF-32 matches are found at any offset, aligned or not.
* Codec names typed into *Other encodings* are used when *Text encoding* is *Other*, and XOR
  keys when *Search the text* is the XOR choice. If you type into one of these fields but leave
  the choice that uses it, the form says so and opens again; press *OK* again to search as
  chosen.

### Integer values

An integer such as `0x401000`, `4198400`, `0b1010`, `0o17` or `-1` (underscores are allowed),
searched as 8-, 16-, 32- or 64-bit bytes in little-endian or big-endian order, or in either
order. The form starts with the pointer size and byte order of the view's architecture, so
*find all pointers to 0x401000* needs only the value. Negative values use two's complement.

### IL text

Each line of the chosen listing - High Level IL, Pseudo C, Medium Level IL, Low Level IL,
disassembly, or the SSA form of an IL - is matched against the query:

* **Text** (the default) - the query is a substring of the line. Lines and query are
  normalized first: runs of whitespace become one space, a space next to punctuation is
  dropped, and unless *Case sensitive* is ticked the text is case-folded. So
  `mov eax,[ebp-4]` finds `mov     eax, [ebp - 4]`, while `moveax` does not find `mov eax`.
* **Whole word** - like *Text*, but a word at either end of the query must not continue in the
  line: `eax` finds `mov eax, 1` but not `eax_1`.
* **Python regular expression** - searched in the line with its whitespace runs collapsed to
  single spaces (spaces around punctuation are kept): `call.*(malloc|calloc)`,
  `\[rsp\+0x[0-9a-f]+\]`. Case is ignored unless *Case sensitive* is ticked.

*Search in* offers all functions or the function at the cursor, and remembers the last choice;
after a search of one function it also offers that function when the cursor is elsewhere (and
*Search History... > Change it, then run* starts with it). *IL Text in Selection...* searches
the functions overlapping the selection, and *Only functions whose name contains* filters any
of them by name. HLIL, Pseudo C and the SSA forms make Binary Ninja decompile every
searched function, which takes a while on a large binary: limit the search to a function, a
selection or a name filter, or use the disassembly when that is enough. The report notes when
analysis was still running (functions it had not found yet are missing), counts functions
whose text could not be produced, and counts functions that analysis skipped (for example
because they are too large), which have little or no text until you analyze them.

## Results

* **Report** - a Markdown report whose title names the search. Each row has the address (a
  link: click it to go there), length, location (function and offset, or for data the
  containing data variable or symbol, and the sections), the first 16 bytes and their ASCII
  form; when they apply, the file offset (raw file searches), the variant (XOR key, encoding,
  base64 form, byte order), the capture groups of a regex, and up to three code or data
  references to the match (setting `deepSearch.findReferences`). IL reports list the address,
  the function (a link to its start) and the line. A report shows the first 2000 results;
  *Save Last Results...* saves all of them. Names and text from the binary are escaped, so they
  cannot inject Markdown or HTML.
* **Tags** - with `deepSearch.tagResults` on, every match gets a `Deep Search` tag (an address
  tag of the containing function, otherwise a data tag) whose text names the search. The same
  tag is not added twice to one address; the report says how many matches were already tagged.
* **Highlights** - with `deepSearch.highlightInstructions` on, the instructions containing the
  matches are highlighted cyan. *Clear Tags and Highlights...* resets only highlights that are
  still cyan, so instructions you re-colored are left alone.
* **Clearing** - *Clear Tags and Highlights...* offers to remove everything or only the tags of
  one search, says how many tags and highlights that is, asks for confirmation, and reports
  what it removed. Tags are removed as one undo step.
* **Undo** - tags and highlights of one search are applied as a single undo step.
* **Saving** - a file name in *Save results to* (or *Save Last Results...*) writes all results
  as JSON when the name ends in `.json`, otherwise as CSV. CSV cells that a spreadsheet would
  run as a formula (starting with `=`, `+`, `-` or `@`) are prefixed with `'`. Each match
  carries up to 4096 of its bytes (`complete` tells whether that is all of them). JSON exports
  also contain the search itself (`query`, the same fields the history stores, so it can be run
  again) and what was covered (`scan`: ranges, bytes scanned, unreadable spans, unmapped gaps,
  whether the search was exact, truncated or cancelled; for IL searches, `search` with the
  function and line counts).
* **History** - the last searches (default 20) are stored in the database metadata
  (`deep_search.history`); a selection search remembers its range. The history list shows the
  scope of each search (`hex 4D 5A in executable segments [overlapping]`), so similar entries
  can be told apart. Removing an entry or clearing the history confirms what was done.
* **Find Next / Find Previous** - repeat the most recent byte search from the cursor and move
  the view to the nearest match that starts after (or before) it; every start position counts,
  as with *Report overlapping matches*. Past the last match they wrap around to the first one
  of the search scope (and before the first, to the last), noting it in the log; only a scope
  without any match is reported. They do not work for raw file searches.

## Settings

| Setting | Default | Description |
|---|---|---|
| `deepSearch.maxResults` | 10000 | A search stops after this many matches (1 to 1000000). |
| `deepSearch.tagResults` | true | Tag every match with a `Deep Search` tag; this is the switch for tagging. |
| `deepSearch.maxTags` | 1000 | Only the first matches of a search get tags (1 to 100000). |
| `deepSearch.highlightInstructions` | false | Highlight the instructions that contain a match. |
| `deepSearch.findReferences` | true | Show up to three code and data references to each byte match. |
| `deepSearch.unboundedOverlapKiB` | 64 | How far (KiB) a match of a pattern without a maximum length may reach past the 1 MiB block it starts in. |
| `deepSearch.historySize` | 20 | Searches remembered per database (0 to 50; 0 turns the history off). |

## How byte searches work

The selected ranges (adjacent ranges are merged, so a match may cross from one segment into
the next) are read in 1 MiB blocks. Each read extends past the block by the pattern's maximum
match length, and a match is reported by the block it starts in. For patterns with a maximum
length the result is therefore exactly that of searching each range as one buffer, whatever
the block size.

Limits worth knowing:

* Patterns without a maximum length (`[-]`, `[N-]`, regex `*`, `+`, `{n,}`) only find a match
  that ends within `deepSearch.unboundedOverlapKiB` after the block it starts in; the report
  says so.
* Regex assertions see a limited distance across a block boundary: lookbehind 1 KiB before the
  block, lookahead 1 KiB past the longest possible match; for patterns without a maximum length,
  lookahead sees only the current read window.
* A regex whose every alternative starts with `^` or `\A` matches only at the start of a
  searched range, and one whose every alternative ends with `$` or `\Z` only at its end - never
  next to an unreadable hole or a block boundary. `$` (like Python's) also matches just before a
  final `\n`; use `\Z` for the exact end. An anchor inside only some alternatives
  (`(^MZ|PE)`) is not checked this way.
* Matches do not overlap unless *Report overlapping matches* is ticked; then the match starting
  at every offset is reported.
* Gaps between segments are known from the segment list and skipped without reading; the
  report counts them as bytes that are not mapped. Inside a segment, bytes that cannot be read
  are skipped by probing forward for the next readable address; a readable island of only a
  few bytes between unreadable ones can be missed there. The report gives the number of bytes
  that could not be read.
* Hex, YARA, text and value patterns take time linear in the data, and cancelling takes effect
  within a fraction of a second: between blocks, between windows of 64 KiB of start positions,
  and inside the bit-set matching. A regular expression with a maximum length (`{8,256}`, no
  `*`, `+` or `{n,}`) and without `$`, `\Z` or lookahead is also searched in 64 KiB windows,
  so cancelling stops it there.
* Any other regular expression is searched with one call of Python's regex engine per block,
  and a cancel only takes effect when that call returns a match or the end of the block. An
  unbounded repeat followed by more pattern is the usual slow case: for
  `[\x20-\x7e]{8,}\x00` over a long run of printable bytes without a NUL, the engine restarts at
  every byte of the run and rescans the rest of it, so the time grows with the square of the
  run (about 40 seconds for a 200 KB run, many minutes for a megabyte), and nested repeats
  (`(a+)+`) can take exponential time. The report warns about such patterns; write the repeat
  with an upper bound (`{8,256}`), which keeps the work per start position bounded and the
  search cancellable. In overlapping mode any unbounded repeat rescans its run from every
  start.
* Searching every XOR key tries up to 255 forms of the text at every offset, which is
  noticeably slower than a plain search.

## Installation

Install it with the Extension Manager (**Plugins > Manage Extensions**), or copy or clone this
directory into the Binary Ninja user plugins folder and restart Binary Ninja. There are no
dependencies beyond Binary Ninja's Python 3 (3.10 or newer).

## Development

```
python -m pytest
```

The search engine in `deep_search/core` is pure Python (standard library only) and is tested
directly: known-answer vectors from the YARA documentation and RFC 3629, a brute-force
reference matcher, checks that the part-by-part jump matching and the bit-set matching report
exactly what the backtracking regex reports (with time budgets for the patterns that make the
regex quadratic or exponential), seeded fuzzing of every parser, round trips of every stored
format, and a check that chunked scanning equals a whole-buffer search.
`deep_search/bn_adapter.py` and `deep_search/plugin.py` are tested against the stand-in API in
`tests/fake_binaryninja`; `tests/test_api_conformance.py` compares the API they use, and the
stand-in, with a local Binary Ninja installation when one is found (set `BN_PYTHON_DIR` to
point at one).

## License

MIT - see [LICENSE](LICENSE). Copyright (c) 2026 Kazuma Matsumoto.
