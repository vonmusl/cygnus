//! The twin of `tests/contracts/spec-format.sh`: the spec-format check exists in both shapes, the
//! structural contract and the native suite. Both hold every specification to the same format and
//! the same traceability rules, are proven on the same fixtures of `tests/fixtures/spec/`, and
//! report the same problems in the same words. A change to one is made to the other in the same
//! commit, and each broken fixture is refused by both.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// The sections every specification has, in the words of the template.
const HEADINGS: [&str; 6] = [
    "## Purpose and Scope",
    "## Normative References",
    "## User Scenarios & Testing",
    "## Requirements",
    "### Functional Requirements",
    "## Success Criteria",
];

/// The three states of a requirement.
const STATES: [&str; 3] = ["implemented", "pending", "field validation"];

/// The labels of a document's metadata: a living specification has no date, status or input.
const METADATA: [&str; 6] = ["Created", "Status", "Feature Branch", "Input", "Date", "Updated"];

/// The repository this suite checks: the nearest folder above the crate that holds the standards
/// catalogue, wherever in the workspace the crate that runs this suite sits.
fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("specs/standards.md").is_file())
        .expect("the repository root, above the crate")
        .to_path_buf()
}

/// The fixtures both shapes of the check are proven on.
fn fixtures() -> PathBuf {
    repo().join("tests/fixtures/spec")
}

/// How a problem names the line at `index`, counted from zero: from one, as an editor shows it.
fn at(index: usize) -> String {
    format!("line {}", index + 1)
}

/// Whether a text is empty or holds only spaces and tabs.
fn blank(text: &str) -> bool {
    text.chars().all(|c| c == ' ' || c == '\t')
}

/// Whether a line opens or closes a fenced block.
fn is_fence(line: &str) -> bool {
    line.trim_start_matches([' ', '\t']).starts_with("```")
}

/// `path` under `root`, joined as the shell joins them.
fn under(root: &Path, path: &str) -> PathBuf {
    PathBuf::from(format!("{}/{path}", root.display()))
}

/// The text with every inline code span — a back-tick, anything but one, a back-tick — removed; a
/// back-tick with no partner stays.
fn without_code(text: &str) -> String {
    let mut bare = String::new();
    let mut rest = text;
    while let Some(open) = rest.find('`') {
        let Some(close) = rest[open + 1..].find('`') else { break };
        bare.push_str(&rest[..open]);
        rest = &rest[open + 1 + close + 1..];
    }
    bare.push_str(rest);
    bare
}

/// Each `[ID]` of a text — capitals, digits, dots and hyphens between brackets, starting with a
/// capital or a digit —, left to right: where its closing bracket ends, the identifier, and the byte
/// after that bracket, if there is one.
fn bracketed(text: &str) -> Vec<(usize, &str, Option<u8>)> {
    let bytes = text.as_bytes();
    let starts = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' && bytes.get(i + 1).is_some_and(starts) {
            let mut j = i + 2;
            while bytes.get(j).is_some_and(|b| starts(b) || *b == b'.' || *b == b'-') {
                j += 1;
            }
            if bytes.get(j) == Some(&b']') {
                found.push((j + 1, &text[i + 1..j], bytes.get(j + 1).copied()));
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    found
}

/// The standards a line cites: each `[ID]` outside inline code that is neither a Markdown link nor
/// a link label, nor the template's `[X]`.
fn citations(line: &str) -> Vec<String> {
    bracketed(&without_code(line))
        .into_iter()
        .filter(|(_, id, next)| !matches!(next, Some(b'(' | b':')) && *id != "X")
        .map(|(_, id, _)| id.to_string())
        .collect()
}

/// The standards the constitution cites, read as the shell check reads them: each `[ID]` outside
/// inline code whose next character — a blank at the end of a line — does not make it a link, that
/// character being taken with it.
fn constitution_citations(text: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for line in text.lines() {
        let bare = format!("{} ", without_code(line));
        let mut resume = 0;
        for (end, id, next) in bracketed(&bare) {
            let start = end - id.len() - 2;
            if start < resume || matches!(next, Some(b'(' | b':')) {
                continue;
            }
            ids.insert(id.to_string());
            resume = end + 1;
        }
    }
    ids
}

/// The back-ticked spans of a trace line, each a path.
fn paths(value: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = value;
    while let Some(open) = rest.find('`') {
        let after = &rest[open + 1..];
        match after.find('`') {
            None => break,
            // An empty span: the second back-tick may open a path.
            Some(0) => rest = after,
            Some(close) => {
                found.push(&after[..close]);
                rest = &after[close + 1..];
            }
        }
    }
    found
}

/// The lines of a specification with fenced blocks and HTML comments blanked, line for line: an
/// example inside either is never read as a requirement, and every line number reported is still
/// the real one.
fn readable(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let (mut fence, mut comment) = (false, false);
    for raw in text.lines() {
        let mut line = raw.to_string();
        if comment {
            let Some(end) = line.find("-->") else {
                lines.push(String::new());
                continue;
            };
            line = line[end + 3..].to_string();
            comment = false;
        }
        if is_fence(&line) {
            fence = !fence;
            lines.push(String::new());
            continue;
        }
        if fence {
            lines.push(String::new());
            continue;
        }
        while let Some(start) = line.find("<!--") {
            let rest = &line[start + 4..];
            match rest.find("-->") {
                None => {
                    line.truncate(start);
                    comment = true;
                    break;
                }
                Some(end) => line = format!("{}{}", &line[..start], &rest[end + 3..]),
            }
        }
        lines.push(line);
    }
    lines
}

/// Whether a Rust file really holds a test: a test function, or the main of a test binary with no
/// harness — a file directly under a `tests/` folder, which Cargo builds as a test.
fn holds_test(path: &Path) -> bool {
    let binary = path.parent().and_then(Path::file_name).is_some_and(|folder| folder == "tests");
    fs::read(path)
        .map(|bytes| {
            let text = String::from_utf8_lossy(&bytes);
            text.contains("#[test") || text.contains("#[tokio::test") || (binary && text.lines().any(|line| line.starts_with("fn main(")))
        })
        .unwrap_or(false)
}

/// The identifiers a catalogue declares: the first, back-ticked cell of every table row.
fn catalogue_ids(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("| `")?;
            let end = rest.find('`')?;
            rest[end..].starts_with("` |").then(|| rest[..end].to_string())
        })
        .collect()
}

/// Whether a domain directory has the form `NNN-name-of-the-domain`.
fn domain_well_formed(domain: &str) -> bool {
    let bytes = domain.as_bytes();
    bytes.len() > 4
        && bytes[..3].iter().all(u8::is_ascii_digit)
        && bytes[3] == b'-'
        && domain[4..]
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

/// Whether a title is `# Specification: <name>`, the name holding no bracket.
fn title_well_formed(title: &str) -> bool {
    title
        .strip_prefix("# Specification: ")
        .is_some_and(|name| !name.is_empty() && !name.contains(['[', ']']))
}

/// Whether a text sends its reader to a document: `docs/` that is not inside another word or path.
fn sends_to_docs(text: &str) -> bool {
    text.match_indices("docs/").any(|(i, _)| {
        i == 0 || {
            let before = text.as_bytes()[i - 1];
            !(before.is_ascii_alphanumeric() || before == b'_' || before == b'/')
        }
    })
}

/// A requirement line taken apart — its identifier, number, state and text —, or `None` when it is
/// not `- **FR-NNN** `[estado]` — texto`.
fn requirement(line: &str) -> Option<(&str, u32, &str, &str)> {
    let rest = line.strip_prefix("- **FR-")?;
    let digits = rest.get(..3)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let rest = rest[3..].strip_prefix("** `[")?;
    let close = rest.find(']')?;
    if close == 0 {
        return None;
    }
    let text = rest[close + 1..].strip_prefix("` — ")?;
    if text.is_empty() || text.starts_with(' ') {
        return None;
    }
    Some((&line[4..10], digits.parse().ok()?, &rest[..close], text))
}

/// Whether a success criterion is `- **SC-NNN**: texto`.
fn criterion_well_formed(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("- **SC-") else { return false };
    rest.get(..3).is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
        && rest[3..].strip_prefix("**: ").is_some_and(|text| !text.is_empty() && !text.starts_with(' '))
}

/// The requirement identifiers a text names, each `FR-` and three digits, read left to right.
fn named_requirements(text: &str) -> HashSet<String> {
    let bytes = text.as_bytes();
    let mut found = HashSet::new();
    let mut i = 0;
    while i + 6 <= bytes.len() {
        if bytes[i..].starts_with(b"FR-") && bytes[i + 3..i + 6].iter().all(u8::is_ascii_digit) {
            found.insert(text[i..i + 6].to_string());
            i += 6;
        } else {
            i += 1;
        }
    }
    found
}

/// The value of the trace line `offset` lines under the requirement at `index`, or `None` — with its
/// problem — when that line is not the trace line or is empty.
fn trace(lines: &[String], index: usize, offset: usize, label: &str, id: &str, problems: &mut Vec<String>) -> Option<String> {
    let prefix = format!("  - **{label}**: ");
    let line = lines.get(index + offset).map(String::as_str).unwrap_or("");
    match line.strip_prefix(prefix.as_str()) {
        Some(value) if !blank(value) => Some(value.trim_end_matches([' ', '\t']).to_string()),
        _ => {
            problems.push(format!("{}: {id} has no **{label}** on line {offset} below it", at(index)));
            None
        }
    }
}

/// The paths of a **Code** or **Test** line: each exists, none is a document, and a Rust test
/// path holds a test.
fn check_paths(root: &Path, index: usize, id: &str, kind: &str, value: &str, problems: &mut Vec<String>) {
    let found = paths(value);
    if found.is_empty() {
        problems.push(format!("{}: {id} — **{kind}** names no path", at(index)));
        return;
    }
    let noun = if kind == "Code" { "code" } else { "test" };
    for path in found {
        if path.starts_with("docs/") {
            problems.push(format!("{}: {id} — `{path}` is a document, and a document is not the {noun} of a requirement", at(index)));
        } else if !under(root, path).exists() {
            problems.push(format!("{}: {id} — the {noun} path `{path}` does not exist", at(index)));
        } else if kind == "Test" && path.ends_with(".rs") && !holds_test(&under(root, path)) {
            problems.push(format!("{}: {id} — `{path}` holds no test", at(index)));
        }
    }
}

/// Every way one specification departs from the format, one problem each; none is a well-formed
/// specification.
fn validate_spec(root: &Path, domain: &str, text: &str, catalogue: &[String]) -> Vec<String> {
    let known: HashSet<&str> = catalogue.iter().map(String::as_str).collect();
    let field = named_requirements(&fs::read_to_string(under(root, &format!("specs/{domain}/checklists/field.md"))).unwrap_or_default());
    let lines = readable(text);
    let mut problems = Vec::new();

    if !domain_well_formed(domain) {
        problems.push(format!("the directory \"{domain}\" is not of the form NNN-domain-name"));
    }
    let title = lines.iter().find(|line| !blank(line)).map(String::as_str).unwrap_or("");
    if !title_well_formed(title) {
        problems.push("the first line is not `# Specification: <domain name>`".to_string());
    }
    let domain_line = format!("**Domain**: `{domain}`");
    if !lines.contains(&domain_line) {
        problems.push(format!("missing the line **Domain**: `{domain}` (the name of its directory)"));
    }
    for heading in HEADINGS {
        if !lines.iter().any(|line| line == heading || line.starts_with(&format!("{heading} "))) {
            problems.push(format!("missing section \"{heading}\""));
        }
    }

    let (mut last, mut requirements, mut criteria) = (0, 0, 0);
    let mut seen = HashSet::new();
    for (i, line) in lines.iter().enumerate() {
        if METADATA.iter().any(|label| line.starts_with(&format!("**{label}**"))) {
            problems.push(format!("{}: metadata of a document with a past — the living specification has no date, status nor input", at(i)));
        }
        if line.contains("ACTION REQUIRED") || line.contains("[DOMAIN NAME]") {
            problems.push(format!("{}: a leftover of the template", at(i)));
        }
        for cited in citations(line) {
            if !known.contains(cited.as_str()) {
                problems.push(format!("{}: the standard [{cited}] is not in specs/standards.md", at(i)));
            }
        }
        if line.contains("not verified") && !line.contains("(clause not verified)") {
            problems.push(format!("{}: the mark of a clause not checked is exactly \"(clause not verified)\"", at(i)));
        }
        if line.starts_with("- **SC-") {
            criteria += 1;
            if !criterion_well_formed(line) {
                problems.push(format!("{}: a success criterion outside the format `- **SC-NNN**: text`", at(i)));
            }
        }

        if !line.starts_with("- **FR-") {
            continue;
        }
        requirements += 1;
        let Some((id, number, state, text)) = requirement(line) else {
            problems.push(format!("{}: a requirement outside the format `- **FR-NNN** `[state]` — text`", at(i)));
            continue;
        };
        if !STATES.contains(&state) {
            problems.push(format!("{}: {id} has the state [{state}], which is not one of [implemented], [pending], [field validation]", at(i)));
        }
        if !seen.insert(id) {
            problems.push(format!("{}: {id} appears twice", at(i)));
        }
        if number <= last {
            problems.push(format!("{}: {id} is out of order", at(i)));
        }
        last = last.max(number);

        // What is required is written here, in full.
        if sends_to_docs(text) {
            problems.push(format!("{}: {id} sends the reader to a document — what is required is written in the specification, in full; docs/ is complementary", at(i)));
        }

        let pending = state == "pending";
        if let Some(standard) = trace(&lines, i, 1, "Standard", id, &mut problems)
            && standard != "—"
            && citations(&standard).is_empty()
        {
            problems.push(format!("{}: {id} — **Standard** cites no identifier of the catalogue, nor is it \"—\"", at(i)));
        }
        if let Some(code) = trace(&lines, i, 2, "Code", id, &mut problems) {
            if code == "—" {
                if !pending {
                    problems.push(format!("{}: {id} — **Code** is \"—\" only on a [pending] requirement", at(i)));
                }
            } else {
                check_paths(root, i, id, "Code", &code, &mut problems);
            }
        }
        if let Some(test) = trace(&lines, i, 3, "Test", id, &mut problems) {
            if test == "—" {
                if !pending {
                    problems.push(format!("{}: {id} — **Test** is \"—\" only on a [pending] requirement", at(i)));
                }
            } else if test != "no test" {
                check_paths(root, i, id, "Test", &test, &mut problems);
            }
        }
        if state == "field validation" && !field.contains(id) {
            problems.push(format!("{}: {id} is [field validation] and has no item in checklists/field.md", at(i)));
        }
    }
    if requirements == 0 {
        problems.push("no functional requirement (FR-NNN)".to_string());
    }
    if criteria == 0 {
        problems.push("no success criterion (SC-NNN)".to_string());
    }
    problems
}

/// The `[pending]` requirements of one specification, as `<domain> FR-NNN`.
fn pending_of(text: &str, domain: &str) -> Vec<String> {
    let mut fence = false;
    let mut found = Vec::new();
    for line in text.lines() {
        if is_fence(line) {
            fence = !fence;
            continue;
        }
        if fence {
            continue;
        }
        let Some(rest) = line.strip_prefix("- **FR-") else { continue };
        if rest.get(..3).is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit())) && rest[3..].starts_with("** `[pending]`") {
            found.push(format!("{domain} {}", &line[4..10]));
        }
    }
    found
}

/// Every way the deviation list and the `[pending]` requirements disagree. The two are one fact
/// written twice, so each must have the other.
fn cross_check(root: &Path, pending: &BTreeSet<String>) -> Vec<String> {
    let text = fs::read_to_string(under(root, "specs/deviations.md")).unwrap_or_default();
    // The crates a row may name: those the constitution names.
    let named = fs::read_to_string(under(root, ".specify/memory/constitution.md")).unwrap_or_default();
    let mut problems = Vec::new();
    let mut listed = HashSet::new();
    let mut fence = false;
    for (number, line) in text.lines().enumerate() {
        if is_fence(line) {
            fence = !fence;
            continue;
        }
        if fence || !line.starts_with("| `") {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        let cells: Vec<&str> = parts[1..parts.len() - 1].iter().map(|cell| cell.trim_matches([' ', '\t'])).collect();
        let cell = |k: usize| cells.get(k - 1).copied().unwrap_or("");
        let name = cell(1).replace('`', "");
        let key = format!("{name} {}", cell(2));
        let place = format!("specs/deviations.md line {}", number + 1);
        if !listed.insert(key.clone()) {
            problems.push(format!("{place}: {key} is listed twice"));
        }
        if !under(root, &format!("specs/{name}")).is_dir() {
            problems.push(format!("{place}: there is no specification specs/{name}"));
        } else if !pending.contains(&key) {
            problems.push(format!("{place}: {key} is not a [pending] requirement — the row leaves when the requirement stops deviating"));
        }
        if cells.len() != 6 || (3..=6).any(|k| cell(k).is_empty()) {
            problems.push(format!("{place}: {key} must name its crate, say what the specification requires, what the code does today and why it is open"));
        } else if !is_crate(cell(3)) || !named.contains(cell(3)) {
            problems.push(format!("{place}: {key} — {} is not a crate the constitution names", cell(3)));
        }
        for path in paths(cell(5)) {
            if path.contains('/') && !under(root, path).exists() {
                problems.push(format!("{place}: {key} — the path `{path}` does not exist"));
            }
        }
    }
    for row in pending {
        if !listed.contains(row) {
            let (domain, id) = row.split_once(' ').unwrap_or((row, ""));
            problems.push(format!("specs/{domain}: {id} is [pending] and has no row in specs/deviations.md"));
        }
    }
    problems
}

/// A crate's name in a row: in backticks, lowercase letters, digits and hyphens only.
fn is_crate(cell: &str) -> bool {
    cell.strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
        .is_some_and(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

/// The domain directories of a tree, `specs/NNN-…/`, in order.
fn domains(root: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(root.join("specs"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.path().is_dir())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.len() > 3 && name.as_bytes()[..3].iter().all(u8::is_ascii_digit) && name.as_bytes()[3] == b'-')
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// Every problem of a whole tree — catalogue, specifications, deviation list —, one each; none is a
/// well-formed tree.
fn validate_tree(root: &Path) -> Vec<String> {
    let ids = catalogue_ids(&root.join("specs/standards.md"));
    let mut problems = Vec::new();
    let mut pending = BTreeSet::new();
    for domain in domains(root) {
        let spec = under(root, &format!("specs/{domain}/spec.md"));
        let Ok(text) = fs::read_to_string(&spec) else {
            problems.push(format!("specs/{domain}: has no spec.md"));
            continue;
        };
        problems.extend(validate_spec(root, &domain, &text, &ids).into_iter().map(|problem| format!("specs/{domain}/spec.md: {problem}")));
        pending.extend(pending_of(&text, &domain));
    }
    if under(root, "specs/deviations.md").is_file() {
        problems.extend(cross_check(root, &pending));
    } else {
        problems.push("missing specs/deviations.md".to_string());
    }
    problems
}

/// Copies the tree `from` into `to`, over what is already there.
fn copy_tree(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).expect("a fixture directory") {
        let entry = entry.expect("a fixture entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a fixture entry's type").is_dir() {
            fs::create_dir_all(&target).expect("a scratch directory");
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("a fixture file copied");
        }
    }
}

/// A fresh directory in the system's temporary space, removed when it is dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("cygnus-spec-format-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("a scratch directory");
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The check proven on its fixtures: each broken copy of the well-formed tree is refused saying
/// what its `expect` file says, and a case whose `expect` reads `ok` passes.
#[test]
fn every_fixture_is_judged_as_its_expect_file_says() {
    let mut cases: Vec<String> = fs::read_dir(fixtures())
        .expect("the spec fixtures")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name != "good")
        .collect();
    cases.sort();
    assert!(!cases.is_empty(), "no broken fixture");
    let mut failures = Vec::new();
    for name in cases {
        let scratch = Scratch::new(&name);
        copy_tree(&fixtures().join("good"), &scratch.0);
        copy_tree(&fixtures().join(&name), &scratch.0);
        let expect = fs::read_to_string(scratch.0.join("expect")).expect("the case's expect file");
        let expect = expect.lines().next().unwrap_or("");
        let output = validate_tree(&scratch.0).join("\n");
        if expect == "ok" {
            if !output.is_empty() {
                failures.push(format!("fixture {name} passes — {output}"));
            }
        } else if !output.contains(expect) {
            let said = if output.is_empty() { "no problem reported" } else { output.as_str() };
            failures.push(format!("fixture {name} is refused: {expect} — {said}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The well-formed tree passes with nothing pointed out.
#[test]
fn the_well_formed_tree_passes() {
    let problems = validate_tree(&fixtures().join("good"));
    assert!(problems.is_empty(), "the well-formed tree passes with no finding — {}", problems.join("\n"));
}

/// The standards catalogue declares identifiers, none twice, each citable as `[ID]`.
#[test]
fn the_catalogue_declares_citable_identifiers_once() {
    let ids = catalogue_ids(&repo().join("specs/standards.md"));
    assert!(!ids.is_empty(), "the standards catalogue declares identifiers");
    let mut seen = HashSet::new();
    let repeated: Vec<&String> = ids.iter().filter(|id| !seen.insert(id.as_str())).collect();
    assert!(repeated.is_empty(), "no identifier of the catalogue repeats — {repeated:?}");
    let malformed: Vec<&String> = ids
        .iter()
        .filter(|id| {
            let bytes = id.as_bytes();
            bytes.is_empty()
                || !(bytes[0].is_ascii_uppercase() || bytes[0].is_ascii_digit())
                || !bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-')
        })
        .collect();
    assert!(malformed.is_empty(), "every identifier of the catalogue can be cited as [ID] — {malformed:?}");
}

/// The constitution cites only standards of the catalogue.
#[test]
fn the_constitution_cites_only_the_catalogue() {
    let ids: HashSet<String> = catalogue_ids(&repo().join("specs/standards.md")).into_iter().collect();
    let text = fs::read_to_string(repo().join(".specify/memory/constitution.md")).expect("the constitution");
    let unknown: Vec<String> = constitution_citations(&text).into_iter().filter(|id| !ids.contains(id)).collect();
    assert!(unknown.is_empty(), "the constitution cites only standards of the catalogue — {unknown:?}");
}

/// The specification template has every section this check requires of a specification.
#[test]
fn the_template_has_the_sections_this_check_requires() {
    let template = fs::read_to_string(repo().join(".specify/templates/overrides/spec-template.md")).expect("the template");
    let missing: Vec<&str> = HEADINGS.into_iter().filter(|heading| !template.lines().any(|line| line.starts_with(heading))).collect();
    assert!(missing.is_empty(), "the specification template has the sections this contract requires — {missing:?}");
}

/// Every specification of this repository is in the format, has its quality checklist, and no two
/// domains share a number.
#[test]
fn every_specification_of_this_repository_is_in_format() {
    let root = repo();
    let ids = catalogue_ids(&root.join("specs/standards.md"));
    let all = domains(&root);
    let mut numbers = HashSet::new();
    let repeated: Vec<&str> = all.iter().map(|domain| &domain[..3]).filter(|number| !numbers.insert(*number)).collect();
    assert!(repeated.is_empty(), "no domain number repeats — {repeated:?}");
    let mut failures = Vec::new();
    for domain in &all {
        let text = fs::read_to_string(root.join("specs").join(domain).join("spec.md")).unwrap_or_default();
        let problems = validate_spec(&root, domain, &text, &ids);
        if !problems.is_empty() {
            failures.push(format!("specs/{domain}/spec.md is in the format — {}", problems.join("\n")));
        }
        if !root.join("specs").join(domain).join("checklists/requirements.md").is_file() {
            failures.push(format!("specs/{domain} has checklists/requirements.md — missing"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The deviation list and the `[pending]` requirements go together.
#[test]
fn the_deviation_list_and_the_pending_requirements_go_together() {
    let disagreements: Vec<String> = validate_tree(&repo())
        .into_iter()
        .filter(|problem| {
            problem.starts_with("specs/deviations.md")
                || problem.contains("is [pending] and has no row")
                || problem.starts_with("missing specs/deviations.md")
        })
        .collect();
    assert!(disagreements.is_empty(), "the deviation list and the [pending] requirements move together — {}", disagreements.join("\n"));
}
