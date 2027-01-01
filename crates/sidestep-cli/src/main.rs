//! sidestep — Rust CLI for the StepSecurity API.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufReader, IsTerminal, Read, Write};
use std::process::ExitCode;

use anyhow::{Context, anyhow};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};
use sidestep_sdk::{
    CallOptions, Client, ParamSource, Record, SourceRef, audit, audit_query, auth, cel, diff,
    enrich, kind_spec, kinds, rank, read_stream, registry, replay, write_record,
};

#[derive(Parser, Debug)]
#[command(
    name = "sidestep",
    version = sidestep_sdk::FULL_VERSION,
    about = "Rust CLI for the StepSecurity API",
    long_about = "Agent-first CLI over the StepSecurity API. Codegen from OpenAPI, audit-trail-as-feature.\n\nSet SIDESTEP_API_TOKEN to authenticate. Use `sidestep ops list` to discover operations and `sidestep api <operationId> --param k=v` to invoke any of them."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Invoke any operation in the OpenAPI spec by ID.
    Api(ApiArgs),
    /// List operations in the spec.
    Ops(OpsArgs),
    /// Manage stored credentials.
    Auth(AuthArgs),
    /// List records of a `_kind` from the API as a JSON-line stream.
    List(ListArgs),
    /// Fetch a single record by ID and emit one JSON line.
    Get(GetArgs),
    /// List + substring match against the kind's search field.
    Search(SearchArgs),
    /// Format a JSON-line stream from stdin.
    Emit(EmitArgs),
    /// Drop records that don't match a CEL predicate.
    Filter(FilterArgs),
    /// Attach computed/joined fields per a named recipe.
    Enrich(EnrichArgs),
    /// Order a record stream by typed fields (highest first by default).
    Rank(RankArgs),
    /// Set difference of stdin against a prior stream, keyed on fields.
    Diff(DiffArgs),
    /// Emit the audit spans one trace id produced (what was called, not the records).
    Replay(ReplayArgs),
    /// Mine the local audit trail: corpus summary, counts, co-occurrence.
    Audit(AuditArgs),
    /// Inspect or modify the persisted config.
    Config(ConfigArgs),
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Manage credentials and persisted defaults for sidestep.\n\n\
                  Token resolution chain:\n  \
                  1. SIDESTEP_API_TOKEN environment variable\n  \
                  2. Platform keyring (macOS Keychain, Linux Secret Service)\n  \
                  3. Config file at ~/.config/sidestep/config.toml \
                     (override with SIDESTEP_CONFIG)\n     \
                     [auth] token = \"<value>\"\n\n\
                  Path-parameter resolution chain (`owner`, `customer`):\n  \
                  1. --owner / --customer flag (per-call override)\n  \
                  2. SIDESTEP_OWNER / SIDESTEP_CUSTOMER environment variable\n  \
                  3. [default] owner / customer in the config file\n\n\
                  Use `sidestep auth login` to persist a token, owner, or customer.\n\
                  Use `sidestep config show` to see what's persisted."
)]
struct AuthArgs {
    #[command(subcommand)]
    cmd: AuthCmd,
}

#[derive(Subcommand, Debug)]
enum AuthCmd {
    /// Persist a bearer token (keyring) and/or default owner/customer (config file).
    Login(AuthLoginArgs),
    /// Show resolved token, owner, and customer with their resolution sources.
    Status,
    /// Remove the token from the platform keyring.
    Logout,
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Persist credentials and per-machine defaults for sidestep.\n\n\
                  Token sources (any one is enough; --token wins over --stdin):\n  \
                  --token <value>      explicit, useful for scripts\n  \
                  --stdin              read whole stdin (so `echo $T | sidestep auth login --stdin`)\n\n\
                  Defaults written to ~/.config/sidestep/config.toml:\n  \
                  --owner <slug>       persist [default] owner — used by every list/get/search\n                       \
                                       when --owner / SIDESTEP_OWNER aren't set.\n  \
                  --customer <slug>    persist [default] customer — same chain on the customer\n                       \
                                       path parameter.\n\n\
                  At least one of --token, --stdin, --owner, --customer must be provided.\n\
                  Interactive prompting is not supported in v0.1.\n\
                  An existing keyring entry is overwritten without prompt; existing\n\
                  config values are replaced only by the flags you pass (others are kept)."
)]
struct AuthLoginArgs {
    /// Bearer token. Redacted from the audit-trail argv.
    #[arg(long, value_name = "VALUE")]
    token: Option<String>,

    /// Read the token from stdin (entire stream, trimmed).
    #[arg(long, conflicts_with = "token")]
    stdin: bool,

    /// Persist `[default] owner` in the config file. Resolved per call
    /// when neither --owner nor SIDESTEP_OWNER is set.
    #[arg(long, value_name = "SLUG")]
    owner: Option<String>,

    /// Persist `[default] customer` in the config file. Resolved per
    /// call when neither --customer nor SIDESTEP_CUSTOMER is set.
    #[arg(long, value_name = "SLUG")]
    customer: Option<String>,
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Invoke any operation in the StepSecurity OpenAPI spec by its operationId.\n\n\
                  Path and query parameters are supplied as repeatable --param k=v.\n\
                  Request bodies (POST/PUT/PATCH) are passed as --body '{...json...}'.\n\n\
                  Examples:\n  \
                  sidestep api listWorkflowRuns --param owner=arcaven\n  \
                  sidestep api getWorkflowRun --param owner=arcaven --param repo=sidestep --param runid=42"
)]
struct ApiArgs {
    /// operationId from the OpenAPI spec. Run `sidestep ops list` to discover.
    operation_id: String,

    /// Path or query parameter as `key=value`. Repeatable.
    #[arg(long = "param", short = 'p', value_name = "KEY=VALUE")]
    params: Vec<String>,

    /// Request body as JSON. For POST/PUT/PATCH operations.
    #[arg(long, value_name = "JSON")]
    body: Option<String>,

    /// Skip operation/response detail in the audit trail (still records a stub).
    #[arg(long)]
    no_audit: bool,
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Stream records of a `_kind` from the StepSecurity API as JSON-lines.\n\n\
                  Each line carries `_kind` and `_source` (operation_id, response_index, \
                  fetched_at) plus the domain fields from the API response. Compose with \
                  `sidestep filter`, `sidestep enrich`, `sidestep emit`.\n\n\
                  Most kinds require `--owner <slug>` (the GitHub org or user). Other path \
                  / query parameters can be supplied via repeatable `--param k=v`.\n\n\
                  Examples:\n  \
                  sidestep list detections --owner arcaven\n  \
                  sidestep list policies --owner arcaven | sidestep emit --format md"
)]
struct ListArgs {
    /// Stream-contract `_kind`. Run `sidestep list --help` to see the v0.1 set.
    #[arg(value_parser = kind_value_parser())]
    kind: String,

    /// `owner` path parameter override. Resolves through
    /// flag → SIDESTEP_OWNER env → [default] owner in config — set
    /// once via `sidestep auth login --owner <slug>` and skip the flag.
    #[arg(long)]
    owner: Option<String>,

    /// `customer` path parameter override. Same chain as --owner with
    /// SIDESTEP_CUSTOMER + [default] customer.
    #[arg(long)]
    customer: Option<String>,

    /// Convenience for the `repo` path parameter (used by some kinds).
    #[arg(long)]
    repo: Option<String>,

    /// Server-side detection-type filter (maps to the `detection_id`
    /// query parameter, e.g. Domain-Blocked). Validated against the
    /// spec's enum before any network call. Kinds without the
    /// parameter reject the flag.
    #[arg(long = "type", value_name = "DETECTION_TYPE")]
    r#type: Option<String>,

    /// Server-side status filter (e.g. new / suppressed / resolved for
    /// detections). Validated against the spec's enum before any
    /// network call. Kinds without a `status` query parameter reject
    /// the flag.
    #[arg(long, value_name = "STATUS")]
    status: Option<String>,

    /// Path or query parameter as `key=value`. Repeatable. Use this for
    /// any parameter beyond `--owner` and `--repo`.
    #[arg(long = "param", short = 'p', value_name = "KEY=VALUE")]
    params: Vec<String>,

    /// Maximum number of records to emit. Applies after `--since`.
    #[arg(long, value_name = "N")]
    limit: Option<usize>,

    /// Drop records older than this duration. Format follows Go's
    /// duration syntax (`24h`, `30m`, `1h30m`, `0.5h`). Valid units:
    /// `ns`, `us`, `µs`, `ms`, `s`, `m`, `h`. (Go duration does not
    /// accept `d` for days — use `24h`, `48h`, etc.) Requires the
    /// kind to have a primary timestamp field.
    #[arg(long, value_name = "DUR")]
    since: Option<String>,

    /// Skip the per-call audit detail (still emits a stub).
    #[arg(long)]
    no_audit: bool,
}

#[derive(clap::Args, Debug)]
#[command(long_about = "Fetch a single record by ID.\n\n\
                  Most kinds need additional path context — `--owner` and often `--repo` — \
                  to disambiguate. The `<id>` argument binds to the kind's id path parameter \
                  (`runid` for runs, `incidentId` for incidents, etc.).\n\n\
                  Examples:\n  \
                  sidestep get run a1b2c3 --owner arcaven --repo marvel\n  \
                  sidestep get incident inc_001 --owner arcaven")]
struct GetArgs {
    /// Stream-contract `_kind` (must have a get-by-id endpoint).
    #[arg(value_parser = kind_value_parser())]
    kind: String,

    /// Identifier for the record. Maps to the kind's id path param.
    id: String,

    /// `owner` path parameter override. Resolves through
    /// flag → SIDESTEP_OWNER env → [default] owner in config.
    #[arg(long)]
    owner: Option<String>,

    /// `customer` path parameter override. Same chain as --owner.
    #[arg(long)]
    customer: Option<String>,

    /// `repo` path parameter (required by run + check).
    #[arg(long)]
    repo: Option<String>,

    /// Additional path / query parameters as `key=value`. Repeatable.
    #[arg(long = "param", short = 'p', value_name = "KEY=VALUE")]
    params: Vec<String>,

    /// Skip the per-call audit detail (still emits a stub).
    #[arg(long)]
    no_audit: bool,
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Substring-match a `list` stream against the kind's search field.\n\n\
                  Implementation: list under the hood, then drop records whose \
                  `search_field` does not contain the query (case-insensitive). \
                  This is a v0.1 fallback — kinds without dedicated search endpoints \
                  use the kind-specific search field defined in the SDK kind table.\n\n\
                  Examples:\n  \
                  sidestep search policy egress --owner arcaven\n  \
                  sidestep search detection malware --owner arcaven --limit 5"
)]
struct SearchArgs {
    /// Stream-contract `_kind` (must define a search field).
    #[arg(value_parser = kind_value_parser())]
    kind: String,

    /// Substring to match (case-insensitive).
    query: String,

    /// `owner` path parameter override for the underlying `list` call.
    /// Resolves through flag → SIDESTEP_OWNER env → [default] owner.
    #[arg(long)]
    owner: Option<String>,

    /// `customer` path parameter override. Same chain as --owner.
    #[arg(long)]
    customer: Option<String>,

    /// `repo` path parameter (used by some kinds).
    #[arg(long)]
    repo: Option<String>,

    /// Additional path / query parameters as `key=value`. Repeatable.
    #[arg(long = "param", short = 'p', value_name = "KEY=VALUE")]
    params: Vec<String>,

    /// Maximum number of matching records to emit.
    #[arg(long, value_name = "N")]
    limit: Option<usize>,

    /// Skip the per-call audit detail (still emits a stub).
    #[arg(long)]
    no_audit: bool,
}

#[derive(clap::Args, Debug)]
#[command(long_about = "Format a JSON-line stream from stdin.\n\n\
                  Records must follow the sidestep stream contract (`_kind`, `_source`, \
                  domain fields). Default output: `jsonl` (passthrough) for non-TTY, \
                  `md` markdown table for TTY.\n\n\
                  Formats:\n  \
                  jsonl   one record per line, exact passthrough\n  \
                  md      markdown table (kind, id, severity, primary timestamp)\n\n\
                  More formats (table, csv, sarif) ship in v0.2.")]
struct EmitArgs {
    /// Output format. If unset, defaults to `jsonl` (non-TTY) or `md` (TTY).
    #[arg(long, value_enum)]
    format: Option<EmitFormat>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum EmitFormat {
    Jsonl,
    Md,
}

#[derive(clap::Args, Debug)]
#[command(long_about = "Drop records that don't match a CEL predicate.\n\n\
                  The predicate is Common Expression Language (CEL). Each top-level field \
                  of a record is bound as a top-level variable, so you can write \
                  `severity == \"high\" && status == \"open\"` directly. The full record \
                  is also available as `record` for use with the `has()` macro \
                  (`has(record.suppressed_by)`).\n\n\
                  Adapter rules (per finding-001):\n  \
                  - `*_at` and `ts` fields are promoted to timestamps so `created_at < now` works\n  \
                  - missing top-level field access raises a runtime error (use `has(record.X)` instead)\n  \
                  - `now` is bound to the current UTC time per query\n  \
                  - the predicate must return a boolean\n\n\
                  Use `--explain` to print the schema, parsed AST, and `now` binding without \
                  consuming any records.\n\n\
                  Examples:\n  \
                  sidestep filter --where '_kind == \"detection\" && status == \"open\"'\n  \
                  sidestep filter --where 'severity in [\"critical\",\"high\"]'\n  \
                  sidestep filter --where 'created_at < now - duration(\"24h\")'\n  \
                  sidestep filter --where 'has(record.suppressed_by)' --explain")]
struct FilterArgs {
    /// CEL predicate. Returns one record per matching input.
    #[arg(long, value_name = "CEL")]
    r#where: String,

    /// Print the schema, parsed AST, and `now` binding, then exit
    /// without consuming stdin.
    #[arg(long)]
    explain: bool,
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Order a JSON-line stream by one or more typed fields. The same input and the \
                  same keys always give the same output; ties keep input order.\n\n\
                  A key is FIELD, FIELD:asc or FIELD:desc, where FIELD is a dotted path \
                  (repo.name). A bare FIELD is descending, highest first. Earlier --by keys \
                  win; later ones break ties.\n\n\
                  Records with the field missing or null go last in both directions. Numbers \
                  compare as numbers, strings bytewise; a field named `severity` uses severity \
                  order (critical, high, medium, low, info) and unknown values rank below it. \
                  Records pass through unchanged.\n\n\
                  rank reads the whole stream before it writes, and writes nothing if any line \
                  fails to parse.\n\n\
                  Examples:\n  \
                  sidestep list detections | sidestep rank --by severity --by created_at --top 10\n  \
                  cat detections.jsonl | sidestep rank --by repo.name:asc --by severity"
)]
struct RankArgs {
    /// Sort key: FIELD, FIELD:asc or FIELD:desc. Repeatable; earlier keys win.
    #[arg(long = "by", value_name = "FIELD[:DIR]", required = true)]
    by: Vec<String>,

    /// Keep only the first N records after ranking (at least 1).
    #[arg(long, value_name = "N")]
    top: Option<usize>,
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Read the local audit trail and emit the spans one trace id produced, as a \
                  JSON-line stream.\n\n\
                  replay returns what was called and the shape of each response (operation, \
                  parameters, status, size, shape_hash), not the records. The audit trail \
                  stores no payloads, so there is nothing to re-emit; to see records again, \
                  call the API again. It reads the trail only and makes no API call.\n\n\
                  Each span is a record with `_kind: audit_span` and `_source.trace_ref` \
                  `<trace_id>:<span_id>`, with the span's own fields alongside, so the other \
                  verbs work on it. Spans come out in time order across all trail files. A \
                  trace id with no spans is an error, not an empty success.\n\n\
                  The trail is read from SIDESTEP_AUDIT_DIR, or the default location, even \
                  when SIDESTEP_AUDIT=off (which only stops new lines being written).\n\n\
                  Examples:\n  \
                  sidestep replay 01900000-0000-7000-8000-000000000001\n  \
                  sidestep replay <trace_id> | sidestep filter --where 'response.status != 200'"
)]
struct ReplayArgs {
    /// Trace id to read back: letters, digits and hyphens, up to 64 characters.
    #[arg(value_name = "TRACE_ID")]
    trace_id: String,
}

#[derive(clap::Args, Debug)]
struct AuditArgs {
    #[command(subcommand)]
    cmd: AuditCmd,
}

#[derive(Subcommand, Debug)]
enum AuditCmd {
    /// Summarize, count and pair up the spans in the local audit trail.
    #[command(
        long_about = "Read the local audit trail and emit what it holds, as a JSON-line stream.\n\n\
                      With no options it emits one `audit_corpus` record: spans, active days, the \
                      first and last time, and how many lines or spans could not be used. \
                      --group-by FIELD emits one `audit_group` record per value (highest count \
                      first). --cooccur WINDOW emits one `audit_pair` record per pair of distinct \
                      values that occur within WINDOW of each other.\n\n\
                      It reads the trail only and makes no API call. The trail stores no \
                      payloads, so it counts what was called and how it ended, not the records.\n\n\
                      FIELD is a dotted path into the span (operation.id, response.status, \
                      verb_phase, result) or `_day`, the UTC date. A span without the field \
                      groups under <none>. Spans with no usable ts_start are left out and \
                      counted in the corpus record.\n\n\
                      The trail is read from SIDESTEP_AUDIT_DIR, or the default location, even \
                      when SIDESTEP_AUDIT=off.\n\n\
                      Examples:\n  \
                      sidestep audit query --since 30d\n  \
                      sidestep audit query --since 30d --group-by operation.id --top 20\n  \
                      sidestep audit query --since 7d --cooccur 5m"
    )]
    Query(AuditQueryArgs),
}

#[derive(clap::Args, Debug)]
struct AuditQueryArgs {
    /// Keep spans at or after this: a duration (30m, 12h, 7d, 2w), an RFC 3339
    /// timestamp or a YYYY-MM-DD date.
    #[arg(long, value_name = "WHEN")]
    since: Option<String>,

    /// Count spans by the value of this field.
    #[arg(long, value_name = "FIELD")]
    group_by: Option<String>,

    /// Count pairs of distinct values that occur within this window
    /// (60s, 5m, 1h). Uses the --group-by field, or operation.id.
    #[arg(long, value_name = "WINDOW")]
    cooccur: Option<String>,

    /// Keep only the first N groups and the first N pairs (at least 1).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    top: Option<u64>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DiffSemantics {
    /// Records in stdin whose key is not in the prior stream.
    Added,
    /// Records in the prior stream whose key is not in stdin.
    Removed,
    /// Both of the above.
    Both,
}

impl From<DiffSemantics> for diff::Semantics {
    fn from(s: DiffSemantics) -> Self {
        match s {
            DiffSemantics::Added => diff::Semantics::Added,
            DiffSemantics::Removed => diff::Semantics::Removed,
            DiffSemantics::Both => diff::Semantics::Both,
        }
    }
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Compare a JSON-line stream on stdin (the current state) with a prior stream \
                  (--against FILE) and emit what changed. A record's identity is the tuple of \
                  values at the --on fields; two records with the same tuple are the same member, \
                  whatever else differs.\n\n\
                  Every emitted record is a copy of its source with a `_diff` field:\n  \
                  added      key is in stdin and not in the prior stream\n  \
                  removed    key is in the prior stream and not in stdin\n  \
                  unchanged  key is in both (the stdin record; only with --include-unchanged)\n\n\
                  --semantics picks what is emitted: added, removed or both (the default). \
                  Output order is stdin order for added and unchanged, then prior order for \
                  removed. Duplicate keys within a stream collapse to the first record.\n\n\
                  A record with a missing or null key field fails the run before anything is \
                  written: it has no identity, and skipping it would read as 'unchanged'.\n\n\
                  The prior stream comes from a file. Reading it from an earlier trace is not \
                  supported: the audit trail keeps response shapes, not records.\n\n\
                  Examples:\n  \
                  sidestep list detections | sidestep diff --against last-week.jsonl --on id\n  \
                  sidestep list rules | sidestep diff --against prior.jsonl --on id,severity \\\n    \
                  --semantics added"
)]
struct DiffArgs {
    /// Prior stream: a JSON-line file of records.
    #[arg(long, value_name = "FILE")]
    against: std::path::PathBuf,

    /// Key fields, comma-separated dotted paths: the tuple that identifies a record.
    #[arg(
        long,
        value_name = "FIELD[,FIELD...]",
        value_delimiter = ',',
        required = true
    )]
    on: Vec<String>,

    /// Which labelled records to emit.
    #[arg(long, value_enum, default_value_t = DiffSemantics::Both)]
    semantics: DiffSemantics,

    /// Also emit records present in both streams, labelled `unchanged`.
    #[arg(long)]
    include_unchanged: bool,
}

#[derive(clap::Args, Debug)]
#[command(
    long_about = "Attach computed or joined fields to records per a named recipe.\n\n\
                  Recipes (v0.1):\n  \
                  policy-context     for each rule, attach parent policy as `policy: {...}`. \
                                     Orphans get `policy: null`. Other kinds pass through. \
                                     Requires --policies.\n  \
                  severity-roll-up   for every record, set `severity_rollup`. With --policies, \
                                     rule records take max(rule.severity, policy.severity).\n  \
                  repo-owner         hoist `repo.owner` to a top-level `_repo_owner` field. \
                                     Records without a repo pass through.\n\n\
                  Auxiliary records come from --policies <FILE> (JSONL of policy records). \
                  Streaming auxiliary fetch via the API will land in a later slice.\n\n\
                  Examples:\n  \
                  cat rules.jsonl | sidestep enrich --with policy-context --policies policies.jsonl\n  \
                  sidestep list rules --owner arcaven | sidestep enrich --with severity-roll-up \\\n  \
                                                                          --policies policies.jsonl"
)]
struct EnrichArgs {
    /// Recipe name. One of: policy-context, severity-roll-up, repo-owner.
    #[arg(long = "with", value_name = "RECIPE")]
    recipe: String,

    /// Auxiliary stream of policy records as JSONL.
    /// Required by `policy-context`; optional but recommended for
    /// `severity-roll-up` (without it, rule records can't roll up to
    /// their parent policy's severity).
    #[arg(long, value_name = "FILE")]
    policies: Option<std::path::PathBuf>,

    /// Fetch the policy auxiliary from the API instead of a file
    /// (lists policies for the resolved owner). Explicit opt-in — an
    /// enrich without it stays a pure local stream transform.
    #[arg(long, conflicts_with = "policies")]
    fetch_policies: bool,

    /// `owner` for --fetch-policies. Resolves through
    /// flag → SIDESTEP_OWNER env → [default] owner in config.
    #[arg(long)]
    owner: Option<String>,
}

#[derive(clap::Args, Debug)]
#[command(long_about = "Inspect or modify the persisted config at \
                  ~/.config/sidestep/config.toml (override SIDESTEP_CONFIG).\n\n\
                  Subcommands:\n  \
                  show              print the current config, redacting [auth].token\n  \
                  path              print the resolved config path\n  \
                  set <key> <val>   set one of: owner, customer, auth.token (use auth.token\n                    \
                                    sparingly — `sidestep auth login` stores tokens in the\n                    \
                                    keyring, which is preferred over plain-file storage)\n  \
                  unset <key>       clear one of the same keys\n\n\
                  Set values are persisted to the config file, preserving any unrelated sections.")]
struct ConfigArgs {
    #[command(subcommand)]
    cmd: ConfigCmd,
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    /// Print the current config (token redacted).
    Show,
    /// Print the resolved config file path.
    Path,
    /// Set one of: `owner`, `customer`, `auth.token`.
    Set {
        /// Key to set. Accepts `owner`, `customer`, `auth.token`.
        key: String,
        /// Value to write.
        value: String,
    },
    /// Clear one of: `owner`, `customer`, `auth.token`.
    Unset {
        /// Key to clear.
        key: String,
    },
}

#[derive(clap::Args, Debug)]
struct OpsArgs {
    #[command(subcommand)]
    cmd: OpsCmd,
}

#[derive(Subcommand, Debug)]
enum OpsCmd {
    /// List operationIds in the vendored spec.
    List {
        /// Substring filter on the operationId.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Show details for one operation.
    Show {
        /// operationId from the OpenAPI spec.
        operation_id: String,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    // Display the name the binary was installed under (sidestep /
    // sidestep-rc / sidestep-a) so each channel identifies itself in
    // --version, help, and errors. The stamped build id remains the
    // authoritative identity either way.
    // Leaked once at startup — clap wants &'static str without its
    // `string` feature, and the name lives for the process anyway.
    let argv0: &'static str = std::env::args()
        .next()
        .as_deref()
        .map(std::path::Path::new)
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .map(|n| &*Box::leak::<'static>(n.to_string().into_boxed_str()))
        .unwrap_or("sidestep");
    let matches = Cli::command().name(argv0).get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
    let cmd = match cli.cmd {
        Some(c) => c,
        None => {
            println!(
                "{argv0} {}\n\nUse `{argv0} --help` for usage.",
                sidestep_sdk::FULL_VERSION
            );
            return ExitCode::SUCCESS;
        }
    };

    let result = match cmd {
        Cmd::Api(args) => run_api(args),
        Cmd::Ops(args) => run_ops(args),
        Cmd::Auth(args) => run_auth(args),
        Cmd::List(args) => run_list(args),
        Cmd::Get(args) => run_get(args),
        Cmd::Search(args) => run_search(args),
        Cmd::Emit(args) => run_emit(args),
        Cmd::Filter(args) => run_filter(args),
        Cmd::Enrich(args) => run_enrich(args),
        Cmd::Rank(args) => run_rank(args),
        Cmd::Diff(args) => run_diff(args),
        Cmd::Replay(args) => run_replay(args),
        Cmd::Audit(args) => run_audit(args),
        Cmd::Config(args) => run_config(args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sidestep: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run_ops(args: OpsArgs) -> anyhow::Result<()> {
    match args.cmd {
        OpsCmd::List { filter } => {
            let mut ids: Vec<&str> = registry()
                .iter()
                .map(|m| m.id.as_str())
                .filter(|id| match &filter {
                    Some(needle) => id.to_lowercase().contains(&needle.to_lowercase()),
                    None => true,
                })
                .collect();
            ids.sort_unstable();
            for id in ids {
                println!("{id}");
            }
            Ok(())
        }
        OpsCmd::Show { operation_id } => {
            let r = registry();
            let op = r.find(&operation_id).map_err(|e| anyhow!("{e}"))?;
            let summary = op.summary.as_deref().unwrap_or("");
            println!("operationId: {}", op.id);
            println!("method:      {}", op.method.as_str());
            println!("path:        {}{}", r.base_url, op.path_template);
            if !summary.is_empty() {
                println!("summary:     {summary}");
            }
            if !op.path_params.is_empty() {
                println!("path params:");
                for p in &op.path_params {
                    let req = if op.required_params.contains(p) {
                        " (required)"
                    } else {
                        ""
                    };
                    println!("  - {p}{req}");
                }
            }
            if !op.query_params.is_empty() {
                println!("query params:");
                for p in &op.query_params {
                    let req = if op.required_params.contains(p) {
                        " (required)"
                    } else {
                        ""
                    };
                    println!("  - {p}{req}");
                }
            }
            if op.has_body {
                println!("body:        required (pass --body '<json>')");
            }
            Ok(())
        }
    }
}

fn run_api(args: ApiArgs) -> anyhow::Result<()> {
    let mut params = parse_params(&args.params)?;
    if let Some(body) = args.body {
        let body_value: Value = serde_json::from_str(&body).context("--body must be valid JSON")?;
        params.insert("body".to_string(), body_value);
    }

    // The owner/customer resolution chain shipped through the curated
    // verbs (y7lq) but never reached the `api` passthrough — the F3
    // mining pass measured owner typed as a literal in 17% of all audit
    // lines, almost entirely on this path. When the operation declares a
    // chain-tracked path param and no explicit `--param` provides it,
    // fall back through env → config exactly like `list/get/search`.
    // An unknown operationId skips the chain and surfaces the SDK's
    // normal unknown-operation error on the call itself.
    let mut sources = BTreeMap::new();
    if let Ok(op) = registry().find(&args.operation_id) {
        for &chain_param in CHAIN_PARAMS {
            if !op.path_params.iter().any(|p| p == chain_param) {
                continue;
            }
            if params.contains_key(chain_param) {
                sources.insert(chain_param.to_string(), ParamSource::Flag);
                continue;
            }
            let resolved = match chain_param {
                "owner" => auth::resolve_owner(None),
                "customer" => auth::resolve_customer(None),
                other => panic!("unhandled chain param '{other}'"),
            }
            .map_err(|e| anyhow!("{e}"))?;
            if let Some(r) = resolved {
                params.insert(chain_param.to_string(), Value::String(r.value));
                sources.insert(chain_param.to_string(), r.source);
            }
        }
        check_required_chain_params(&args.operation_id, &sources)?;
    }
    let params_value = Value::Object(params);

    let response = call_op_blocking_for_verb(
        &args.operation_id,
        params_value,
        sources,
        args.no_audit,
        "api",
        &[],
    )?;

    let pretty = serde_json::to_string_pretty(&response).context("serialize response as JSON")?;
    println!("{pretty}");
    Ok(())
}

fn run_auth(args: AuthArgs) -> anyhow::Result<()> {
    match args.cmd {
        AuthCmd::Login(login) => auth_login(login),
        AuthCmd::Status => auth_status(),
        AuthCmd::Logout => auth_logout(),
    }
}

fn auth_login(args: AuthLoginArgs) -> anyhow::Result<()> {
    let token_source_provided = args.token.is_some() || args.stdin;
    let owner = args
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let customer = args
        .customer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if !token_source_provided && owner.is_none() && customer.is_none() {
        return Err(anyhow!(
            "no source. Pass `--token <value>`, `--stdin`, `--owner <slug>`, \
             or `--customer <slug>`. See `sidestep auth login --help`."
        ));
    }

    if token_source_provided {
        let token = if let Some(t) = args.token.as_deref() {
            t.to_string()
        } else {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .context("read --stdin")?;
            buf
        };
        let token = token.trim();
        if token.is_empty() {
            return Err(anyhow!("token must not be empty"));
        }
        auth::store_keyring(token).map_err(|e| anyhow!("{e}"))?;
        let target = match auth::read_keyring() {
            Some(_) => "stored in keyring",
            None => "stored — but immediate read-back failed (keyring backend may be unavailable)",
        };
        eprintln!("sidestep auth: token {target}");
    }

    if owner.is_some() || customer.is_some() {
        let owner_owned = owner.map(str::to_string);
        let customer_owned = customer.map(str::to_string);
        let path = auth::write_config(|cfg| {
            if let Some(o) = owner_owned {
                cfg.default.owner = Some(o);
            }
            if let Some(c) = customer_owned {
                cfg.default.customer = Some(c);
            }
        })
        .map_err(|e| anyhow!("{e}"))?;
        let mut updated: Vec<&str> = Vec::new();
        if owner.is_some() {
            updated.push("owner");
        }
        if customer.is_some() {
            updated.push("customer");
        }
        eprintln!(
            "sidestep auth: persisted {} to {}",
            updated.join(" + "),
            path.display()
        );
    }

    Ok(())
}

/// The switch note for a signed-in status line. A token from the environment
/// wins over the keyring anyway, so the switch changed nothing there.
fn note_unless_env(from_env: bool) -> &'static str {
    if from_env {
        ""
    } else {
        auth::keyring_off_note()
    }
}

fn auth_status() -> anyhow::Result<()> {
    let mut authenticated = false;
    let mut stdout = std::io::stdout().lock();
    match auth::resolve() {
        Ok(resolved) => {
            authenticated = true;
            // Never print the token. Length + source is the contract.
            writeln!(
                stdout,
                "token:    authenticated (source: {}, length: {} bytes){}",
                resolved.source.as_str(),
                resolved.token.len(),
                note_unless_env(resolved.source == auth::TokenSource::Env)
            )?;
        }
        Err(e) => {
            writeln!(stdout, "token:    not authenticated ({e})")?;
        }
    }

    let owner_line = match auth::resolve_owner(None) {
        Ok(Some(r)) => format!("owner:    {} (source: {})", r.value, r.source.as_str()),
        Ok(None) => "owner:    unset (set via `sidestep auth login --owner <slug>`, \
                     SIDESTEP_OWNER, or `sidestep config set owner <slug>`)"
            .to_string(),
        Err(e) => format!("owner:    error ({e})"),
    };
    writeln!(stdout, "{owner_line}")?;

    let customer_line = match auth::resolve_customer(None) {
        Ok(Some(r)) => format!("customer: {} (source: {})", r.value, r.source.as_str()),
        Ok(None) => "customer: unset".to_string(),
        Err(e) => format!("customer: error ({e})"),
    };
    writeln!(stdout, "{customer_line}")?;

    drop(stdout);
    if !authenticated {
        std::process::exit(1);
    }
    Ok(())
}

fn run_config(args: ConfigArgs) -> anyhow::Result<()> {
    match args.cmd {
        ConfigCmd::Show => config_show(),
        ConfigCmd::Path => config_path_cmd(),
        ConfigCmd::Set { key, value } => config_set(&key, &value),
        ConfigCmd::Unset { key } => config_unset(&key),
    }
}

fn config_show() -> anyhow::Result<()> {
    let path = auth::config_path()
        .ok_or_else(|| anyhow!("no discoverable config path (set $XDG_CONFIG_HOME or HOME)"))?;
    let cfg = auth::read_config().map_err(|e| anyhow!("{e}"))?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "# {}", path.display())?;
    match cfg {
        None => {
            writeln!(stdout, "(file does not exist yet)")?;
        }
        Some(cfg) => {
            match cfg.auth.token.as_deref() {
                Some(t) => writeln!(stdout, "[auth]\ntoken = \"<redacted, length={}>\"", t.len())?,
                None => writeln!(stdout, "[auth]\n# token: (unset)")?,
            }
            writeln!(stdout, "\n[default]")?;
            match cfg.default.owner.as_deref() {
                Some(v) => writeln!(stdout, "owner = \"{v}\"")?,
                None => writeln!(stdout, "# owner: (unset)")?,
            }
            match cfg.default.customer.as_deref() {
                Some(v) => writeln!(stdout, "customer = \"{v}\"")?,
                None => writeln!(stdout, "# customer: (unset)")?,
            }
        }
    }
    Ok(())
}

fn config_path_cmd() -> anyhow::Result<()> {
    let path = auth::config_path()
        .ok_or_else(|| anyhow!("no discoverable config path (set $XDG_CONFIG_HOME or HOME)"))?;
    println!("{}", path.display());
    Ok(())
}

fn config_set(key: &str, value: &str) -> anyhow::Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(anyhow!(
            "value must not be empty — use `sidestep config unset {key}` to clear"
        ));
    }
    let owned = trimmed.to_string();
    let path = match key {
        "owner" => auth::write_config(|cfg| cfg.default.owner = Some(owned)),
        "customer" => auth::write_config(|cfg| cfg.default.customer = Some(owned)),
        "auth.token" => auth::write_config(|cfg| cfg.auth.token = Some(owned)),
        other => {
            return Err(anyhow!(
                "unknown key '{other}'. Known keys: owner, customer, auth.token. \
                 (Tokens belong in the platform keyring — prefer \
                 `sidestep auth login --token <value>` over `auth.token` in config.)"
            ));
        }
    }
    .map_err(|e| anyhow!("{e}"))?;
    eprintln!("sidestep config: set {key} in {}", path.display());
    Ok(())
}

fn config_unset(key: &str) -> anyhow::Result<()> {
    let path = match key {
        "owner" => auth::write_config(|cfg| cfg.default.owner = None),
        "customer" => auth::write_config(|cfg| cfg.default.customer = None),
        "auth.token" => auth::write_config(|cfg| cfg.auth.token = None),
        other => {
            return Err(anyhow!(
                "unknown key '{other}'. Known keys: owner, customer, auth.token."
            ));
        }
    }
    .map_err(|e| anyhow!("{e}"))?;
    eprintln!("sidestep config: cleared {key} in {}", path.display());
    Ok(())
}

fn auth_logout() -> anyhow::Result<()> {
    let removed = auth::delete_keyring().map_err(|e| anyhow!("{e}"))?;
    if removed {
        eprintln!("sidestep auth: keyring entry removed");
    } else {
        eprintln!("sidestep auth: no keyring entry to remove");
    }
    Ok(())
}

fn run_list(args: ListArgs) -> anyhow::Result<()> {
    let spec = kind_spec(&args.kind).ok_or_else(|| {
        anyhow!(
            "unknown kind '{}' — run with --help to see the v0.1 set",
            args.kind
        )
    })?;
    let op_id = spec.list_operation_id.ok_or_else(|| {
        anyhow!(
            "kind '{}' has no list endpoint in the v0.1 spec — derive it from another kind via `enrich`",
            spec.name
        )
    })?;

    // Validate --since before any network call so format errors don't
    // burn an API request (or a YubiKey tap, for tokens routed through
    // hardware-backed keychains).
    let since_program = build_since_program(spec, args.since.as_deref())?;
    // --type/--status: same fail-before-network rule, with the spec's
    // enum in the diagnostic. The corpus showed 32% of detection list
    // calls 400ing on server-side param rejection (aae-orc-onef).
    let mut filter_extras: Vec<(String, Value)> = Vec::new();
    for (flag, query_param, value) in [
        ("--type", "detection_id", args.r#type.as_deref()),
        ("--status", "status", args.status.as_deref()),
    ] {
        let Some(value) = value else { continue };
        filter_extras.push((
            query_param.to_string(),
            Value::String(validate_enum_query_param(op_id, flag, query_param, value)?),
        ));
    }
    let resolved = build_params(
        &args.params,
        args.owner.as_deref(),
        args.customer.as_deref(),
        args.repo.as_deref(),
        &filter_extras,
    )?;
    check_required_chain_params(op_id, &resolved.sources)?;

    let now = chrono_now();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut emitted = 0usize;
    let mut abs_idx = 0usize;
    let mut params = resolved.params;
    let mut pager = Pager::for_op(op_id);
    // Under --since a record can fail the filter after earlier ones passed.
    // Hold the passing records until the listing is done, so a failure leaves
    // stdout empty and the exit status is not the only signal. Without
    // --since nothing can fail per record and records stream as before.
    let mut held: Vec<Record> = Vec::new();
    let hold = since_program.is_some();
    'pages: loop {
        let response = call_op_blocking_for_verb(
            op_id,
            params.clone(),
            resolved.sources.clone(),
            args.no_audit,
            "list",
            &[spec.id_field],
        )?;
        let items_owned: Vec<Value> = match kinds::extract_items(&response) {
            Some(items) => items.to_vec(),
            None => vec![response.clone()],
        };
        for item in items_owned {
            let record = Record::wrap(spec.name, SourceRef::now(op_id, abs_idx), item);
            abs_idx += 1;
            if let Some(prog) = &since_program
                && !cel::evaluate(prog, &record, now, "<--since predicate>")
                    .map_err(|e| anyhow!("{e}"))?
            {
                continue;
            }
            if hold {
                held.push(record);
            } else {
                write_record(&mut out, &record).map_err(|e| anyhow!("{e}"))?;
            }
            emitted += 1;
            if let Some(limit) = args.limit
                && emitted >= limit
            {
                break 'pages;
            }
        }
        match pager.advance(&response, &mut params) {
            PageStep::Advance => {}
            PageStep::Done => break,
            // Never let an incomplete listing be silent: a security-
            // inventory caller must not conclude "not present" from a
            // truncated page (aae-orc-r4pt). Diagnostics go to stderr so
            // stdout stays a clean JSONL stream (cli-philosophy.md).
            PageStep::Truncated(reason) => {
                eprintln!("{}", reason.warning(op_id));
                break;
            }
        }
    }
    for record in &held {
        write_record(&mut out, record).map_err(|e| anyhow!("{e}"))?;
    }
    Ok(())
}

/// Validate a first-class filter flag against the operation's spec:
/// the query parameter must exist on the operation, and when the spec
/// declares a string enum for it, the value must be a member — with
/// the full expected set in the error (finding-005 shape). Returns the
/// value to send.
fn validate_enum_query_param(
    op_id: &str,
    flag: &str,
    query_param: &str,
    value: &str,
) -> anyhow::Result<String> {
    let op = registry().find(op_id).map_err(|e| anyhow!("{e}"))?;
    if !op.query_params.iter().any(|q| q == query_param) {
        return Err(anyhow!(
            "{flag} is not applicable here: operation `{op_id}` declares no \
             `{query_param}` query parameter. Use `--param k=v` for other \
             parameters, or `sidestep ops show {op_id}` to see what this \
             operation accepts."
        ));
    }
    if let Some(allowed) = op.query_param_enums.get(query_param)
        && !allowed.iter().any(|a| a == value)
    {
        return Err(anyhow!(
            "{flag}: invalid value {value:?} — expected one of: {}",
            allowed.join(", ")
        ));
    }
    Ok(value.to_string())
}

/// Transparent pagination over `next_token`-style list endpoints.
///
/// v0.1's `list` returned only the first page — silent truncation, the
/// worst failure mode for a stream that feeds triage decisions
/// (aae-orc-u7hy). Endpoints that declare a `next_token` query
/// parameter in the spec are followed to exhaustion (or `--limit`);
/// endpoints without one are single-shot, but a continuation cursor in
/// their response is reported as a truncation rather than dropped.
/// Repeated tokens and a hard page cap guard against a server that
/// never terminates the cursor chain.
///
/// When a response still advertises a continuation cursor that the
/// client cannot (or will not) follow, `advance` reports the reason so
/// the caller can warn — truncation must never be silent (aae-orc-r4pt).
struct Pager {
    paginates: bool,
    seen: std::collections::HashSet<String>,
}

/// Outcome of inspecting one response for a continuation cursor.
enum PageStep {
    /// A fresh cursor was written into `params`; fetch the next page.
    Advance,
    /// No continuation cursor — the listing drained cleanly.
    Done,
    /// A cursor is present but cannot be followed; carries why.
    Truncated(Truncation),
}

/// Why a paginated listing stopped short of exhaustion.
enum Truncation {
    /// The response carries a cursor but this operation does not accept
    /// `next_token` back as a query parameter, so pages cannot be
    /// fetched (spec/server request-param mismatch — the r4pt core).
    CursorNotAccepted,
    /// The server kept returning a cursor already seen; following it
    /// would loop, so paging stopped.
    RepeatedCursor,
    /// Hit the page-count safety cap with a cursor still present.
    PageCap,
}

impl Truncation {
    /// A loud, actionable stderr line. Every variant contains the
    /// stable phrase "results may be incomplete" so callers (and tests)
    /// can detect truncation without matching the exact wording.
    fn warning(&self, op_id: &str) -> String {
        match self {
            Truncation::CursorNotAccepted => format!(
                "warning: results may be incomplete — the server advertised a pagination cursor \
                 that operation `{op_id}` cannot follow (it does not accept a `next_token` query \
                 parameter), so further pages cannot be fetched. Narrow the query with \
                 server-side filters to retrieve the full set."
            ),
            Truncation::RepeatedCursor => format!(
                "warning: results may be incomplete — `{op_id}` kept returning the same \
                 pagination cursor (next_token), so paging stopped to avoid a loop. Some \
                 results may be missing; narrow the query to retrieve the full set."
            ),
            Truncation::PageCap => format!(
                "warning: results may be incomplete — stopped paging `{op_id}` at the {}-page \
                 safety cap with more pages available. Narrow the query to retrieve the full set.",
                Pager::MAX_PAGES
            ),
        }
    }
}

impl Pager {
    const MAX_PAGES: usize = 500;

    fn for_op(op_id: &str) -> Self {
        let paginates = registry()
            .find(op_id)
            .map(|op| op.query_params.iter().any(|q| q == "next_token"))
            .unwrap_or(false);
        Pager {
            paginates,
            seen: std::collections::HashSet::new(),
        }
    }

    /// Inspect `response` for a continuation token. A non-empty cursor
    /// that is fresh and forwardable is written into `params`
    /// (`PageStep::Advance`); the absence of a cursor is a clean end
    /// (`PageStep::Done`); a cursor present but unfollowable reports the
    /// reason (`PageStep::Truncated`) so the listing is never silently
    /// cut short.
    fn advance(&mut self, response: &Value, params: &mut Value) -> PageStep {
        // The normal case: a non-empty, forwardable `next_token` cursor.
        let Some(token) = kinds::extract_next_token(response) else {
            // No forwardable cursor. If the server nonetheless advertised
            // a continuation cursor under some other key
            // (nextToken/next_cursor/cursor/...), the listing is
            // incomplete and cannot be paged — warn rather than truncate
            // silently (aae-orc-r4pt). Otherwise the listing drained.
            return if kinds::response_has_unfollowable_cursor(response) {
                PageStep::Truncated(Truncation::CursorNotAccepted)
            } else {
                PageStep::Done
            };
        };
        // A cursor is present. Determine whether we can follow it.
        if !self.paginates {
            return PageStep::Truncated(Truncation::CursorNotAccepted);
        }
        if self.seen.len() >= Self::MAX_PAGES {
            return PageStep::Truncated(Truncation::PageCap);
        }
        if !self.seen.insert(token.clone()) {
            return PageStep::Truncated(Truncation::RepeatedCursor);
        }
        match params.as_object_mut() {
            Some(obj) => {
                obj.insert("next_token".to_string(), Value::String(token));
                PageStep::Advance
            }
            None => PageStep::Truncated(Truncation::CursorNotAccepted),
        }
    }
}

fn run_get(args: GetArgs) -> anyhow::Result<()> {
    let spec = kind_spec(&args.kind).ok_or_else(|| {
        anyhow!(
            "unknown kind '{}' — run with --help to see the v0.1 set",
            args.kind
        )
    })?;
    let op_id = spec.get_operation_id.ok_or_else(|| {
        anyhow!(
            "kind '{}' has no get-by-id endpoint in v0.1 — try `sidestep list {} | sidestep filter --where 'id == \"<your-id>\"'`",
            spec.name,
            spec.name
        )
    })?;
    let id_param = spec.id_path_param.ok_or_else(|| {
        anyhow!(
            "kind '{}' has a get endpoint but no declared id path parameter — file a bug",
            spec.name
        )
    })?;

    let extra = vec![(id_param.to_string(), Value::String(args.id.clone()))];
    let resolved = build_params(
        &args.params,
        args.owner.as_deref(),
        args.customer.as_deref(),
        args.repo.as_deref(),
        &extra,
    )?;
    check_required_chain_params(op_id, &resolved.sources)?;

    let response = call_op_blocking_for_verb(
        op_id,
        resolved.params,
        resolved.sources,
        args.no_audit,
        "get",
        &[spec.id_field],
    )?;
    let record = Record::wrap(spec.name, SourceRef::now(op_id, 0), response);

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    write_record(&mut out, &record).map_err(|e| anyhow!("{e}"))?;
    Ok(())
}

fn run_search(args: SearchArgs) -> anyhow::Result<()> {
    let spec = kind_spec(&args.kind).ok_or_else(|| {
        anyhow!(
            "unknown kind '{}' — run with --help to see the v0.1 set",
            args.kind
        )
    })?;
    let op_id = spec.list_operation_id.ok_or_else(|| {
        anyhow!(
            "kind '{}' has no list endpoint in v0.1 — search composes on top of list",
            spec.name
        )
    })?;
    let search_field = spec.search_field.ok_or_else(|| {
        anyhow!(
            "kind '{}' has no search field declared in v0.1 — operators compose `list | filter` instead",
            spec.name
        )
    })?;

    let resolved = build_params(
        &args.params,
        args.owner.as_deref(),
        args.customer.as_deref(),
        args.repo.as_deref(),
        &[],
    )?;
    check_required_chain_params(op_id, &resolved.sources)?;

    let needle = args.query.to_lowercase();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut emitted = 0usize;
    let mut abs_idx = 0usize;
    let mut params = resolved.params;
    let mut pager = Pager::for_op(op_id);
    'pages: loop {
        let response = call_op_blocking_for_verb(
            op_id,
            params.clone(),
            resolved.sources.clone(),
            args.no_audit,
            "search",
            &[spec.id_field],
        )?;
        let items_owned: Vec<Value> = match kinds::extract_items(&response) {
            Some(items) => items.to_vec(),
            None => vec![response.clone()],
        };
        for item in items_owned {
            let record = Record::wrap(spec.name, SourceRef::now(op_id, abs_idx), item);
            abs_idx += 1;
            let Some(field_value) = record.get(search_field) else {
                continue;
            };
            let Some(haystack) = field_value.as_str() else {
                continue;
            };
            if !haystack.to_lowercase().contains(&needle) {
                continue;
            }
            write_record(&mut out, &record).map_err(|e| anyhow!("{e}"))?;
            emitted += 1;
            if let Some(limit) = args.limit
                && emitted >= limit
            {
                break 'pages;
            }
        }
        match pager.advance(&response, &mut params) {
            PageStep::Advance => {}
            PageStep::Done => break,
            // Never let an incomplete listing be silent: a security-
            // inventory caller must not conclude "not present" from a
            // truncated page (aae-orc-r4pt). Diagnostics go to stderr so
            // stdout stays a clean JSONL stream (cli-philosophy.md).
            PageStep::Truncated(reason) => {
                eprintln!("{}", reason.warning(op_id));
                break;
            }
        }
    }
    Ok(())
}

/// Resolved owner + customer + the bag of explicit `--param k=v` raw
/// values, plus a source map for chain-tracked params (audit input).
struct ResolvedParams {
    params: Value,
    sources: BTreeMap<String, ParamSource>,
}

/// Walk the `owner` / `customer` resolution chains and merge with
/// `--repo` and explicit `--param k=v` values into a single params
/// object. The source map records `flag` / `env` / `config` for every
/// chain-tracked param that resolved (per-call intent vs constant
/// default — see `.claude/rules/cli-philosophy.md`). `--repo` is
/// intentionally not chain-resolved (it varies per question; see the
/// y7lq scope note).
fn build_params(
    raw: &[String],
    owner_flag: Option<&str>,
    customer_flag: Option<&str>,
    repo_flag: Option<&str>,
    extras: &[(String, Value)],
) -> anyhow::Result<ResolvedParams> {
    let mut params = parse_params(raw)?;
    let mut sources = BTreeMap::new();

    if let Some(r) = auth::resolve_owner(owner_flag).map_err(|e| anyhow!("{e}"))? {
        params.insert("owner".to_string(), Value::String(r.value));
        sources.insert("owner".to_string(), r.source);
    }
    if let Some(r) = auth::resolve_customer(customer_flag).map_err(|e| anyhow!("{e}"))? {
        params.insert("customer".to_string(), Value::String(r.value));
        sources.insert("customer".to_string(), r.source);
    }
    if let Some(r) = repo_flag {
        params.insert("repo".to_string(), Value::String(r.to_string()));
    }
    for (k, v) in extras {
        params.insert(k.clone(), v.clone());
    }
    Ok(ResolvedParams {
        params: Value::Object(params),
        sources,
    })
}

/// The set of path parameters that resolve through the
/// val-resolution-chain (flag → env → config). When one of these is
/// declared on the operation's path template AND not present in the
/// resolved source map, fail at the CLI layer with a chain-naming
/// message rather than letting `MissingParam` fire from the SDK.
///
/// Per cli-philosophy.md "The fix — Argument Resolution Chain":
/// > Error, with a message naming all four sources that failed and
/// > one concrete next step for each.
const CHAIN_PARAMS: &[&str] = &["owner", "customer"];

/// Verify every chain-tracked path parameter required by `op_id` was
/// resolved through some layer of the chain. The caller has already
/// run `build_params`; we just check membership in its source map
/// against the op's `path_params`. Returns `Ok(())` for non-chain
/// missing params (they fall through to the SDK's `MissingParam`
/// error, which is correct for things like `runid` / `repo` /
/// `head_sha` that don't have a chain).
fn check_required_chain_params(
    op_id: &str,
    sources: &BTreeMap<String, ParamSource>,
) -> anyhow::Result<()> {
    let op = registry().find(op_id).map_err(|e| anyhow!("{e}"))?;
    for &chain_param in CHAIN_PARAMS {
        let required = op.path_params.iter().any(|p| p == chain_param);
        if required && !sources.contains_key(chain_param) {
            return Err(anyhow!(format_chain_error(chain_param)));
        }
    }
    Ok(())
}

fn format_chain_error(param: &str) -> String {
    let env_var = match param {
        "owner" => auth::OWNER_ENV,
        "customer" => auth::CUSTOMER_ENV,
        // CHAIN_PARAMS is the closed set; any other value here is a
        // programmer bug.
        other => panic!("format_chain_error: '{other}' is not a chain-tracked param"),
    };
    let config_path = auth::config_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "~/.config/sidestep/config.toml".into());
    format!(
        "no {param} resolved through any layer of the chain. Set one of:\n  \
         - --{param} <slug>  (per-call override)\n  \
         - {env_var}=<slug>  (per-shell default)\n  \
         - `sidestep auth login --{param} <slug>`  (persisted in {config_path})\n  \
         - `sidestep config set {param} <slug>`  (same persistence, no token write)"
    )
}

fn call_op_blocking_for_verb(
    op_id: &str,
    params: Value,
    path_params_source: BTreeMap<String, ParamSource>,
    no_audit: bool,
    verb_phase: &'static str,
    synthesis_keys: &[&str],
) -> anyhow::Result<Value> {
    let client = Client::from_env().map_err(|e| anyhow!("{e}"))?;
    let opts = CallOptions {
        no_audit,
        verb_phase: Some(verb_phase),
        synthesis_keys: synthesis_keys.iter().map(|s| s.to_string()).collect(),
        path_params_source,
        ..Default::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    runtime
        .block_on(client.call_op(op_id, &params, opts))
        .map_err(|e| anyhow!("{e}"))
}

/// Build a CEL post-filter program for `--since <duration>`. Returns
/// `None` when `--since` was not supplied. Errors when the kind has no
/// primary timestamp field — `--since` has no field to compare against.
///
/// The compiled predicate is `<primary_ts_field> > now - duration("<dur>")`,
/// reusing the cel adapter so timestamp promotion + `now` binding apply
/// consistently. CEL's `duration()` accepts Go-style durations
/// (`24h`, `30m`, `1h30m`). cel-rust 0.10 accepts malformed inputs at
/// compile time and only fails at runtime, so we pre-validate here to
/// fail before any network call.
fn build_since_program(
    spec: &sidestep_sdk::KindSpec,
    since: Option<&str>,
) -> anyhow::Result<Option<cel::Predicate>> {
    let Some(dur) = since else {
        return Ok(None);
    };
    let ts_field = spec.primary_timestamp_field.ok_or_else(|| {
        anyhow!(
            "kind '{}' has no primary timestamp field — `--since` is not applicable",
            spec.name
        )
    })?;
    if dur.contains('"') {
        return Err(anyhow!("--since must not contain quotes: {dur:?}"));
    }
    if !is_valid_go_duration(dur) {
        return Err(anyhow!(
            "--since: invalid duration {dur:?} — expected Go-style (e.g. 24h, 30m, 1h30m). \
             Valid units: ns, us, µs, ms, s, m, h."
        ));
    }
    let predicate = format!(r#"{ts_field} > now - duration("{dur}")"#);
    let program = cel::compile(&predicate).map_err(|e| anyhow!("--since: {e}"))?;
    Ok(Some(program))
}

/// Lightweight Go-duration validator. Accepts a non-empty sequence of
/// `<number><unit>` pairs where units are one of `ns`, `us`, `µs`, `ms`,
/// `s`, `m`, `h`. Numbers may carry a single decimal point. Empty input
/// or missing/unknown units fail.
fn is_valid_go_duration(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut chars = s.chars().peekable();
    let mut had_pair = false;
    while chars.peek().is_some() {
        let mut saw_digit = false;
        let mut saw_dot = false;
        while let Some(&c) = chars.peek() {
            if c.is_ascii_digit() {
                saw_digit = true;
                chars.next();
            } else if c == '.' && !saw_dot {
                saw_dot = true;
                chars.next();
            } else {
                break;
            }
        }
        if !saw_digit {
            return false;
        }
        let mut unit = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_ascii_alphabetic() || c == 'µ' {
                unit.push(c);
                chars.next();
            } else {
                break;
            }
        }
        match unit.as_str() {
            "ns" | "us" | "µs" | "ms" | "s" | "m" | "h" => had_pair = true,
            _ => return false,
        }
    }
    had_pair
}

fn run_filter(args: FilterArgs) -> anyhow::Result<()> {
    let predicate = &args.r#where;
    let program = cel::compile(predicate).map_err(|e| anyhow!("{e}"))?;

    if args.explain {
        return explain_filter(predicate, program.program());
    }

    let span = audit::Span::start_fresh().with_verb_phase("filter");
    let ast_shape = predicate_ast_shape(program.program());

    let now = chrono_now();
    let stdin = std::io::stdin();
    let stdin = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    let mut kept = 0usize;
    let mut dropped = 0usize;
    let mut errors = 0usize;
    let mut last_error: Option<anyhow::Error> = None;

    for record in read_stream(stdin) {
        let record = match record {
            Ok(r) => r,
            Err(e) => {
                errors += 1;
                last_error = Some(anyhow!("{e}"));
                break;
            }
        };
        match cel::evaluate(&program, &record, now, predicate) {
            Ok(true) => {
                kept += 1;
                if let Err(e) = write_record(&mut out, &record) {
                    errors += 1;
                    last_error = Some(anyhow!("{e}"));
                    break;
                }
            }
            Ok(false) => {
                dropped += 1;
            }
            Err(e) => {
                errors += 1;
                last_error = Some(anyhow!("{e}"));
                break;
            }
        }
    }

    let mut extra = serde_json::Map::new();
    extra.insert("predicate_text".into(), json!(predicate));
    extra.insert("predicate_ast_shape".into(), json!(ast_shape));
    // Mining fields completing the v2 sugar-design set (aae-orc-deux).
    // Additive within schema_version 2; omitted when the analysis
    // parse fails (mining must never fail an accepted invocation).
    if let Some(refs) = cel::analyze_predicate(predicate) {
        extra.insert("field_paths_referenced".into(), json!(refs.field_paths));
        extra.insert(
            "literal_values_by_path".into(),
            json!(refs.literals_by_path),
        );
    }
    extra.insert(
        "predicate_outcome".into(),
        json!({
            "kept_count": kept,
            "dropped_count": dropped,
            "error_count": errors,
        }),
    );
    span.finish_as_verb(extra);

    match last_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Stable, value-independent fingerprint of the parsed CEL program.
/// Two predicates with the same shape (same operators, same identifiers,
/// different literals) produce the same hash. Used by audit miners to
/// cluster predicates across runs.
///
/// Implementation: take the program's Debug repr, strip every quoted
/// string and every numeric literal (including AST node IDs) to a
/// constant placeholder, then sha256. This keeps operator structure +
/// identifier names + nesting shape; drops literal contents + node
/// IDs so cosmetic differences don't fragment the hash space.
fn predicate_ast_shape(program: &cel_interpreter::Program) -> String {
    use sha2::{Digest, Sha256};
    let debug = format!("{program:?}");
    let stripped = strip_literals(&debug);
    let mut hasher = Sha256::new();
    hasher.update(stripped.as_bytes());
    format!("sha256:{}", hex_encode(&hasher.finalize()))
}

/// Lowercase hex encoding without separators. Mirrors the SDK's audit
/// `hex_encode` (sha2 0.11's `finalize()` returns a `hybrid_array::Array`
/// that no longer implements `LowerHex`, so `{:x}` no longer applies).
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("write to String");
    }
    s
}

fn strip_literals(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                out.push('"');
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if nc == '\\' {
                        chars.next();
                    } else if nc == '"' {
                        break;
                    }
                }
                out.push('"');
            }
            c if c.is_ascii_digit() => {
                while let Some(&nc) = chars.peek() {
                    if nc.is_ascii_digit() || nc == '.' {
                        chars.next();
                    } else {
                        break;
                    }
                }
                out.push('0');
            }
            other => out.push(other),
        }
    }
    out
}

fn explain_filter(predicate: &str, program: &cel_interpreter::Program) -> anyhow::Result<()> {
    let now = chrono_now();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    writeln!(out, "predicate: {predicate}")?;
    writeln!(out, "now:       {}", now.to_rfc3339())?;
    writeln!(out, "ast:       {program:#?}")?;
    writeln!(out)?;
    writeln!(out, "v0.1 kind schemas (for predicate authoring):")?;
    for spec in kinds::all_kinds() {
        writeln!(
            out,
            "  {:<14}  id={}  severity={}  ts={}",
            spec.name,
            spec.id_field,
            spec.severity_field.unwrap_or("-"),
            spec.primary_timestamp_field.unwrap_or("-"),
        )?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "Bindings per record: each top-level field becomes a CEL variable;"
    )?;
    writeln!(
        out,
        "the full record is also available as `record` for `has()` checks."
    )?;
    Ok(())
}

fn chrono_now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

fn run_enrich(args: EnrichArgs) -> anyhow::Result<()> {
    let recipe = enrich::Recipe::parse(&args.recipe).ok_or_else(|| {
        anyhow!(
            "unknown recipe '{}'. v0.1 recipes: policy-context, severity-roll-up, repo-owner",
            args.recipe
        )
    })?;

    let ctx = if args.fetch_policies {
        fetch_policies_context(args.owner.as_deref())?
    } else {
        build_enrichment_context(args.policies.as_deref())?
    };
    ctx.validate_for(recipe).map_err(|e| anyhow!("{e}"))?;

    let span = audit::Span::start_fresh().with_verb_phase("enrich");

    let stdin = std::io::stdin();
    let stdin = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    let mut transformed = 0usize;
    let mut errors = 0usize;
    let mut last_error: Option<anyhow::Error> = None;

    for record in read_stream(stdin) {
        let record = match record {
            Ok(r) => r,
            Err(e) => {
                errors += 1;
                last_error = Some(anyhow!("{e}"));
                break;
            }
        };
        let enriched = enrich::apply(recipe, record, &ctx);
        if let Err(e) = write_record(&mut out, &enriched) {
            errors += 1;
            last_error = Some(anyhow!("{e}"));
            break;
        }
        transformed += 1;
    }

    let mut extra = serde_json::Map::new();
    extra.insert("recipe_id".into(), json!(recipe.as_str()));
    extra.insert(
        "transform_outcome".into(),
        json!({
            "transformed_count": transformed,
            "error_count": errors,
        }),
    );
    extra.insert(
        "auxiliary".into(),
        json!({
            "policies_loaded": ctx.policies_by_id.len(),
        }),
    );
    span.finish_as_verb(extra);

    match last_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn build_enrichment_context(
    policies_path: Option<&std::path::Path>,
) -> anyhow::Result<enrich::EnrichmentContext> {
    let Some(path) = policies_path else {
        return Ok(enrich::EnrichmentContext::default());
    };
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let reader = BufReader::new(file);
    let policies: Vec<Record> = read_stream(reader)
        .collect::<sidestep_sdk::Result<Vec<_>>>()
        .map_err(|e| anyhow!("read --policies {}: {e}", path.display()))?;
    if policies.iter().any(|p| p.kind != "policy") {
        return Err(anyhow!(
            "--policies {} contains records of kinds other than `policy`",
            path.display()
        ));
    }
    Ok(enrich::EnrichmentContext::with_policies(policies))
}

/// Fetch the policy auxiliary from the API for `enrich --fetch-policies`
/// (aae-orc-8mq8). Same owner chain, chain diagnostics, and audit
/// emission as the curated verbs — the fetch is an API call inside an
/// enrich flow, so its audit line carries verb_phase "enrich" and the
/// mining surface sees the composition.
fn fetch_policies_context(owner_flag: Option<&str>) -> anyhow::Result<enrich::EnrichmentContext> {
    let spec = kind_spec("policy").expect("policy is a v0.1 kind");
    let op_id = spec
        .list_operation_id
        .expect("policy kind has a list endpoint");
    let resolved = build_params(&[], owner_flag, None, None, &[])?;
    check_required_chain_params(op_id, &resolved.sources)?;
    let response = call_op_blocking_for_verb(
        op_id,
        resolved.params,
        resolved.sources,
        false,
        "enrich",
        &[spec.id_field],
    )?;
    let items: Vec<Value> = match kinds::extract_items(&response) {
        Some(items) => items.to_vec(),
        None => vec![response],
    };
    let policies: Vec<Record> = items
        .into_iter()
        .enumerate()
        .map(|(idx, item)| Record::wrap(spec.name, SourceRef::now(op_id, idx), item))
        .collect();
    Ok(enrich::EnrichmentContext::with_policies(policies))
}

fn run_rank(args: RankArgs) -> anyhow::Result<()> {
    let keys: Vec<rank::SortKey> = args
        .by
        .iter()
        .map(|s| rank::SortKey::parse(s).map_err(|e| anyhow!("{e}")))
        .collect::<anyhow::Result<_>>()?;
    if args.top == Some(0) {
        return Err(anyhow!("--top must be at least 1"));
    }

    let span = audit::Span::start_fresh().with_verb_phase("rank");

    let stdin = std::io::stdin();
    let stdin = BufReader::new(stdin.lock());
    // Ranking needs the whole stream. A bad line fails the run before
    // anything is written, so a partial ranking is never emitted.
    let records: Vec<Record> = match read_stream(stdin).collect::<sidestep_sdk::Result<Vec<_>>>() {
        Ok(records) => records,
        Err(e) => {
            let mut extra = serde_json::Map::new();
            extra.insert("rank_keys".into(), rank_keys_json(&keys));
            extra.insert(
                "rank_outcome".into(),
                json!({"input_count": 0, "emitted_count": 0, "top": args.top, "error_count": 1}),
            );
            span.finish_as_verb(extra);
            return Err(anyhow!("read stdin: {e}"));
        }
    };
    let input_count = records.len();
    let absent = rank::absent_counts(&records, &keys);
    let ranked = rank::rank(records, &keys, args.top);

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut emitted = 0usize;
    let mut last_error: Option<anyhow::Error> = None;
    for record in &ranked {
        if let Err(e) = write_record(&mut out, record) {
            last_error = Some(anyhow!("{e}"));
            break;
        }
        emitted += 1;
    }

    let mut extra = serde_json::Map::new();
    extra.insert("rank_keys".into(), rank_keys_json(&keys));
    extra.insert(
        "rank_outcome".into(),
        json!({
            "input_count": input_count,
            "emitted_count": emitted,
            "top": args.top,
            "absent_by_key": absent,
            "error_count": usize::from(last_error.is_some()),
        }),
    );
    span.finish_as_verb(extra);

    match last_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn run_replay(args: ReplayArgs) -> anyhow::Result<()> {
    replay::validate_trace_id(&args.trace_id).map_err(|e| anyhow!("{e}"))?;
    let dir =
        audit::trail_dir().ok_or_else(|| anyhow!("no audit trail directory is configured"))?;

    let span = audit::Span::start_fresh().with_verb_phase("replay");
    let fail = |span: audit::Span, e: anyhow::Error| {
        let mut extra = serde_json::Map::new();
        extra.insert("replay_trace_id".into(), json!(args.trace_id));
        extra.insert(
            "replay_outcome".into(),
            json!({"spans_found": 0, "emitted_count": 0, "error_count": 1}),
        );
        span.finish_as_verb(extra);
        e
    };

    let replayed = match replay::read_trace(&dir, &args.trace_id) {
        Ok(r) => r,
        Err(e) => return Err(fail(span, anyhow!("{e}"))),
    };
    if replayed.records.is_empty() {
        let err = anyhow!(
            "no spans for trace id {} in {} ({} file(s) read, {} unparsed line(s))",
            args.trace_id,
            dir.display(),
            replayed.files_read,
            replayed.lines_unparsed
        );
        return Err(fail(span, err));
    }

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut emitted = 0usize;
    let mut last_error: Option<anyhow::Error> = None;
    for record in &replayed.records {
        if let Err(e) = write_record(&mut out, record) {
            last_error = Some(anyhow!("{e}"));
            break;
        }
        emitted += 1;
    }

    let mut extra = serde_json::Map::new();
    extra.insert("replay_trace_id".into(), json!(args.trace_id));
    extra.insert(
        "replay_outcome".into(),
        json!({
            "spans_found": replayed.records.len(),
            "files_read": replayed.files_read,
            "lines_unparsed": replayed.lines_unparsed,
            "emitted_count": emitted,
            "error_count": usize::from(last_error.is_some()),
        }),
    );
    span.finish_as_verb(extra);

    match last_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn run_audit(args: AuditArgs) -> anyhow::Result<()> {
    match args.cmd {
        AuditCmd::Query(q) => run_audit_query(q),
    }
}

fn run_audit_query(args: AuditQueryArgs) -> anyhow::Result<()> {
    let since = match &args.since {
        Some(s) => {
            Some(audit_query::parse_since(s, chrono::Utc::now()).map_err(|e| anyhow!("{e}"))?)
        }
        None => None,
    };
    let window = match &args.cooccur {
        Some(w) => Some(audit_query::parse_window(w).map_err(|e| anyhow!("{e}"))?),
        None => None,
    };
    if let Some(f) = &args.group_by {
        audit_query::validate_field(f).map_err(|e| anyhow!("{e}"))?;
    }
    let dir =
        audit::trail_dir().ok_or_else(|| anyhow!("no audit trail directory is configured"))?;
    let top = args.top.map(|n| n as usize);

    let span = audit::Span::start_fresh().with_verb_phase("audit_query");
    let finish =
        |span: audit::Span, read: usize, selected: usize, emitted: usize, errors: usize| {
            let mut extra = serde_json::Map::new();
            extra.insert(
                "audit_query_outcome".into(),
                json!({
                    "spans_read": read,
                    "spans_selected": selected,
                    "emitted_count": emitted,
                    "error_count": errors,
                }),
            );
            span.finish_as_verb(extra);
        };

    let trail = match audit_query::read_trail(&dir) {
        Ok(t) => t,
        Err(e) => {
            finish(span, 0, 0, 0, 1);
            return Err(anyhow!("{e}"));
        }
    };
    let selected = audit_query::select(&trail, since);
    if selected.is_empty() {
        eprintln!(
            "0 spans selected ({} read from {}, {} file(s))",
            trail.spans.len(),
            dir.display(),
            trail.files_read
        );
    }

    let mut out_records: Vec<Record> = Vec::new();
    if args.group_by.is_none() && window.is_none() {
        out_records.push(audit_query::corpus(&selected, &trail));
    }
    if let Some(field) = &args.group_by {
        out_records.extend(audit_query::group_by(&selected, field, top));
    }
    if let Some(window) = window {
        let field = args.group_by.as_deref().unwrap_or("operation.id");
        out_records.extend(audit_query::cooccur(&selected, field, window, top));
    }

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut emitted = 0usize;
    let mut last_error: Option<anyhow::Error> = None;
    for record in &out_records {
        if let Err(e) = write_record(&mut out, record) {
            last_error = Some(anyhow!("{e}"));
            break;
        }
        emitted += 1;
    }
    finish(
        span,
        trail.spans.len(),
        selected.len(),
        emitted,
        usize::from(last_error.is_some()),
    );
    match last_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn run_diff(args: DiffArgs) -> anyhow::Result<()> {
    diff::validate_on(&args.on).map_err(|e| anyhow!("{e}"))?;
    let semantics: diff::Semantics = args.semantics.into();

    let span = audit::Span::start_fresh().with_verb_phase("diff");
    let diff_keys = json!(args.on);
    let fail = |span: audit::Span, e: anyhow::Error, current: usize, prior: usize| {
        let mut extra = serde_json::Map::new();
        extra.insert("diff_keys".into(), diff_keys.clone());
        extra.insert("diff_semantics".into(), json!(semantics.as_str()));
        extra.insert(
            "diff_outcome".into(),
            json!({
                "current_count": current,
                "prior_count": prior,
                "emitted_count": 0,
                "error_count": 1,
            }),
        );
        span.finish_as_verb(extra);
        e
    };

    let file = match std::fs::File::open(&args.against) {
        Ok(f) => f,
        Err(e) => {
            let err = anyhow!("open --against {}: {e}", args.against.display());
            return Err(fail(span, err, 0, 0));
        }
    };
    let prior: Vec<Record> =
        match read_stream(BufReader::new(file)).collect::<sidestep_sdk::Result<Vec<_>>>() {
            Ok(p) => p,
            Err(e) => {
                let err = anyhow!("read --against {}: {e}", args.against.display());
                return Err(fail(span, err, 0, 0));
            }
        };
    let stdin = std::io::stdin();
    let current: Vec<Record> =
        match read_stream(BufReader::new(stdin.lock())).collect::<sidestep_sdk::Result<Vec<_>>>() {
            Ok(c) => c,
            Err(e) => return Err(fail(span, anyhow!("read stdin: {e}"), 0, prior.len())),
        };
    let (current_count, prior_count) = (current.len(), prior.len());

    let result = match diff::diff(current, prior, &args.on, semantics, args.include_unchanged) {
        Ok(r) => r,
        Err(e) => return Err(fail(span, anyhow!("{e}"), current_count, prior_count)),
    };

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut emitted = 0usize;
    let mut last_error: Option<anyhow::Error> = None;
    for record in &result.records {
        if let Err(e) = write_record(&mut out, record) {
            last_error = Some(anyhow!("{e}"));
            break;
        }
        emitted += 1;
    }

    let mut extra = serde_json::Map::new();
    extra.insert("diff_keys".into(), diff_keys);
    extra.insert("diff_semantics".into(), json!(semantics.as_str()));
    extra.insert(
        "diff_outcome".into(),
        json!({
            "current_count": current_count,
            "prior_count": prior_count,
            "added": result.added,
            "removed": result.removed,
            "unchanged": result.unchanged,
            "duplicate_current": result.duplicate_current,
            "duplicate_prior": result.duplicate_prior,
            "emitted_count": emitted,
            "error_count": usize::from(last_error.is_some()),
        }),
    );
    span.finish_as_verb(extra);

    match last_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn rank_keys_json(keys: &[rank::SortKey]) -> Value {
    Value::Array(
        keys.iter()
            .map(|k| json!({"path": k.path, "direction": k.direction.as_str()}))
            .collect(),
    )
}

fn run_emit(args: EmitArgs) -> anyhow::Result<()> {
    let format = args.format.unwrap_or_else(|| {
        if std::io::stdout().is_terminal() {
            EmitFormat::Md
        } else {
            EmitFormat::Jsonl
        }
    });

    let stdin = std::io::stdin();
    let stdin = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    match format {
        EmitFormat::Jsonl => {
            for record in read_stream(stdin) {
                let record = record.map_err(|e| anyhow!("{e}"))?;
                write_record(&mut out, &record).map_err(|e| anyhow!("{e}"))?;
            }
        }
        EmitFormat::Md => {
            // Buffer so we can emit the header once and rows after.
            let records: Vec<Record> = read_stream(stdin)
                .collect::<sidestep_sdk::Result<Vec<_>>>()
                .map_err(|e| anyhow!("{e}"))?;
            emit_markdown_table(&mut out, &records)?;
        }
    }
    Ok(())
}

/// Render a small markdown table of a stream of records.
///
/// Columns: `_kind`, `id`, `severity`, primary timestamp. The id /
/// severity / timestamp field names come from `KindSpec`. Records of
/// unknown kinds use generic fallbacks (`id`, `severity`, no timestamp).
fn emit_markdown_table<W: Write>(out: &mut W, records: &[Record]) -> anyhow::Result<()> {
    writeln!(out, "| _kind | id | severity | timestamp |")?;
    writeln!(out, "|---|---|---|---|")?;
    for r in records {
        let spec = kind_spec(&r.kind);
        let id_field = spec.map(|s| s.id_field).unwrap_or("id");
        let sev_field = spec.and_then(|s| s.severity_field).unwrap_or("severity");
        let ts_field = spec.and_then(|s| s.primary_timestamp_field);

        let id = r.get(id_field).and_then(scalar).unwrap_or_default();
        let sev = r.get(sev_field).and_then(scalar).unwrap_or_default();
        let ts = ts_field
            .and_then(|f| r.get(f))
            .and_then(scalar)
            .unwrap_or_default();

        writeln!(out, "| {} | {} | {} | {} |", r.kind, id, sev, ts)?;
    }
    Ok(())
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        _ => Some(v.to_string()),
    }
}

fn kind_value_parser() -> clap::builder::PossibleValuesParser {
    clap::builder::PossibleValuesParser::new(kinds::ALL_KINDS)
}

fn parse_params(raw: &[String]) -> anyhow::Result<Map<String, Value>> {
    let mut out = Map::new();
    for entry in raw {
        let (k, v) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("--param expects `key=value`, got `{entry}`"))?;
        // Try to parse the value as JSON first (lets users pass numbers, bools,
        // arrays without quoting). Fall back to plain string.
        let value = serde_json::from_str(v).unwrap_or(Value::String(v.to_string()));
        out.insert(k.to_string(), value);
    }
    Ok(out)
}

#[cfg(test)]
mod since_tests {
    use super::is_valid_go_duration;

    #[test]
    fn accepts_simple_units() {
        assert!(is_valid_go_duration("24h"));
        assert!(is_valid_go_duration("30m"));
        assert!(is_valid_go_duration("60s"));
        assert!(is_valid_go_duration("500ms"));
        assert!(is_valid_go_duration("100ns"));
        assert!(is_valid_go_duration("100us"));
        assert!(is_valid_go_duration("100µs"));
    }

    #[test]
    fn accepts_compound_durations() {
        assert!(is_valid_go_duration("1h30m"));
        assert!(is_valid_go_duration("2h45m30s"));
    }

    #[test]
    fn accepts_decimal() {
        assert!(is_valid_go_duration("1.5h"));
        assert!(is_valid_go_duration("0.25s"));
    }

    #[test]
    fn rejects_empty() {
        assert!(!is_valid_go_duration(""));
    }

    #[test]
    fn rejects_unknown_unit() {
        assert!(!is_valid_go_duration("7d"));
        assert!(!is_valid_go_duration("1w"));
    }

    #[test]
    fn rejects_no_unit() {
        assert!(!is_valid_go_duration("24"));
    }

    #[test]
    fn rejects_no_number() {
        assert!(!is_valid_go_duration("h"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(!is_valid_go_duration("not-a-real-duration"));
        assert!(!is_valid_go_duration("24h-extra"));
    }
}
