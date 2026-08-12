//! GitHub Actions workflow-command emission: escaping, annotation
//! emitters, and a `tracing` layer that renders events as workflow
//! commands.
//!
//! Design principle: workflow commands are only interpreted on a STEP's
//! stdout, so the CLI (which runs as the step process) emits them; the
//! detached daemon never does -- its output goes to a log file, and its
//! metrics are rendered by `action-stop` at drain time.
//!
//! Everything here is gated on `GITHUB_ACTIONS=true`; off a runner the
//! emitters degrade to plain lines so local runs stay readable.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

/// Annotation title used by every cache-related annotation.
pub const TITLE: &str = "gha.nix cache";

/// Action input / saved-state lookup: unset and empty are both absent.
pub(crate) fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// True when running inside a GitHub Actions step (`GITHUB_ACTIONS=true`).
#[must_use]
pub fn active() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true")
}

/// Escape command data: `%` -> `%25`, CR -> `%0D`, LF -> `%0A`.
///
/// `%` must be escaped first or the escapes themselves get re-escaped.
#[must_use]
pub fn escape_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Escape a command property value: data escapes plus `:` -> `%3A` and
/// `,` -> `%2C` (both are property-list delimiters).
#[must_use]
pub fn escape_property(s: &str) -> String {
    escape_data(s).replace(':', "%3A").replace(',', "%2C")
}

/// Render a workflow command line; an empty `title` omits the property.
fn command(cmd: &str, title: &str, msg: &str) -> String {
    if title.is_empty() {
        format!("::{cmd}::{}", escape_data(msg))
    } else {
        format!(
            "::{cmd} title={}::{}",
            escape_property(title),
            escape_data(msg)
        )
    }
}

/// Emit an `::error::` annotation (plain stderr line off a runner).
pub fn error(title: &str, msg: &str) {
    if active() {
        println!("{}", command("error", title, msg));
    } else {
        eprintln!("error: {title}: {msg}");
    }
}

/// Emit a `::warning::` annotation (plain stderr line off a runner).
pub fn warning(title: &str, msg: &str) {
    if active() {
        println!("{}", command("warning", title, msg));
    } else {
        eprintln!("warning: {title}: {msg}");
    }
}

/// Emit a `::notice::` annotation (plain line off a runner).
pub fn notice(title: &str, msg: &str) {
    if active() {
        println!("{}", command("notice", title, msg));
    } else {
        println!("notice: {title}: {msg}");
    }
}

/// Emit a `::debug::` line. GitHub hides it unless step debug logging is
/// enabled, so emitting unconditionally is correct; off a runner the line
/// is dropped entirely.
pub fn debug(msg: &str) {
    if active() {
        println!("{}", command("debug", "", msg));
    }
}

/// Open a collapsible log group (plain header line off a runner).
pub fn group(name: &str) {
    if active() {
        println!("::group::{}", escape_data(name));
    } else {
        println!("-- {name}");
    }
}

/// Close the current log group.
pub fn endgroup() {
    if active() {
        println!("::endgroup::");
    }
}

/// Annotation policy from the `annotations` action input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Annotations {
    /// No annotations at all (and no tracing layer).
    Off,
    /// Only `::error::`; warnings stay plain lines.
    Errors,
    /// Errors and warnings annotate.
    #[default]
    Warnings,
}

impl Annotations {
    /// Parse the input value; unknown or absent values mean the default
    /// (`warnings`).
    #[must_use]
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("off") => Self::Off,
            Some(v) if v.eq_ignore_ascii_case("errors") => Self::Errors,
            _ => Self::Warnings,
        }
    }

    /// `INPUT_ANNOTATIONS`, defaulting to `warnings`.
    #[must_use]
    pub fn from_env() -> Self {
        Self::parse(env_value("INPUT_ANNOTATIONS").as_deref())
    }

    /// Whether `::error::` annotations are enabled.
    #[must_use]
    pub fn errors(self) -> bool {
        self != Self::Off
    }

    /// Whether `::warning::` annotations are enabled.
    #[must_use]
    pub fn warnings(self) -> bool {
        self == Self::Warnings
    }

    /// Whether `::notice::` annotations are enabled.
    #[must_use]
    pub fn notices(self) -> bool {
        self == Self::Warnings
    }
}

/// Log level resolution, in GitHub's official precedence: an explicit
/// input wins, then `RUST_LOG`, then debug mode (`RUNNER_DEBUG=1` implies
/// `debug`), then `info`.
#[must_use]
pub fn resolve_level(explicit: Option<&str>, rust_log: Option<&str>, runner_debug: bool) -> String {
    let pick = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    pick(explicit)
        .or_else(|| pick(rust_log))
        .unwrap_or_else(|| if runner_debug { "debug" } else { "info" }.to_owned())
}

/// [`resolve_level`] against the process environment (`INPUT_LOG-LEVEL`,
/// `RUST_LOG`, `RUNNER_DEBUG`).
#[must_use]
pub fn level_from_env() -> String {
    resolve_level(
        env_value("INPUT_LOG-LEVEL").as_deref(),
        env_value("RUST_LOG").as_deref(),
        std::env::var("RUNNER_DEBUG").is_ok_and(|v| v.trim() == "1"),
    )
}

/// Install the process-wide subscriber for `action-start`/`action-stop`.
///
/// On a runner with annotations enabled, events render as workflow
/// commands via [`GithubLayer`]; otherwise (local run, or `annotations:
/// off`) a compact stderr formatter is installed instead so logging never
/// disappears entirely.
pub fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let spec = level_from_env();
    let filter = || EnvFilter::try_new(&spec).unwrap_or_else(|_| EnvFilter::new("info"));
    let mode = Annotations::from_env();
    // try_init: embedding contexts (tests) may already own a subscriber.
    if active() && mode != Annotations::Off {
        let _ = tracing_subscriber::registry()
            .with(filter())
            .with(GithubLayer::new(mode))
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter())
            .compact()
            .with_writer(std::io::stderr)
            .try_init();
    }
}

/// Line sink the layer writes to: stdout in production (where GitHub
/// interprets commands), a capture buffer in tests.
type Sink = Box<dyn Fn(&str) + Send + Sync>;

/// Marker extension for spans that requested `github.group = true`.
struct GroupMark;

/// `tracing` layer rendering events as GitHub workflow commands.
///
/// - `ERROR` -> `::error title=<target>::`
/// - `WARN` -> `::warning title=<target>::` (plain in `errors` mode)
/// - `INFO` -> plain line
/// - `DEBUG`/`TRACE` -> `::debug::`
/// - spans with the field `github.group = true` -> `::group::<name>` /
///   `::endgroup::`, but only for the outermost such span.
pub struct GithubLayer {
    mode: Annotations,
    /// Nesting depth of currently-entered designated group spans. GitHub
    /// cannot nest groups (an inner `::group::` renders as a plain log
    /// line and desyncs `::endgroup::`), so only the depth-0 transition
    /// opens and closes a group.
    depth: AtomicUsize,
    sink: Sink,
}

impl GithubLayer {
    /// Layer writing to stdout.
    #[must_use]
    pub fn new(mode: Annotations) -> Self {
        Self::with_sink(mode, |line| println!("{line}"))
    }

    /// Layer writing to an explicit sink (tests).
    #[must_use]
    pub fn with_sink(mode: Annotations, sink: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self {
            mode,
            depth: AtomicUsize::new(0),
            sink: Box::new(sink),
        }
    }
}

/// Collects `github.group = true` from span attributes.
#[derive(Default)]
struct GroupFlag(bool);

impl Visit for GroupFlag {
    fn record_bool(&mut self, field: &Field, value: bool) {
        if field.name() == "github.group" && value {
            self.0 = true;
        }
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn std::fmt::Debug) {}
}

/// Collects the `message` field plus any extra `key=value` fields.
#[derive(Default)]
struct MessageVisitor {
    message: String,
    fields: String,
}

impl MessageVisitor {
    fn text(self) -> String {
        if self.message.is_empty() {
            self.fields.trim_start().to_owned()
        } else {
            let mut s = self.message;
            s.push_str(&self.fields);
            s
        }
    }
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.message);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }
}

impl<Sub> Layer<Sub> for GithubLayer
where
    Sub: Subscriber + for<'l> LookupSpan<'l>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, Sub>) {
        let mut flag = GroupFlag::default();
        attrs.record(&mut flag);
        if flag.0
            && let Some(span) = ctx.span(id)
        {
            span.extensions_mut().insert(GroupMark);
        }
    }

    fn on_enter(&self, id: &Id, ctx: Context<'_, Sub>) {
        let Some(span) = ctx.span(id) else { return };
        if span.extensions().get::<GroupMark>().is_none() {
            return;
        }
        if self.depth.fetch_add(1, Ordering::Relaxed) == 0 {
            (self.sink)(&format!("::group::{}", escape_data(span.name())));
        }
    }

    fn on_exit(&self, id: &Id, ctx: Context<'_, Sub>) {
        let Some(span) = ctx.span(id) else { return };
        if span.extensions().get::<GroupMark>().is_none() {
            return;
        }
        if self.depth.fetch_sub(1, Ordering::Relaxed) == 1 {
            (self.sink)("::endgroup::");
        }
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, Sub>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let text = visitor.text();
        let meta = event.metadata();
        let level = *meta.level();
        let line = if level == Level::ERROR {
            command("error", meta.target(), &text)
        } else if level == Level::WARN && self.mode.warnings() {
            command("warning", meta.target(), &text)
        } else if level == Level::WARN || level == Level::INFO {
            text
        } else {
            command("debug", "", &text)
        };
        (self.sink)(&line);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    fn capture(mode: Annotations, body: impl FnOnce()) -> Vec<String> {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let layer = GithubLayer::with_sink(mode, move |line: &str| {
            // No parking_lot in this workspace (zero-dependency covenant):
            // recover from poisoning instead of unwrapping.
            sink.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line.to_owned());
        });
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), body);
        lines.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    #[test]
    fn data_escaping() {
        assert_eq!(escape_data("a%b\r\nc"), "a%25b%0D%0Ac");
        // % first: escapes must not themselves get re-escaped.
        assert_eq!(escape_data("%0A"), "%250A");
    }

    #[test]
    fn property_escaping() {
        assert_eq!(escape_property("t: a,b%"), "t%3A a%2Cb%25");
    }

    #[test]
    fn command_rendering() {
        assert_eq!(
            command("error", "a:b", "x\ny"),
            "::error title=a%3Ab::x%0Ay"
        );
        assert_eq!(command("debug", "", "m"), "::debug::m");
    }

    #[test]
    fn levels_map_to_commands() {
        let lines = capture(Annotations::Warnings, || {
            tracing::error!("boom");
            tracing::warn!("careful");
            tracing::info!("plain");
            tracing::debug!("detail");
        });
        assert!(lines[0].starts_with("::error title="));
        assert!(lines[0].ends_with("::boom"));
        assert!(lines[1].starts_with("::warning title="));
        assert_eq!(lines[2], "plain");
        assert_eq!(lines[3], "::debug::detail");
    }

    #[test]
    fn errors_mode_keeps_warnings_plain() {
        let lines = capture(Annotations::Errors, || {
            tracing::warn!("careful");
            tracing::error!("boom");
        });
        assert_eq!(lines[0], "careful");
        assert!(lines[1].starts_with("::error title="));
    }

    #[test]
    fn groups_only_at_depth_zero() {
        let lines = capture(Annotations::Warnings, || {
            let outer = tracing::info_span!("outer group", github.group = true);
            let _outer = outer.enter();
            {
                let inner = tracing::info_span!("inner group", github.group = true);
                let _inner = inner.enter();
                tracing::info!("inside");
            }
            tracing::info!("still grouped");
        });
        assert_eq!(
            lines,
            [
                "::group::outer group",
                "inside",
                "still grouped",
                "::endgroup::"
            ]
        );
    }

    #[test]
    fn ungrouped_spans_emit_nothing() {
        let lines = capture(Annotations::Warnings, || {
            let span = tracing::info_span!("no group here");
            let _g = span.enter();
            tracing::info!("body");
        });
        assert_eq!(lines, ["body"]);
    }

    #[test]
    fn level_resolution_precedence() {
        assert_eq!(resolve_level(Some("trace"), Some("warn"), true), "trace");
        assert_eq!(resolve_level(None, Some("warn"), true), "warn");
        assert_eq!(resolve_level(Some("  "), None, true), "debug");
        assert_eq!(resolve_level(None, None, false), "info");
    }

    #[test]
    fn annotations_parse() {
        assert_eq!(Annotations::parse(Some("off")), Annotations::Off);
        assert_eq!(Annotations::parse(Some("Errors")), Annotations::Errors);
        assert_eq!(Annotations::parse(Some("warnings")), Annotations::Warnings);
        assert_eq!(Annotations::parse(Some("junk")), Annotations::Warnings);
        assert_eq!(Annotations::parse(None), Annotations::Warnings);
        assert!(!Annotations::Off.notices());
        assert!(!Annotations::Errors.notices());
        assert!(Annotations::Warnings.notices());
    }
}
