//! Colour for the command line: whether a stream gets it, and how text is painted.

use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};

/// `--color`: whether to colour output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColorChoice {
    /// Colour a terminal, unless the environment says otherwise.
    #[default]
    Auto,
    Always,
    Never,
}

impl std::str::FromStr for ColorChoice {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            other => Err(format!("--color takes auto, always or never, not {other:?}")),
        }
    }
}

impl ColorChoice {
    /// Whether a stream gets colour. In order: this choice when it is not `Auto`; then a non-empty
    /// `NO_COLOR` (never); then `CLICOLOR_FORCE` or `FORCE_COLOR` set to anything but empty or `0`
    /// (always); then whether the stream is a terminal whose `TERM` is not `dumb`.
    pub fn enabled(self, env: &dyn Fn(&str) -> Option<String>, terminal: bool) -> bool {
        let set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
        let forced = |name: &str| env(name).is_some_and(|value| !value.is_empty() && value != "0");
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto if set("NO_COLOR") => false,
            Self::Auto if forced("CLICOLOR_FORCE") || forced("FORCE_COLOR") => true,
            Self::Auto => terminal && env("TERM").as_deref() != Some("dumb"),
        }
    }

    /// The variables a child process (worker-build, wrangler) needs to follow this choice. Under
    /// `Auto` it needs none: it inherits our environment and our stderr, and decides the same way.
    pub fn child_env(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Auto => &[],
            Self::Always => &[("CARGO_TERM_COLOR", "always"), ("FORCE_COLOR", "1")],
            Self::Never => &[("CARGO_TERM_COLOR", "never"), ("NO_COLOR", "1")],
        }
    }
}

/// The `--color` of this run, for child processes started deep inside a stack program.
static CHILDREN: AtomicU8 = AtomicU8::new(0);

/// Record this run's `--color` so that child processes follow it ([`children`]).
pub fn set_children(choice: ColorChoice) {
    let code = match choice {
        ColorChoice::Auto => 0,
        ColorChoice::Always => 1,
        ColorChoice::Never => 2,
    };
    CHILDREN.store(code, Ordering::Relaxed);
}

/// This run's `--color`, for a child process: pass `children().child_env()` to its command.
pub fn children() -> ColorChoice {
    match CHILDREN.load(Ordering::Relaxed) {
        1 => ColorChoice::Always,
        2 => ColorChoice::Never,
        _ => ColorChoice::Auto,
    }
}

/// What a piece of output is, which decides its colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Create,
    Update,
    Replace,
    Delete,
    Heading,
    /// Detail: what is known only after apply, what does not change.
    Dim,
    Success,
    Warning,
    Error,
}

impl Role {
    /// The SGR parameters for this role.
    fn sgr(self) -> &'static str {
        match self {
            Self::Create | Self::Success => "32",
            Self::Update | Self::Warning => "33",
            Self::Replace => "35",
            Self::Delete | Self::Error => "31",
            Self::Heading => "1",
            Self::Dim => "2",
        }
    }
}

/// Paints text for one stream: with ANSI colour, or unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Styles {
    enabled: bool,
}

impl Styles {
    /// No colour: text is unchanged.
    pub const PLAIN: Self = Self { enabled: false };
    pub const COLOR: Self = Self { enabled: true };

    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn enabled(self) -> bool {
        self.enabled
    }

    /// `text` in `role`'s colour. Pad text before painting it, so that escapes do not count toward
    /// a column's width.
    pub fn paint(self, role: Role, text: impl Display) -> String {
        if self.enabled {
            format!("\u{1b}[{}m{text}\u{1b}[0m", role.sgr())
        } else {
            text.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_styles_leave_text_alone_and_colour_wraps_it() {
        assert_eq!(Styles::PLAIN.paint(Role::Create, "+ create"), "+ create");
        assert_eq!(Styles::COLOR.paint(Role::Create, "+ create"), "\u{1b}[32m+ create\u{1b}[0m");
        assert_eq!(Styles::COLOR.paint(Role::Heading, "Plan"), "\u{1b}[1mPlan\u{1b}[0m");
    }

    #[test]
    fn children_follow_an_explicit_choice_and_otherwise_decide_alone() {
        assert!(ColorChoice::Auto.child_env().is_empty());
        assert_eq!(
            ColorChoice::Always.child_env(),
            [("CARGO_TERM_COLOR", "always"), ("FORCE_COLOR", "1")]
        );
        assert_eq!(
            ColorChoice::Never.child_env(),
            [("CARGO_TERM_COLOR", "never"), ("NO_COLOR", "1")]
        );
    }

    #[test]
    fn choices_parse_from_the_flag() {
        assert_eq!("always".parse(), Ok(ColorChoice::Always));
        assert_eq!("never".parse(), Ok(ColorChoice::Never));
        assert_eq!("auto".parse(), Ok(ColorChoice::Auto));
        assert!("sometimes".parse::<ColorChoice>().is_err());
    }
}
