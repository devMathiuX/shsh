//! What can be typed after `/`. Both languages always work.

use std::ops::RangeInclusive;

use shsh_proto::names::Username;

use crate::{files::AUTO_LOCK_RANGE, texts::Language};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Add,
    Verify,
    Delete,
    Clear,
    Expire,
    Temporary,
    DeleteAll,
    DeleteAccount,
    Lock,
    AutoLock,
    Block,
    Unblock,
    Language,
    Help,
    Quit,
}

pub struct Definition {
    pub kind: Kind,
    pub spanish: &'static str,
    pub english: &'static str,
    /// Identifier of the text that explains it.
    pub description: &'static str,
    /// Identifier of the text that names the argument, or the argument itself.
    pub argument: Option<&'static str>,
}

pub const COMMANDS: [Definition; 15] = [
    Definition {
        kind: Kind::Add,
        spanish: "/agregar",
        english: "/add",
        description: "command-add",
        argument: Some("argument-user"),
    },
    Definition {
        kind: Kind::Verify,
        spanish: "/verificar",
        english: "/verify",
        description: "command-verify",
        argument: None,
    },
    Definition {
        kind: Kind::Delete,
        spanish: "/borrar",
        english: "/delete",
        description: "command-delete",
        argument: Some("n"),
    },
    Definition {
        kind: Kind::Clear,
        spanish: "/vaciar",
        english: "/clear",
        description: "command-clear",
        argument: None,
    },
    Definition {
        kind: Kind::Expire,
        spanish: "/autoborrar",
        english: "/expire",
        description: "command-expire",
        argument: Some("argument-time"),
    },
    Definition {
        kind: Kind::Temporary,
        spanish: "/temporal",
        english: "/temporary",
        description: "command-temporary",
        argument: None,
    },
    Definition {
        kind: Kind::Lock,
        spanish: "/bloquear",
        english: "/lock",
        description: "command-lock",
        argument: None,
    },
    Definition {
        kind: Kind::AutoLock,
        spanish: "/autobloqueo",
        english: "/autolock",
        description: "command-auto-lock",
        argument: Some("argument-minutes"),
    },
    Definition {
        kind: Kind::Block,
        spanish: "/bloquear-contacto",
        english: "/block",
        description: "command-block",
        argument: None,
    },
    Definition {
        kind: Kind::Unblock,
        spanish: "/desbloquear-contacto",
        english: "/unblock",
        description: "command-unblock",
        argument: None,
    },
    Definition {
        kind: Kind::DeleteAll,
        spanish: "/borrar-todo",
        english: "/delete-all",
        description: "command-delete-all",
        argument: None,
    },
    Definition {
        kind: Kind::DeleteAccount,
        spanish: "/eliminar-cuenta",
        english: "/delete-account",
        description: "command-delete-account",
        argument: None,
    },
    Definition {
        kind: Kind::Language,
        spanish: "/idioma",
        english: "/language",
        description: "command-language",
        argument: Some("es|en"),
    },
    Definition {
        kind: Kind::Help,
        spanish: "/ayuda",
        english: "/help",
        description: "command-help",
        argument: None,
    },
    Definition {
        kind: Kind::Quit,
        spanish: "/salir",
        english: "/quit",
        description: "command-quit",
        argument: None,
    },
];

impl Definition {
    pub fn name(&self, language: Language) -> &'static str {
        match language {
            Language::Es => self.spanish,
            Language::En => self.english,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Add(Username),
    Verify,
    /// The number of a message.
    Delete(u64),
    Clear,
    /// After how many seconds.
    Expire(Option<u32>),
    Temporary,
    DeleteAll,
    DeleteAccount,
    Lock,
    /// After how many minutes.
    AutoLock(u64),
    Block,
    Unblock,
    Language(Language),
    Help,
    Quit,
}

/// Commands that start with what was typed, in either language. Empty if it already has
/// an argument.
pub fn matching(typed: &str) -> Vec<&'static Definition> {
    if !typed.starts_with('/') || typed.contains(' ') {
        return Vec::new();
    }
    COMMANDS
        .iter()
        .filter(|c| c.spanish.starts_with(typed) || c.english.starts_with(typed))
        .collect()
}

/// The error is the identifier of the text that explains it.
pub fn parse(typed: &str) -> Result<Command, &'static str> {
    let mut words = typed.split_whitespace();
    let name = words.next().unwrap_or_default();
    let argument = words.next();
    let kind = COMMANDS
        .iter()
        .find(|c| c.spanish == name || c.english == name)
        .map(|c| c.kind)
        .ok_or("error-unknown-command")?;
    Ok(match kind {
        Kind::Add => {
            let username = argument.ok_or("error-need-username")?;
            Command::Add(username.parse().map_err(|_| "error-username")?)
        }
        Kind::Verify => Command::Verify,
        Kind::Delete => argument
            .and_then(|number| number.parse().ok())
            .map(Command::Delete)
            .ok_or("error-need-number")?,
        Kind::Clear => Command::Clear,
        Kind::Expire => argument
            .and_then(parse_expiry)
            .map(Command::Expire)
            .ok_or("error-need-time")?,
        Kind::Temporary => Command::Temporary,
        Kind::DeleteAll => Command::DeleteAll,
        Kind::DeleteAccount => Command::DeleteAccount,
        Kind::Lock => Command::Lock,
        Kind::AutoLock => argument
            .and_then(|minutes| minutes.parse().ok())
            .filter(|minutes| AUTO_LOCK_RANGE.contains(minutes))
            .map(Command::AutoLock)
            .ok_or("error-need-minutes")?,
        Kind::Block => Command::Block,
        Kind::Unblock => Command::Unblock,
        Kind::Language => argument
            .and_then(Language::parse)
            .map(Command::Language)
            .ok_or("error-need-language")?,
        Kind::Help => Command::Help,
        Kind::Quit => Command::Quit,
    })
}

const UNITS: [(&str, u32); 4] = [("d", 86_400), ("h", 3600), ("m", 60), ("s", 1)];
/// From ten seconds to a year.
const EXPIRY_RANGE: RangeInclusive<u32> = 10..=365 * 86_400;

/// Reads times such as `30s`, `10m`, `2h` and `7d`, and `no` for messages that stay.
fn parse_expiry(typed: &str) -> Option<Option<u32>> {
    if matches!(typed, "no" | "off") {
        return Some(None);
    }
    let (count, secs) = UNITS
        .iter()
        .find_map(|(unit, secs)| Some((typed.strip_suffix(unit)?, secs)))?;
    let secs = count.parse::<u32>().ok()?.checked_mul(*secs)?;
    EXPIRY_RANGE.contains(&secs).then_some(Some(secs))
}

/// Writes a time the way it is typed.
pub fn show_expiry(secs: u32) -> String {
    let unit = UNITS
        .iter()
        .find(|(_, unit)| secs > 0 && secs.is_multiple_of(*unit));
    let (unit, size) = unit.unwrap_or(&("s", 1));
    format!("{}{unit}", secs / size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_languages_work() {
        for (spanish, english) in [
            ("/agregar ana", "/add ana"),
            ("/verificar", "/verify"),
            ("/idioma en", "/language en"),
            ("/borrar 3", "/delete 3"),
            ("/vaciar", "/clear"),
            ("/autoborrar 7d", "/expire 7d"),
            ("/autoborrar no", "/expire off"),
            ("/temporal", "/temporary"),
            ("/borrar-todo", "/delete-all"),
            ("/eliminar-cuenta", "/delete-account"),
            ("/bloquear", "/lock"),
            ("/autobloqueo 10", "/autolock 10"),
            ("/salir", "/quit"),
        ] {
            assert_eq!(parse(spanish), parse(english));
            assert!(parse(spanish).is_ok());
        }
    }

    #[test]
    fn times_are_read_and_written() {
        for (typed, secs) in [
            ("30s", 30),
            ("90s", 90),
            ("10m", 600),
            ("2h", 7200),
            ("7d", 604_800),
        ] {
            assert_eq!(parse_expiry(typed), Some(Some(secs)));
            assert_eq!(show_expiry(secs), typed);
        }
        assert_eq!(show_expiry(0), "0s");
        for typed in [
            "",
            "s",
            "10",
            "9s",
            "366d",
            "-1h",
            "1.5h",
            "99999999999d",
            "4294967295d",
        ] {
            assert_eq!(parse_expiry(typed), None);
        }
    }

    #[test]
    fn mistakes_are_explained() {
        assert_eq!(parse("/borrar"), Err("error-need-number"));
        assert_eq!(parse("/autoborrar"), Err("error-need-time"));
        assert_eq!(parse("/nada"), Err("error-unknown-command"));
        assert_eq!(parse("/agregar"), Err("error-need-username"));
        assert_eq!(parse("/agregar Ana!"), Err("error-username"));
        for minutes in ["", "0", "61", "-1", "no"] {
            let typed = format!("/autobloqueo {minutes}");
            assert_eq!(parse(&typed), Err("error-need-minutes"));
        }
        assert_eq!(parse("/idioma fr"), Err("error-need-language"));
    }

    #[test]
    fn the_menu_filters_as_you_type() {
        let names = |typed| -> Vec<_> { matching(typed).iter().map(|c| c.spanish).collect() };
        assert_eq!(matching("/").len(), COMMANDS.len());
        assert_eq!(names("/ver"), ["/verificar"]);
        assert_eq!(
            names("/a"),
            ["/agregar", "/autoborrar", "/autobloqueo", "/ayuda"]
        );
        // The first one is what Enter runs.
        assert_eq!(names("/borrar"), ["/borrar", "/borrar-todo"]);
        assert_eq!(names("/bloquear"), ["/bloquear", "/bloquear-contacto"]);
        assert!(names("/agregar ").is_empty());
        assert!(names("hola").is_empty());
    }
}
