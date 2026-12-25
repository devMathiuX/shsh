//! What the interface says, in Spanish and English.

use fluent_bundle::{FluentArgs, FluentBundle, FluentResource};
use serde::{Deserialize, Serialize};
use unic_langid::LanguageIdentifier;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Es,
    En,
}

impl Language {
    pub const ALL: [Self; 2] = [Self::Es, Self::En];

    pub fn name(self) -> &'static str {
        match self {
            Self::Es => "Español",
            Self::En => "English",
        }
    }

    pub fn source(self) -> &'static str {
        match self {
            Self::Es => include_str!("../../../locales/es.ftl"),
            Self::En => include_str!("../../../locales/en.ftl"),
        }
    }

    pub fn parse(code: &str) -> Option<Self> {
        match code {
            "es" => Some(Self::Es),
            "en" => Some(Self::En),
            _ => None,
        }
    }
}

pub struct Texts {
    language: Language,
    bundle: FluentBundle<FluentResource>,
}

impl Texts {
    pub fn new(language: Language) -> Self {
        let id: LanguageIdentifier = match language {
            Language::Es => unic_langid::langid!("es"),
            Language::En => unic_langid::langid!("en"),
        };
        let mut bundle = FluentBundle::new(vec![id]);
        // The marks that isolate arguments are direction controls, and terminals that do
        // not know them show garbage. Every argument here is a checked name or a number.
        bundle.set_use_isolating(false);
        // A test checks that both files are correct.
        let resource = match FluentResource::try_new(language.source().to_owned()) {
            Ok(resource) | Err((resource, _)) => resource,
        };
        let _ = bundle.add_resource(resource);
        Self { language, bundle }
    }

    pub fn language(&self) -> Language {
        self.language
    }

    pub fn get(&self, id: &str) -> String {
        self.format(id, None)
    }

    pub fn with(&self, id: &str, argument: &str, value: &str) -> String {
        self.with_all(id, &[(argument, value)])
    }

    pub fn with_all(&self, id: &str, values: &[(&str, &str)]) -> String {
        let mut arguments = FluentArgs::new();
        for (argument, value) in values {
            arguments.set(argument.to_string(), value.to_string());
        }
        self.format(id, Some(&arguments))
    }

    fn format(&self, id: &str, arguments: Option<&FluentArgs>) -> String {
        let Some(pattern) = self.bundle.get_message(id).and_then(|m| m.value()) else {
            return id.to_owned();
        };
        let mut errors = Vec::new();
        self.bundle
            .format_pattern(pattern, arguments, &mut errors)
            .into_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    /// Every message with the arguments it uses.
    fn messages(language: Language) -> BTreeMap<String, BTreeSet<String>> {
        assert!(FluentResource::try_new(language.source().to_owned()).is_ok());
        let mut messages = BTreeMap::new();
        for line in language.source().lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (id, value) = line.split_once(" = ").expect("one message in each line");
            let arguments = value
                .split("{ $")
                .skip(1)
                .map(|rest| rest.split(" }").next().unwrap().to_owned())
                .collect();
            let repeated = messages.insert(id.to_owned(), arguments);
            assert!(repeated.is_none(), "{id} is repeated");
        }
        messages
    }

    #[test]
    fn both_languages_have_the_same_messages_and_arguments() {
        assert_eq!(messages(Language::Es), messages(Language::En));
    }

    #[test]
    fn the_code_and_the_files_use_the_same_messages() {
        const PREFIXES: [&str; 19] = [
            "status-",
            "setup-",
            "unlock-",
            "chats-",
            "chat-",
            "input-",
            "too-",
            "verify-",
            "help-",
            "command-",
            "argument-",
            "notice-",
            "error-",
            "code-",
            "clear-",
            "confirm-",
            "danger-",
            "leave-",
            "leaving-",
        ];
        let sources = [
            include_str!("app.rs"),
            include_str!("commands.rs"),
            include_str!("view.rs"),
        ];
        let used: BTreeSet<_> = sources
            .iter()
            .flat_map(|source| source.split('"').skip(1).step_by(2))
            .filter(|text| {
                PREFIXES.iter().any(|prefix| text.starts_with(prefix))
                    && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
            })
            .map(str::to_owned)
            .collect();
        let existing: BTreeSet<_> = messages(Language::Es).into_keys().collect();
        assert_eq!(used, existing);
    }

    #[test]
    fn arguments_have_no_direction_marks() {
        let text = Texts::new(Language::En).with("notice-verified", "name", "ana");
        assert_eq!(text, "You marked ana as verified.");
    }
}
