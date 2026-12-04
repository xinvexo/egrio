//! The interface language the stored preference resolves to; the
//! interface's text is in `egrio-ui`'s `text` module.

use crate::desktop_behavior::{load_language_preference, LanguagePreference};

/// The interface language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    /// Resolves the stored preference; storage read failures fall back to the
    /// default preference (`System`), never to an error — language must not be
    /// able to break a session operation.
    pub fn current() -> Self {
        resolve(load_language_preference().unwrap_or_default())
    }
}

pub fn resolve(pref: LanguagePreference) -> Lang {
    match pref {
        LanguagePreference::ZhCn => Lang::Zh,
        LanguagePreference::EnUs => Lang::En,
        LanguagePreference::System => system_lang(),
    }
}

/// OS locale → language: "zh*" is Chinese, anything else English, and an
/// undecidable locale Chinese.
fn system_lang() -> Lang {
    match sys_locale::get_locale() {
        Some(locale) if !locale.to_ascii_lowercase().starts_with("zh") => Lang::En,
        _ => Lang::Zh,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_preferences_resolve_without_consulting_the_os() {
        assert_eq!(resolve(LanguagePreference::ZhCn), Lang::Zh);
        assert_eq!(resolve(LanguagePreference::EnUs), Lang::En);
    }
}
