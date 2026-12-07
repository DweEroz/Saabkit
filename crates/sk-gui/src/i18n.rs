// SPDX-License-Identifier: AGPL-3.0-only
//! Sélection de langue et mécanisme du catalogue de messages de la GUI.
//!
//! Chaque texte destiné à l'utilisateur de `saabkit-gui` est une variante de
//! [`crate::messages::Msg`], déclarée une seule fois avec son gabarit français
//! et anglais par la macro [`catalog!`]. Une traduction manquante est une
//! erreur de compilation (les deux gabarits sont une syntaxe obligatoire).
//!
//! Langue retenue : `--lang fr|en`, sinon `SAABKIT_LANG`, sinon (hors Windows)
//! `LC_ALL` / `LC_MESSAGES` / `LANG`, sinon l'anglais. Contrairement au CLI, la
//! langue peut aussi changer en cours d'exécution depuis la barre du haut : la
//! langue courante vit dans un atomique global, lu au rendu par [`current`].
//!
//! Macro `catalog!`, `Lang` et détection reprises de `sk-cli` de saabkit
//! (`crates/sk-cli/src/i18n.rs`), elle-même reprise de `bk-cli`/`bk-gui` de
//! bimmerkit (AGPL-3.0, dépôt modèle `C:\Users\Max\Bimmerkit`). Le GuiSink
//! tourne sur le thread de travail : il lit la même langue globale via
//! [`current`], de sorte que les lignes du journal suivent la bascule.

use std::sync::atomic::{AtomicU8, Ordering};

/// Langue des messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Fr,
    En,
}

impl Lang {
    /// `fr`, `fr_FR.UTF-8`, `FR-be`, `en_US`, `C`… → langue, si connue.
    pub fn from_tag(tag: &str) -> Option<Lang> {
        let t = tag.trim().to_ascii_lowercase();
        let primary = t.split(['_', '-', '.', '@']).next().unwrap_or("");
        match primary {
            "fr" | "french" | "francais" => Some(Lang::Fr),
            "en" | "english" => Some(Lang::En),
            _ => None,
        }
    }

    pub fn is_fr(self) -> bool {
        self == Lang::Fr
    }
}

const FR: u8 = 1;
const EN: u8 = 2;
static GLOBAL: AtomicU8 = AtomicU8::new(EN);

/// Fixe la langue du processus (dans `main`, puis à chaque bascule depuis la
/// barre du haut).
pub fn set(lang: Lang) {
    GLOBAL.store(if lang.is_fr() { FR } else { EN }, Ordering::Relaxed);
}

/// Langue courante.
pub fn current() -> Lang {
    if GLOBAL.load(Ordering::Relaxed) == FR {
        Lang::Fr
    } else {
        Lang::En
    }
}

/// Langue depuis l'environnement, `get` renvoyant la valeur d'une variable :
/// `SAABKIT_LANG`, puis (hors Windows) `LC_ALL`, `LC_MESSAGES`, `LANG`. La
/// première variable définie et non vide décide ; `C`/`POSIX` ou une langue
/// inconnue valent l'anglais.
pub fn lang_from_env(get: impl Fn(&str) -> Option<String>) -> Option<Lang> {
    if let Some(v) = get("SAABKIT_LANG").filter(|v| !v.trim().is_empty()) {
        if let Some(l) = Lang::from_tag(&v) {
            return Some(l);
        }
    }
    if cfg!(windows) {
        return None;
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(v) = get(var).filter(|v| !v.trim().is_empty()) {
            return Some(Lang::from_tag(&v).unwrap_or(Lang::En));
        }
    }
    None
}

/// Détection complète : option `--lang` déjà analysée, puis environnement,
/// sinon l'anglais.
pub fn detect(lang_arg: Option<Lang>) -> Lang {
    lang_arg
        .or_else(|| lang_from_env(|k| std::env::var(k).ok()))
        .unwrap_or(Lang::En)
}

/// Déclare le catalogue de messages : un enum avec une variante par message,
/// chacune avec un gabarit français et anglais. Les gabarits sont des chaînes
/// `format!` qui n'emploient que les champs nommés de la variante.
///
/// ```ignore
/// catalog! {
///     Done => "Terminé.", "Done.";
///     ScanPresent { m: String } => "{m} : présent", "{m}: present";
/// }
/// ```
macro_rules! catalog {
    ( $( $name:ident $( { $($field:ident : $ty:ty),* $(,)? } )? => $fr:literal, $en:literal; )* ) => {
        /// Un message destiné à l'utilisateur (voir `i18n.rs`).
        #[allow(dead_code)]
        #[derive(Debug, Clone, PartialEq)]
        pub enum Msg {
            $( $name $( { $($field: $ty),* } )? ),*
        }

        impl Msg {
            /// Le message dans la langue `lang`.
            pub fn render(&self, lang: $crate::i18n::Lang) -> String {
                match self {
                    $( Msg::$name $( { $($field),* } )? => match lang {
                        $crate::i18n::Lang::Fr => format!($fr),
                        $crate::i18n::Lang::En => format!($en),
                    }, )*
                }
            }
        }

        /// `(clé, gabarit français, gabarit anglais)` pour chaque message.
        #[cfg_attr(not(test), allow(dead_code))]
        pub const TEMPLATES: &[(&str, &str, &str)] = &[
            $( (stringify!($name), $fr, $en) ),*
        ];
    };
}
pub(crate) use catalog;

/// Rend un message dans la langue courante.
pub fn t(m: crate::messages::Msg) -> String {
    m.render(current())
}

impl std::fmt::Display for crate::messages::Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(current()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags() {
        assert_eq!(Lang::from_tag("fr_FR.UTF-8"), Some(Lang::Fr));
        assert_eq!(Lang::from_tag("FR-be"), Some(Lang::Fr));
        assert_eq!(Lang::from_tag("en_GB"), Some(Lang::En));
        assert_eq!(Lang::from_tag("de_DE"), None);
        assert_eq!(Lang::from_tag("C"), None);
    }

    #[test]
    fn env_order() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(
            lang_from_env(env(&[("SAABKIT_LANG", "fr"), ("LANG", "en_US.UTF-8")])),
            Some(Lang::Fr)
        );
        if !cfg!(windows) {
            assert_eq!(
                lang_from_env(env(&[("LC_ALL", "fr_FR.UTF-8"), ("LANG", "en_US")])),
                Some(Lang::Fr)
            );
            assert_eq!(lang_from_env(env(&[("LANG", "C")])), Some(Lang::En));
            assert_eq!(lang_from_env(env(&[("LANG", "")])), None);
        }
        assert_eq!(lang_from_env(env(&[])), None);
    }
}
