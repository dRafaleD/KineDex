use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lang {
    #[default]
    Tr,
    En,
}

pub fn t<'a>(lang: Lang, tr: &'a str, en: &'a str) -> &'a str {
    match lang {
        Lang::Tr => tr,
        Lang::En => en,
    }
}
