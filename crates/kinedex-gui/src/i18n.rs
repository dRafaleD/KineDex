#[derive(Clone, Copy, Default, PartialEq, Eq)]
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
