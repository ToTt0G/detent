//! One line of typed text. GPUI has no text field, and Settings needs two
//! short ones (a server address and a code), so this is only what those
//! need: visible ASCII, a caret, select all, copy and paste. No IME.

/// The text and its caret.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Field {
    /// Visible ASCII only, so a byte is a character.
    text: String,
    caret: usize,
    /// Everything is selected: the next character replaces it.
    all: bool,
}

/// One key press, as GPUI reports it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Press<'a> {
    /// The key's name (`a`, `left`, `backspace`).
    pub key: &'a str,
    /// What it types, if anything.
    pub types: Option<&'a str>,
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
}

/// What a key press asks of the field's owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Not a key for a text field.
    Nothing,
    /// The field took it.
    Done,
    Paste,
    /// Copy the whole text (it is all selected).
    Copy,
    Submit,
}

impl Field {
    pub(crate) fn new(text: &str, keep: fn(char) -> bool, max: usize) -> Self {
        let mut f = Self::default();
        f.insert(text, keep, max);
        f
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The caret's place, in characters.
    pub(crate) fn caret(&self) -> usize {
        self.caret
    }

    pub(crate) fn all(&self) -> bool {
        self.all && !self.text.is_empty()
    }

    /// Types `s` at the caret: only what `keep` allows, up to `max`
    /// characters in the field.
    pub(crate) fn insert(&mut self, s: &str, keep: fn(char) -> bool, max: usize) {
        if self.all() {
            self.text.clear();
            self.caret = 0;
        }
        self.all = false;
        for c in s.chars().filter(|c| c.is_ascii_graphic() && keep(*c)) {
            if self.text.len() >= max {
                break;
            }
            self.text.insert(self.caret, c);
            self.caret += 1;
        }
    }

    /// Handles a key press.
    pub(crate) fn press(&mut self, p: Press<'_>, keep: fn(char) -> bool, max: usize) -> Asked {
        // AltGr is Ctrl+Alt on Windows, and types characters such as `[`.
        let command = p.control && !p.alt;
        let all = self.all();
        match p.key {
            "enter" => return Asked::Submit,
            "a" if command => {
                self.all = true;
                self.caret = self.text.len();
            }
            "v" if command => return Asked::Paste,
            "insert" if p.shift => return Asked::Paste,
            "c" if command => return if all { Asked::Copy } else { Asked::Done },
            "left" | "home" | "right" | "end" => {
                self.all = false;
                self.caret = match p.key {
                    "home" => 0,
                    "left" if all => 0,
                    "left" => self.caret.saturating_sub(1),
                    "right" if !all => (self.caret + 1).min(self.text.len()),
                    _ => self.text.len(),
                };
            }
            "backspace" | "delete" => {
                self.all = false;
                if all {
                    self.text.clear();
                    self.caret = 0;
                } else if p.key == "delete" {
                    if self.caret < self.text.len() {
                        self.text.remove(self.caret);
                    }
                } else if self.caret > 0 {
                    self.caret -= 1;
                    self.text.remove(self.caret);
                }
            }
            _ => match p.types {
                Some(s) if !command => self.insert(s, keep, max),
                _ => return Asked::Nothing,
            },
        }
        Asked::Done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn any(_: char) -> bool {
        true
    }

    fn key(key: &str) -> Press<'_> {
        Press {
            key,
            ..Press::default()
        }
    }

    fn types(f: &mut Field, s: &str) {
        for c in s.chars() {
            let c = c.to_string();
            let p = Press {
                key: &c,
                types: Some(&c),
                ..Press::default()
            };
            assert_eq!(f.press(p, any, 12), Asked::Done);
        }
    }

    #[test]
    fn typing_moving_and_deleting() {
        let mut f = Field::default();
        types(&mut f, "abd");
        f.press(key("left"), any, 12);
        types(&mut f, "c");
        assert_eq!((f.text(), f.caret()), ("abcd", 3));
        f.press(key("backspace"), any, 12);
        f.press(key("delete"), any, 12);
        assert_eq!((f.text(), f.caret()), ("ab", 2));
        f.press(key("home"), any, 12);
        f.press(key("backspace"), any, 12);
        assert_eq!((f.text(), f.caret()), ("ab", 0));
    }

    #[test]
    fn only_allowed_characters_up_to_the_limit() {
        let f = Field::new("a b\u{e9}-c\n123456789", |c| c.is_ascii_alphanumeric(), 5);
        assert_eq!(f.text(), "abc12");
    }

    #[test]
    fn select_all_replaces_copies_and_pastes() {
        let ctrl = |key| Press {
            key,
            control: true,
            ..Press::default()
        };
        let mut f = Field::new("old", any, 12);
        assert_eq!(f.press(ctrl("c"), any, 12), Asked::Done);
        f.press(ctrl("a"), any, 12);
        assert!(f.all());
        assert_eq!(f.press(ctrl("c"), any, 12), Asked::Copy);
        types(&mut f, "n");
        assert_eq!(f.text(), "n");
        assert_eq!(f.press(ctrl("v"), any, 12), Asked::Paste);
        assert_eq!(f.press(key("enter"), any, 12), Asked::Submit);
        // Ctrl+S types nothing; AltGr does.
        let s = Press {
            types: Some("s"),
            ..ctrl("s")
        };
        assert_eq!(f.press(s, any, 12), Asked::Nothing);
        let bracket = Press {
            types: Some("["),
            alt: true,
            ..ctrl("8")
        };
        assert_eq!(f.press(bracket, any, 12), Asked::Done);
        assert_eq!(f.text(), "n[");
    }
}
