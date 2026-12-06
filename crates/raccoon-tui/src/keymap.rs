use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const ACTIONS: [(&str, char); 6] = [
    ("up", 'k'),
    ("down", 'j'),
    ("refresh", 'r'),
    ("filter", '/'),
    ("sort", 'o'),
    ("details", 'i'),
];

#[derive(Debug, Default)]
pub struct Keymap([Option<char>; ACTIONS.len()]);

impl Keymap {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut map = Self::default();
        for binding in input
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let (name, value) = binding.split_once('=').ok_or("expected action=key")?;
            let index = ACTIONS
                .iter()
                .position(|(action, _)| *action == name.trim())
                .ok_or_else(|| format!("unknown action {:?}", name.trim()))?;
            let mut chars = value.trim().chars();
            let key = chars
                .next()
                .filter(|ch| "-=[];.'".contains(*ch))
                .ok_or("use one of - = [ ] ; . ' for an override")?;
            if chars.next().is_some() {
                return Err("expected a single key".to_owned());
            }
            if map.0[index].is_some() || map.0.contains(&Some(key)) {
                return Err(format!("duplicate action or binding for {:?}", name.trim()));
            }
            map.0[index] = Some(key);
        }
        Ok(map)
    }

    pub fn label(&self, default: char) -> char {
        ACTIONS
            .iter()
            .zip(self.0)
            .find_map(|((_, original), custom)| (*original == default).then_some(custom).flatten())
            .unwrap_or(default)
    }

    pub fn translate(&self, mut event: KeyEvent) -> Option<KeyEvent> {
        let KeyCode::Char(pressed) = event.code else {
            return Some(event);
        };
        if event.modifiers != KeyModifiers::NONE {
            return Some(event);
        }
        for ((_, original), custom) in ACTIONS.iter().zip(self.0) {
            if custom == Some(pressed) {
                event.code = KeyCode::Char(*original);
                return Some(event);
            }
            if custom.is_some() && pressed == *original {
                return None;
            }
        }
        Some(event)
    }

    pub fn label_text(&self, keys: &str) -> String {
        keys.split(' ')
            .map(|word| match word {
                "j/k" => format!("{}/{}", self.label('j'), self.label('k')),
                "/" | "r" | "o" | "i" => self
                    .label(word.chars().next().unwrap_or_default())
                    .to_string(),
                _ => word.to_owned(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_and_labels_custom_bindings() {
        let map = Keymap::parse("up=[,down=],filter=;").unwrap();
        let press = |ch| KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE);
        assert_eq!(map.translate(press('[')), Some(press('k')));
        assert_eq!(map.translate(press('k')), None);
        assert_eq!(map.translate(press('y')), Some(press('y')));
        assert_eq!(map.label_text("j/k ↑/↓"), "]/[ ↑/↓");
        assert_eq!(map.label_text("/  Esc"), ";  Esc");
    }

    #[test]
    fn rejects_duplicate_reserved_and_invalid_bindings() {
        for invalid in [
            "up=[,down=[",
            "up=[,up=]",
            "refresh=y",
            "quit=.",
            "filter=Esc",
        ] {
            assert!(Keymap::parse(invalid).is_err(), "{invalid}");
        }
    }
}
