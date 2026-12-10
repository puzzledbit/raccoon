use std::path::Path;

use ratatui::style::{Color, Modifier, Style};
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub gui: Gui,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Gui {
    pub color_scheme: Option<String>,
    pub theme: Overrides,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
#[allow(
    clippy::struct_field_names,
    reason = "field names match the documented YAML keys"
)]
pub struct Overrides {
    pub foreground_color: Option<Attributes>,
    pub background_color: Option<Attributes>,
    pub active_border_color: Option<Attributes>,
    pub inactive_border_color: Option<Attributes>,
    pub options_text_color: Option<Attributes>,
    pub selected_line_fg_color: Option<Attributes>,
    pub selected_line_bg_color: Option<Attributes>,
    pub safe_color: Option<Attributes>,
    pub caution_color: Option<Attributes>,
    pub review_color: Option<Attributes>,
    pub danger_color: Option<Attributes>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Attributes {
    color: Option<Color>,
    modifiers: Modifier,
}

impl Attributes {
    pub fn foreground(self) -> Style {
        Style {
            fg: self.color,
            ..Style::new()
        }
        .add_modifier(self.modifiers)
    }

    pub fn background(self) -> Style {
        Style {
            bg: self.color,
            ..Style::new()
        }
        .add_modifier(self.modifiers)
    }
}

impl<'de> Deserialize<'de> for Attributes {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let tokens = Vec::<String>::deserialize(de)?;
        if tokens.is_empty() {
            return Err(D::Error::custom("a style needs at least one attribute"));
        }
        let mut style = Self::default();
        for token in tokens {
            let modifier = match token.as_str() {
                "bold" => Modifier::BOLD,
                "dim" => Modifier::DIM,
                "reverse" => Modifier::REVERSED,
                "underline" => Modifier::UNDERLINED,
                "italic" => Modifier::ITALIC,
                "strikethrough" => Modifier::CROSSED_OUT,
                _ => {
                    let color = if token == "default" {
                        Color::Reset
                    } else {
                        token.parse().map_err(|_| {
                            D::Error::custom(format!("invalid style attribute {token:?}"))
                        })?
                    };
                    if style.color.replace(color).is_some() {
                        return Err(D::Error::custom("a style can specify only one color"));
                    }
                    continue;
                }
            };
            style.modifiers |= modifier;
        }
        Ok(style)
    }
}

pub fn load(config_dir: &Path) -> Result<Config, String> {
    let path = config_dir.join("config.yaml");
    let data = match raccoon_core::util::read_regular_bounded(&path, 64 * 1024) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(error) => return Err(format!("config.yaml: {error}")),
    };
    serde_saphyr::from_slice::<Option<Config>>(&data)
        .map(Option::unwrap_or_default)
        .map_err(|error| format!("config.yaml: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_yaml_style_lists_and_rejects_bad_attributes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path()).unwrap().gui.color_scheme.is_none());
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "gui:\n  colorScheme: dracula\n  theme:\n    activeBorderColor: ['#abcdef', bold]\n",
        )
        .unwrap();
        let gui = load(dir.path()).unwrap().gui;
        assert_eq!(gui.color_scheme.as_deref(), Some("dracula"));
        assert_eq!(
            gui.theme.active_border_color.unwrap().foreground(),
            Style::new()
                .fg(Color::Rgb(171, 205, 239))
                .add_modifier(Modifier::BOLD)
        );
        for invalid in [
            "activeBorderColor: [red, green]",
            "activeBorderColor: [bogus]",
            "misspelledColor: [red]",
        ] {
            std::fs::write(&path, format!("gui:\n  theme:\n    {invalid}\n")).unwrap();
            assert!(load(dir.path()).is_err());
        }
    }
}
