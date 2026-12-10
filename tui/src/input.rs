//! Reusable interactive input primitives: cursor-aware text editing and
//! filterable keyboard pickers.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Single-line UTF-8 text input with real cursor movement and standard Unix
/// line-editing shortcuts (`Ctrl-a`, `Ctrl-e`, `Ctrl-u`, `Ctrl-w`, `Home`,
/// `End`, `Left`, `Right`, `Backspace`, `Delete`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputField {
    pub value: String,
    /// Character (not byte) offset of the cursor in `0..=chars().count()`.
    pub cursor: usize,
}

impl InputField {
    pub fn new(initial: impl Into<String>) -> Self {
        let value = initial.into();
        let cursor = value.chars().count();
        InputField { value, cursor }
    }

    pub fn text(&self) -> &str {
        &self.value
    }

    fn byte_index(&self, char_pos: usize) -> usize {
        self.value
            .char_indices()
            .nth(char_pos)
            .map(|(byte, _)| byte)
            .unwrap_or(self.value.len())
    }

    pub fn insert(&mut self, ch: char) {
        let idx = self.byte_index(self.cursor);
        self.value.insert(idx, ch);
        self.cursor += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let end = self.byte_index(self.cursor);
        let start = self.byte_index(self.cursor - 1);
        self.value.replace_range(start..end, "");
        self.cursor -= 1;
    }

    pub fn delete(&mut self) {
        let len = self.value.chars().count();
        if self.cursor >= len {
            return;
        }
        let start = self.byte_index(self.cursor);
        let end = self.byte_index(self.cursor + 1);
        self.value.replace_range(start..end, "");
    }

    pub fn clear_before_cursor(&mut self) {
        let end = self.byte_index(self.cursor);
        self.value.replace_range(0..end, "");
        self.cursor = 0;
    }

    pub fn delete_word(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let chars: Vec<char> = self.value.chars().collect();
        let mut pos = self.cursor;
        while pos > 0 && chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        while pos > 0 && !chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        let start = self.byte_index(pos);
        let end = self.byte_index(self.cursor);
        self.value.replace_range(start..end, "");
        self.cursor = pos;
    }

    /// Split into `(before_cursor, char_under_cursor_or_none, after_cursor)` for rendering.
    pub fn split_for_render(&self) -> (&str, Option<char>, &str) {
        let byte = self.byte_index(self.cursor);
        let before = &self.value[..byte];
        let rest = &self.value[byte..];
        let mut chars = rest.chars();
        match chars.next() {
            Some(ch) => (before, Some(ch), chars.as_str()),
            None => (before, None, ""),
        }
    }

    /// Handle one key event. Returns `true` if the field consumed or mutated state.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('a') if ctrl => {
                self.cursor = 0;
                true
            }
            KeyCode::Char('e') if ctrl => {
                self.cursor = self.value.chars().count();
                true
            }
            KeyCode::Char('u') if ctrl => {
                self.clear_before_cursor();
                true
            }
            KeyCode::Char('w') if ctrl => {
                self.delete_word();
                true
            }
            KeyCode::Home => {
                self.cursor = 0;
                true
            }
            KeyCode::End => {
                self.cursor = self.value.chars().count();
                true
            }
            KeyCode::Left => {
                self.cursor = self.cursor.saturating_sub(1);
                true
            }
            KeyCode::Right => {
                let len = self.value.chars().count();
                self.cursor = (self.cursor + 1).min(len);
                true
            }
            KeyCode::Backspace => {
                self.backspace();
                true
            }
            KeyCode::Delete => {
                self.delete();
                true
            }
            KeyCode::Char(ch) if !ctrl => {
                self.insert(ch);
                true
            }
            _ => false,
        }
    }
}

/// One selectable option inside an interactive `Overlay::Picker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerOption {
    pub value: String,
    pub label: String,
    pub detail: String,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct PickerState {
    pub title: String,
    pub subtitle: String,
    pub query: InputField,
    pub options: Vec<PickerOption>,
    pub index: usize,
}

impl PickerState {
    pub fn new(
        title: impl Into<String>,
        subtitle: impl Into<String>,
        options: Vec<PickerOption>,
    ) -> Self {
        PickerState {
            title: title.into(),
            subtitle: subtitle.into(),
            query: InputField::default(),
            options,
            index: 0,
        }
    }

    pub fn filtered(&self) -> Vec<&PickerOption> {
        let needle = self.query.text().trim().to_lowercase();
        self.options
            .iter()
            .filter(|opt| {
                needle.is_empty()
                    || opt.label.to_lowercase().contains(&needle)
                    || opt.detail.to_lowercase().contains(&needle)
                    || opt.value.to_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn selected(&self) -> Option<PickerOption> {
        let items = self.filtered();
        items
            .get(self.index)
            .or_else(|| items.first())
            .map(|item| (*item).clone())
    }

    pub fn clamp(&mut self) {
        let len = self.filtered().len();
        if len == 0 {
            self.index = 0;
        } else {
            self.index = self.index.min(len - 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(ch: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
    }

    #[test]
    fn cursor_movement_and_insertion_work() {
        let mut field = InputField::new("hello");
        field.handle_key(key(KeyCode::Left));
        field.handle_key(key(KeyCode::Left));
        field.handle_key(key(KeyCode::Char('X')));
        assert_eq!(field.text(), "helXlo");
        field.handle_key(key(KeyCode::Home));
        field.handle_key(key(KeyCode::Delete));
        assert_eq!(field.text(), "elXlo");
        field.handle_key(key(KeyCode::End));
        field.handle_key(key(KeyCode::Backspace));
        assert_eq!(field.text(), "elXl");
    }

    #[test]
    fn ctrl_u_and_ctrl_w_edit_quickly() {
        let mut field = InputField::new("one two three");
        field.handle_key(ctrl('w'));
        assert_eq!(field.text(), "one two ");
        field.handle_key(ctrl('u'));
        assert_eq!(field.text(), "");
    }

    #[test]
    fn picker_filters_and_selects() {
        let mut picker = PickerState::new(
            "move 4001",
            "choose a replacement",
            vec![
                PickerOption {
                    value: "vl-a".into(),
                    label: "vl-a".into(),
                    detail: "premium 190ms".into(),
                    force: false,
                },
                PickerOption {
                    value: "ss-b".into(),
                    label: "ss-b".into(),
                    detail: "ss 280ms".into(),
                    force: true,
                },
            ],
        );
        picker.query = InputField::new("ss-");
        assert_eq!(picker.filtered().len(), 1);
        assert_eq!(picker.selected().unwrap().value, "ss-b");
    }
}
