package prompt

import (
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// openSelect is a select field whose open options (Option.Open) stay in the
// list whatever is typed: their labels carry the text, so that the filter,
// which looks for it in the labels, finds them.
type openSelect struct {
	*huh.Select[string]
	// options are the ones the field holds: it lists the labels set here.
	options []huh.Option[string]
	// open maps the index of an open option to its label without a text.
	open map[int]string
	// typed is a copy of the filter input, which the field keeps to itself.
	typed textinput.Model
}

func newOpenSelect(title string, opts []Option, options []huh.Option[string], value *string, cols, termRows int) *openSelect {
	s := &openSelect{Select: selectField(title, options, value, cols, termRows), options: options, open: map[int]string{}, typed: textinput.New()}
	for i, o := range opts {
		if o.Open {
			s.open[i] = options[i].Key
		}
	}
	s.typed.Focus()
	return s
}

// text is what is typed in the filter input, or applied from it, as a value
// the list does not have: "" when it is the beginning of the label of an
// open option, typed to find that option ("anoth" for "Another name...").
// Fewer than three letters are a value, such as the name "a" of a record.
func (s *openSelect) text() string {
	text := strings.TrimSpace(s.typed.Value())
	if len(text) < 3 {
		return text
	}
	for _, label := range s.open {
		if strings.HasPrefix(strings.ToLower(label), strings.ToLower(text)) {
			return ""
		}
	}
	return text
}

// isOpen reports whether value is the one of an open option.
func (s *openSelect) isOpen(value string) bool {
	for i := range s.open {
		if s.options[i].Value == value {
			return true
		}
	}
	return false
}

func (s *openSelect) relabel() {
	for i, label := range s.open {
		if s.text() != "" {
			label = strings.TrimSuffix(label, "...") + ": " + s.typed.Value()
		}
		s.options[i].Key = label
	}
}

// Update labels the open options for the text the key leads to before the
// field looks for it.
func (s *openSelect) Update(msg tea.Msg) (huh.Model, tea.Cmd) {
	if len(s.open) == 0 {
		return s.Select.Update(msg)
	}
	if s.GetFiltering() {
		s.typed, _ = s.typed.Update(msg)
		s.relabel()
	}
	_, cmd := s.Select.Update(msg)
	if !s.GetFiltering() && !filterApplied(s.Select, keyMap()) {
		s.typed.SetValue("")
		s.relabel()
	}
	return s, cmd
}

// proposedInput is an input field whose default is a proposal: it is shown
// as selected text is, and the first character typed (or pasted) replaces
// it, as in a form of a browser. A key that moves the cursor or deletes
// starts to edit it instead. Without this, a new value typed over an old
// one was added to its end.
type proposedInput struct {
	*huh.Input
	value *string
	// untouched is set until a key other than Enter arrives.
	untouched bool
}

func (i *proposedInput) Update(msg tea.Msg) (huh.Model, tea.Cmd) {
	if i.untouched {
		switch m := msg.(type) {
		case tea.PasteMsg:
			i.replace()
		case tea.KeyPressMsg:
			switch {
			case m.Text != "":
				i.replace()
			case m.String() != "enter":
				i.untouched = false
			}
		}
	}
	_, cmd := i.Input.Update(msg)
	return i, cmd
}

// replace empties the input for the text that follows.
func (i *proposedInput) replace() {
	i.untouched = false
	*i.value = ""
	i.Value(i.value)
}

// KeyBinds says what typing does while the proposal is untouched.
func (i *proposedInput) KeyBinds() []key.Binding {
	binds := i.Input.KeyBinds()
	if i.untouched {
		binds = append(binds,
			key.NewBinding(key.WithKeys("type"), key.WithHelp("type", "to replace")),
			key.NewBinding(key.WithKeys("left"), key.WithHelp("←/→", "edit")))
	}
	return binds
}

// WithTheme shows the untouched proposal as selected.
func (i *proposedInput) WithTheme(theme huh.Theme) huh.Field {
	if theme == nil {
		return i
	}
	i.Input.WithTheme(huh.ThemeFunc(func(isDark bool) *huh.Styles {
		s := theme.Theme(isDark)
		if i.untouched {
			s.Focused.TextInput.Text = s.Focused.TextInput.Text.Reverse(true)
		}
		return s
	}))
	return i
}
