package plugins

// noNewPrivs tells whether plugin processes start with the no_new_privs bit (on by default, Linux only)
func (m *Manager) noNewPrivs() bool {
	return m == nil || m.Options == nil || !m.Options.AllowNewPrivs
}
