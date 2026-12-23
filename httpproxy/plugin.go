package httpproxy

// Plugin is a group of hooks that belong together. Anyone can write one in a
// module of their own. If a plugin needs settings or a database, its caller
// passes them when creating it.
type Plugin interface {
	// Register adds the hooks of the plugin to p. Requests run in parallel, so
	// the hooks must protect the data that they share.
	Register(p *Proxy)
}

// Use adds plugins. Call it before Serve. Their hooks run in the order of the
// plugins, after the hooks that p already has.
//
// A plugin can read and change all traffic that the proxy sees, passwords
// included. Only use plugins that you trust.
func (p *Proxy) Use(plugins ...Plugin) {
	for _, plugin := range plugins {
		plugin.Register(p)
	}
}
