package httpproxy

import "time"

// Plugin is a group of hooks that belong together. Anyone can write one in a
// module of their own. If a plugin needs settings or a database, its caller
// passes them when creating it.
type Plugin interface {
	// Register adds the hooks of the plugin to p. Requests run in parallel, so
	// the hooks must protect the data that they share.
	Register(p *Proxy)
}

// PluginSettings says how the proxy treats a plugin. The zero value is what Use
// does.
type PluginSettings struct {
	// ContinueOnFailure lets traffic go on without the plugin when one of its
	// hooks panics or returns an error. What the hook changed is undone, and the
	// failure is logged. By default, that exchange fails and the client gets 502.
	//
	// Do not set it for a plugin that protects something: when it fails,
	// everything passes. Such a plugin cannot refuse a client or a request with
	// an error either, only with Exchange.Response or Reject.
	//
	// If a hook gives a message a Body of its own and that fails later, the
	// exchange fails.
	ContinueOnFailure bool

	// Timeout is how long a hook that gets an Exchange may take. After that,
	// Exchange.Context is cancelled, and when the hook returns, it counts as
	// failed. A hook that ignores its context cannot be stopped and still holds
	// the exchange up. With a Timeout, the context also ends when the hook
	// returns. Zero means no limit, so that a hook can wait for a person.
	Timeout time.Duration

	// SkipAfter skips a hook that has failed this many times in a row, so that
	// traffic does not wait for a database that is gone, for example. After the
	// time SkipFor the hook is called once: if it works, it is back, and
	// otherwise it is skipped again. Each hook of the plugin counts on its own.
	// If clients can make the hook fail, they can have it skipped for everyone.
	// It only matters with ContinueOnFailure. Zero means never.
	SkipAfter int
	SkipFor   time.Duration // default 30 s

	// MaxBodyCopy is how many bytes of a body are kept while a hook reads it, to
	// undo that. If the hook has read more and fails, the exchange fails. It only
	// matters with ContinueOnFailure. Zero means 8 MB, and a negative value means
	// no limit.
	MaxBodyCopy int
}

const (
	defaultBodyCopy = 8 << 20
	defaultSkip     = 30 * time.Second
)

// Use adds plugins. Call it before Serve. Their hooks run in the order of the
// plugins, after the hooks that p already has.
//
// A plugin can read and change all traffic that the proxy sees, passwords
// included. Only use plugins that you trust.
func (p *Proxy) Use(plugins ...Plugin) { p.UseWith(PluginSettings{}, plugins...) }

// UseWith is like Use, with settings for these plugins.
func (p *Proxy) UseWith(settings PluginSettings, plugins ...Plugin) {
	for _, plugin := range plugins {
		before := p.hooks
		plugin.Register(p)
		if settings.Timeout > 0 {
			p.limitHooks(before, plugin, settings.Timeout)
		}
		if settings.ContinueOnFailure {
			p.guardHooks(before, plugin, settings)
		}
	}
}
