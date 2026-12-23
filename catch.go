package middleman

import (
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
)

type panicError struct {
	value any
	stack []byte
}

func (e *panicError) Error() string { return fmt.Sprintf("middleman: panic: %v", e.value) }

// catch runs code of the user. A panic becomes an error, so that a bug in a hook
// fails one exchange and not the whole program.
func catch(f func() error) (err error) {
	defer func() {
		if value := recover(); value != nil {
			err = &panicError{value, debug.Stack()}
		}
	}()
	return f()
}

// catch also logs the panic. Without a Config.Logger it uses the default one,
// because nobody would find the bug otherwise.
func (p *Proxy) catch(f func() error) error {
	err := catch(f)
	if caught, ok := errors.AsType[*panicError](err); ok {
		log := p.config.Logger
		if log == nil {
			log = slog.Default()
		}
		log.Error("middleman: panic", "value", caught.value, "stack", string(caught.stack))
	}
	return err
}
