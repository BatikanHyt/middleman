// Pause is a proxy that stops the requests to one host until you decide what
// happens to them. It puts each into the file paused.txt, where you can edit it.
// Try it with
//
//	go run ./examples/pause example.com
//	curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com/
//
// The first run creates ca.pem and ca.key, as in the intercept example.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/batikanhyt/middleman/ca"
	"github.com/batikanhyt/middleman/httpproxy"
	"github.com/batikanhyt/middleman/message"
)

const (
	file    = "paused.txt"
	maxBody = 10 << 20
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: pause HOST")
	}
	authority, err := ca.LoadOrCreate("ca.pem", "ca.key")
	if err != nil {
		log.Fatal(err)
	}
	p := httpproxy.New(httpproxy.Config{CA: authority})
	p.Use(&pauser{host: strings.TrimSuffix(os.Args[1], "."), input: readLines()})
	log.Println("listening on 127.0.0.1:8080")
	log.Fatal(p.ListenAndServe("127.0.0.1:8080"))
}

type pauser struct {
	host  string
	input <-chan string
	mu    sync.Mutex // one paused request at a time
}

// Register implements httpproxy.Plugin.
func (p *pauser) Register(proxy *httpproxy.Proxy) { proxy.OnRequest(p.pause) }

func (p *pauser) pause(ex *httpproxy.Exchange) error {
	// Clients may use capital letters and a final dot for the same host.
	if !strings.EqualFold(strings.TrimSuffix(ex.Request.URL.Hostname(), "."), p.host) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	before, err := format(ex.Request)
	if err != nil {
		return err
	}
	// Requests can contain passwords, so nobody else may read the file.
	if err := os.WriteFile(file, before, 0o600); err != nil {
		return err
	}
	defer os.Remove(file)

	for {
		fmt.Printf("\n%s %s\nEdit %s if you like. Enter sends it, d drops it: ", ex.Request.Method, ex.Request.URL, file)
		answer, err := p.ask(ex.Context())
		if err != nil {
			return err
		}
		if answer == "d" {
			ex.Response = message.NewResponse(403, "dropped\n")
			return nil
		}
		after, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if bytes.Equal(before, after) {
			return nil // sent on byte for byte
		}
		if err := apply(ex.Request, after); err == nil {
			return nil
		}
		fmt.Println("The first line is not a request line.")
	}
}

// ask waits for a line of input, unless the client leaves first.
func (p *pauser) ask(ctx context.Context) (string, error) {
	select {
	case line, open := <-p.input:
		if !open {
			return "", errors.New("no more input")
		}
		return line, nil
	case <-ctx.Done():
		fmt.Println("the client has left")
		return "", ctx.Err()
	}
}

// format returns a request as text for an editor. It ends with an additional line
// break, because many editors add one if it is missing.
func format(r *message.Request) ([]byte, error) {
	body, err := r.ReadBody(maxBody)
	if err != nil {
		return nil, err
	}
	head, err := r.AppendHead(nil, true)
	if err != nil {
		return nil, err
	}
	text := bytes.ReplaceAll(head, []byte("\r\n"), []byte("\n"))
	return append(append(text, body...), '\n'), nil
}

// emptyLine ends the head. Editors on Windows may write \r\n.
var emptyLine = regexp.MustCompile(`\r?\n\r?\n`)

// apply changes r to what the edited text says. The text does not decide which
// server gets the request: that is still r.URL.Host.
func apply(r *message.Request, text []byte) error {
	head, body := text, []byte(nil)
	if end := emptyLine.FindIndex(text); end != nil {
		head, body = text[:end[0]], text[end[1]:]
	}
	var lines strings.Builder
	for line := range strings.Lines(string(head)) {
		lines.WriteString(strings.TrimRight(line, "\r\n") + "\r\n")
	}
	edited, err := message.ParseRequest(lines.String() + "\r\n")
	if err != nil {
		return err
	}
	r.Method = edited.Method
	r.URL.Path, r.URL.RawPath, r.URL.RawQuery = edited.URL.Path, edited.URL.RawPath, edited.URL.RawQuery
	r.Header = edited.Header

	old, err := r.ReadBody(maxBody)
	if err != nil {
		return err
	}
	body = bytes.TrimSuffix(bytes.TrimSuffix(body, []byte("\n")), []byte("\r"))
	if !bytes.Equal(old, body) {
		r.SetBody(body) // also corrects Content-Length
	}
	return nil
}

func readLines() <-chan string {
	lines := make(chan string)
	go func() {
		defer close(lines)
		for input := bufio.NewScanner(os.Stdin); input.Scan(); {
			select {
			case lines <- strings.TrimSpace(input.Text()):
			default: // typed while no request was paused
			}
		}
	}()
	return lines
}
