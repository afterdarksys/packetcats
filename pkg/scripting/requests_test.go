package scripting

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"go.starlark.net/starlark"
)

func TestRequestGenerators(t *testing.T) {
	for _, method := range []string{"GET", "POST", "PUT"} {
		value, err := starlark.Eval(&starlark.Thread{}, "test.star", `http.request(method, "https://example.test/path", data="hello", headers={"X-Test":"yes"})`, starlark.StringDict{"http": HTTPModule(), "method": starlark.String(method)})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(string(value.(starlark.Bytes)))))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil || req.Method != method || req.Host != "example.test" || req.Header.Get("X-Test") != "yes" || string(body) != "hello" {
			t.Fatalf("%s: %v %q %v", method, req, body, err)
		}
	}
	for _, kind := range []string{"A", "AAAA", "MX", "TXT", "ANY"} {
		value, err := starlark.Eval(&starlark.Thread{}, "test.star", `dns.question("example.test", type=kind)`, starlark.StringDict{"dns": DNSModule(), "kind": starlark.String(kind)})
		if err != nil {
			t.Fatal(err)
		}
		var msg dns.Msg
		if err := msg.Unpack([]byte(value.(starlark.Bytes))); err != nil {
			t.Fatal(err)
		}
		if msg.Response || len(msg.Question) != 1 || msg.Question[0].Name != "example.test." || msg.Question[0].Qtype != dns.StringToType[kind] {
			t.Fatal(msg.String())
		}
	}
}
