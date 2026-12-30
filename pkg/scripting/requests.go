package scripting

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"

	"github.com/miekg/dns"
	"go.starlark.net/starlark"
)

// Build wire bytes without contacting a server or resolver.
func httpRequest(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var method, url, data string
	var headers *starlark.Dict
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "method", &method, "url", &url, "data?", &data, "headers?", &headers); err != nil {
		return nil, err
	}
	method = strings.ToUpper(method)
	switch method {
	case "GET", "POST", "PUT":
	default:
		return nil, fmt.Errorf("expected GET, POST or PUT")
	}
	req, err := http.NewRequest(method, url, strings.NewReader(data))
	if err != nil {
		return nil, err
	}
	if req.Host == "" {
		return nil, fmt.Errorf("expected absolute URL with host")
	}
	if headers != nil {
		for _, entry := range headers.Items() {
			k, ok := starlark.AsString(entry[0])
			v, valid := starlark.AsString(entry[1])
			if !ok || !valid {
				return nil, fmt.Errorf("expected string header names and values")
			}
			if strings.EqualFold(k, "Host") {
				req.Host = v
			} else {
				req.Header.Set(k, v)
			}
		}
	}
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		return nil, err
	}
	return starlark.Bytes(buf.Bytes()), nil
}

func dnsQuestion(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var domain string
	kind := "A"
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "domain", &domain, "type?", &kind); err != nil {
		return nil, err
	}
	qtype, ok := dns.StringToType[strings.ToUpper(kind)]
	if !ok {
		return nil, fmt.Errorf("unknown DNS type %q", kind)
	}
	if _, valid := dns.IsDomainName(domain); !valid || domain == "" {
		return nil, fmt.Errorf("invalid DNS name %q", domain)
	}
	msg := new(dns.Msg).SetQuestion(dns.Fqdn(domain), qtype)
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(wire), nil
}
