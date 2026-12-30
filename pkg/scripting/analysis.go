package scripting

import (
	"fmt"
	"math"
	"strings"

	"go.starlark.net/starlark"
)

func packetEntropy(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var data starlark.Bytes
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "data", &data); err != nil {
		return nil, err
	}
	var counts [256]int
	for i := 0; i < len(data); i++ {
		counts[data[i]]++
	}
	var entropy float64
	for _, count := range counts {
		if count > 0 {
			p := float64(count) / float64(len(data))
			entropy -= p * math.Log2(p)
		}
	}
	return starlark.Float(entropy), nil
}

func packetDiff(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var left, right starlark.Bytes
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "left", &left, "right", &right); err != nil {
		return nil, err
	}
	at := func(data starlark.Bytes, i int) string {
		if i >= len(data) {
			return "--"
		}
		return fmt.Sprintf("%02x", data[i])
	}
	var diff strings.Builder
	for i := 0; i < max(len(left), len(right)); i++ {
		if i < len(left) && i < len(right) && left[i] == right[i] {
			continue
		}
		if diff.Len() > 0 {
			diff.WriteByte('\n')
		}
		fmt.Fprintf(&diff, "%08x  %s -> %s", i, at(left, i), at(right, i))
	}
	return starlark.String(diff.String()), nil
}
