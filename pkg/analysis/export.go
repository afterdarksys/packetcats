package analysis

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

func (r Report) Write(w io.Writer, format string) error {
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(r)
	case "yaml":
		return yaml.NewEncoder(w).Encode(r)
	case "toml":
		return toml.NewEncoder(w).Encode(r)
	case "timeline":
		return r.timeline(w)
	case "csv", "markdown":
	default:
		return fmt.Errorf("unknown report format %q", format)
	}
	columns := []string{"frame", "time", "bytes", "protocol", "src", "dst"}
	for _, key := range strings.Fields("link vlan decode_error truncated ttl hops ttl_warning udp_stream echo echo_id seq rtt missing_before order duplicate_of headers") {
		for _, row := range r.Packets {
			if row[key] != "" {
				columns = append(columns, key)
				break
			}
		}
	}
	writer := csv.NewWriter(w)
	emit := func(fields []string) error {
		if format == "csv" {
			return writer.Write(fields)
		}
		for i, field := range fields {
			fields[i] = strings.NewReplacer("|", "\\|", "\n", "<br>").Replace(field)
		}
		_, err := fmt.Fprintln(w, "| "+strings.Join(fields, " | ")+" |")
		return err
	}
	if err := emit(columns); err != nil {
		return err
	}
	if format == "markdown" {
		if _, err := fmt.Fprintln(w, "|"+strings.Repeat("---|", len(columns))); err != nil {
			return err
		}
	}
	for _, row := range r.Packets {
		fields := make([]string, len(columns))
		for i, key := range columns {
			fields[i] = row[key]
		}
		if err := emit(fields); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

// Plot up to 48 equal time buckets, including empty intervals.
func (r Report) timeline(w io.Writer) error {
	if len(r.Packets) == 0 {
		_, err := fmt.Fprintln(w, "No packets")
		return err
	}
	times := make([]time.Time, len(r.Packets))
	var first, last time.Time
	for i, row := range r.Packets {
		t, err := time.Parse(time.RFC3339Nano, row["time"])
		if err != nil {
			return err
		}
		times[i] = t
		if i == 0 || t.Before(first) {
			first = t
		}
		if i == 0 || t.After(last) {
			last = t
		}
	}
	width := last.Sub(first)/48 + 1
	counts := make([]int, last.Sub(first)/width+1)
	peak := 0
	for _, t := range times {
		i := t.Sub(first) / width
		counts[i]++
		peak = max(peak, counts[i])
	}
	if _, err := fmt.Fprintf(w, "From %s, %s per row\n", first.Format(time.RFC3339Nano), width); err != nil {
		return err
	}
	for i, count := range counts {
		bar := strings.Repeat("#", (count*min(peak, 40)+peak-1)/peak)
		if _, err := fmt.Fprintf(w, "+%-14s %6d |%s\n", time.Duration(i)*width, count, bar); err != nil {
			return err
		}
	}
	return nil
}
