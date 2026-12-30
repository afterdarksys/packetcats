package analysis

import (
	"github.com/afterdarksys/packetcats/pkg/analysis"
	"github.com/afterdarksys/packetcats/pkg/capture"
)

type Report = analysis.Report

// Analyze reads matching frames through libpcap.
func Analyze(path, filter string, initialTTL int, headers bool) (Report, error) {
	a, err := analysis.New(initialTTL, headers)
	if err != nil {
		return Report{}, err
	}
	if err := capture.Read(path, filter, a.Add); err != nil {
		return Report{}, err
	}
	return a.Finish(), nil
}
