package analysis

import "testing"

func TestLatePacketsCloseGap(t *testing.T) {
	s := sequence{seen: map[int]bool{}}
	gapRow := Row{}
	s.add(Row{}, 1)
	s.add(gapRow, 4)
	s.add(Row{}, 3)
	s.add(Row{}, 2)
	s.finish()
	if gapRow["missing_before"] != "" {
		t.Fatal(gapRow)
	}
}
