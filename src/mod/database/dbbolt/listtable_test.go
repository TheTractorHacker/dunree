package dbbolt_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/database/dbbolt"
)

// ListTable hands out rows that stay valid after the transaction: a later write that grows (remaps) the file must not
// change them or crash the reader (it used to return slices that point into the memory-mapped file).
func TestListTableRowsSurviveRemap(t *testing.T) {
	db, err := dbbolt.NewBoltDatabase(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.NewTable("hist"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := db.Write("hist", fmt.Sprintf("k%03d", i), map[string]string{"v": strings.Repeat("a", 200)}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.ListTable("hist")
	if err != nil || len(rows) != 50 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	// grow the file by several times its size so that the mapping is replaced
	for i := 0; i < 3000; i++ {
		if err := db.Write("other", fmt.Sprintf("o%05d", i), map[string]string{"v": strings.Repeat("b", 2000)}); err != nil {
			t.Fatal(err)
		}
	}
	for i, r := range rows {
		if string(r[0]) != fmt.Sprintf("k%03d", i) || !strings.Contains(string(r[1]), "aaaa") {
			t.Fatalf("row %d changed after the file was remapped: %q", i, r[0])
		}
	}
	// a table that does not exist lists as empty, it does not panic
	if rows, err := db.ListTable("nope"); err != nil || len(rows) != 0 {
		t.Fatalf("missing table: rows=%d err=%v", len(rows), err)
	}
}
