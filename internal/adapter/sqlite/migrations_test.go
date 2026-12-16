package sqlite

import (
	"testing"
	"testing/fstest"
)

func TestLoadMigrations(t *testing.T) {
	t.Parallel()
	file := func(sql string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(sql)} }
	cases := []struct {
		name     string
		fsys     fstest.MapFS
		want     []int
		wantFail bool
	}{
		{
			name: "ordered by version, not by name",
			fsys: fstest.MapFS{
				"migrations/10_c.sql":   file("c"),
				"migrations/0002_b.sql": file("b"),
				"migrations/0001_a.sql": file("a"),
			},
			want: []int{1, 2, 10},
		},
		{
			// Regression: both files used to be applied under user_version 2.
			name: "duplicate version",
			fsys: fstest.MapFS{
				"migrations/0002_a.sql": file("a"),
				"migrations/2_b.sql":    file("b"),
			},
			wantFail: true,
		},
		{name: "missing separator", fsys: fstest.MapFS{"migrations/0001.sql": file("a")}, wantFail: true},
		{name: "zero version", fsys: fstest.MapFS{"migrations/0_a.sql": file("a")}, wantFail: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := loadMigrations(tc.fsys)
			if tc.wantFail {
				if err == nil {
					t.Fatalf("loadMigrations = %+v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d migrations, want %d", len(got), len(tc.want))
			}
			for i, m := range got {
				if m.version != tc.want[i] {
					t.Fatalf("migration %d has version %d, want %d", i, m.version, tc.want[i])
				}
			}
		})
	}
}

func TestEmbeddedMigrationsLoad(t *testing.T) {
	t.Parallel()
	migs, err := loadMigrations(migrationsFS)
	if err != nil || len(migs) == 0 {
		t.Fatalf("embedded migrations: %d, %v", len(migs), err)
	}
}
