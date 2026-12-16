package main

import "testing"

// Regression: FILEBOX_ARGON2_MEMORY_KIB was converted with uint32(n), so values above the
// uint32 range wrapped around (4294967296 became 0, i.e. the weakest Argon2 cost).
func TestEnvUint32(t *testing.T) {
	const name = "FILEBOX_TEST_UINT32"
	cases := []struct {
		value   string
		want    uint32
		wantErr bool
	}{
		{value: "", want: 7},
		{value: "65536", want: 65536},
		{value: "4294967295", want: 4294967295},
		{value: "4294967296", wantErr: true},
		{value: "4294967297", wantErr: true},
		{value: "-1", wantErr: true},
		{value: "lots", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv(name, tc.value)
			got, err := envUint32(name, 7)
			if (err != nil) != tc.wantErr {
				t.Fatalf("envUint32(%q) error = %v, wantErr %v", tc.value, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("envUint32(%q) = %d, want %d", tc.value, got, tc.want)
			}
		})
	}
}
