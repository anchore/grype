package version

import "testing"

func TestNuGetVersionCompare(t *testing.T) {
	for _, tc := range []struct {
		left, right string
		want        int
	}{
		{"1", "1.0.0.0", 0},
		{"1.2.3.0", "1.2.3", 0},
		{"1.2.3.1", "1.2.3", 1},
		{"1.2.3.0-rc.1", "1.2.3", -1},
		{"1.2.3.0-RC.1", "1.2.3-rc.1", 0},
		{"1.2.3.0+build", "1.2.3", 0},
	} {
		t.Run(tc.left+"/"+tc.right, func(t *testing.T) {
			got, err := New(tc.left, NuGetFormat).Compare(New(tc.right, NuGetFormat))
			if err != nil || got != tc.want {
				t.Fatalf("got %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}
