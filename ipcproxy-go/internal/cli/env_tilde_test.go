package cli

import "testing"

func TestTildeForHomeWindowsDiversity(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		home  string
		isWin bool
		want  string
	}{
		{
			name:  "windows alternate drive with spaces and umlauts",
			path:  `D:\Users\Müller Test\.config\a4sx\session`,
			home:  `D:\Users\Müller Test`,
			isWin: true,
			want:  `~\.config\a4sx\session`,
		},
		{
			name:  "windows lowercase drive letter mismatch",
			path:  `d:\Users\Müller Test\AppData\Local\a4sx`,
			home:  `D:\Users\Müller Test`,
			isWin: true,
			want:  `~\AppData\Local\a4sx`,
		},
		{
			name:  "windows mixed slashes and umlaut case",
			path:  `d:/users/müller test/docs/file.txt`,
			home:  `D:\Users\Müller Test\`,
			isWin: true,
			want:  `~/docs/file.txt`,
		},
		{
			name:  "windows sibling prefix must not match",
			path:  `D:\Users\Müller Test2\file.txt`,
			home:  `D:\Users\Müller Test`,
			isWin: true,
			want:  `D:\Users\Müller Test2\file.txt`,
		},
		{
			name:  "windows exact home without child stays unchanged",
			path:  `D:\Users\Müller Test`,
			home:  `D:\Users\Müller Test`,
			isWin: true,
			want:  `D:\Users\Müller Test`,
		},
		{
			name:  "unix remains case sensitive",
			path:  "/home/Alice/.config/a4sx",
			home:  "/home/alice",
			isWin: false,
			want:  "/home/Alice/.config/a4sx",
		},
		{
			name:  "unix exact match",
			path:  "/home/alice/.config/a4sx",
			home:  "/home/alice",
			isWin: false,
			want:  "~/.config/a4sx",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tildeForHome(tc.path, tc.home, tc.isWin); got != tc.want {
				t.Fatalf("tildeForHome(%q, %q, %v) = %q, want %q", tc.path, tc.home, tc.isWin, got, tc.want)
			}
		})
	}
}
