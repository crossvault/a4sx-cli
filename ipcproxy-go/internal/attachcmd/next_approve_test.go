package attachcmd

import "testing"

// The bare path works in PowerShell, cmd and Git Bash; quotes stay only where a short name doesn't help. The same cases as
// test_n3_names_the_program_so_that_every_shell_takes_it (tests/test_cc_attach_streamline.py).
func TestNextApproveBarePath(t *testing.T) {
	names := map[string]string{"C:/Program Files": "PROGRA~1", "C:/Users/Ada L": "ADAL~1", "C:/Users/ADAL~1/my apps": "MYAPPS~1", "C:/Tom & Co": "TOM&CO~1"}
	for in, want := range map[string]string{
		`C:/Users/ada/AppData/Local/Programs/a4sx/a4sx.exe`: `C:/Users/ada/AppData/Local/Programs/a4sx/a4sx.exe`,
		`C:/Program Files/Python312/python.exe`:             `C:/PROGRA~1/Python312/python.exe`,
		`C:/Users/Ada L/my apps/a4sx.exe`:                   `C:/Users/ADAL~1/MYAPPS~1/a4sx.exe`,
		`C:/Tom & Co/a4sx.exe`:                              `"C:/Tom & Co/a4sx.exe"`,
		`D:/no short/a4sx.exe`:                              `"D:/no short/a4sx.exe"`,
		`/home/a$b/a4sx`:                                    `"/home/a$b/a4sx"`,
		`/usr/local/bin/a4sx`:                               `/usr/local/bin/a4sx`,
	} {
		if got := barePath(in, func(p string) string { return names[p] }); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
