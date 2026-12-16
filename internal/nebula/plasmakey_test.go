package nebula

import "testing"

func TestEncodePlasmaPath(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		encoded string
	}{
		{"root", "/", "_S"},
		{"simple", "/index.html", "_Sindex.html"},
		{"nested", "/css/style.css", "_Scss_Sstyle.css"},
		{"deep", "/a/b/c/d.js", "_Sa_Sb_Sc_Sd.js"},
		{"underscore", "/my_file.html", "_Smy_Ufile.html"},
		{"mixed", "/dir_name/file_v2.css", "_Sdir_Uname_Sfile_Uv2.css"},
		{"no slash", "plain.txt", "plain.txt"},
		{"no special", "abc123", "abc123"},
		{"empty", "", ""},
		{"trailing slash", "/dir/", "_Sdir_S"},
		{"double slash", "//a", "_S_Sa"},
		{"underscore only", "___", "_U_U_U"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EncodePlasmaPath(tc.path)
			if got != tc.encoded {
				t.Errorf("EncodePlasmaPath(%q) = %q, want %q", tc.path, got, tc.encoded)
			}
		})
	}
}

func TestDecodePlasmaPath(t *testing.T) {
	tests := []struct {
		name    string
		encoded string
		path    string
	}{
		{"root", "_S", "/"},
		{"simple", "_Sindex.html", "/index.html"},
		{"nested", "_Scss_Sstyle.css", "/css/style.css"},
		{"underscore", "_Smy_Ufile.html", "/my_file.html"},
		{"no escape", "plain.txt", "plain.txt"},
		{"empty", "", ""},
		{"trailing underscore", "abc_", "abc_"},
		{"unknown escape", "_X", "_X"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DecodePlasmaPath(tc.encoded)
			if got != tc.path {
				t.Errorf("DecodePlasmaPath(%q) = %q, want %q", tc.encoded, got, tc.path)
			}
		})
	}
}

func TestPlasmaPathRoundTrip(t *testing.T) {
	paths := []string{
		"/",
		"/index.html",
		"/css/style.css",
		"/assets/img/logo_v2.png",
		"/a/b/c/d/e/f.js",
		"/path_with_underscores/file_name.html",
		"no-slash.txt",
		"",
		"/trailing/",
		"/__double__/under__",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			encoded := EncodePlasmaPath(path)
			decoded := DecodePlasmaPath(encoded)
			if decoded != path {
				t.Errorf("round-trip failed: %q -> %q -> %q", path, encoded, decoded)
			}
		})
	}
}

func BenchmarkEncodePlasmaPath(b *testing.B) {
	b.ReportAllocs()
	path := "/assets/css/main_v2.css"
	for i := 0; i < b.N; i++ {
		_ = EncodePlasmaPath(path)
	}
}

func BenchmarkDecodePlasmaPath(b *testing.B) {
	b.ReportAllocs()
	encoded := "_Sassets_Scss_Smain_Uv2.css"
	for i := 0; i < b.N; i++ {
		_ = DecodePlasmaPath(encoded)
	}
}
