package halo

import (
	"bytes"
	"fmt"
	htmltmpl "html/template"
	"strings"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestTOTP_RFC6238Vectors(t *testing.T) {
	// Official RFC 6238 Appendix B SHA-1 test vectors (20-byte ASCII secret),
	// truncated to the standard 6-digit TOTP output.
	secret := []byte("12345678901234567890")
	vectors := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}

	for _, tc := range vectors {
		got := ComputeTOTP(secret, time.Unix(tc.unix, 0).UTC())
		if got != tc.want {
			t.Errorf("ComputeTOTP(t=%d) = %q, want %q", tc.unix, got, tc.want)
		}
	}
}

func TestTOTP_SecretFormatURIAndVerifyReplay(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if len(secret) != TOTPSecretBytes {
		t.Fatalf("len(secret) = %d, want %d", len(secret), TOTPSecretBytes)
	}

	formatted := FormatTOTPSecret(secret)
	decoded, err := DecodeTOTPSecretBase32(formatted)
	if err != nil {
		t.Fatalf("DecodeTOTPSecretBase32(%q): %v", formatted, err)
	}
	if !bytes.Equal(decoded, secret) {
		t.Fatal("Base32 round-trip mismatch")
	}

	uri := BuildOTPAuthURI("Example Auth", "alice@example.com", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") ||
		!strings.Contains(uri, "secret="+EncodeTOTPSecretBase32(secret)) ||
		!strings.Contains(uri, "issuer=Example+Auth") ||
		!strings.Contains(uri, "digits=6&period=30") {
		t.Fatalf("unexpected otpauth URI: %q", uri)
	}

	base := time.Unix(1700000010, 0).UTC()
	curStep := base.Unix() / TOTPPeriodSeconds

	codePrev := ComputeTOTP(secret, base.Add(-30*time.Second))
	codeCur := ComputeTOTP(secret, base)
	codeNext := ComputeTOTP(secret, base.Add(30*time.Second))
	codeTooOld := ComputeTOTP(secret, base.Add(-60*time.Second))

	// Exact match (with user-entered space formatting).
	spacedCode := codeCur[:3] + " " + codeCur[3:]
	step, ok := VerifyTOTP(secret, spacedCode, base, 0)
	if !ok || step != curStep {
		t.Fatalf("VerifyTOTP(cur) = (%d, %v), want (%d, true)", step, ok, curStep)
	}

	// Strict replay rejection: same step and older step must fail once lastUsedStep == curStep.
	if _, ok := VerifyTOTP(secret, codeCur, base, curStep); ok {
		t.Fatal("replayed current step code must be rejected")
	}
	if _, ok := VerifyTOTP(secret, codePrev, base, curStep); ok {
		t.Fatal("older step code <= lastUsedStep must be rejected")
	}

	// +1 skew step still succeeds when > lastUsedStep.
	nextStep, ok := VerifyTOTP(secret, codeNext, base, curStep)
	if !ok || nextStep != curStep+1 {
		t.Fatalf("VerifyTOTP(+1 skew) = (%d, %v), want (%d, true)", nextStep, ok, curStep+1)
	}

	// -1 skew step succeeds when lastUsedStep < curStep-1.
	prevStep, ok := VerifyTOTP(secret, codePrev, base, 0)
	if !ok || prevStep != curStep-1 {
		t.Fatalf("VerifyTOTP(-1 skew) = (%d, %v), want (%d, true)", prevStep, ok, curStep-1)
	}

	// Out-of-window (-2 step) rejected.
	if _, ok := VerifyTOTP(secret, codeTooOld, base, 0); ok {
		t.Fatal("out-of-window -2 step code must be rejected")
	}
}

func TestRecoveryCodes_SaltedSingleUse(t *testing.T) {
	codes, err := GenerateRecoveryCodes(0)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(codes) != DefaultRecoveryCodeCount {
		t.Fatalf("len(codes) = %d, want %d", len(codes), DefaultRecoveryCodeCount)
	}

	// Same code hashed twice must produce different salted blobs.
	h1, err := HashRecoveryCode(codes[0])
	if err != nil {
		t.Fatalf("HashRecoveryCode(1): %v", err)
	}
	h2, err := HashRecoveryCode(codes[0])
	if err != nil {
		t.Fatalf("HashRecoveryCode(2): %v", err)
	}
	if len(h1) != recoveryBlobBytes || bytes.Equal(h1, h2) {
		t.Fatalf("expected unique 48-byte salted hashes, len=%d equal=%v", len(h1), bytes.Equal(h1, h2))
	}

	hashes := make([][]byte, 0, len(codes))
	for _, c := range codes {
		blob, err := HashRecoveryCode(c)
		if err != nil {
			t.Fatalf("HashRecoveryCode: %v", err)
		}
		hashes = append(hashes, blob)
	}

	// Consume code #3 in uppercase without hyphens.
	formattedInput := strings.ToUpper(strings.ReplaceAll(codes[3], "-", " "))
	rem, ok := ConsumeRecoveryCode(hashes, formattedInput)
	if !ok {
		t.Fatal("expected recovery code to match")
	}
	if len(rem) != len(hashes)-1 {
		t.Fatalf("len(remaining) = %d, want %d", len(rem), len(hashes)-1)
	}

	// Replay of consumed code MUST fail.
	if _, ok := ConsumeRecoveryCode(rem, codes[3]); ok {
		t.Fatal("consumed recovery code must not succeed a second time")
	}

	// Wrong code fails and leaves remaining untouched.
	rem2, ok := ConsumeRecoveryCode(rem, "aaaa-bbbb-cccc")
	if ok || len(rem2) != len(rem) {
		t.Fatalf("wrong recovery code unexpectedly matched or altered slice: ok=%v len=%d", ok, len(rem2))
	}
}

func TestQR_Versions1To10_StructureAndReedSolomonDecode(t *testing.T) {
	// Test lengths spanning Versions 1 through 10 (including typical otpauth URIs of 30..180 chars).
	testCases := []struct {
		name        string
		payload     string
		wantVersion int
	}{
		{"v1 short", "otpauth://t", 1},
		{"v2 24B", "otpauth://totp/a:b?s=123", 2},
		{"v3 35B", "otpauth://totp/App:u@e.co?secret=AB", 3},
		{"v4 55B", "otpauth://totp/Example:alice@example.com?secret=JBSWY3D", 4},
		{"v5 80B", "otpauth://totp/" + strings.Repeat("5", 65), 5},
		{"v6 100B", "otpauth://totp/" + strings.Repeat("6", 85), 6},
		{"v7 118B", "otpauth://totp/" + strings.Repeat("7", 103), 7},
		{"v8 otpauth 141B", BuildOTPAuthURI("Example Auth", "alice@example.com", []byte("12345678901234567890")), 8},
		{"v9 otpauth 169B", BuildOTPAuthURI("Example Identity Realm", "alice.smith@example.com", []byte("12345678901234567890")), 9},
		{"v10 210B", "otpauth://totp/" + strings.Repeat("b", 195), 10},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := encodeQRMatrix([]byte(tc.payload))
			if err != nil {
				t.Fatalf("encodeQRMatrix(%d bytes): %v", len(tc.payload), err)
			}
			if m.version != tc.wantVersion {
				t.Fatalf("version = %d, want %d (len=%d)", m.version, tc.wantVersion, len(tc.payload))
			}

			spec := qrVersionsM[m.version]
			if m.size != 17+4*m.version {
				t.Fatalf("size = %d, want %d", m.size, 17+4*m.version)
			}

			// Verify 3 finder patterns (outer 7x7 dark border + 3x3 center).
			for _, pos := range [][2]int{{0, 0}, {0, m.size - 7}, {m.size - 7, 0}} {
				if !m.modules[pos[0]][pos[1]] || !m.modules[pos[0]+3][pos[1]+3] || m.modules[pos[0]+1][pos[1]+1] {
					t.Fatalf("finder pattern corrupted at (%d,%d)", pos[0], pos[1])
				}
			}

			// Verify timing patterns on row 6 and col 6.
			for i := 8; i < m.size-8; i++ {
				wantDark := i%2 == 0
				if m.modules[6][i] != wantDark || m.modules[i][6] != wantDark {
					t.Fatalf("timing pattern mismatch at index %d", i)
				}
			}

			// Verify fixed dark module.
			if !m.modules[4*m.version+9][8] {
				t.Fatal("fixed dark module missing")
			}

			// Verify format info bits match expected BCH(15,5) on both copies.
			wantFmt := formatInfoBits(qrECFormatM, m.mask)
			var gotFmt1 int
			for i := 0; i <= 5; i++ {
				if m.modules[8][i] {
					gotFmt1 |= 1 << i
				}
			}
			if m.modules[8][7] {
				gotFmt1 |= 1 << 6
			}
			if m.modules[8][8] {
				gotFmt1 |= 1 << 7
			}
			if m.modules[7][8] {
				gotFmt1 |= 1 << 8
			}
			for i := 9; i < 15; i++ {
				if m.modules[14-i][8] {
					gotFmt1 |= 1 << i
				}
			}
			if gotFmt1 != wantFmt {
				t.Fatalf("format info mismatch: got 0x%04x, want 0x%04x", gotFmt1, wantFmt)
			}

			// Verify version info BCH(18,6) for V7–V10.
			if m.version >= 7 {
				wantVer := versionInfoBits(m.version)
				var gotVer int
				for i := 0; i < 18; i++ {
					if m.modules[m.size-11+(i%3)][i/3] {
						gotVer |= 1 << i
					}
				}
				if gotVer != wantVer {
					t.Fatalf("version info mismatch: got 0x%05x, want 0x%05x", gotVer, wantVer)
				}
			}

			// Reverse unmask -> extract interleaved codewords -> verify ZERO Reed-Solomon syndrome
			// for every block -> decode Byte-mode payload and assert exact equality!
			decoded, err := decodeAndVerifyQRMatrix(m, spec)
			if err != nil {
				t.Fatalf("decodeAndVerifyQRMatrix: %v", err)
			}
			if string(decoded) != tc.payload {
				t.Fatalf("decoded QR payload mismatch:\ngot:  %q\nwant: %q", string(decoded), tc.payload)
			}

			// Verify SVG output invariants.
			svg, err := GenerateQRSVG(tc.payload)
			if err != nil {
				t.Fatalf("GenerateQRSVG: %v", err)
			}
			wantViewBox := fmt.Sprintf(`viewBox="0 0 %d %d"`, m.size+2*qrQuietZone, m.size+2*qrQuietZone)
			if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") ||
				!strings.Contains(svg, wantViewBox) ||
				!strings.Contains(svg, `aria-label="QR code"`) ||
				!strings.Contains(svg, `fill="#ffffff"`) ||
				!strings.Contains(svg, `fill="#000000"`) {
				t.Fatalf("SVG missing required attributes: %s", svg[:min(len(svg), 200)])
			}
		})
	}

	if _, err := GenerateQRSVG(""); err == nil {
		t.Fatal("expected error for empty QR payload")
	}
	if _, err := GenerateQRSVG(strings.Repeat("x", 300)); err == nil {
		t.Fatal("expected error for oversized QR payload > V10 capacity")
	}
}

// decodeAndVerifyQRMatrix unmasks a qrMatrix, de-interleaves all RS blocks,
// verifies every block has an exact zero GF(256) Reed-Solomon syndrome, and
// decodes the Byte-mode payload.
func decodeAndVerifyQRMatrix(m *qrMatrix, spec qrVersionSpec) ([]byte, error) {
	// Extract raw bits in zig-zag order reversing the chosen mask.
	rawCW := make([]byte, spec.totalCodeword)
	bitIdx := 0
	totalBits := spec.totalCodeword * 8
	upward := true

	for rightCol := m.size - 1; rightCol >= 1 && bitIdx < totalBits; rightCol -= 2 {
		if rightCol == 6 {
			rightCol = 5
		}
		for step := 0; step < m.size && bitIdx < totalBits; step++ {
			r := step
			if upward {
				r = m.size - 1 - step
			}
			for dx := 0; dx < 2 && bitIdx < totalBits; dx++ {
				c := rightCol - dx
				if m.function[r][c] {
					continue
				}
				bit := m.modules[r][c]
				if qrMaskBit(m.mask, r, c) {
					bit = !bit
				}
				if bit {
					rawCW[bitIdx>>3] |= 1 << (7 - (bitIdx & 7))
				}
				bitIdx++
			}
		}
		upward = !upward
	}

	// De-interleave data and EC blocks.
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, numBlocks)
	ecBlocks := make([][]byte, numBlocks)
	for i := 0; i < spec.g1Blocks; i++ {
		dataBlocks[i] = make([]byte, 0, spec.g1Data)
		ecBlocks[i] = make([]byte, 0, spec.ecPerBlock)
	}
	for i := 0; i < spec.g2Blocks; i++ {
		dataBlocks[spec.g1Blocks+i] = make([]byte, 0, spec.g2Data)
		ecBlocks[spec.g1Blocks+i] = make([]byte, 0, spec.ecPerBlock)
	}

	pos := 0
	maxDataLen := spec.g1Data
	if spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}
	for i := 0; i < maxDataLen; i++ {
		for b := 0; b < numBlocks; b++ {
			limit := spec.g1Data
			if b >= spec.g1Blocks {
				limit = spec.g2Data
			}
			if i < limit {
				dataBlocks[b] = append(dataBlocks[b], rawCW[pos])
				pos++
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for b := 0; b < numBlocks; b++ {
			ecBlocks[b] = append(ecBlocks[b], rawCW[pos])
			pos++
		}
	}

	// Verify zero RS syndrome for each block: evaluate block polynomial at alpha^0 .. alpha^(ecLen-1).
	var flatData []byte
	for b := 0; b < numBlocks; b++ {
		full := append(append([]byte(nil), dataBlocks[b]...), ecBlocks[b]...)
		for root := 0; root < spec.ecPerBlock; root++ {
			var eval byte
			alpha := gfExp[root]
			for _, coef := range full {
				eval = gfMul(eval, alpha) ^ coef
			}
			if eval != 0 {
				return nil, fmt.Errorf("RS syndrome non-zero in block %d root %d: 0x%02x", b, root, eval)
			}
		}
		flatData = append(flatData, dataBlocks[b]...)
	}

	// Decode Byte-mode bit stream.
	readBits := func(offset, count int) int {
		v := 0
		for i := 0; i < count; i++ {
			bi := offset + i
			bit := int((flatData[bi>>3] >> (7 - (bi & 7))) & 1)
			v = (v << 1) | bit
		}
		return v
	}
	mode := readBits(0, 4)
	if mode != qrByteModeBits {
		return nil, fmt.Errorf("unexpected QR mode %d, want %d", mode, qrByteModeBits)
	}
	countBits := 8
	if m.version >= 10 {
		countBits = 16
	}
	nBytes := readBits(4, countBits)
	out := make([]byte, nBytes)
	off := 4 + countBits
	for i := 0; i < nBytes; i++ {
		out[i] = byte(readBits(off+i*8, 8))
	}
	return out, nil
}

func TestRender_AllDefaultPages_CSPNonceAndZeroInlineHandlers(t *testing.T) {
	r := NewRenderer()
	qrSVG, err := GenerateQRSVG("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30")
	if err != nil {
		t.Fatalf("GenerateQRSVG: %v", err)
	}

	baseData := PageData{
		BrandName:  "Example Portal",
		Domain:     "app.example.com",
		CSPNonce:   "deadbeef12345678",
		CSRFToken:  "csrf-tok-1",
		NextURL:    "/dashboard",
		Username:   "alice",
		Email:      "alice@example.com",
		ActionURL:  "/.edge/login",
		SupportURL: "https://support.example.com",
		PrivacyURL: "https://example.com/privacy",
		TermsURL:   "https://example.com/terms",
		Links: PageLinks{
			LoginURL:    "/.edge/login",
			RegisterURL: "/.edge/register",
			ForgotURL:   "/.edge/forgot",
			MagicURL:    "/.edge/magic",
			LogoutURL:   "/.edge/logout",
			AccountURL:  "/.edge/account",
		},
		AllowedMethods: PageAllowedMethods{
			Password:  true,
			Passkey:   true,
			MagicLink: true,
			TOTP:      true,
		},
		FormGate: PageFormGate{
			Enabled:       true,
			SiteKey:       "fg_site_123",
			Mode:          "managed",
			HoneypotField: "company_url",
			HoneypotToken: "hp_sig_1",
			LoadedAtMS:    1700000000000,
		},
		ProfileFields: []PageProfileField{
			{Key: "display_name", Label: "Display Name", FieldType: "text", Required: true, Editable: true, Value: "Alice"},
			{Key: "role_pref", Label: "Plan", FieldType: "select", Options: []string{"personal", "team"}, Editable: true, Value: "team"},
			{Key: "newsletter", Label: "Updates", FieldType: "boolean", Editable: true, Value: "true"},
		},
		QRSVG:         htmltmpl.HTML(qrSVG),
		TOTPSecret:    "JBSW Y3DP EHPK 3PXP",
		RecoveryCodes: []string{"abcd-efgh-2345", "ijkl-mnop-6789"},
		Passkeys: []PagePasskeyView{
			{ID: "pk-1", Name: "Work Laptop", CreatedAt: "2026-04-01"},
		},
		UserProfile: &PageUserProfile{
			ID:       "01HXUSER",
			Username: "alice",
			Email:    "alice@example.com",
		},
	}

	inlineEventAttrs := []string{"onclick=", "onsubmit=", "onchange=", "onerror=", "onload="}
	for name := range validPageTemplateNames {
		out, err := r.RenderPage(name, nil, baseData)
		if err != nil {
			t.Fatalf("RenderPage(%q): %v", name, err)
		}
		htmlStr := string(out)
		lower := strings.ToLower(htmlStr)
		for _, attr := range inlineEventAttrs {
			if strings.Contains(lower, attr) {
				t.Fatalf("default page %q contains forbidden inline handler %q", name, attr)
			}
		}
		// Every <script tag must carry nonce="deadbeef12345678".
		parts := strings.Split(lower, "<script")
		for _, p := range parts[1:] {
			end := strings.IndexByte(p, '>')
			if end < 0 || !strings.Contains(p[:end], `nonce="deadbeef12345678"`) {
				t.Fatalf("default page %q has <script> tag missing CSP nonce", name)
			}
		}
		if name == "account" {
			if strings.Contains(lower, `type="select"`) || strings.Contains(lower, `type="boolean"`) {
				t.Fatalf("account template emitted invalid input type for select/boolean field")
			}
			if !strings.Contains(htmlStr, `<option value="team" selected>team</option>`) ||
				!strings.Contains(htmlStr, `id="acct_newsletter" name="field_newsletter" type="checkbox" value="true" checked`) {
				t.Fatalf("account template did not preserve selected/checked state for select/boolean fields")
			}
			if !strings.Contains(htmlStr, `action="/.edge/logout?all=1"`) || !strings.Contains(htmlStr, `name="_csrf"`) {
				t.Fatalf("account template Sign Out All Devices form must post name=\"_csrf\"")
			}
		}
		if name == "login" {
			if !strings.Contains(htmlStr, `id="passkey-err" class="alert alert-err" role="alert" hidden`) {
				t.Fatalf("login template missing inline passkey error alert")
			}
			if !strings.Contains(htmlStr, `id="remember_me" name="remember_me" type="checkbox" value="1">`) ||
				strings.Contains(htmlStr, `name="remember_me" type="checkbox" value="1" checked`) {
				t.Fatalf("login template must render unchecked remember_me checkbox")
			}
			if !strings.Contains(htmlStr, `remember_me: !!(document.getElementById("remember_me") && document.getElementById("remember_me").checked)`) {
				t.Fatalf("login template passkey script missing remember_me payload field")
			}
			wantNotice := `Signing in uses a cookie (See <a href="https://example.com/privacy" rel="noopener noreferrer">Privacy Notice</a>)`
			if !strings.Contains(htmlStr, wantNotice) {
				t.Fatalf("login template missing privacy notice %q", wantNotice)
			}
		}
	}

	// Passkey-only login renders unchecked remember_me and plain notice when PrivacyURL is absent.
	pkOnly := baseData
	pkOnly.PrivacyURL = ""
	pkOnly.AllowedMethods = PageAllowedMethods{Passkey: true}
	pkOut, err := r.RenderPage("login", nil, pkOnly)
	if err != nil {
		t.Fatalf("RenderPage(login passkey-only): %v", err)
	}
	pkHTML := string(pkOut)
	if !strings.Contains(pkHTML, `id="remember_me" name="remember_me" type="checkbox" value="1">`) {
		t.Fatalf("passkey-only login template missing remember_me checkbox")
	}
	if !strings.Contains(pkHTML, `<p class="cookie-note">Signing in uses a cookie.</p>`) {
		t.Fatalf("passkey-only login template missing fallback cookie notice")
	}
}

func TestRender_AllDefaultEmailsAndOverrides(t *testing.T) {
	r := NewRenderer()
	data := EmailData{
		Domain:     "app.example.com",
		ActionURL:  "https://app.example.com/.edge/verify?token=abc",
		Username:   "alice",
		Email:      "alice@example.com",
		ExpiresIn:  "24 hours",
		IPAddress:  "203.0.113.10",
		UserAgent:  "ExampleBrowser/1.0",
		OccurredAt: "2026-04-15T10:30:00Z",
	}
	theme := &pb.HaloThemeConfig{
		BrandName:   "Acme Cloud",
		AccentColor: "#0f766e",
		SupportUrl:  "https://support.example.com",
	}

	for name := range validEmailTemplateNames {
		subj, htmlBody, textBody, err := r.RenderEmail(name, theme, data)
		if err != nil {
			t.Fatalf("RenderEmail(%q): %v", name, err)
		}
		if subj == "" || !strings.Contains(subj, "Acme Cloud") {
			t.Fatalf("email %q unexpected subject: %q", name, subj)
		}
		if !strings.Contains(htmlBody, "Acme Cloud") || !strings.Contains(htmlBody, "#0f766e") {
			t.Fatalf("email %q missing theme branding in HTML", name)
		}
		if !strings.Contains(textBody, "Acme Cloud") {
			t.Fatalf("email %q missing theme branding in plain text", name)
		}
	}

	// Custom email & page override + escaping/XSS defense.
	customTheme := &pb.HaloThemeConfig{
		BrandName:   "Custom Brand",
		AccentColor: "#1d4ed8",
		ColorMode:   "dark",
		CustomCss:   ".card { border-radius: 20px; }",
		PageTemplates: map[string]string{
			"login": `<!DOCTYPE html><html><body><h1>{{.BrandName}}</h1><p>{{.Error}}</p></body></html>`,
		},
		EmailSubjects: map[string]string{
			"verify": `[{{.BrandName}}] Confirm {{.Username}}`,
		},
		EmailTemplates: map[string]string{
			"verify": `<p>Hi {{.Username}} — <a href="{{.ActionURL}}">verify</a></p>`,
		},
	}
	if err := ValidateThemeTemplates(customTheme); err != nil {
		t.Fatalf("ValidateThemeTemplates(valid): %v", err)
	}

	pageOut, err := r.RenderPage("login", customTheme, PageData{
		Error: `<script>alert("xss")</script>`,
	})
	if err != nil {
		t.Fatalf("RenderPage(override): %v", err)
	}
	if strings.Contains(string(pageOut), `<script>alert("xss")</script>`) || !strings.Contains(string(pageOut), "&lt;script&gt;") {
		t.Fatalf("XSS payload was not HTML-escaped in page override: %s", string(pageOut))
	}

	// Hostile QRSVG (including <animate onbegin=...>) is stripped by strict allowlist.
	for _, badQR := range []string{
		`<svg onload="alert(1)"><script>evil()</script></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg"><animate onbegin="alert(1)"/></svg>`,
	} {
		qrOut, err := r.RenderPage("account", nil, PageData{QRSVG: htmltmpl.HTML(badQR)})
		if err != nil {
			t.Fatalf("RenderPage(hostile qr): %v", err)
		}
		if strings.Contains(string(qrOut), "alert(1)") || strings.Contains(string(qrOut), "<animate") {
			t.Fatalf("hostile QRSVG must be stripped: %s", badQR)
		}
	}

	subj, htmlBody, _, err := r.RenderEmail("verify", customTheme, EmailData{
		Username:  "<b>alice</b>",
		ActionURL: "https://app.example.com/.edge/verify?t=1",
	})
	if err != nil {
		t.Fatalf("RenderEmail(override): %v", err)
	}
	if subj != "[Custom Brand] Confirm <b>alice</b>" {
		t.Fatalf("unexpected override subject: %q", subj)
	}
	if strings.Contains(htmlBody, "<b>alice</b>") || !strings.Contains(htmlBody, "&lt;b&gt;alice&lt;/b&gt;") {
		t.Fatalf("email HTML override did not escape Username: %s", htmlBody)
	}
}

func TestTemplate_ValidationLimitsAndSafety(t *testing.T) {
	badThemes := []struct {
		name  string
		theme *pb.HaloThemeConfig
	}{
		{"oversized page template > 128 KiB", &pb.HaloThemeConfig{
			PageTemplates: map[string]string{"login": strings.Repeat("a", MaxThemeTemplateBytes+1)},
		}},
		{"oversized email template > 128 KiB", &pb.HaloThemeConfig{
			EmailTemplates: map[string]string{"verify": strings.Repeat("a", MaxThemeTemplateBytes+1)},
		}},
		{"unknown page template name", &pb.HaloThemeConfig{
			PageTemplates: map[string]string{"nonexistent": "<p>hi</p>"},
		}},
		{"unknown email template name", &pb.HaloThemeConfig{
			EmailTemplates: map[string]string{"nonexistent": "<p>hi</p>"},
		}},
		{"invalid template syntax", &pb.HaloThemeConfig{
			PageTemplates: map[string]string{"login": "{{if .BrandName}"},
		}},
		{"script tag in custom CSS", &pb.HaloThemeConfig{
			CustomCss: "body {} </style><script>alert(1)</script>",
		}},
		{"expression in custom CSS", &pb.HaloThemeConfig{
			CustomCss: "body { width: expression(alert(1)); }",
		}},
		{"import in custom CSS", &pb.HaloThemeConfig{
			CustomCss: "@import url(https://evil.example/a.css);",
		}},
		{"backslash escape in custom CSS", &pb.HaloThemeConfig{
			CustomCss: `@\69mport url("/.edge/halo-assets/a.css");`,
		}},
		{"external url() in custom CSS", &pb.HaloThemeConfig{
			CustomCss: `body { background: url("https://evil.example/track.png"); }`,
		}},
		{"backslash logo URL", &pb.HaloThemeConfig{
			LogoUrl: `/\evil.example/logo.png`,
		}},
		{"bad accent color", &pb.HaloThemeConfig{
			AccentColor: "red; background:url(javascript:alert(1))",
		}},
		{"bad color mode", &pb.HaloThemeConfig{
			ColorMode: "neon",
		}},
		{"javascript logo URL", &pb.HaloThemeConfig{
			LogoUrl: "javascript:alert(1)",
		}},
		{"CRLF in email subject template", &pb.HaloThemeConfig{
			EmailSubjects: map[string]string{"verify": "Hello\r\nBcc: evil@example.org"},
		}},
	}

	for _, tc := range badThemes {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateThemeTemplates(tc.theme); err == nil {
				t.Fatalf("expected theme %q to fail validation", tc.name)
			}
		})
	}

	// Safe realm-hosted asset url() in custom CSS is allowed.
	if err := ValidateThemeTemplates(&pb.HaloThemeConfig{
		CustomCss: `body { background-image: url("/.edge/halo-assets/bg.png"); }`,
	}); err != nil {
		t.Fatalf("expected /.edge/halo-assets/ url() in custom CSS to be allowed, got: %v", err)
	}
}
