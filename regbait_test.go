package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stripeTestFixture is assembled at build time from two pieces so the
// contiguous string never appears in the source file. Static secret scanners
// (GitHub push protection, our own generic-assigned-secret rule's neighbours,
// gitleaks, etc.) grep raw file bytes for the Stripe key shape
// (sk_live_ + 20+ alphanumeric chars, no checksum), so any single literal
// satisfying that shape is indistinguishable from a real key regardless of
// how obviously fake its content is. Splitting the literal defeats that
// static grep while the concatenated value still exercises the real regex
// at test time.
const stripeTestFixture = "sk_live_" + "51NotARealStripeKeyTestFixtureOnly000"

func TestShannonEntropy(t *testing.T) {
	cases := []struct {
		in       string
		min, max float64
	}{
		{"aaaaaaaaaaaaaaaa", 0, 0.01},
		{"0123456789abcdef", 3.9, 4.01},
		{"password", 2.0, 3.0},
	}
	for _, c := range cases {
		got := ShannonEntropy(c.in)
		if got < c.min || got > c.max {
			t.Errorf("ShannonEntropy(%q) = %.3f, want in [%.2f,%.2f]", c.in, got, c.min, c.max)
		}
	}
}

func TestClassifyCharset(t *testing.T) {
	cases := map[string]Charset{
		"deadbeefcafe1234": CharsetHex,
		"AbC123xyz":        CharsetAlnum,
		"ab+/cd==":         CharsetBase64,
		"has space here":   CharsetOther,
		"mongodb://a:b@c":  CharsetOther,
	}
	for in, want := range cases {
		if got := ClassifyCharset(in); got != want {
			t.Errorf("ClassifyCharset(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsRepeatedUnit(t *testing.T) {
	yes := []string{"aaaaaaaa", "abababab", "abcabcabcabc", "00000000"}
	no := []string{"abcdefgh", "aabbccdd1", "AIzaSyB7xK2mN9pQ"}
	for _, s := range yes {
		if !isRepeatedUnit(s) {
			t.Errorf("isRepeatedUnit(%q) = false, want true", s)
		}
	}
	for _, s := range no {
		if isRepeatedUnit(s) {
			t.Errorf("isRepeatedUnit(%q) = true, want false", s)
		}
	}
}

func TestLooksLikeNoise(t *testing.T) {
	noise := []string{
		"com.google.android.gms.common.api.Status",
		"res/drawable/ic_launcher.png",
		"YOUR_API_KEY_HERE",
		"android.intent.action.MAIN",
		"https://api.example.com/v1/users",
		"#FF00AA88",
		"aaaaaaaaaaaa",
		"just some english words",
		"ABCDEFGHIJKLMNOP", // no digits
	}
	for _, s := range noise {
		if !LooksLikeNoise(s) {
			t.Errorf("LooksLikeNoise(%q) = false, want true", s)
		}
	}
	real := []string{
		"AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M",
		"hT9kQ2mVx7ZpL4nRw8sYc1Ub6Ef3Ad5Gj0Ki",
	}
	for _, s := range real {
		if LooksLikeNoise(s) {
			t.Errorf("LooksLikeNoise(%q) = true, want false", s)
		}
	}
}

func TestDefaultRulesCompile(t *testing.T) {
	rules, err := CompileRules(DefaultRules)
	if err != nil {
		t.Fatalf("default ruleset failed to compile: %v", err)
	}
	if len(rules) != len(DefaultRules) {
		t.Fatalf("compiled %d rules, expected %d", len(rules), len(DefaultRules))
	}
	for _, r := range rules {
		if r.Spec.Description == "" {
			t.Errorf("rule %s has no description", r.Spec.ID)
		}
		if r.severity == SevInfo && r.Spec.Severity == "" {
			t.Errorf("rule %s has no severity set", r.Spec.ID)
		}
	}
}

func TestDuplicateRuleIDRejected(t *testing.T) {
	_, err := CompileRules([]RuleSpec{
		{ID: "x", Regex: "a", Severity: "low"},
		{ID: "x", Regex: "b", Severity: "low"},
	})
	if err == nil {
		t.Fatal("expected duplicate rule id to be rejected")
	}
}

func TestBadSecretGroupRejected(t *testing.T) {
	_, err := CompileRules([]RuleSpec{
		{ID: "x", Regex: `abc`, SecretGroup: 3, Severity: "low"},
	})
	if err == nil {
		t.Fatal("expected out-of-range secret_group to be rejected")
	}
}

func TestRedact(t *testing.T) {
	got := Redact("AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M")
	if strings.Contains(got, "mN9pQ4rT6v") {
		t.Errorf("Redact leaked the secret body: %s", got)
	}
	if !strings.HasPrefix(got, "AIza") {
		t.Errorf("Redact should keep a short prefix, got %s", got)
	}
}

func TestScanStatsExplainSkippedAndStreamingFiles(t *testing.T) {
	root := writeTree(t, map[string]string{
		"src/Large.java":     "class Large {}\n",
		"src/Empty.java":     "",
		"src/Binary.dex":     "a\x00b",
		"src/Filtered.png":   "ignored",
		"src/Oversized.java": strings.Repeat("x", 1001),
	})
	sc := NewScanner(Config{
		Root: root, Rules: mustCompile(t), Workers: 2,
		MaxFileSize: 1000, MaxInMemory: 2,
		ExcludeExts: DefaultExcludeExts, ExcludeDirs: DefaultExcludeDirs,
		EntropyScan: true, RequireContext: true, ContextWindow: 3,
		MinSeverity: SevLow, ContextChars: 120,
	})
	_, stats, errs := sc.Run()
	if len(errs) != 0 {
		t.Fatalf("unexpected scan errors: %v", errs)
	}
	if stats.FilesSeen != 5 || stats.FilesScanned != 1 || stats.FilesSkipped != 4 {
		t.Errorf("unexpected file totals: seen=%d scanned=%d skipped=%d",
			stats.FilesSeen, stats.FilesScanned, stats.FilesSkipped)
	}
	if stats.FilesFiltered != 1 || stats.OversizedFiles != 1 ||
		stats.BinarySkipped != 1 || stats.EmptyFiles != 1 {
		t.Errorf("unexpected skip breakdown: filtered=%d oversized=%d binary=%d empty=%d",
			stats.FilesFiltered, stats.OversizedFiles, stats.BinarySkipped, stats.EmptyFiles)
	}
	if stats.StreamingFiles != 1 {
		t.Errorf("expected one streamed file without context, got %d", stats.StreamingFiles)
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func scan(t *testing.T, root string, tweak func(*Config)) []Finding {
	t.Helper()
	rules, err := CompileRules(DefaultRules)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Root: root, Rules: rules, Workers: 4,
		MaxFileSize: 10 << 20, MaxLineLen: 64 * 1024,
		MinSeverity: SevLow, EntropyScan: true,
		EntropyMinB64: 4.3, EntropyMinHex: 3.3, EntropyMinLen: 20,
		ExcludeExts: DefaultExcludeExts, ExcludeDirs: DefaultExcludeDirs,
		ContextChars: 120, MinStringLen: 8, CollapseGeneric: true,
		RequireContext: true, ContextWindow: 3,
		MaxGenericPerFile: 10, MaxGenericTotal: 200, MaxInMemory: 16 << 20,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	f, _, errs := NewScanner(cfg).Run()
	for _, e := range errs {
		t.Logf("scanner warning: %v", e)
	}
	return f
}

func hasRuleHit(fs []Finding, id string) bool {
	for _, f := range fs {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestScannerDetectsKnownSecrets(t *testing.T) {
	root := writeTree(t, map[string]string{
		"res/values/strings.xml": `<resources>
<string name="google_api_key">AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M</string>
<string name="label">Settings</string>
</resources>`,
		"src/Config.java": `public class Config {
  static final String S = "` + stripeTestFixture + `";
  static final String DB = "postgres://u:p4ssw0rd@db.internal:5432/app";
  static final String C = "com.google.android.gms.common.api.Status";
}`,
		"app.properties": "storePassword='Keyst0re!P4ssw0rd'\n",
	})
	fs := scan(t, root, nil)

	for _, want := range []string{
		"google-api-key", "stripe-secret-key",
		"db-connection-string", "pkcs12-keystore-password",
	} {
		if !hasRuleHit(fs, want) {
			t.Errorf("expected rule %s to fire", want)
		}
	}
	for _, f := range fs {
		if strings.Contains(f.Secret, "gms.common.api.Status") {
			t.Errorf("class name reported as secret: %+v", f)
		}
	}
}

func TestPlaceholdersSuppressed(t *testing.T) {
	root := writeTree(t, map[string]string{
		"res/values/strings.xml": `<resources>
<string name="api_key">YOUR_API_KEY_HERE</string>
<string name="secret">CHANGEME_PLACEHOLDER_VALUE</string>
</resources>`,
	})
	if fs := scan(t, root, nil); len(fs) != 0 {
		t.Errorf("expected no findings for placeholders, got %d: %+v", len(fs), fs)
	}
}

func TestAWSExampleKeyAllowlisted(t *testing.T) {
	root := writeTree(t, map[string]string{
		"doc.txt": "AKIAIOSFODNN7EXAMPLE\n",
	})
	if hasRuleHit(scan(t, root, nil), "aws-access-key-id") {
		t.Error("AWS documentation example key should be allowlisted")
	}
}

func TestBase64DecodeRescan(t *testing.T) {
	// base64("AKIARONNQTFZXKLIBBUA")
	root := writeTree(t, map[string]string{
		"E.java": `String e = "QUtJQVJPTk5RVEZaWEtMSUJCVUE=";`,
	})
	if hasRuleHit(scan(t, root, nil), "aws-access-key-id") {
		t.Error("should not decode base64 unless --decode-base64 is set")
	}
	fs := scan(t, root, func(c *Config) { c.DecodeBase64 = true })
	if !hasRuleHit(fs, "aws-access-key-id") {
		t.Error("expected base64-wrapped AWS key to be found with DecodeBase64")
	}
	for _, f := range fs {
		if f.RuleID == "aws-access-key-id" && f.Origin != "base64-decoded" {
			t.Errorf("expected origin base64-decoded, got %q", f.Origin)
		}
	}
}

func TestBinaryStringExtraction(t *testing.T) {
	root := writeTree(t, map[string]string{
		"lib/libx.so": "junk\x00\x00ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\x00pad",
	})
	if hasRuleHit(scan(t, root, nil), "github-token") {
		t.Error("binaries should be skipped without ScanBinaries")
	}
	if !hasRuleHit(scan(t, root, func(c *Config) { c.ScanBinaries = true }), "github-token") {
		t.Error("expected token inside .so to be found with ScanBinaries")
	}
}

func TestMinSeverityFilter(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.java": `String k = "` + stripeTestFixture + `";`,
	})
	fs := scan(t, root, func(c *Config) { c.MinSeverity = SevCritical })
	for _, f := range fs {
		if f.severity < SevCritical {
			t.Errorf("finding below min severity leaked: %+v", f)
		}
	}
}

func TestRedactMode(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.java": `String k = "AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M";`,
	})
	fs := scan(t, root, func(c *Config) { c.Redact = true })
	if len(fs) == 0 {
		t.Fatal("expected at least one finding")
	}
	for _, f := range fs {
		if strings.Contains(f.Secret, "mN9pQ4rT6vY8wZ") {
			t.Errorf("redact mode leaked secret: %s", f.Secret)
		}
		if f.Context != "" {
			t.Errorf("redact mode should clear context, got %q", f.Context)
		}
	}
}

func TestFingerprintStability(t *testing.T) {
	a := Finding{RuleID: "r", File: "f.java", Secret: "abc"}
	b := Finding{RuleID: "r", File: "f.java", Secret: "abc", Line: 99}
	if fingerprint(a) != fingerprint(b) {
		t.Error("fingerprint should ignore line number so edits do not churn baselines")
	}
	c := Finding{RuleID: "r", File: "g.java", Secret: "abc"}
	if fingerprint(a) == fingerprint(c) {
		t.Error("fingerprint should differ across files")
	}
}

func TestLongLineWindowing(t *testing.T) {
	// Put a secret past the window boundary to confirm overlap handling.
	pad := strings.Repeat("x", 70000)
	root := writeTree(t, map[string]string{
		"min.js": pad + `var k="AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M";` + pad,
	})
	if !hasRuleHit(scan(t, root, nil), "google-api-key") {
		t.Error("expected secret beyond the line window to still be found")
	}
}

func TestCustomRulePack(t *testing.T) {
	dir := t.TempDir()
	pack := filepath.Join(dir, "rules.json")
	os.WriteFile(pack, []byte(`{"extend":false,"rules":[
	  {"id":"acme","description":"ACME key","regex":"ACME-[A-Z0-9]{8}","severity":"high"}]}`), 0o644)

	specs, extend, err := LoadRuleFile(pack)
	if err != nil {
		t.Fatal(err)
	}
	if extend {
		t.Error("extend:false should be honoured")
	}
	rules, err := CompileRules(specs)
	if err != nil {
		t.Fatal(err)
	}
	root := writeTree(t, map[string]string{"a.txt": "token ACME-AB12CD34 end"})
	cfg := Config{
		Root: root, Rules: rules, Workers: 2, MaxFileSize: 1 << 20,
		MaxLineLen: 4096, MinSeverity: SevLow, ContextChars: 80,
		ExcludeExts: DefaultExcludeExts, ExcludeDirs: DefaultExcludeDirs,
		MaxInMemory: 16 << 20, ContextWindow: 3,
	}
	fs, _, _ := NewScanner(cfg).Run()
	if !hasRuleHit(fs, "acme") {
		t.Error("expected custom rule to fire")
	}
}

func TestExcludedDirsSkipped(t *testing.T) {
	root := writeTree(t, map[string]string{
		".git/config": `key = "AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M"`,
	})
	if len(scan(t, root, nil)) != 0 {
		t.Error("expected .git to be excluded")
	}
}

func TestVendorPathHeldBackByDefault(t *testing.T) {
	root := writeTree(t, map[string]string{
		"smali/com/google/android/gms/auth/api/Foo.smali": `
    const-string v0, "sk_test_` + "51VendorFixtureNotReal000000000000000" + `"
`,
	})
	fs := scan(t, root, func(c *Config) {
		c.VendorPathRe = CompilePathPrefixRegex(DefaultVendorPrefixes)
		c.RequireContext = false // isolate vendor bucketing from context gating
	})
	sc := NewScanner(Config{
		Root: root, Rules: mustCompile(t), Workers: 2, MaxFileSize: 1 << 20,
		MaxLineLen: 4096, MinSeverity: SevLow, ContextChars: 80,
		ExcludeExts: DefaultExcludeExts, ExcludeDirs: DefaultExcludeDirs,
		MaxInMemory: 16 << 20, ContextWindow: 3,
		VendorPathRe: CompilePathPrefixRegex(DefaultVendorPrefixes),
	})
	sc.Run()
	if len(sc.VendorFindings()) == 0 {
		t.Error("expected the stripe-shaped fixture under gms/ to land in the vendor bucket")
	}
	for _, f := range fs {
		if strings.Contains(f.File, "google/android/gms") {
			t.Errorf("vendor-path finding leaked into the main list without --include-vendor: %+v", f)
		}
	}
}

func TestVendorPathIncludedWhenRequested(t *testing.T) {
	root := writeTree(t, map[string]string{
		"smali/androidx/core/Foo.smali": `
    const-string v0, "sk_test_` + "51VendorFixtureNotReal000000000000000" + `"
`,
	})
	fs := scan(t, root, func(c *Config) {
		c.VendorPathRe = CompilePathPrefixRegex(DefaultVendorPrefixes)
		c.IncludeVendor = true
	})
	found := false
	for _, f := range fs {
		if f.Vendor {
			found = true
			ok := false
			for _, tag := range f.Tags {
				if tag == "vendor-code" {
					ok = true
				}
			}
			if !ok {
				t.Errorf("vendor finding missing vendor-code tag: %+v", f.Tags)
			}
		}
	}
	if !found {
		t.Error("expected --include-vendor equivalent to surface the finding inline, tagged")
	}
}

func TestTestFixturePathSuppressed(t *testing.T) {
	root := writeTree(t, map[string]string{
		"smali/com/google/api/client/testing/http/FakeAuth.smali": `
    const-string v0, "-----BEGIN PRIVATE KEY-----"
`,
		"smali/com/google/api/client/googleapis/testing/auth/oauth2/MockGoogleCredential.smali": `
    const-string v0, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
`,
	})
	fs := scan(t, root, func(c *Config) {
		c.SuppressTestPaths = true
		c.VendorPathRe = CompilePathPrefixRegex(DefaultVendorPrefixes)
	})
	if len(fs) != 0 {
		t.Errorf("expected bundled test-fixture paths to be skipped entirely, got %d: %+v", len(fs), fs)
	}
}

func TestTestFixturePathIncludedWhenRequested(t *testing.T) {
	root := writeTree(t, map[string]string{
		"smali/com/google/api/client/testing/http/FakeAuth.smali": `
    const-string v0, "-----BEGIN PRIVATE KEY-----"
`,
	})
	fs := scan(t, root, func(c *Config) {
		c.SuppressTestPaths = false
	})
	if !hasRuleHit(fs, "private-key-block") {
		t.Error("expected --include-test-paths equivalent to scan bundled fixtures")
	}
}

func TestBareTestingSegmentSuppressedRegardlessOfVendor(t *testing.T) {
	// A first-party app can also ship a "testing/" package; the suggestion
	// was to suppress the segment unconditionally since it is essentially
	// always fixtures, not shipped secrets.
	root := writeTree(t, map[string]string{
		"src/com/myapp/testing/FakeCreds.java": `String k = "-----BEGIN PRIVATE KEY-----";`,
	})
	fs := scan(t, root, func(c *Config) { c.SuppressTestPaths = true })
	if len(fs) != 0 {
		t.Errorf("expected any testing/ package segment to be suppressed, got %+v", fs)
	}
}

func TestStringsXMLDefaultLocaleOnly(t *testing.T) {
	root := writeTree(t, map[string]string{
		"res/values/strings.xml":    `<string name="user_password">Tr0ub4dor&3xyzAAAA</string>`,
		"res/values-fr/strings.xml": `<string name="user_password">Tr0ub4dor&3xyzAAAA</string>`,
	})
	fs := scan(t, root, nil)
	n := 0
	for _, f := range fs {
		if f.RuleID == "android-strings-xml-secret" {
			n++
			if strings.Contains(f.File, "values-fr") {
				t.Errorf("translated locale file should not be scanned by this rule: %+v", f)
			}
		}
	}
	if n != 1 {
		t.Errorf("expected exactly one hit (default locale only), got %d", n)
	}
}

func TestStringsXMLKeyResourceNames(t *testing.T) {
	root := writeTree(t, map[string]string{
		"res/values/strings.xml": `<resources>
<string name="key">Q7m2V9x4N6p8</string>
<string name="google_maps_key">p8V4n2Q7m6X9</string>
<string name="monkey">x8Q4v2N7m5P9</string>
</resources>`,
	})
	fs := scan(t, root, nil)
	var matched []string
	found := map[string]bool{}
	for _, f := range fs {
		if f.RuleID == "android-strings-xml-secret" {
			matched = append(matched, f.Secret)
			found[f.Secret] = true
		}
	}
	if len(matched) != 2 {
		t.Fatalf("expected exact and underscore-delimited key names to match, got %+v", fs)
	}
	if !found["Q7m2V9x4N6p8"] || !found["p8V4n2Q7m6X9"] {
		t.Errorf("expected both key resource values to be reported, got %v", matched)
	}
	if found["x8Q4v2N7m5P9"] {
		t.Errorf("name containing key as part of another word should not match: %v", matched)
	}
}

func TestStringsXMLTranslatedUICopyNotFlagged(t *testing.T) {
	// Same key-name keywords the rule looks for ("password", "token"), but
	// the values are translated UI labels, not secrets — multi-word text in
	// languages with no overlap with the existing placeholder allowlist, so
	// this specifically exercises the new whitespace-shape gate rather than
	// the pre-existing commonPlaceholder check.
	root := writeTree(t, map[string]string{
		"res/values/strings.xml": `<resources>
<string name="password_confirm_label">Ingrese su contraseña nuevamente</string>
<string name="token_intro_label">Sila masukkan token keselamatan anda</string>
</resources>`,
	})
	if fs := scan(t, root, nil); len(fs) != 0 {
		t.Errorf("translated multi-word UI copy should not match the secret-shape rule, got %+v", fs)
	}
}

func TestGlobalAllowlistDropsKnownPublicValues(t *testing.T) {
	// generic-assigned-secret requires the keyword as the TAIL of the
	// identifier (apiKey, authToken), not a prefix (tokenUrl, keyName) — so
	// these fixtures use "token" and "accessToken" as the bare/suffixed
	// identifier to guarantee the URL is a genuine rule candidate. Without
	// that care this test would pass even if the allowlist did nothing.
	root := writeTree(t, map[string]string{
		"src/Meta.java": `String accessToken = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";`,
		"src/Auth.java": `String token = "https://oauth2.googleapis.com/token";`,
	})

	// Control: WITHOUT the allowlist, these must surface — otherwise the
	// fixture isn't exercising the rule at all and the test below would pass
	// vacuously regardless of whether the allowlist works.
	without := scan(t, root, func(c *Config) {
		c.GlobalAllow = nil
		c.RequireContext = false
	})
	wantURLs := []string{
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
		"https://oauth2.googleapis.com/token",
	}
	for _, want := range wantURLs {
		found := false
		for _, f := range without {
			if f.Secret == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("fixture is not a valid rule candidate without the allowlist (test would be vacuous): %q not found in %+v", want, without)
		}
	}

	// WITH the allowlist: both known-public URLs must be gone.
	allow, err := CompileRegexList(DefaultGlobalAllow)
	if err != nil {
		t.Fatal(err)
	}
	with := scan(t, root, func(c *Config) {
		c.GlobalAllow = allow
		c.RequireContext = false
	})
	for _, f := range with {
		if strings.Contains(f.Secret, "metadata.google.internal") || strings.Contains(f.Secret, "oauth2.googleapis.com/token") {
			t.Errorf("known-public value should have been dropped by the global allowlist: %+v", f)
		}
	}
}

func TestCrossFileDedupCollapsesIdenticalSecrets(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	root := writeTree(t, map[string]string{
		"a/One.java":   `String t = "` + jwt + `";`,
		"b/Two.java":   `String t = "` + jwt + `";`,
		"c/Three.java": `String t = "` + jwt + `";`,
	})
	fs := scan(t, root, func(c *Config) { c.CollapseCrossFile = true })
	n := 0
	for _, f := range fs {
		if f.RuleID == "jwt" {
			n++
			if f.Occurrences != 3 {
				t.Errorf("expected Occurrences=3, got %d", f.Occurrences)
			}
			if len(f.OtherLocations) != 2 {
				t.Errorf("expected 2 other locations, got %d: %v", len(f.OtherLocations), f.OtherLocations)
			}
		}
	}
	if n != 1 {
		t.Errorf("expected the three identical JWTs collapsed into 1 finding, got %d", n)
	}
}

func TestCrossFileDedupDisabled(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	root := writeTree(t, map[string]string{
		"a/One.java": `String t = "` + jwt + `";`,
		"b/Two.java": `String t = "` + jwt + `";`,
	})
	fs := scan(t, root, func(c *Config) { c.CollapseCrossFile = false })
	n := 0
	for _, f := range fs {
		if f.RuleID == "jwt" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("expected 2 separate findings with cross-file dedup disabled, got %d", n)
	}
}

func TestVendorHeavyTreeEndToEnd(t *testing.T) {
	// Regression test for the exact scenario reported: a real app secret
	// alongside bundled Google library test fixtures containing a fake
	// private key and JWT. Only the real, first-party secret should surface.
	root := writeTree(t, map[string]string{
		"smali/com/app/Config.smali": `
    const-string v0, "AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M"
`,
		"smali/com/google/api/client/testing/http/FakeAuth.smali": `
.class public Lcom/google/api/client/testing/http/FakeAuth;
    const-string v0, "-----BEGIN PRIVATE KEY-----"
`,
		"smali/com/google/api/client/googleapis/testing/auth/oauth2/MockTokenResponse.smali": `
    const-string v0, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
`,
		"smali/com/google/android/gms/common/api/Status.smali": `
    const-string v0, "https://www.googleapis.com/auth/userinfo.email"
`,
	})
	fs := scan(t, root, func(c *Config) {
		c.SuppressTestPaths = true
		c.VendorPathRe = CompilePathPrefixRegex(DefaultVendorPrefixes)
		allow, _ := CompileRegexList(DefaultGlobalAllow)
		c.GlobalAllow = allow
	})
	if len(fs) != 1 || fs[0].RuleID != "google-api-key" {
		t.Errorf("expected only the real Google API key to survive, got %d findings: %+v", len(fs), fs)
	}
}

// mustCompile is a small helper for tests that need a *Scanner directly
// (rather than going through the scan() convenience wrapper) to reach
// methods like VendorFindings().
func mustCompile(t *testing.T) []*Rule {
	t.Helper()
	rules, err := CompileRules(DefaultRules)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func BenchmarkScanLine(b *testing.B) {
	rules, _ := CompileRules(DefaultRules)
	s := NewScanner(Config{
		Root: ".", Rules: rules, EntropyScan: true,
		EntropyMinB64: 4.3, EntropyMinHex: 3.3, EntropyMinLen: 20,
		ContextChars: 120,
	})
	line := `    public static final String TOKEN = "AIzaSyB7xK2mN9pQ4rT6vY8wZ1aC3dF5gH7jL0M";`
	fc := newFileCtx([]string{line}, 3)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.scanLine(line, "a.java", "java", 1, 0, "", fc, 0)
	}
}
