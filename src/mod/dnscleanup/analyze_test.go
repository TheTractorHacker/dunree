package dnscleanup

import "testing"

func flagCodes(a Analysis, id string) map[string]string {
	m := map[string]string{}
	for _, f := range a.Flags[id] {
		m[f.Code] = f.Level + ":" + f.Arg
	}
	return m
}

func TestAnalyzeFlags(t *testing.T) {
	recs := []Record{
		{ID: "1", Type: "A", Name: "example.com", Content: "203.0.113.5"},
		{ID: "2", Type: "A", Name: "www.example.com", Content: "10.1.0.9"},
		{ID: "3", Type: "A", Name: "old.example.com", Content: "198.51.100.1"},
		{ID: "4", Type: "A", Name: "old.example.com", Content: "198.51.100.1"},
		{ID: "5", Type: "CNAME", Name: "blog.example.com", Content: "gone.example.com"},
		{ID: "6", Type: "TXT", Name: "_acme-challenge.example.com", Content: "abc"},
		{ID: "7", Type: "MX", Name: "example.com", Content: "mail.example.com"},
		{ID: "8", Type: "TXT", Name: "example.com", Content: "\"v=spf1 -all\""},
		{ID: "9", Type: "CNAME", Name: "ok.example.com", Content: "old.example.com"},
		{ID: "10", Type: "NS", Name: "example.com", Content: "ns1.cloudflare.com"},
		{ID: "11", Type: "A", Name: "*.wild.example.com", Content: "1.1.1.1"},
		{ID: "12", Type: "CNAME", Name: "via.example.com", Content: "x.wild.example.com"},
	}
	a := Analyze("Example.com.", recs, []string{"example.com", "App.Example.com", "*.wild.example.com", "other.net", "www.example.com"}, []string{"10.1.0.9"})

	if c := flagCodes(a, "1"); c[FlagInUse] != "danger:example.com" || c[FlagNoSite] != "" {
		t.Errorf("apex %v", c)
	}
	if c := flagCodes(a, "2"); c[FlagInUse] != "danger:www.example.com" || c[FlagPointsHere] != "warn:10.1.0.9" {
		t.Errorf("www %v", c)
	}
	if c := flagCodes(a, "3"); c[FlagNoSite] == "" || c[FlagDuplicate] != "" || HasDanger(a.Flags["3"]) {
		t.Errorf("first old %v", c)
	}
	if c := flagCodes(a, "4"); c[FlagDuplicate] == "" {
		t.Errorf("second old must be a duplicate: %v", c)
	}
	if c := flagCodes(a, "5"); c[FlagDanglingName] != "warn:gone.example.com" {
		t.Errorf("dangling %v", c)
	}
	if c := flagCodes(a, "9"); c[FlagDanglingName] != "" {
		t.Errorf("target exists %v", c)
	}
	if c := flagCodes(a, "12"); c[FlagDanglingName] != "" {
		t.Errorf("a wildcard answers the target %v", c)
	}
	if c := flagCodes(a, "6"); c[FlagACME] == "" {
		t.Errorf("acme %v", c)
	}
	if c := flagCodes(a, "7"); c[FlagMail] == "" {
		t.Errorf("mx %v", c)
	}
	if c := flagCodes(a, "8"); c[FlagMail] == "" {
		t.Errorf("spf %v", c)
	}
	if c := flagCodes(a, "10"); c[FlagNoDelete] == "" {
		t.Errorf("ns %v", c)
	}
	if c := flagCodes(a, "11"); c[FlagInUse] != "danger:*.wild.example.com" {
		t.Errorf("wildcard site %v", c)
	}
	// sites without a record: app.example.com only (other.net is another zone, www and the apex have one)
	if len(a.Missing) != 1 || a.Missing[0] != "app.example.com" {
		t.Errorf("missing %v", a.Missing)
	}
}

func TestAnalyzeWildcardRecordCoversSite(t *testing.T) {
	a := Analyze("example.com", []Record{{ID: "1", Type: "A", Name: "*.example.com", Content: "1.1.1.1"}}, []string{"app.example.com"}, nil)
	if len(a.Missing) != 0 {
		t.Fatalf("a wildcard record answers the site: %v", a.Missing)
	}
	if !HasDanger(a.Flags["1"]) {
		t.Fatal("deleting a wildcard that serves a site must be a danger")
	}
}

func TestAnalyzeIgnoresBadHostNames(t *testing.T) {
	a := Analyze("example.com", nil, []string{"", "  ", "a b.example.com", "x/y.example.com"}, []string{"not an ip"})
	if len(a.Missing) != 0 || len(a.Flags) != 0 {
		t.Fatalf("%v", a)
	}
}
