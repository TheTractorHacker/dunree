package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

/*
	The built-in help (web/help/*.md, shown by web/script/helpkit.js) and the guides in docs/guides are ONE text:
	every web/help file must be word for word in docs/guides. After editing a guide run
	    UPDATE_HELP_DOCS=1 go test -run TestHelpGuides ./
	to copy it.
*/

func helpGuideFiles(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("web/help/*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("no guides in web/help: %v", err)
	}
	out := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(filepath.Base(f), ".md")] = string(b)
	}
	return out
}

func TestHelpGuidesMatchDocsAndRegistry(t *testing.T) {
	guides := helpGuideFiles(t)
	js, _ := os.ReadFile("web/script/helpkit.js")
	reg := regexp.MustCompile(`\{ id: "([a-z0-9-]+)", icon:`).FindAllStringSubmatch(string(js), -1)
	registered := map[string]bool{}
	for _, m := range reg {
		registered[m[1]] = true
	}
	for id, text := range guides {
		if !registered[id] {
			t.Errorf("guide %s is not in the GUIDES list of helpkit.js", id)
		}
		doc := filepath.Join("..", "docs", "guides", id+".md")
		if os.Getenv("UPDATE_HELP_DOCS") != "" {
			os.WriteFile(doc, []byte(text), 0o644)
		}
		got, err := os.ReadFile(doc)
		if err != nil || string(got) != text {
			t.Errorf("docs/guides/%s.md differs from web/help/%s.md (run with UPDATE_HELP_DOCS=1)", id, id)
		}
		//every screenshot a guide shows ships with it, and GitHub readers get the same file
		for _, m := range regexp.MustCompile(`!\[[^\]]+\]\((img/[^)]+)\)`).FindAllStringSubmatch(text, -1) {
			pic, err := os.ReadFile(filepath.Join("web", "help", m[1]))
			if err != nil {
				t.Errorf("%s: missing picture %s (tools/docs/shots_run.sh makes them)", id, m[1])
				continue
			}
			copyPath := filepath.Join("..", "docs", "guides", m[1])
			if os.Getenv("UPDATE_HELP_DOCS") != "" {
				os.MkdirAll(filepath.Dir(copyPath), 0o755)
				os.WriteFile(copyPath, pic, 0o644)
			}
			if got, err := os.ReadFile(copyPath); err != nil || !bytes.Equal(got, pic) {
				t.Errorf("docs/guides/%s differs from web/help/%s (run with UPDATE_HELP_DOCS=1)", m[1], m[1])
			}
		}
		if !strings.HasPrefix(text, "# ") {
			t.Errorf("%s: a guide starts with its title as a # heading", id)
		}
		if strings.Contains(text, "<script") || strings.Contains(text, "<iframe") || strings.Contains(text, "javascript:") {
			t.Errorf("%s: raw HTML / script in a guide", id)
		}
	}
	for id := range registered {
		if _, ok := guides[id]; !ok {
			t.Errorf("helpkit.js lists %s but web/help/%s.md does not exist", id, id)
		}
	}
}

var topicRe = regexp.MustCompile(`<!-- topic: ([a-z0-9-]+) -->`)

func TestHelpTopicsReferencedByThePageExist(t *testing.T) {
	guides := helpGuideFiles(t)
	topics := map[string]bool{}
	for id, text := range guides {
		seen := map[string]bool{}
		for _, m := range topicRe.FindAllStringSubmatch(text, -1) {
			if seen[m[1]] {
				t.Errorf("%s: topic %s is used twice", id, m[1])
			}
			seen[m[1]] = true
			topics[id+"#"+m[1]] = true
		}
		//links to other guides must lead to a guide and (when given) a topic that exist
		for _, m := range regexp.MustCompile(`\]\(([a-z0-9-]+)\.md(?:#([a-z0-9-]+))?\)`).FindAllStringSubmatch(text, -1) {
			if _, ok := guides[m[1]]; !ok {
				if !strings.HasPrefix(m[1], "floating-ip-keepalived") { //a long document that only exists in docs/guides: shown as words in the app
					t.Errorf("%s links to %s.md which is not a guide", id, m[1])
				}
				continue
			}
			if m[2] != "" && !topics[m[1]+"#"+m[2]] && !strings.Contains(guides[m[1]], "<!-- topic: "+m[2]+" -->") {
				t.Errorf("%s links to %s.md#%s which does not exist", id, m[1], m[2])
			}
		}
	}
	use := regexp.MustCompile(`data-help="([a-z0-9-]+#[a-z0-9-]+)"|ZxHelp\.button\("([a-z0-9-]+#[a-z0-9-]+)"`)
	var files []string
	for _, pat := range []string{"web/components/*.html", "web/script/*.js", "web/*.html"} {
		m, _ := filepath.Glob(pat)
		files = append(files, m...)
	}
	n := 0
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, m := range use.FindAllStringSubmatch(string(b), -1) {
			ref := m[1] + m[2]
			n++
			if !topics[ref] {
				t.Errorf("%s: help topic %s does not exist", f, ref)
			}
		}
	}
	if n < 8 {
		t.Errorf("only %d help buttons found, the scan is wrong", n)
	}
}
