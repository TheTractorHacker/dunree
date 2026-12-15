package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// msgbox is fed add-on names and error texts that a store index or a downloaded
// plugin controls. It must show them as text, never as markup.
func TestMsgboxShowsTextOnly(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("web", "index.html"))
	if err != nil {
		t.Skip("no web folder")
	}
	src := string(b)
	i := strings.Index(src, "function msgbox(")
	if i < 0 {
		t.Fatal("msgbox not found")
	}
	body := src[i:]
	if j := strings.Index(body, "function confirmBox("); j > 0 {
		body = body[:j]
	}
	if regexp.MustCompile(`\.html\(|innerHTML`).MatchString(body) {
		t.Fatal("msgbox writes its message as HTML")
	}
	if !strings.Contains(body, "createTextNode") {
		t.Fatal("msgbox should add its message as a text node")
	}
}

// No page escapes before calling msgbox (that would show &lt; to the user), and
// none depends on markup inside a message.
func TestMsgboxCallersPassPlainText(t *testing.T) {
	esc := regexp.MustCompile(`msgbox\(\s*(asEscapeHtml|storeErrText|escapeHtml)\(`)
	markup := regexp.MustCompile("msgbox\\([^)\\n]*(<[a-zA-Z/]|&[a-z#0-9]+;)")
	filepath.Walk("web", func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".html") && !strings.HasSuffix(p, ".js") {
			return nil
		}
		if strings.Contains(filepath.ToSlash(p), "web/tools/fs.html") {
			return nil // own msgbox
		}
		data, _ := os.ReadFile(p)
		if esc.Match(data) {
			t.Errorf("%s escapes a msgbox text; msgbox shows text as it is", p)
		}
		if markup.Match(data) {
			t.Errorf("%s puts markup in a msgbox text", p)
		}
		return nil
	})
}
