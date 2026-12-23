package dynamicproxy

import (
	"reflect"
	"testing"

	"github.com/TheTractorHacker/dunree/mod/dynamicproxy/rewrite"
)

// A change made to the copy is not visible in the published rule, and every field is carried over
func TestEditCopyLeavesThePublishedRuleAlone(t *testing.T) {
	ep := &ProxyEndpoint{}
	v := reflect.ValueOf(ep).Elem()
	for i := 0; i < v.NumField(); i++ { //fill what reflection may set
		f := v.Field(i)
		if !f.CanSet() {
			continue
		}
		switch f.Kind() {
		case reflect.Bool:
			f.SetBool(true)
		case reflect.String:
			f.SetString("x")
		case reflect.Int, reflect.Int64:
			f.SetInt(7)
		case reflect.Ptr:
			f.Set(reflect.New(f.Type().Elem()))
		case reflect.Slice:
			f.Set(reflect.MakeSlice(f.Type(), 0, 1))
		}
	}
	ep.ProxyType = ProxyTypeHost
	ep.VirtualDirectories = []*VirtualDirectoryEndpoint{{MatchingPath: "/a", parent: ep}}
	cp := ep.EditCopy()
	c := reflect.ValueOf(cp).Elem()
	for i := 0; i < v.NumField(); i++ {
		if v.Type().Field(i).Name != "wafRT" && c.Field(i).IsZero() != v.Field(i).IsZero() {
			t.Errorf("field %s was not copied", v.Type().Field(i).Name)
		}
	}
	cp.Disabled = false
	cp.HeaderRewriteRules.UserDefinedHeaders = append(cp.HeaderRewriteRules.UserDefinedHeaders, &rewrite.UserDefinedHeader{Key: "A"})
	cp.VirtualDirectories[0].Disabled = true
	if !ep.Disabled || len(ep.HeaderRewriteRules.UserDefinedHeaders) != 0 || ep.VirtualDirectories[0].Disabled {
		t.Fatal("the published rule changed")
	}
	if cp.VirtualDirectories[0].parent != cp {
		t.Fatal("folder still reads the old rule")
	}
}
