// Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.

package logger

/*
	redact.go

	Passwords and tokens are often passed in the query string of a URL. The request logs keep the path and
	the parameter names, and write "***" for the value of a parameter whose name says it is a secret.
*/

import (
	"net/url"
	"strings"
)

var secretParts = []string{"token", "secret", "passw", "apikey", "api_key", "api-key", "signature", "credential", "session"}

var secretNames = map[string]bool{"key": true, "sig": true, "auth": true, "authorization": true, "code": true, "pwd": true, "pass": true, "jwt": true, "otp": true, "sid": true}

func isSecretParam(name string) bool {
	if decoded, err := url.QueryUnescape(name); err == nil {
		name = decoded
	}
	name = strings.ToLower(name)
	if secretNames[name] {
		return true
	}
	for _, p := range secretParts {
		if strings.Contains(name, p) {
			return true
		}
	}
	return false
}

// RedactURI hides the values of secret looking query parameters of a request URI
func RedactURI(uri string) string {
	path, query, ok := strings.Cut(uri, "?")
	if !ok || query == "" {
		return uri
	}
	params := strings.Split(query, "&")
	for i, p := range params {
		if name, value, has := strings.Cut(p, "="); has && value != "" && isSecretParam(name) {
			params[i] = name + "=***"
		}
	}
	return path + "?" + strings.Join(params, "&")
}
