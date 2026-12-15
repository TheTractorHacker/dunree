package main

import "mime"

/*
	Content types of the admin interface files.

	The admin interface now sends X-Content-Type-Options: nosniff, so a browser will not run a script or apply a
	style sheet that is served with another type. Go takes the type of a file from its extension and, on Windows,
	asks the registry first, where a tool that was installed on the machine may have set .js to text/plain or .svg to
	something odd. The types the interface needs are therefore set here, once, and the registry is not asked.
*/

var adminMIMETypes = map[string]string{
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".html":        "text/html; charset=utf-8",
	".htm":         "text/html; charset=utf-8",
	".json":        "application/json",
	".webmanifest": "application/manifest+json",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".gif":         "image/gif",
	".ico":         "image/x-icon",
	".webp":        "image/webp",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".ttf":         "font/ttf",
	".otf":         "font/otf",
	".eot":         "application/vnd.ms-fontobject",
	".wasm":        "application/wasm",
	".txt":         "text/plain; charset=utf-8",
	".md":          "text/markdown; charset=utf-8",
	".yaml":        "application/yaml",
	".yml":         "application/yaml",
	".xml":         "application/xml",
	".map":         "application/json",
	".ai":          "application/postscript",
}

func init() {
	for ext, typ := range adminMIMETypes {
		_ = mime.AddExtensionType(ext, typ)
	}
}
