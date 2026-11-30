package webuitls

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"html"
	"strings"
)

// uuidFrom makes a stable UUID-shaped identifier from a label and the certificate, so installing the profile
// again replaces the earlier copy on the iPhone instead of adding another.
func uuidFrom(label string, c *x509.Certificate) string {
	sum := sha256.Sum256(append([]byte(label+"|"), c.Raw...))
	h := fmt.Sprintf("%x", sum[:16])
	return strings.ToUpper(h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32])
}

// MobileConfig builds the Apple configuration profile (.mobileconfig) that carries only the public CA certificate.
// On an iPhone or iPad: install the profile (Settings > Profile Downloaded), then switch the certificate on under
// Settings > General > About > Certificate Trust Settings. On a Mac it opens in System Settings > Privacy & Security > Profiles.
func MobileConfig(ca *x509.Certificate) []byte {
	data := base64.StdEncoding.EncodeToString(ca.Raw)
	var wrapped strings.Builder
	for i := 0; i < len(data); i += 68 {
		end := i + 68
		if end > len(data) {
			end = len(data)
		}
		wrapped.WriteString("\t\t\t\t" + data[i:end] + "\n")
	}
	name := html.EscapeString(ca.Subject.CommonName)
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>dunree-local-ca.cer</string>
			<key>PayloadContent</key>
			<data>
` + wrapped.String() + `			</data>
			<key>PayloadDescription</key>
			<string>Lets this device trust the Dunree admin page, so it can be installed as an app.</string>
			<key>PayloadDisplayName</key>
			<string>` + name + `</string>
			<key>PayloadIdentifier</key>
			<string>com.dunree.localca.cert</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>` + uuidFrom("cert", ca) + `</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Trust the Dunree admin page on this device. Contains only a public certificate.</string>
	<key>PayloadDisplayName</key>
	<string>` + name + `</string>
	<key>PayloadIdentifier</key>
	<string>com.dunree.localca</string>
	<key>PayloadOrganization</key>
	<string>Dunree</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>` + uuidFrom("profile", ca) + `</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`)
}
