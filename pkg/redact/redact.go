// Package redact scrubs PII and credentials from OCPP-J frames and .jsonl traces
// (idTag/idToken/eMAID, serial numbers, ICCID/IMSI, MAC/VIN, Basic/Bearer auth)
// while preserving UniqueId RPC correlation and exact int64 Wh register curves.
package redact

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	authHeaderRe = regexp.MustCompile(`(?i)(Authorization\s*:\s*(?:Basic|Bearer)\s+)([^\s"']+)`)
	basicURLRe   = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/"']+:)([^@\s/"']+)(@)`)
	vinRe        = regexp.MustCompile(`\b[A-HJ-NPR-Z0-9]{17}\b`)
	macRe        = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
)

// RedactTrace scrubs PII/secrets across a multi-line .jsonl trace or single OCPP-J frame
// using a fresh random per-call salt so tokens preserve intra-trace correlation without
// exposing unsalted hashes.
func RedactTrace(input []byte) []byte {
	return RedactTraceWithSalt(input, randomSalt())
}

// RedactTraceWithSalt scrubs PII/secrets across a trace using an explicit salt.
func RedactTraceWithSalt(input []byte, salt string) []byte {
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(input))
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	first := true
	for scanner.Scan() {
		if !first {
			out.WriteByte('\n')
		}
		first = false
		line := scanner.Bytes()
		redacted := RedactLineWithSalt(line, salt)
		out.Write(redacted)
	}
	if len(input) > 0 && input[len(input)-1] == '\n' {
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// RedactLine scrubs one OCPP-J frame, {dir, frame} envelope, or raw header line using a random salt.
func RedactLine(line []byte) []byte {
	return RedactLineWithSalt(line, randomSalt())
}

// RedactLineWithSalt scrubs one OCPP-J frame, {dir, frame} envelope, or raw header line using salt.
func RedactLineWithSalt(line []byte, salt string) []byte {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}

	// Scrub raw HTTP Authorization headers or embedded URL passwords first if not JSON.
	if trimmed[0] != '[' && trimmed[0] != '{' {
		s := authHeaderRe.ReplaceAllString(string(trimmed), `${1}[REDACTED]`)
		s = basicURLRe.ReplaceAllString(s, `${1}[REDACTED]${3}`)
		s = macRe.ReplaceAllString(s, "XX:XX:XX:XX:XX:XX")
		return []byte(s)
	}

	var decoded any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		s := authHeaderRe.ReplaceAllString(string(trimmed), `${1}[REDACTED]`)
		s = basicURLRe.ReplaceAllString(s, `${1}[REDACTED]${3}`)
		return []byte(s)
	}

	scrubValue(decoded, "", salt)
	b, err := json.Marshal(decoded)
	if err != nil {
		return trimmed
	}
	return b
}

func scrubInlineURLAndAuth(s string) string {
	s = authHeaderRe.ReplaceAllString(s, `${1}[REDACTED]`)
	s = basicURLRe.ReplaceAllString(s, `${1}[REDACTED]${3}`)
	return s
}

func scrubValue(v any, parentKey, salt string) {
	switch val := v.(type) {
	case []any:
		for i, elem := range val {
			if s, ok := elem.(string); ok {
				val[i] = scrubInlineURLAndAuth(s)
				continue
			}
			scrubValue(elem, parentKey, salt)
		}
	case map[string]any:
		skipValueScrub := false
		if keyName, ok := val["key"].(string); ok && isSecretConfigKey(keyName) {
			if s, ok := val["value"].(string); ok && s != "" {
				val["value"] = maskToken("SEC", s, salt)
				skipValueScrub = true
			}
		}
		if varObj, ok := val["variable"].(map[string]any); ok {
			if varName, ok := varObj["name"].(string); ok && isSecretConfigKey(varName) {
				if s, ok := val["attributeValue"].(string); ok && s != "" {
					val["attributeValue"] = maskToken("SEC", s, salt)
				}
				if s, ok := val["value"].(string); ok && s != "" {
					val["value"] = maskToken("SEC", s, salt)
					skipValueScrub = true
				}
				if attrs, ok := val["variableAttribute"].([]any); ok {
					for _, item := range attrs {
						if am, ok := item.(map[string]any); ok {
							if s, ok := am["value"].(string); ok && s != "" {
								am["value"] = maskToken("SEC", s, salt)
							}
						}
					}
				}
			}
		}
		for k, child := range val {
			kl := strings.ToLower(k)
			switch kl {
			case "idtag", "parentidtag", "idtoken", "additionalidtoken":
				if s, ok := child.(string); ok && s != "" {
					val[k] = maskToken("TAG", s, salt)
					continue
				}
			case "chargepointserialnumber", "chargeboxserialnumber", "meterserialnumber", "serialnumber",
				"iccid", "imsi", "vin", "macaddress", "mac", "emaid", "password",
				"authorization", "basicauth", "authorizationkey", "basicauthpassword", "apnpassword":
				if s, ok := child.(string); ok && s != "" {
					val[k] = maskToken("SEC", s, salt)
					continue
				}
			}
			// Preserve UniqueId, Action, measurands, and numeric int64 Wh registers untouched.
			if kl == "value" && !skipValueScrub {
				if s, ok := child.(string); ok {
					s = scrubInlineURLAndAuth(s)
					// Scrub if it looks like a MAC address or VIN (with >= 1 alpha char) in a string value,
					// otherwise keep numeric strings (including 17-digit Wh registers) intact.
					if macRe.MatchString(s) {
						s = macRe.ReplaceAllString(s, "XX:XX:XX:XX:XX:XX")
					}
					if vinRe.MatchString(s) {
						s = vinRe.ReplaceAllStringFunc(s, func(m string) string {
							if hasASCIIAlpha(m) {
								return maskToken("VIN", m, salt)
							}
							return m
						})
					}
					val[k] = s
					continue
				}
			}
			if s, ok := child.(string); ok {
				val[k] = scrubInlineURLAndAuth(s)
				continue
			}
			scrubValue(child, kl, salt)
		}
	}
}

func isSecretConfigKey(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorizationkey", "basicauthpassword":
		return true
	default:
		return false
	}
}

func hasASCIIAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

func randomSalt() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func maskToken(prefix, raw, salt string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(salt))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(raw)))
	sum := h.Sum(nil)
	return prefix + "_" + hex.EncodeToString(sum[:4])
}
