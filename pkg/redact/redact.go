// Package redact scrubs PII and credentials from OCPP-J frames and .jsonl traces
// (idTag/idToken/eMAID, serial numbers, ICCID/IMSI, MAC/VIN, Basic/Bearer auth)
// while preserving UniqueId RPC correlation and exact int64 Wh register curves.
package redact

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	authHeaderRe = regexp.MustCompile(`(?i)(Authorization\s*:\s*(?:Basic|Bearer)\s+)([^\s"']+)`)
	basicURLRe   = regexp.MustCompile(`(wss?://[^:\s/]+:)([^@\s/]+)(@)`)
	vinRe        = regexp.MustCompile(`\b[A-HJ-NPR-Z0-9]{17}\b`)
	macRe        = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
)

// RedactTrace scrubs PII/secrets across a multi-line .jsonl trace or single OCPP-J frame.
func RedactTrace(input []byte) []byte {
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
		redacted := RedactLine(line)
		out.Write(redacted)
	}
	if len(input) > 0 && input[len(input)-1] == '\n' {
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// RedactLine scrubs one OCPP-J frame, {dir, frame} envelope, or raw header line.
func RedactLine(line []byte) []byte {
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

	scrubValue(decoded, "")
	b, err := json.Marshal(decoded)
	if err != nil {
		return trimmed
	}
	return b
}

func scrubValue(v any, parentKey string) {
	switch val := v.(type) {
	case []any:
		for _, elem := range val {
			scrubValue(elem, parentKey)
		}
	case map[string]any:
		for k, child := range val {
			kl := strings.ToLower(k)
			switch kl {
			case "idtag", "parentidtag", "idtoken":
				if s, ok := child.(string); ok && s != "" {
					val[k] = maskToken("TAG", s)
					continue
				}
			case "chargepointserialnumber", "chargeboxserialnumber", "meterserialnumber", "serialnumber", "iccid", "imsi", "vin", "macaddress", "mac", "emaid", "password", "authorization", "basicauth":
				if s, ok := child.(string); ok && s != "" {
					val[k] = maskToken("SEC", s)
					continue
				}
			}
			// Preserve UniqueId, Action, measurands, and numeric int64 Wh registers untouched.
			if kl == "value" {
				if s, ok := child.(string); ok {
					// Scrub if it looks like a MAC address or VIN in a string value, otherwise keep numeric strings intact.
					if macRe.MatchString(s) {
						val[k] = macRe.ReplaceAllString(s, "XX:XX:XX:XX:XX:XX")
						continue
					}
					if vinRe.MatchString(s) {
						val[k] = maskToken("VIN", s)
						continue
					}
				}
			}
			scrubValue(child, kl)
		}
	}
}

func maskToken(prefix, raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return prefix + "_" + hex.EncodeToString(sum[:4])
}
